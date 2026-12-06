//! The JSON API on the base domain — exactly the endpoints the `kiri`
//! client calls (crates/kiri/src/share.rs in the kiri repo):
//!
//!   POST   /v1/login/dev          invite sign-in: login = "NAME:CODE"
//!   POST   /v1/login/start        GitHub (or portal) device flow, step one
//!   POST   /v1/login/poll         GitHub (or portal) device flow, step two
//!   GET    /v1/whoami             the account and its limits
//!   GET    /v1/names              reserved names
//!   GET    /v1/names/check?name=  is a name free to reserve
//!   POST   /v1/names              reserve a name (approved at once)
//!   DELETE /v1/names/NAME         release a name
//!   GET    /v1/tunnels/live       the account's live tunnels
//!   DELETE /v1/tunnels/NAME       stop one of them, wherever it runs
//!   POST   /v1/reports            diagnostics intake (kept in reports.jsonl)
//!
//! Plus `GET /` (a short page for people) and `GET /healthz`.

use crate::httpx::{respond, Request};
use crate::state::rfc3339;
use crate::{Account, Edge};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

/// Largest reports.jsonl may grow to; past it, reports are dropped.
const MAX_REPORTS_BYTES: u64 = 20 * 1024 * 1024;

fn err(msg: &str) -> Value {
    json!({ "error": msg })
}

pub fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn valid_login(l: &str) -> bool {
    !l.is_empty() && l.len() <= 39 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A count for the client: null when the limit is off (0).
fn limit(n: u64) -> Value {
    if n == 0 { Value::Null } else { json!(n) }
}

/// Handles one request and writes the response.
pub async fn serve<S>(edge: &Arc<Edge>, req: Request, body: Vec<u8>, ip: std::net::IpAddr, s: &mut S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (path, query) = req.path.split_once('?').unwrap_or((req.path.as_str(), ""));
    match (req.method.as_str(), path) {
        ("GET", "/healthz") => {
            let _ = respond(s, 200, "text/plain", b"ok\n").await;
            return;
        }
        ("GET", "/") => {
            let _ = respond(s, 200, "text/html; charset=utf-8", landing(edge).as_bytes()).await;
            return;
        }
        _ => {}
    }
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let (status, v) = route(edge, &req, path, query, body, ip).await;
    let out = if status == 204 { Vec::new() } else { v.to_string().into_bytes() };
    let _ = respond(s, status, if status == 204 { "" } else { "application/json" }, &out).await;
}

fn landing(edge: &Edge) -> String {
    let d = html_escape(&edge.cfg.domain);
    format!(
        "<!doctype html><meta charset=utf-8><title>{d}</title>\
         <body style=\"font-family:system-ui;margin:4rem auto;max-width:34rem;color:#333\">\
         <h2>{d}</h2><p>A private tunnel edge for <code>kiri share</code>. \
         Ask its admin for access.</p>"
    )
}

async fn route(edge: &Arc<Edge>, req: &Request, path: &str, query: &str, body: Value, ip: std::net::IpAddr) -> (u16, Value) {
    let cfg = &edge.cfg;
    let device = body["device"].as_str().unwrap_or("").to_owned();
    if let Some(p) = &edge.portal {
        match (req.method.as_str(), path) {
            ("POST", "/v1/login/dev") => return (403, err("run `kiri share login` instead: it opens this edge's portal")),
            ("POST", "/v1/login/start") => return p.device_start(edge, ip, req.headers.get("user-agent").map_or("", String::as_str)),
            ("POST", "/v1/login/poll") => return p.device_poll(body["device_code"].as_str().unwrap_or(""), &device),
            _ => {}
        }
    }
    match (req.method.as_str(), path) {
        ("POST", "/v1/login/dev") => {
            if !cfg.auth.invites {
                return (403, err("invite sign-in is off on this edge; run `kiri share login` to sign in with GitHub"));
            }
            let raw = body["login"].as_str().unwrap_or("").trim();
            let Some((name, code)) = raw.split_once(':') else {
                return (403, err("this edge signs in with invite codes: run `kiri share login --dev NAME:CODE` with the code its admin gave you"));
            };
            let name = name.to_ascii_lowercase();
            if !valid_login(&name) || !edge.state.take_invite(&name, code.trim()) {
                return (403, err("that invite code is wrong, already used, or expired; ask the edge's admin for a new one"));
            }
            let token = edge.state.sign_in(&name, &device, "invite");
            tracing::info!("{name} signed in with an invite");
            (200, json!({ "token": token, "login": name }))
        }
        ("POST", "/v1/login/start") => {
            if cfg.auth.github_client_id.is_empty() {
                return (404, err("GitHub sign-in isn't set up on this edge; ask its admin for an invite code"));
            }
            crate::github::start(&edge.http, &cfg.auth.github_client_id).await
        }
        ("POST", "/v1/login/poll") => {
            if cfg.auth.github_client_id.is_empty() {
                return (404, err("GitHub sign-in isn't set up on this edge"));
            }
            let code = body["device_code"].as_str().unwrap_or("");
            match crate::github::poll(&edge.http, &cfg.auth.github_client_id, code).await {
                Ok(crate::github::Poll::Pending { slow_down }) => (202, json!({ "slow_down": slow_down })),
                Ok(crate::github::Poll::Done { login }) => {
                    if !cfg.github_allowed(&login) {
                        tracing::warn!("GitHub user {login} tried to sign in and isn't on auth.github_allow");
                        return (403, err(&format!("the GitHub account {login} isn't allowed on this edge")));
                    }
                    let token = edge.state.sign_in(&login, &device, "github");
                    tracing::info!("{login} signed in with GitHub");
                    (200, json!({ "token": token, "login": login }))
                }
                Err(e) => (400, err(&e)),
            }
        }
        ("POST", "/v1/reports") => {
            let path = cfg.state_dir.join("reports.jsonl");
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if size < MAX_REPORTS_BYTES {
                let line = format!("{}\n", json!({ "at": rfc3339(crate::state::now_unix()), "report": body }));
                let _ = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
            }
            (200, json!({ "id": format!("{:x}", rand::random::<u64>()) }))
        }
        _ => {
            let token = req.headers.get("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(str::trim);
            let Some(acct) = token.and_then(|t| edge.account(t)) else {
                return (401, err("sign in again"));
            };
            signed(edge, &acct, req.method.as_str(), path, query, body).await
        }
    }
}

async fn signed(edge: &Arc<Edge>, acct: &Account, method: &str, path: &str, query: &str, body: Value) -> (u16, Value) {
    let cfg = &edge.cfg;
    let lim = &acct.limits;
    let login = acct.login.as_str();
    let live = |n: &str| edge.reg.get(&acct.label(n));
    let name_url = |n: &str| format!("https://{}.{}", acct.label(n), cfg.domain);
    let name_json = |name: &str, created: u64| {
        json!({
            "name": name, "url": name_url(name), "in_use": live(name).is_some(),
            "status": "approved", "created_at": rfc3339(created),
        })
    };
    let mine = match (&edge.portal, &acct.user) {
        (Some(p), Some(u)) => Some((p, u)),
        _ => None,
    };
    match (method, path) {
        ("GET", "/v1/whoami") => (
            200,
            json!({
                "login": login,
                "trust": 1,
                "limits": { "tunnels": limit(lim.tunnels), "rate": lim.rate, "warning": false },
                "usage": { "used": edge.used_this_month(acct), "cap": limit(lim.monthly_mb.saturating_mul(1024 * 1024)) },
            }),
        ),
        ("GET", "/v1/names") => {
            let items: Vec<Value> = match mine {
                Some((p, u)) => p.db.apps(u.id).iter().map(|a| name_json(&a.name, a.created)).collect(),
                None => edge.state.names_of(login).iter().map(|(name, rec)| name_json(name, rec.created)).collect(),
            };
            (200, json!({ "items": items, "limit": limit(lim.names), "refused": [] }))
        }
        ("GET", "/v1/names/check") => {
            let name = query.split('&').find_map(|kv| kv.strip_prefix("name=")).unwrap_or("").to_ascii_lowercase();
            let held = match mine {
                Some((p, u)) => p.db.app(u.id, &name).is_some(),
                None => edge.state.name_owner(&name).is_some(),
            };
            let free = crate::tunnel::valid_label(&name) && !held && live(&name).is_none();
            (200, json!({ "available": free }))
        }
        ("POST", "/v1/names") => {
            let name = body["name"].as_str().unwrap_or("").to_ascii_lowercase();
            if !crate::tunnel::valid_label(&name) {
                return (400, err("that name can't be used: lowercase letters, digits and hyphens, up to 40"));
            }
            if let Some((p, u)) = mine {
                return match p.db.add_app(u.id, &name, lim.names) {
                    Ok(a) => (200, name_json(&a.name, a.created)),
                    Err(crate::db::Refused::Full) => (403, err("your apps are all in use; delete one in the portal")),
                    Err(_) => (500, err("the app could not be saved")),
                };
            }
            if edge.reg.get(&name).is_some_and(|s| s.login != login) {
                return (409, err("that name is in use right now"));
            }
            match edge.state.reserve(&name, login, lim.names) {
                Ok(rec) => (200, name_json(&name, rec.created)),
                Err(true) => (409, err("that name is taken")),
                Err(false) => (403, err("your plan's reserved names are all in use")),
            }
        }
        ("DELETE", p) if p.starts_with("/v1/names/") => {
            let name = p.trim_start_matches("/v1/names/").to_ascii_lowercase();
            let gone = match mine {
                Some((p, u)) => p.db.delete_app(u.id, &name),
                None => edge.state.release(&name, login),
            };
            if gone {
                (204, Value::Null)
            } else {
                (404, err("not one of your reserved names"))
            }
        }
        ("GET", "/v1/tunnels/live") => {
            let items: Vec<Value> = edge
                .reg
                .all()
                .into_iter()
                .filter(|s| s.login == login)
                .map(|s| {
                    let label = match s.leaf.rsplit_once('-') {
                        Some((l, sfx)) if sfx.len() == 4 => l.to_owned(),
                        _ => s.leaf.clone(),
                    };
                    json!({
                        "name": s.leaf, "label": label, "url": s.url, "machine": s.machine, "device": s.device,
                        "host": s.host, "kind": s.kind, "client": s.client, "target": s.target, "started": s.started,
                    })
                })
                .collect();
            (200, json!({ "items": items, "limit": limit(lim.tunnels) }))
        }
        ("DELETE", p) if p.starts_with("/v1/tunnels/") => {
            let name = p.trim_start_matches("/v1/tunnels/").to_ascii_lowercase();
            let Some(sess) = live(&name).filter(|s| s.login == login) else {
                return (404, err("that tunnel isn't live"));
            };
            let from = body["host"].as_str().unwrap_or("another of your computers").to_owned();
            edge.reg.stop(&sess, &format!("stopped from {from}")).await;
            (204, Value::Null)
        }
        _ => (404, err("no such API call")),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn logins_and_escaping() {
        assert!(super::valid_login("john-doe"));
        assert!(!super::valid_login("johndoe:x"));
        assert!(!super::valid_login(""));
        assert_eq!(super::html_escape("<a&\">"), "&lt;a&amp;&quot;&gt;");
    }
}
