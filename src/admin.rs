//! Admin commands (`share-edge invite`, `users`, `revoke`, `tunnels`,
//! `health`) reach the running server over a Unix socket in the state
//! directory, readable by the server's user only. Nothing is exposed on the
//! network. One JSON line in, one JSON line out.

use crate::Edge;
use serde_json::{json, Value};
use std::io;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

pub fn listen(path: &Path) -> io::Result<UnixListener> {
    // A socket left by a killed process blocks the bind; nothing else
    // creates a file with this name.
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(l)
}

pub async fn serve(listener: UnixListener, edge: Arc<Edge>) {
    loop {
        let Ok((conn, _)) = listener.accept().await else { continue };
        let edge = edge.clone();
        tokio::spawn(async move {
            let (rd, mut wr) = conn.into_split();
            let mut line = String::new();
            if BufReader::new(rd).read_line(&mut line).await.is_err() {
                return;
            }
            let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
            let rsp = handle(&edge, &req).await;
            let _ = wr.write_all(format!("{rsp}\n").as_bytes()).await;
        });
    }
}

async fn handle(edge: &Arc<Edge>, req: &Value) -> Value {
    let login = req["login"].as_str().unwrap_or("").trim().to_ascii_lowercase();
    match req["cmd"].as_str().unwrap_or("") {
        "ping" => json!({ "ok": true, "tls": edge.tls_ready() }),
        "portal-admin" => match &edge.portal {
            Some(p) => p.admin_link(edge, req["email"].as_str().unwrap_or(""), req["username"].as_str().unwrap_or("")),
            None => json!({ "error": "the portal is off: set portal.domain in the config" }),
        },
        "invite" | "revoke" if edge.portal.is_some() => {
            json!({ "error": format!("accounts are managed at https://{}", edge.cfg.portal.domain) })
        }
        "users" if edge.portal.is_some() => json!({ "ok": true, "users": edge.portal.as_ref().map(|p| p.user_list()) }),
        "invite" => {
            if !edge.cfg.auth.invites {
                return json!({ "error": "auth.invites is false in the config" });
            }
            if login.is_empty() || !login.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') || login.len() > 39 {
                return json!({ "error": "give a name: letters, digits and hyphens" });
            }
            let hours = req["hours"].as_u64().unwrap_or(edge.cfg.auth.invite_valid_hours).max(1);
            let (code, expires) = edge.state.create_invite(&login, hours);
            tracing::info!("admin: invite created for {login}");
            json!({ "ok": true, "login": login, "code": code, "expires": crate::state::rfc3339(expires), "domain": edge.cfg.domain })
        }
        "users" => json!({ "ok": true, "users": edge.state.users() }),
        "revoke" => {
            let existed = edge.state.revoke(&login);
            let mut stopped = 0;
            for s in edge.reg.all().into_iter().filter(|s| s.login == login) {
                edge.reg.stop(&s, "signed out by this edge's admin").await;
                stopped += 1;
            }
            tracing::info!("admin: revoked {login}");
            json!({ "ok": existed || stopped > 0, "stopped": stopped, "error": if existed || stopped > 0 { Value::Null } else { json!("no such account") } })
        }
        "tunnels" => {
            let list: Vec<Value> = edge
                .reg
                .all()
                .iter()
                .map(|s| json!({ "url": s.url, "login": s.login, "host": s.host, "target": s.target, "started": crate::state::rfc3339(s.started) }))
                .collect();
            json!({ "ok": true, "tunnels": list })
        }
        other => json!({ "error": format!("unknown command {other:?}") }),
    }
}

/// Client side: sends one command to the running server.
pub async fn call(sock: &Path, req: Value) -> io::Result<Value> {
    let conn = UnixStream::connect(sock).await.map_err(|e| {
        io::Error::new(e.kind(), format!("can't reach the running share-edge at {}: {e} (is it running?)", sock.display()))
    })?;
    let (rd, mut wr) = conn.into_split();
    wr.write_all(format!("{req}\n").as_bytes()).await?;
    let mut line = String::new();
    BufReader::new(rd).read_line(&mut line).await?;
    let v: Value = serde_json::from_str(&line).map_err(|e| io::Error::other(format!("bad answer from share-edge: {e}")))?;
    match v["error"].as_str() {
        Some(e) => Err(io::Error::other(e.to_owned())),
        None => Ok(v),
    }
}
