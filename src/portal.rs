//! The web portal: sign-in, a user's apps and computers, and the admin's
//! management pages. Plain server-rendered HTML; the only script copies text.
//!
//! Users' apps live on sibling names of the portal, so the browser counts
//! them as the same site: SameSite cookies alone don't keep them out. Every
//! change therefore needs a per-session token and an `Origin` of exactly the
//! portal, and the session cookie is `__Host-`, which an app can't set.

use crate::acme::fmt_time;
use crate::api::html_escape as esc;
use crate::db::{App, Db, Limits, Refused, Session, User};
use crate::httpx::{pairs, respond_with, Request};
use crate::state::{hash, now_unix, rfc3339};
use crate::tunnel::valid_label;
use crate::usercerts::UserCerts;
use crate::Edge;
use argon2::password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;

const COOKIE: &str = "__Host-portal";
/// How long a `kiri share login` code waits for approval.
const CODE_SECS: u64 = 600;
const MAX_WAITING: usize = 5000;
const MIN_PASSWORD: usize = 12;

type Form = HashMap<String, String>;

/// Counts events per key in fixed windows.
#[derive(Default)]
struct Throttle(Mutex<HashMap<String, (u32, u64)>>);

impl Throttle {
    /// Counts one event; true while there were at most `max` in `secs`.
    fn allow(&self, key: &str, max: u32, secs: u64) -> bool {
        let t = now_unix();
        let mut m = self.0.lock().unwrap();
        if m.len() > 20_000 {
            m.retain(|_, (_, end)| *end > t);
        }
        let e = m.entry(key.to_owned()).or_insert((0, t + secs));
        if e.1 <= t {
            *e = (0, t + secs);
        }
        e.0 += 1;
        e.0 <= max
    }

    fn clear(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
}

/// One address, or an IPv6 customer's whole /64.
fn ip_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => v.segments()[..4].iter().map(|s| format!("{s:x}")).collect::<Vec<_>>().join(":"),
    }
}

#[derive(Clone, PartialEq)]
enum Wait {
    Pending,
    Approved(i64),
    Denied,
}

struct Waiting {
    user_code: String,
    expires: u64,
    ip: IpAddr,
    agent: String,
    state: Wait,
}

pub struct Portal {
    pub db: Arc<Db>,
    pub certs: Arc<UserCerts>,
    /// hash(device code) -> a computer waiting to be approved.
    waiting: Mutex<HashMap<String, Waiting>>,
    throttle: Throttle,
    /// Argon2 uses 19 MB a go; this bounds what sign-ins can take.
    hashing: Semaphore,
    /// Checked when the email is unknown, so that takes as long as a wrong
    /// password.
    decoy: String,
}

/// A page (or redirect) to send.
struct Reply {
    status: u16,
    kind: &'static str,
    headers: String,
    body: String,
}

fn html(status: u16, body: String) -> Reply {
    Reply { status, kind: "text/html; charset=utf-8", headers: String::new(), body }
}

fn go(to: &str) -> Reply {
    Reply { status: 303, kind: "", headers: format!("Location: {to}\r\n"), body: String::new() }
}

fn cookie(sid: &str, secs: u64) -> String {
    format!("Set-Cookie: {COOKIE}={sid}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={secs}\r\n")
}

fn sid_of(req: &Request) -> Option<&str> {
    let c = req.headers.get("cookie")?;
    c.split(';').find_map(|kv| kv.trim().strip_prefix(COOKIE)?.strip_prefix('='))
}

fn hash_password(pw: &str) -> Option<String> {
    Argon2::default().hash_password(pw.as_bytes()).ok().map(|h| h.to_string())
}

fn check_password(pw: &str, stored: &str) -> bool {
    PasswordHash::new(stored).is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

fn valid_username(u: &str) -> bool {
    (2..=32).contains(&u.len()) && !u.starts_with('-') && u.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_email(e: &str) -> bool {
    let ok = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && !b"<>\"'&,;:\\()[]".contains(&b));
    e.len() <= 254 && e.split_once('@').is_some_and(|(a, d)| ok(a) && ok(d) && !d.contains('@') && d.contains('.') && !d.starts_with('.') && !d.ends_with('.'))
}

fn password_problem(pw: &str, again: &str, u: &User) -> Option<&'static str> {
    if pw.chars().count() < MIN_PASSWORD {
        Some("Use at least 12 characters.")
    } else if pw.len() > 256 {
        Some("Use at most 256 characters.")
    } else if pw != again {
        Some("The two passwords differ.")
    } else if pw.eq_ignore_ascii_case(&u.email) {
        Some("Don't use your email address as the password.")
    } else {
        None
    }
}

fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let (mut v, mut i) = (n as f64, 0);
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{v:.1} {}", U[i]) }
}

fn ago(t: u64) -> String {
    let d = now_unix().saturating_sub(t);
    match d {
        _ if t == 0 => "never".into(),
        0..=89 => "just now".into(),
        90..=5399 => format!("{} min ago", (d + 30) / 60),
        5400..=129_599 => format!("{} h ago", (d + 1800) / 3600),
        _ => format!("{} days ago", (d + 43_200) / 86_400),
    }
}

/// Fixed messages shown after a redirect (`?m=`), so the address bar can't
/// put words on the page.
fn notice(key: &str) -> &'static str {
    match key {
        "paused" => "Paused. Visitors can't reach it until you resume it.",
        "resumed" => "Resumed. Share it again from your computer to put it online.",
        "stopped" => "Stopped. Share it again from your computer to bring it back.",
        "deleted" => "Deleted.",
        "computer" => "That computer is signed out and its shares are stopped.",
        "password" => "Password changed. Your other browsers are signed out.",
        "connected" => "Computer connected. You can go back to your terminal.",
        "denied" => "Refused. That computer was not connected.",
        "limits" => "Limits saved. They apply the next time an app connects.",
        "suspended" => "Suspended: signed out everywhere, and every share stopped.",
        "activated" => "Active again. They can sign in with their password.",
        "userdeleted" => "User deleted, with their apps and addresses.",
        _ => "",
    }
}

impl Portal {
    pub fn new(db: Arc<Db>, certs: Arc<UserCerts>) -> Self {
        Portal {
            db,
            certs,
            waiting: Mutex::new(HashMap::new()),
            throttle: Throttle::default(),
            hashing: Semaphore::new(4),
            decoy: hash_password("not anyone's password").unwrap_or_default(),
        }
    }

    // ---------------------------------------------------- computers sign in

    /// `kiri share login`, step one: a code to approve in the portal.
    pub fn device_start(&self, edge: &Edge, ip: IpAddr, agent: &str) -> (u16, Value) {
        use rand::{Rng, RngCore};
        if !self.throttle.allow(&format!("start {}", ip_key(ip)), 20, 600) {
            return (429, json!({ "error": "too many sign-ins from this address; try again in a few minutes" }));
        }
        let mut raw = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut raw);
        let device_code = crate::state::hex(&raw);
        let t = now_unix();
        let mut w = self.waiting.lock().unwrap();
        w.retain(|_, x| x.expires > t);
        if w.len() >= MAX_WAITING {
            return (429, json!({ "error": "too many sign-ins are waiting; try again in a few minutes" }));
        }
        // No vowels and no look-alikes.
        const ABC: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
        let user_code = loop {
            let mut r = rand::thread_rng();
            let c: String = (0..8).map(|_| ABC[r.gen_range(0..ABC.len())] as char).collect();
            let c = format!("{}-{}", &c[..4], &c[4..]);
            if !w.values().any(|x| x.user_code == c) {
                break c;
            }
        };
        let agent: String = agent.chars().filter(|c| !c.is_control()).take(60).collect();
        w.insert(hash(&device_code), Waiting { user_code: user_code.clone(), expires: t + CODE_SECS, ip, agent, state: Wait::Pending });
        let uri = format!("https://{}/device?code={user_code}", edge.cfg.portal.domain);
        (200, json!({ "device_code": device_code, "user_code": user_code, "verification_uri": uri, "interval": 3, "expires_in": CODE_SECS }))
    }

    /// Step two, asked again until approved.
    pub fn device_poll(&self, device_code: &str, device: &str) -> (u16, Value) {
        let key = hash(device_code);
        let mut w = self.waiting.lock().unwrap();
        let state = w.get(&key).filter(|x| x.expires > now_unix()).map(|x| x.state.clone());
        match state {
            None => (400, json!({ "error": "the sign-in code expired; run `kiri share login` again" })),
            Some(Wait::Pending) => (202, json!({})),
            Some(Wait::Denied) => {
                w.remove(&key);
                (403, json!({ "error": "the sign-in was refused in the portal" }))
            }
            Some(Wait::Approved(id)) => {
                // Works once.
                w.remove(&key);
                drop(w);
                let device: String = device.chars().filter(|c| !c.is_control()).take(128).collect();
                let user = self.db.user(id).filter(|u| !u.suspended);
                match user.and_then(|u| self.db.add_device(u.id, &device).map(|t| (u, t))) {
                    Some((u, token)) => {
                        tracing::info!("portal: {} connected a computer", u.username);
                        (200, json!({ "token": token, "login": u.username }))
                    }
                    None => (403, json!({ "error": "this account can't sign in" })),
                }
            }
        }
    }

    // --------------------------------------------------------- command line

    /// `share-edge admin EMAIL USERNAME`.
    pub fn admin_link(&self, edge: &Edge, email: &str, username: &str) -> Value {
        let (email, username) = (email.trim().to_ascii_lowercase(), username.trim().to_ascii_lowercase());
        if !valid_email(&email) || !valid_username(&username) {
            return json!({ "error": "give an email address and a username (lowercase letters, digits and hyphens)" });
        }
        let user = match self.db.user_by_email(&email) {
            Some(u) if u.suspended => return json!({ "error": "that account is suspended" }),
            Some(u) => u,
            None => match self.db.create_user(&email, &username, true, &crate::default_limits(&edge.cfg)) {
                Ok(u) => u,
                Err(Refused::Taken(what)) => return json!({ "error": format!("that {what} is taken") }),
                Err(_) => return json!({ "error": "the account could not be saved" }),
            },
        };
        self.db.set_admin(user.id, true);
        self.certs.kick();
        tracing::info!("admin: {} is a portal admin", user.username);
        match self.link(edge, &user) {
            Some((link, expires)) => json!({ "ok": true, "link": link, "expires": rfc3339(expires) }),
            None => json!({ "error": "the link could not be saved" }),
        }
    }

    /// `share-edge users`.
    pub fn user_list(&self) -> Value {
        let list = self.db.users().into_iter().map(|u| {
            json!({
                "login": u.username, "via": if u.admin { "admin" } else { "portal" }, "devices": self.db.devices(u.id).len(),
                "names": self.db.apps(u.id).into_iter().map(|a| a.name).collect::<Vec<_>>(), "used_this_month": self.db.used_this_month(u.id),
            })
        });
        list.collect()
    }

    fn link(&self, edge: &Edge, u: &User) -> Option<(String, u64)> {
        let hours = edge.cfg.portal.link_hours.max(1);
        let token = self.db.new_link(u.id, hours)?;
        Some((format!("https://{}/setup/{token}", edge.cfg.portal.domain), now_unix() + hours * 3600))
    }

    // ------------------------------------------------------------- requests

    pub async fn serve<S>(self: Arc<Self>, edge: &Arc<Edge>, req: Request, body: Vec<u8>, ip: IpAddr, s: &mut S)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let r = self.route(edge, &req, &body, ip).await;
        let headers = format!(
            "{}Cache-Control: {}\r\n\
             Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'\r\n\
             Strict-Transport-Security: max-age=31536000\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n\
             Cross-Origin-Opener-Policy: same-origin\r\nCross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: same-origin\r\n",
            r.headers,
            if req.path.starts_with("/assets/") { "public, max-age=300" } else { "no-store" },
        );
        let _ = respond_with(s, r.status, r.kind, &headers, r.body.as_bytes()).await;
    }

    async fn route(&self, edge: &Arc<Edge>, req: &Request, body: &[u8], ip: IpAddr) -> Reply {
        let (path, query) = req.path.split_once('?').unwrap_or((req.path.as_str(), ""));
        let q = pairs(query);
        match (req.method.as_str(), path) {
            ("GET", "/assets/portal.css") => return Reply { status: 200, kind: "text/css", headers: String::new(), body: include_str!("assets/portal.css").into() },
            ("GET", "/assets/portal.js") => return Reply { status: 200, kind: "text/javascript", headers: String::new(), body: include_str!("assets/portal.js").into() },
            ("GET", "/healthz") => return Reply { status: 200, kind: "text/plain", headers: String::new(), body: "ok\n".into() },
            ("GET", "/connect.sh") => return Reply { status: 200, kind: "text/plain; charset=utf-8", headers: String::new(), body: connect_script(&edge.cfg.domain) },
            _ => {}
        }
        let sess = sid_of(req).and_then(|sid| self.db.session(sid));
        match req.method.as_str() {
            "GET" => self.get(edge, path, &q, sess),
            "POST" => {
                // Only a form on the portal itself sends this exact Origin.
                let origin = req.headers.get("origin").map_or("", String::as_str);
                if origin != format!("https://{}", edge.cfg.portal.domain) {
                    return self.error(sess.as_ref(), 403, "That form didn't come from this site.");
                }
                let form = pairs(&String::from_utf8_lossy(body));
                self.post(edge, req, path, form, sess, ip).await
            }
            _ => self.error(sess.as_ref(), 405, "That isn't something this page does."),
        }
    }

    fn get(&self, edge: &Arc<Edge>, path: &str, q: &Form, sess: Option<Session>) -> Reply {
        let m = q.get("m").map_or("", String::as_str);
        if let Some(token) = path.strip_prefix("/setup/") {
            return match self.db.link_user(token) {
                Some(u) => setup_page(200, &u, token, ""),
                None => self.error(None, 404, "This link has been used, or is too old. Ask your admin for a new one."),
            };
        }
        let Some(sess) = sess else {
            return match path {
                "/" | "/login" => login_page(200, q.get("next").map_or("", String::as_str), ""),
                "/device" => go(&format!("/login?next={}", q.get("code").map_or(String::new(), |c| format!("/device?code={}", code_only(c))))),
                _ => go("/login"),
            };
        };
        match path {
            "/" | "/login" => go("/apps"),
            "/apps" => self.apps_page(edge, &sess, m, "", ""),
            "/connect" => connect_page(edge, &sess),
            "/computers" => self.computers_page(&sess, m),
            "/account" => account_page(200, &sess, m, ""),
            "/device" => self.device_page(&sess, q.get("code").map_or("", String::as_str), m, ""),
            p if p == "/admin" || p.starts_with("/admin/") => {
                if !sess.user.admin {
                    return self.error(Some(&sess), 403, "Only an admin can open this page.");
                }
                match p {
                    "/admin" => self.users_page(200, &sess, m, "", &Form::new()),
                    "/admin/apps" => live_page(edge, &sess, m),
                    p => match p.strip_prefix("/admin/users/").and_then(|id| id.parse().ok()).and_then(|id| self.db.user(id)) {
                        Some(u) => self.user_page(edge, &sess, &u, m, ""),
                        None => self.error(Some(&sess), 404, "There is no such user."),
                    },
                }
            }
            _ => self.error(Some(&sess), 404, "There is nothing here."),
        }
    }

    async fn post(&self, edge: &Arc<Edge>, req: &Request, path: &str, form: Form, sess: Option<Session>, ip: IpAddr) -> Reply {
        let f = |k: &str| form.get(k).map_or("", String::as_str);
        if path == "/login" {
            return self.sign_in(edge, &form, ip).await;
        }
        if let Some(token) = path.strip_prefix("/setup/") {
            return self.set_up(edge, token, &form, ip).await;
        }
        let Some(sess) = sess else { return go("/login") };
        if f("csrf") != sess.csrf {
            return self.error(Some(&sess), 403, "This page is out of date. Go back, reload it and try again.");
        }
        let me = sess.user.id;
        match path {
            "/logout" => {
                if let Some(sid) = sid_of(req) {
                    self.db.end_session(sid);
                }
                let mut r = go("/login");
                r.headers.push_str(&cookie("", 0));
                return r;
            }
            "/apps" => {
                let name = f("name").trim().to_ascii_lowercase();
                if !valid_label(&name) {
                    return self.apps_page(edge, &sess, "", "Use lowercase letters, digits and hyphens, up to 40.", "");
                }
                return match self.db.add_app(me, &name, sess.user.limits.names) {
                    Ok(_) => self.apps_page(edge, &sess, "", "", &name),
                    Err(Refused::Full) => self.apps_page(edge, &sess, "", "You have as many apps as your account allows. Delete one first.", ""),
                    Err(_) => self.apps_page(edge, &sess, "", "The app could not be saved.", ""),
                };
            }
            "/device" => return self.answer_device(&sess, f("code"), f("answer") == "approve"),
            "/account" => return self.change_password(&sess, req, &form).await,
            _ => {}
        }
        if let Some(rest) = path.strip_prefix("/apps/") {
            let Some((name, act)) = rest.split_once('/') else { return self.error(Some(&sess), 404, "There is nothing here.") };
            return self.app_action(edge, me, name, act, "/apps").await.unwrap_or_else(|| self.error(Some(&sess), 404, "There is no such app."));
        }
        if let Some(id) = path.strip_prefix("/computers/").and_then(|p| p.strip_suffix("/remove")).and_then(|id| id.parse().ok()) {
            let Some(device) = self.db.remove_device(me, id) else { return self.error(Some(&sess), 404, "There is no such computer.") };
            edge.reg.stop_where(|s| s.user == Some(me) && s.device == device, "this computer was signed out in the portal").await;
            return go("/computers?m=computer");
        }
        if path == "/admin" || path.starts_with("/admin/") {
            if !sess.user.admin {
                return self.error(Some(&sess), 403, "Only an admin can do that.");
            }
            return self.admin_post(edge, &sess, path, &form).await;
        }
        self.error(Some(&sess), 404, "There is nothing here.")
    }

    // -------------------------------------------------------------- sign-in

    async fn hashed(&self, pw: &str) -> Option<String> {
        let _turn = self.hashing.acquire().await.ok()?;
        let pw = pw.to_owned();
        tokio::task::spawn_blocking(move || hash_password(&pw)).await.ok().flatten()
    }

    async fn verify(&self, pw: &str, stored: String) -> bool {
        let Ok(_turn) = self.hashing.acquire().await else { return false };
        let pw = pw.to_owned();
        tokio::task::spawn_blocking(move || check_password(&pw, &stored)).await.unwrap_or(false)
    }

    async fn sign_in(&self, edge: &Edge, form: &Form, ip: IpAddr) -> Reply {
        let f = |k: &str| form.get(k).map_or("", String::as_str);
        let (email, next) = (f("email").trim().to_ascii_lowercase(), f("next"));
        let (by_ip, by_email) = (format!("login {}", ip_key(ip)), format!("login {}", hash(&email)));
        if !self.throttle.allow(&by_ip, 30, 900) || !self.throttle.allow(&by_email, 10, 900) {
            return login_page(429, next, "Too many tries. Wait 15 minutes and try again.");
        }
        let user = self.db.user_by_email(&email);
        let stored = user.as_ref().and_then(|u| self.db.password_hash(u.id));
        let known = stored.is_some();
        let right = f("password").len() <= 256 && self.verify(f("password"), stored.unwrap_or_else(|| self.decoy.clone())).await;
        match user.filter(|u| known && right && !u.suspended) {
            Some(u) => {
                self.throttle.clear(&by_email);
                self.enter(edge, &u, next)
            }
            None => {
                tracing::warn!("portal: failed sign-in from {ip}");
                login_page(403, next, "That email and password don't match an active account.")
            }
        }
    }

    /// Starts a browser session and goes to the next page.
    fn enter(&self, edge: &Edge, u: &User, next: &str) -> Reply {
        let hours = edge.cfg.portal.session_hours.max(1);
        let Some(sid) = self.db.new_session(u.id, hours) else { return self.error(None, 500, "You could not be signed in. Try again.") };
        tracing::info!("portal: {} signed in", u.username);
        let mut r = go(safe_next(next).as_deref().unwrap_or("/apps"));
        r.headers.push_str(&cookie(&sid, hours * 3600));
        r
    }

    async fn set_up(&self, edge: &Edge, token: &str, form: &Form, ip: IpAddr) -> Reply {
        if !self.throttle.allow(&format!("setup {}", ip_key(ip)), 30, 900) {
            return self.error(None, 429, "Too many tries. Wait 15 minutes and try again.");
        }
        let gone = || self.error(None, 404, "This link has been used, or is too old. Ask your admin for a new one.");
        let Some(u) = self.db.link_user(token) else { return gone() };
        let f = |k: &str| form.get(k).map_or("", String::as_str);
        if let Some(p) = password_problem(f("password"), f("again"), &u) {
            return setup_page(400, &u, token, p);
        }
        let Some(h) = self.hashed(f("password")).await else { return self.error(None, 500, "The password could not be saved. Try again.") };
        // Again: the link may have been used while this hashed.
        if self.db.link_user(token).is_none_or(|x| x.id != u.id) || !self.db.set_password(u.id, &h, "") {
            return gone();
        }
        self.throttle.clear(&format!("login {}", hash(&u.email)));
        tracing::info!("portal: {} set a password", u.username);
        self.enter(edge, &u, if u.has_password { "/apps" } else { "/connect" })
    }

    async fn change_password(&self, sess: &Session, req: &Request, form: &Form) -> Reply {
        let f = |k: &str| form.get(k).map_or("", String::as_str);
        let u = &sess.user;
        if !self.throttle.allow(&format!("change {}", u.id), 10, 900) {
            return account_page(429, sess, "", "Too many tries. Wait 15 minutes and try again.");
        }
        let stored = self.db.password_hash(u.id).unwrap_or_else(|| self.decoy.clone());
        if f("current").len() > 256 || !self.verify(f("current"), stored).await {
            return account_page(403, sess, "", "The current password is wrong.");
        }
        if let Some(p) = password_problem(f("password"), f("again"), u) {
            return account_page(400, sess, "", p);
        }
        let keep = sid_of(req).map(hash).unwrap_or_default();
        match self.hashed(f("password")).await {
            Some(h) if self.db.set_password(u.id, &h, &keep) => go("/account?m=password"),
            _ => account_page(500, sess, "", "The password could not be saved. Try again."),
        }
    }

    fn answer_device(&self, sess: &Session, code: &str, approve: bool) -> Reply {
        if !self.throttle.allow(&format!("code {}", sess.user.id), 20, 600) {
            return self.error(Some(sess), 429, "Too many codes tried. Wait a few minutes.");
        }
        let code = code_only(code);
        let mut w = self.waiting.lock().unwrap();
        let t = now_unix();
        match w.values_mut().find(|x| x.user_code == code && x.expires > t && x.state == Wait::Pending) {
            Some(x) => {
                x.state = if approve { Wait::Approved(sess.user.id) } else { Wait::Denied };
                drop(w);
                go(if approve { "/computers?m=connected" } else { "/computers?m=denied" })
            }
            None => {
                drop(w);
                self.device_page(sess, "", "", "That code isn't waiting. Run kiri share login again for a new one.")
            }
        }
    }

    // -------------------------------------------------------------- actions

    /// Stop, pause, resume or delete one of `owner`'s shares. None: no such app.
    async fn app_action(&self, edge: &Edge, owner: i64, name: &str, act: &str, back: &str) -> Option<Reply> {
        let stop = |why: &'static str| {
            let name = name.to_owned();
            async move { edge.reg.stop_where(|s| s.user == Some(owner) && s.leaf == name, why).await }
        };
        let m = match act {
            // Also for shares that aren't saved apps.
            "stop" => {
                if stop("stopped in the portal").await == 0 && self.db.app(owner, name).is_none() {
                    return None;
                }
                "stopped"
            }
            "pause" => {
                if !self.db.set_paused(owner, name, true) {
                    return None;
                }
                stop("paused in the portal").await;
                "paused"
            }
            "resume" => {
                if !self.db.set_paused(owner, name, false) {
                    return None;
                }
                "resumed"
            }
            "delete" => {
                if !self.db.delete_app(owner, name) {
                    return None;
                }
                stop("deleted in the portal").await;
                "deleted"
            }
            _ => return None,
        };
        Some(go(&format!("{back}?m={m}")))
    }

    async fn admin_post(&self, edge: &Arc<Edge>, sess: &Session, path: &str, form: &Form) -> Reply {
        let f = |k: &str| form.get(k).map_or("", String::as_str);
        if path == "/admin" {
            let (email, username) = (f("email").trim().to_ascii_lowercase(), f("username").trim().to_ascii_lowercase());
            let bad = |msg: &str| self.users_page(400, sess, "", msg, form);
            if !valid_email(&email) {
                return bad("That email address doesn't look right.");
            }
            if !valid_username(&username) {
                return bad("Usernames are 2 to 32 lowercase letters, digits and hyphens.");
            }
            let Some(limits) = limits_from(form) else { return bad("Limits are whole numbers; 0 means no limit.") };
            return match self.db.create_user(&email, &username, f("admin") == "on", &limits) {
                Ok(u) => {
                    tracing::info!("portal: {} created user {}", sess.user.username, u.username);
                    self.certs.kick();
                    self.link_page(edge, sess, &u, "Invite")
                }
                Err(Refused::Taken(what)) => bad(&format!("That {what} is already taken.")),
                Err(_) => bad("The user could not be saved."),
            };
        }
        if let Some((id, name)) = path.strip_prefix("/admin/apps/").and_then(|r| r.strip_suffix("/stop")).and_then(|r| r.split_once('/')) {
            let Ok(owner) = id.parse() else { return self.error(Some(sess), 404, "There is no such app.") };
            tracing::info!("portal: {} stopped {name} of user {owner}", sess.user.username);
            return self.app_action(edge, owner, name, "stop", "/admin/apps").await.unwrap_or_else(|| self.error(Some(sess), 404, "It is already offline."));
        }
        let parts: Vec<&str> = path.trim_start_matches("/admin/users/").split('/').collect();
        let Some(u) = parts.first().and_then(|id| id.parse().ok()).and_then(|id| self.db.user(id)) else {
            return self.error(Some(sess), 404, "There is no such user.");
        };
        let act = parts.get(1).copied().unwrap_or("");
        let back = |m: &str| go(&format!("/admin/users/{}?m={m}", u.id));
        if u.id == sess.user.id && matches!(act, "suspend" | "delete") {
            return self.user_page(edge, sess, &u, "", "You can't do that to your own account.");
        }
        let why = "your account was changed by this edge's admin";
        match act {
            "link" if u.suspended => self.user_page(edge, sess, &u, "", "Activate the user first."),
            "link" => {
                tracing::info!("portal: {} made a new link for {}", sess.user.username, u.username);
                self.link_page(edge, sess, &u, if u.has_password { "Password reset" } else { "Invite" })
            }
            "limits" => match limits_from(form) {
                Some(l) if self.db.set_limits(u.id, &l) => back("limits"),
                _ => self.user_page(edge, sess, &u, "", "Limits are whole numbers; 0 means no limit."),
            },
            "suspend" => {
                self.db.set_suspended(u.id, true);
                edge.reg.stop_where(|s| s.user == Some(u.id), why).await;
                tracing::info!("portal: {} suspended {}", sess.user.username, u.username);
                back("suspended")
            }
            "activate" => {
                self.db.set_suspended(u.id, false);
                self.certs.kick();
                tracing::info!("portal: {} activated {}", sess.user.username, u.username);
                back("activated")
            }
            "delete" => {
                if f("confirm") != u.username {
                    return self.user_page(edge, sess, &u, "", "Type the username exactly to delete the user.");
                }
                self.db.delete_user(u.id);
                edge.reg.stop_where(|s| s.user == Some(u.id), why).await;
                let (certs, code) = (self.certs.clone(), u.code.clone());
                tokio::spawn(async move { certs.remove(&code).await });
                tracing::info!("portal: {} deleted {}", sess.user.username, u.username);
                go("/admin?m=userdeleted")
            }
            _ => self.error(Some(sess), 404, "There is nothing here."),
        }
    }

    // ---------------------------------------------------------------- pages

    fn error(&self, sess: Option<&Session>, status: u16, msg: &str) -> Reply {
        html(status, page("Sorry", sess, "", true, &format!("<h1>Sorry</h1><p>{}</p><p><a href=/>Back to the portal</a></p>", esc(msg))))
    }

    fn apps_page(&self, edge: &Edge, sess: &Session, m: &str, err: &str, made: &str) -> Reply {
        let u = &sess.user;
        let usage = self.db.usage_by_app(u.id);
        let live: HashMap<String, _> = edge.reg.all().into_iter().filter(|s| s.user == Some(u.id)).map(|s| (s.leaf.clone(), s)).collect();
        let apps = self.db.apps(u.id);
        let mut b = String::from("<h1>Your apps</h1>");
        b.push_str(&banners(m, err));
        if !edge.resolver.has_user(&u.code) && edge.cfg.tls.source == crate::config::TlsSource::Acme {
            b.push_str("<p class='note warn'>Your address is being prepared. This takes a minute or two; apps open once it's done.</p>");
        }
        if !made.is_empty() {
            b.push_str(&format!(
                "<div class=note><b>{made} is yours.</b> Start your app, then run this on a connected computer, with your app's port:{}</div>",
                copy("made", &format!("kiri 3000 {made}"))
            ));
        }
        let url = |leaf: &str| format!("https://{leaf}.{}.{}", u.code, edge.cfg.domain);
        for a in &apps {
            let on = live.get(&a.name);
            b.push_str(&self.app_card(sess, a, on.map(|s| (s.host.as_str(), s.target.as_str(), s.started)), &url(&a.name), usage.get(&a.name).copied().unwrap_or(0)));
        }
        let mut extra: Vec<_> = live.values().filter(|s| !apps.iter().any(|a| a.name == s.leaf)).collect();
        extra.sort_by(|a, c| a.leaf.cmp(&c.leaf));
        for s in extra {
            b.push_str(&format!(
                "<div class=card><div class=row><div class=grow><b>{}</b> <span class='pill on'>Online</span> <span class=soft>temporary</span><br><a class=url href=\"{url}\" rel=noreferrer>{url}</a>\
                 <div class=soft>{} on {}</div></div>{}</div></div>",
                esc(&s.leaf), esc(&s.target), esc(&s.host), button(sess, &format!("/apps/{}/stop", s.leaf), "Stop", ""), url = esc(&s.url)
            ));
        }
        if apps.is_empty() && live.is_empty() {
            b.push_str("<div class=card><b>No apps yet.</b><p class=soft>Connect a computer, then share an app from it. It appears here by itself.</p><a class='btn main' href=/connect>Connect a computer</a></div>");
        }
        b.push_str(&format!(
            "<h2>New app</h2><form class=card method=post action=/apps>{}<label for=n>Name</label><div class=row><div class=grow><input id=n name=name required maxlength=40 pattern='[a-z0-9]([a-z0-9-]*[a-z0-9])?' autocomplete=off></div><button class=main>Create</button></div>\
             <p class=soft>Optional: sharing with a name does the same. Addresses look like <span class=url>name.{}.{}</span>.</p></form>",
            csrf(sess), esc(&u.code), esc(&edge.cfg.domain)
        ));
        let cap = if u.limits.monthly_mb == 0 { String::new() } else { format!(" of {}", human(u.limits.monthly_mb << 20)) };
        b.push_str(&format!("<p class=soft>Traffic this month: {}{cap}.</p>", human(usage.values().sum())));
        html(if err.is_empty() { 200 } else { 400 }, page("Your apps", Some(sess), "/apps", false, &b))
    }

    fn app_card(&self, sess: &Session, a: &App, on: Option<(&str, &str, u64)>, url: &str, used: u64) -> String {
        let name = esc(&a.name);
        let act = |x: &str| format!("/apps/{}/{x}", a.name);
        let (pill, detail) = match (a.paused, on) {
            (true, _) => ("<span class='pill hold'>Paused</span>", "Visitors can't reach it.".to_owned()),
            (_, Some((host, target, since))) => ("<span class='pill on'>Online</span>", format!("{} on {}, started {}", esc(target), esc(host), ago(since))),
            _ if a.last_live > 0 => ("<span class=pill>Offline</span>", format!("Last online {} from {}", ago(a.last_live), esc(&a.host))),
            _ => ("<span class=pill>Offline</span>", format!("Not shared yet. Run <code>kiri 3000 {name}</code> with your app's port.")),
        };
        let mut buttons = String::new();
        if on.is_some() {
            buttons.push_str(&button(sess, &act("stop"), "Stop", ""));
        }
        buttons.push_str(&if a.paused { button(sess, &act("resume"), "Resume", "main") } else { button(sess, &act("pause"), "Pause", "") });
        format!(
            "<div class=card><div class=row><div class=grow><b>{name}</b> {pill}<br><a class=url href=\"{0}\" rel=noreferrer>{0}</a><div class=soft>{detail} · {1} this month</div></div>{buttons}\
             <details><summary>Delete</summary><p class=soft>The address stops working.</p>{2}</details></div></div>",
            esc(url), human(used), button(sess, &act("delete"), &format!("Delete {name}"), "bad")
        )
    }

    fn computers_page(&self, sess: &Session, m: &str) -> Reply {
        let mut b = format!("<h1>Computers</h1>{}", banners(m, ""));
        let list = self.db.devices(sess.user.id);
        if list.is_empty() {
            b.push_str("<p>No computer is connected.</p>");
        }
        for d in list {
            b.push_str(&format!(
                "<div class=card><div class=row><div class=grow><b>{}</b><div class=soft>Connected {} · last shared {}</div></div>{}</div></div>",
                if d.host.is_empty() { "A computer that hasn't shared yet".to_owned() } else { esc(&d.host) },
                ago(d.created),
                if d.host.is_empty() { "never".to_owned() } else { ago(d.last_seen) },
                button(sess, &format!("/computers/{}/remove", d.id), "Disconnect", "bad")
            ));
        }
        b.push_str("<p><a class='btn main' href=/connect>Connect a computer</a></p>");
        html(200, page("Computers", Some(sess), "/computers", false, &b))
    }

    fn device_page(&self, sess: &Session, code: &str, m: &str, err: &str) -> Reply {
        let code = code_only(code);
        let t = now_unix();
        let found = self.waiting.lock().unwrap().values().find(|x| x.user_code == code && x.expires > t && x.state == Wait::Pending).map(|x| (x.ip, x.agent.clone()));
        let mut b = format!("<h1>Connect a computer</h1>{}", banners(m, err));
        match found {
            Some((ip, agent)) => b.push_str(&format!(
                "<p>Your terminal should show this code:</p><div class='card code'>{code}</div>\
                 <p class='note warn'>Approve only if you just ran <code>kiri share login</code> yourself. Whoever holds that computer will be able to share apps as <b>{}</b>.</p>\
                 <p class=soft>Asked from {} with {}.</p>\
                 <form method=post action=/device class=row>{}<input type=hidden name=code value=\"{code}\"><button class=main name=answer value=approve>Approve</button><button class=bad name=answer value=deny>Refuse</button></form>",
                esc(&sess.user.username), esc(&ip.to_canonical().to_string()), if agent.is_empty() { "an unknown program".to_owned() } else { esc(&agent) }, csrf(sess)
            )),
            None => {
                if !code.is_empty() {
                    b.push_str("<p class='note bad'>That code isn't waiting. It may have expired: run <code>kiri share login</code> again.</p>");
                }
                b.push_str("<form method=get action=/device><label for=c>Code from your terminal</label><input id=c name=code required maxlength=12 autocomplete=off placeholder=XXXX-XXXX><p><button class=main>Continue</button></p></form>");
            }
        }
        html(if err.is_empty() { 200 } else { 400 }, page("Connect a computer", Some(sess), "/connect", true, &b))
    }

    fn users_page(&self, status: u16, sess: &Session, m: &str, err: &str, old: &Form) -> Reply {
        let mut b = format!("<h1>Management</h1>{}<p><a href=/admin/apps>Apps online now</a></p>", banners(m, err));
        b.push_str("<div class='card scroll'><table><tr><th>User<th>Email<th>Status<th>Apps<th>Computers<th>This month</tr>");
        for u in self.db.users() {
            b.push_str(&format!(
                "<tr><td><a href=/admin/users/{}>{}</a>{}<td>{}<td>{}<td>{}<td>{}<td>{}</tr>",
                u.id, esc(&u.username), if u.admin { " <span class=soft>admin</span>" } else { "" }, esc(&u.email), status_pill(&u),
                self.db.apps(u.id).len(), self.db.devices(u.id).len(), human(self.db.used_this_month(u.id))
            ));
        }
        let v = |k: &str| esc(old.get(k).map_or("", String::as_str));
        b.push_str(&format!(
            "</table></div><h2>New user</h2><form class=card method=post action=/admin>{}\
             <div class=fields><div><label for=e>Email</label><input id=e name=email type=email required value=\"{}\" autocomplete=off></div>\
             <div><label for=u>Username</label><input id=u name=username required maxlength=32 pattern='[a-z0-9][a-z0-9-]+' value=\"{}\" autocomplete=off></div></div>\
             {}<label class=inline><input type=checkbox name=admin> Admin: can manage every user</label>\
             <p class=soft>You get a link to copy to them. They choose their own password.</p><button class=main>Create user</button></form>",
            csrf(sess), v("email"), v("username"), limit_fields(&Limits { tunnels: 0, names: 0, rate: 0, monthly_mb: 0 }, old)
        ));
        html(status, page("Management", Some(sess), "/admin", false, &b))
    }

    fn link_page(&self, edge: &Edge, sess: &Session, u: &User, what: &str) -> Reply {
        let Some((link, expires)) = self.link(edge, u) else { return self.error(Some(sess), 500, "The link could not be saved.") };
        let b = format!(
            "<h1>{what} link for {}</h1><p>Copy this to them yourself. It works once, until {}, and this is the only time it's shown. Anyone who has it can set the password.</p>{}\
             <p><a class=btn href=/admin/users/{}>Done</a></p>",
            esc(&u.username), fmt_time(expires as i64), copy("link", &link), u.id
        );
        html(200, page(what, Some(sess), "/admin", false, &b))
    }

    fn user_page(&self, edge: &Edge, sess: &Session, u: &User, m: &str, err: &str) -> Reply {
        let act = |x: &str| format!("/admin/users/{}/{x}", u.id);
        let live: Vec<_> = edge.reg.all().into_iter().filter(|s| s.user == Some(u.id)).collect();
        let cert = match u.cert.as_str() {
            "ready" => "ready".to_owned(),
            "" => "being prepared".to_owned(),
            e => esc(e),
        };
        let mut b = format!(
            "<h1>{}</h1>{}<div class=card>{} {}<p class=soft>{} · joined {}<br>Addresses: <span class=url>*.{}.{}</span> (certificate {cert})</p><div class=row>{}{}</div></div>",
            esc(&u.username), banners(m, err), status_pill(u), if u.admin { "<span class=soft>admin</span>" } else { "" }, esc(&u.email), ago(u.created),
            esc(&u.code), esc(&edge.cfg.domain),
            button(sess, &act("link"), if u.has_password { "Reset password" } else { "New invite link" }, ""),
            if u.suspended { button(sess, &act("activate"), "Activate", "main") } else { button(sess, &act("suspend"), "Suspend", "bad") }
        );
        b.push_str("<h2>Apps</h2><div class='card scroll'><table><tr><th>App<th>Status<th>Last from</tr>");
        let apps = self.db.apps(u.id);
        for a in &apps {
            let on = live.iter().any(|s| s.leaf == a.name);
            b.push_str(&format!(
                "<tr><td>{}<td>{}<td>{}</tr>",
                esc(&a.name), if a.paused { "Paused" } else if on { "Online" } else { "Offline" }, esc(&a.host)
            ));
        }
        if apps.is_empty() {
            b.push_str("<tr><td colspan=3 class=soft>None yet</tr>");
        }
        b.push_str(&format!(
            "</table></div><h2>Limits</h2><form class=card method=post action={}>{}{}<button>Save limits</button></form>\
             <h2>Delete</h2><form class=card method=post action={}>{}<p class=soft>Removes the user, their apps, addresses and traffic figures. This can't be undone.</p>\
             <label for=d>Type {} to confirm</label><input id=d name=confirm autocomplete=off><p><button class=bad>Delete user</button></p></form>",
            act("limits"), csrf(sess), limit_fields(&u.limits, &Form::new()), act("delete"), csrf(sess), esc(&u.username)
        ));
        html(if err.is_empty() { 200 } else { 400 }, page(&u.username, Some(sess), "/admin", false, &b))
    }
}

// ------------------------------------------------------------ page pieces

/// Only a code's letters and its hyphen, so it can go back into a page.
fn code_only(c: &str) -> String {
    let c: String = c.chars().filter(char::is_ascii_alphabetic).take(8).collect::<String>().to_ascii_uppercase();
    if c.len() == 8 { format!("{}-{}", &c[..4], &c[4..]) } else { String::new() }
}

/// Where to go after signing in: nowhere but our own pages.
fn safe_next(n: &str) -> Option<String> {
    if let Some(c) = n.strip_prefix("/device?code=") {
        return Some(format!("/device?code={}", code_only(c)));
    }
    matches!(n, "/apps" | "/connect").then(|| n.to_owned())
}

fn limits_from(form: &Form) -> Option<Limits> {
    let n = |k: &str| match form.get(k).map_or("", |v| v.trim()) {
        "" => Some(0u64),
        v => v.parse::<u32>().ok().map(u64::from),
    };
    Some(Limits { tunnels: n("tunnels")?, names: n("names")?, rate: u32::try_from(n("rate_kb")?.checked_mul(1024)?).ok()?, monthly_mb: n("monthly_mb")? })
}

fn limit_fields(l: &Limits, old: &Form) -> String {
    let field = |k: &str, label: &str, now: u64| {
        let v = old.get(k).map(|v| esc(v)).unwrap_or_else(|| now.to_string());
        format!("<div><label for={k}>{label}</label><input id={k} name={k} inputmode=numeric pattern='[0-9]*' value=\"{v}\"></div>")
    };
    format!(
        "<div class=fields>{}{}{}{}</div><p class=soft>0 means no limit.</p>",
        field("names", "Apps", l.names),
        field("tunnels", "Online at once", l.tunnels),
        field("rate_kb", "Speed per app, KB/s", u64::from(l.rate) / 1024),
        field("monthly_mb", "Traffic a month, MB", l.monthly_mb)
    )
}

fn status_pill(u: &User) -> &'static str {
    match (u.suspended, u.has_password) {
        (true, _) => "<span class='pill bad'>Suspended</span>",
        (_, false) => "<span class='pill hold'>Invited</span>",
        _ => "<span class='pill on'>Active</span>",
    }
}

fn csrf(s: &Session) -> String {
    format!("<input type=hidden name=csrf value=\"{}\">", s.csrf)
}

fn button(s: &Session, action: &str, label: &str, class: &str) -> String {
    format!("<form class=inline method=post action=\"{}\">{}<button class=\"{class}\">{}</button></form>", esc(action), csrf(s), label)
}

fn copy(id: &str, text: &str) -> String {
    format!("<div class=copy><pre id={id}>{}</pre><button type=button data-copy={id}>Copy</button></div>", esc(text))
}

fn banners(m: &str, err: &str) -> String {
    let mut b = String::new();
    if !notice(m).is_empty() {
        b.push_str(&format!("<p class=note role=status>{}</p>", notice(m)));
    }
    if !err.is_empty() {
        b.push_str(&format!("<p class='note bad' role=alert>{}</p>", esc(err)));
    }
    b
}

fn page(title: &str, sess: Option<&Session>, at: &str, narrow: bool, body: &str) -> String {
    let nav = match sess {
        None => String::new(),
        Some(s) => {
            let mut items = vec![("/apps", "Apps"), ("/computers", "Computers"), ("/connect", "Connect"), ("/account", "Account")];
            if s.user.admin {
                items.push(("/admin", "Management"));
            }
            let links: String = items.iter().map(|(h, t)| format!("<a href={h}{}>{t}</a>", if *h == at { " aria-current=page" } else { "" })).collect();
            format!("<nav>{links}{}</nav>", button(s, "/logout", "Sign out", ""))
        }
    };
    format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta name=robots content=noindex>\
         <title>{}</title><link rel=stylesheet href=/assets/portal.css><script src=/assets/portal.js defer></script></head>\
         <body><header><div><b>App portal</b>{nav}</div></header><main{}>{body}</main></body></html>",
        esc(title),
        if narrow { " class=narrow" } else { "" }
    )
}

fn login_page(status: u16, next: &str, err: &str) -> Reply {
    let next = safe_next(next).unwrap_or_default();
    html(
        status,
        page("Sign in", None, "", true, &format!(
            "<h1>Sign in</h1>{}<form method=post action=/login><input type=hidden name=next value=\"{}\">\
             <label for=e>Email</label><input id=e name=email type=email required autocomplete=username autofocus>\
             <label for=p>Password</label><input id=p name=password type=password required autocomplete=current-password>\
             <p><button class=main>Sign in</button></p></form><p class=soft>No account, or forgot the password? Ask your admin for a link.</p>",
            banners("", err), esc(&next)
        )),
    )
}

fn password_fields() -> &'static str {
    "<label for=p>New password</label><input id=p name=password type=password required minlength=12 maxlength=256 autocomplete=new-password>\
     <label for=a>The same again</label><input id=a name=again type=password required autocomplete=new-password><p class=soft>At least 12 characters.</p>"
}

fn setup_page(status: u16, u: &User, token: &str, err: &str) -> Reply {
    let (title, lead, button) = if u.has_password {
        ("Choose a new password", "", "Save password")
    } else {
        ("Welcome", "Choose a password to finish your account.", "Create account")
    };
    html(
        status,
        page(title, None, "", true, &format!(
            "<h1>{title}</h1>{}<p>{lead} You sign in as <b>{}</b>.</p><form method=post action=\"/setup/{}\"><input type=hidden name=username value=\"{}\" autocomplete=username>{}<button class=main>{button}</button></form>",
            banners("", err), esc(&u.email), esc(token), esc(&u.email), password_fields()
        )),
    )
}

fn account_page(status: u16, sess: &Session, m: &str, err: &str) -> Reply {
    html(
        status,
        page("Account", Some(sess), "/account", true, &format!(
            "<h1>Account</h1>{}<p>{}<br><span class=soft>{}</span></p><h2>Change password</h2><form method=post action=/account>{}\
             <label for=c>Current password</label><input id=c name=current type=password required autocomplete=current-password>{}<button class=main>Change password</button></form>",
            banners(m, err), esc(&sess.user.username), esc(&sess.user.email), csrf(sess), password_fields()
        )),
    )
}

fn connect_page(edge: &Edge, sess: &Session) -> Reply {
    let (d, p) = (esc(&edge.cfg.domain), esc(&edge.cfg.portal.domain));
    let body = format!(
        "<h1>Connect a computer</h1><p>Once per computer. Your apps run on your own computer; this lets it put them online.</p>\
         <h2>macOS and Linux</h2><p>Run this in a terminal. It installs Kiri with Homebrew if it's missing, points it at this server and opens this portal to approve the computer.</p>{}\
         <p class=soft>No Homebrew? Install Kiri from <a href=https://runkiri.com/releases/ rel=noreferrer>runkiri.com/releases</a> first. A Kiri share setting you already have is kept as <code>share.json.bak</code>.</p>\
         <h2>Windows</h2><p>Install Kiri from <a href=https://runkiri.com/releases/ rel=noreferrer>runkiri.com/releases</a>, then in PowerShell:</p>{}\
         <p class=soft>This replaces any Kiri share setting on that computer.</p>\
         <h2>Then share an app</h2><p>With your app running on port 3000:</p>{}\
         <p>It's online at <span class=url>https://myapp.{}.{d}</span> and listed under Apps. It stays online while that command runs.</p>\
         <p class=soft>Kiri says \"Sign in with GitHub\" when it opens this portal. That's its own wording; you approve it here.</p>",
        copy("sh", &format!("curl -fsSL https://{p}/connect.sh | sh")),
        copy("ps", &format!("New-Item -ItemType Directory -Force \"$HOME\\.kiri\" | Out-Null\nSet-Content \"$HOME\\.kiri\\share.json\" '{{ \"server\": \"{d}\" }}'\nkiri share login")),
        copy("run", "kiri 3000 myapp"),
        esc(&sess.user.code)
    );
    html(200, page("Connect a computer", Some(sess), "/connect", false, &body))
}

fn live_page(edge: &Edge, sess: &Session, m: &str) -> Reply {
    let mut list = edge.reg.all();
    list.sort_by(|a, b| a.label.cmp(&b.label));
    let mut b = format!("<h1>Apps online now</h1>{}<p><a href=/admin>All users</a></p><div class='card scroll'><table><tr><th>Address<th>User<th>From<th>Started<th></tr>", banners(m, ""));
    for s in &list {
        b.push_str(&format!(
            "<tr><td><a class=url href=\"{0}\" rel=noreferrer>{0}</a><td>{1}<td>{2} on {3}<td>{4}<td>{5}</tr>",
            esc(&s.url), esc(&s.login), esc(&s.target), esc(&s.host), ago(s.started),
            s.user.map(|u| button(sess, &format!("/admin/apps/{u}/{}/stop", s.leaf), "Stop", "bad")).unwrap_or_default()
        ));
    }
    if list.is_empty() {
        b.push_str("<tr><td colspan=5 class=soft>Nothing is online</tr>");
    }
    b.push_str("</table></div>");
    html(200, page("Apps online now", Some(sess), "/admin", false, &b))
}

fn connect_script(domain: &str) -> String {
    include_str!("assets/connect.sh").replace("@SERVER@", domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_hash_and_check() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"), "{h}");
        assert!(check_password("correct horse battery", &h));
        assert!(!check_password("wrong", &h) && !check_password("x", "") && !check_password("x", "junk"));
    }

    #[test]
    fn inputs_are_checked() {
        assert!(valid_username("johndoe-1") && !valid_username("Johndoe") && !valid_username("k") && !valid_username("-johndoe") && !valid_username("a b"));
        assert!(valid_email("johndoe@example.com") && valid_email("a+b@x.co"));
        for bad in ["johndoe", "johndoe@", "@x.com", "johndoe@x", "a b@x.com", "<a>@x.com", "a@b@c.com", "a\r\n@x.com"] {
            assert!(!valid_email(bad), "{bad}");
        }
        assert_eq!(safe_next("/apps").as_deref(), Some("/apps"));
        assert_eq!(safe_next("/device?code=abcd-efgh").as_deref(), Some("/device?code=ABCD-EFGH"));
        for bad in ["https://evil.example", "//evil.example", "/admin", "/apps/x/delete", ""] {
            assert_eq!(safe_next(bad), None, "{bad}");
        }
        // Whatever follows `code=`, only letters and a hyphen come out.
        let n = safe_next("/device?code=x\r\nSet-Cookie: a").unwrap();
        assert!(n.strip_prefix("/device?code=").unwrap().bytes().all(|b| b.is_ascii_uppercase() || b == b'-'), "{n}");
        assert_eq!(limits_from(&pairs("names=3&tunnels=&rate_kb=2&monthly_mb=5")), Some(Limits { tunnels: 0, names: 3, rate: 2048, monthly_mb: 5 }));
        assert_eq!(limits_from(&pairs("names=-1")), None);
    }

    #[test]
    fn throttles_count_per_key() {
        let t = Throttle::default();
        assert!((0..3).all(|_| t.allow("a", 3, 60)));
        assert!(!t.allow("a", 3, 60) && t.allow("b", 3, 60));
        t.clear("a");
        assert!(t.allow("a", 3, 60));
        assert_eq!(ip_key("::ffff:1.2.3.4".parse().unwrap()), "1.2.3.4");
        assert_eq!(ip_key("2001:db8:1:2:3::1".parse().unwrap()), ip_key("2001:db8:1:2:ffff::9".parse().unwrap()));
    }
}
