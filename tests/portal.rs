//! The portal end to end, in one process: invites, sign-up, connecting a
//! computer, apps, limits, admin actions, and what must be refused.

#[path = "../examples/mock_cloudflare.rs"]
mod mock_cloudflare;

use mock_cloudflare::Mock;
use serde_json::{json, Value};
use share_edge::config::Config;
use share_edge::proto::{self, Hello, Msg};
use share_edge::tunnel::enc;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

const DOMAIN: &str = "kiri.example.test";
const PORTAL: &str = "portal.example.test";
const PW: &str = "correct horse battery";

struct Edge {
    addr: std::net::SocketAddr,
    roots: RootCertStore,
    sock: PathBuf,
    cf: Mock,
}

async fn start(extra: &str) -> Edge {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("share-edge-portal-{}-{:x}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![DOMAIN.to_owned(), PORTAL.to_owned()]).unwrap().signed_by(&leaf_key, &ca).unwrap();
    std::fs::write(dir.join("fullchain.pem"), format!("{}{}", leaf.pem(), ca.as_ref().pem())).unwrap();
    std::fs::write(dir.join("privkey.pem"), leaf_key.serialize_pem()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.as_ref().der().clone()).unwrap();

    let cf = Mock::new("example.test", "cf-token", None);
    let cf_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_addr = cf_l.local_addr().unwrap();
    tokio::spawn(cf.clone().serve(cf_l));
    let d = dir.display();
    let toml = format!(
        "domain = \"{DOMAIN}\"\nstate_dir = \"{d}\"\n[tls]\nsource = \"files\"\ncert_file = \"{d}/fullchain.pem\"\nkey_file = \"{d}/privkey.pem\"\n\
         [cloudflare]\napi_token = \"cf-token\"\napi_url = \"http://{cf_addr}/client/v4\"\n[dns]\nipv4 = \"127.0.0.1\"\n[portal]\ndomain = \"{PORTAL}\"\n{extra}\n"
    );
    let path = dir.join("share-edge.toml");
    std::fs::write(&path, toml).unwrap();
    let cfg = Config::load(&path).unwrap();
    let sock = cfg.admin_socket();
    let https = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = https.local_addr().unwrap();
    tokio::spawn(async move {
        if let Err(e) = share_edge::serve_with(cfg, https, None).await {
            panic!("edge stopped: {e}");
        }
    });
    for _ in 0..100 {
        if share_edge::admin::call(&sock, json!({"cmd": "ping"})).await.is_ok_and(|v| v["tls"] == true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Edge { addr, roots, sock, cf }
}

async fn connect(e: &Edge, alpn: &[u8]) -> TlsStream<TcpStream> {
    let mut cfg = ClientConfig::builder().with_root_certificates(e.roots.clone()).with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let tcp = TcpStream::connect(e.addr).await.unwrap();
    // The supplied test certificate covers the base names; routing is by Host.
    TlsConnector::from(Arc::new(cfg)).connect(ServerName::try_from(DOMAIN).unwrap(), tcp).await.unwrap()
}

struct Page {
    status: u16,
    head: String,
    body: String,
}

impl Page {
    fn header(&self, k: &str) -> Option<&str> {
        self.head.lines().find_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case(k)).map(|(_, v)| v))
    }
    /// The text between two markers.
    fn between(&self, a: &str, b: &str) -> String {
        let i = self.body.find(a).unwrap_or_else(|| panic!("no {a:?} in {}", self.body)) + a.len();
        self.body[i..].split(b).next().unwrap().to_owned()
    }
}

async fn raw(e: &Edge, text: String) -> Page {
    let mut s = connect(e, b"http/1.1").await;
    s.write_all(text.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    let out = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = out.split_once("\r\n\r\n").expect("a response");
    Page { status: head.split(' ').nth(1).unwrap().parse().unwrap(), head: head.to_owned(), body: body.to_owned() }
}

/// One browser: its cookie, and the token its pages carry.
#[derive(Clone, Default)]
struct Browser {
    cookie: String,
}

fn enc_form(f: &[(&str, &str)]) -> String {
    let e = |s: &str| s.bytes().map(|b| if b.is_ascii_alphanumeric() { (b as char).to_string() } else { format!("%{b:02X}") }).collect::<String>();
    f.iter().map(|(k, v)| format!("{k}={}", e(v))).collect::<Vec<_>>().join("&")
}

impl Browser {
    async fn get(&self, e: &Edge, path: &str) -> Page {
        raw(e, format!("GET {path} HTTP/1.1\r\nHost: {PORTAL}\r\nCookie: {}\r\n\r\n", self.cookie)).await
    }
    async fn send(&self, e: &Edge, path: &str, origin: &str, f: &[(&str, &str)]) -> Page {
        let b = enc_form(f);
        raw(
            e,
            format!(
                "POST {path} HTTP/1.1\r\nHost: {PORTAL}\r\nOrigin: {origin}\r\nCookie: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{b}",
                self.cookie,
                b.len()
            ),
        )
        .await
    }
    /// A form on one of this browser's pages.
    async fn post(&self, e: &Edge, path: &str, f: &[(&str, &str)]) -> Page {
        let csrf = self.csrf(e).await;
        let mut all = f.to_vec();
        all.push(("csrf", &csrf));
        self.send(e, path, &format!("https://{PORTAL}"), &all).await
    }
    async fn csrf(&self, e: &Edge) -> String {
        self.get(e, "/account").await.between("name=csrf value=\"", "\"")
    }
    fn take_cookie(&mut self, p: &Page) {
        let c = p.header("set-cookie").expect("a cookie");
        assert!(c.starts_with("__Host-portal=") && c.contains("; Secure; HttpOnly; SameSite=Lax") && !c.contains("Domain"), "{c}");
        self.cookie = c.split(';').next().unwrap().to_owned();
    }
    async fn login(e: &Edge, email: &str, pw: &str) -> Result<Browser, Page> {
        let mut b = Browser::default();
        let p = b.send(e, "/login", &format!("https://{PORTAL}"), &[("email", email), ("password", pw)]).await;
        if p.status != 303 {
            return Err(p);
        }
        b.take_cookie(&p);
        Ok(b)
    }
}

async fn admin(e: &Edge, req: Value) -> Value {
    share_edge::admin::call(&e.sock, req).await.unwrap()
}

fn path_of(link: &str) -> String {
    link.strip_prefix(&format!("https://{PORTAL}")).expect("a portal link").to_owned()
}

/// Opens a setup link and chooses a password.
async fn set_up(e: &Edge, link: &str) -> Browser {
    let mut b = Browser::default();
    let path = path_of(link);
    assert_eq!(b.get(e, &path).await.status, 200);
    let p = b.send(e, &path, &format!("https://{PORTAL}"), &[("password", PW), ("again", PW)]).await;
    assert_eq!(p.status, 303, "{}", p.body);
    b.take_cookie(&p);
    b
}

async fn first_admin(e: &Edge) -> Browser {
    let v = admin(e, json!({"cmd": "portal-admin", "email": "boss@example.test", "username": "boss"})).await;
    set_up(e, v["link"].as_str().unwrap()).await
}

/// The admin creates a user, who signs up. Returns (browser, id, code).
async fn new_user(e: &Edge, boss: &Browser, name: &str, extra: &[(&str, &str)]) -> (Browser, String, String) {
    let email = format!("{name}@example.test");
    let mut f = vec![("email", email.as_str()), ("username", name)];
    f.extend_from_slice(extra);
    let p = boss.post(e, "/admin", &f).await;
    assert_eq!(p.status, 200, "{}", p.body);
    let b = set_up(e, &p.between("<pre id=link>", "</pre>")).await;
    let id = p.between("/admin/users/", ">");
    let code = boss.get(e, &format!("/admin/users/{id}")).await.between("*.", &format!(".{DOMAIN}"));
    assert_eq!(code.len(), 12);
    (b, id, code)
}

async fn api(e: &Edge, method: &str, path: &str, token: &str, body: &str) -> (u16, Value) {
    let p = raw(e, format!("{method} {path} HTTP/1.1\r\nHost: {DOMAIN}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\n\r\n{body}", body.len())).await;
    (p.status, serde_json::from_str(&p.body).unwrap_or(Value::Null))
}

/// `kiri share login`, approved in `b`.
async fn connect_computer(e: &Edge, b: &Browser, device: &str) -> String {
    let (status, v) = api(e, "POST", "/v1/login/start", "", "{}").await;
    assert_eq!(status, 200, "{v}");
    let poll = json!({"device_code": v["device_code"], "device": device}).to_string();
    assert_eq!(api(e, "POST", "/v1/login/poll", "", &poll).await.0, 202, "not approved yet");
    let code = v["user_code"].as_str().unwrap();
    assert_eq!(v["verification_uri"], format!("https://{PORTAL}/device?code={code}"));
    assert!(b.get(e, &format!("/device?code={code}")).await.body.contains(code));
    let p = b.post(e, "/device", &[("code", code), ("answer", "approve")]).await;
    assert_eq!(p.header("location"), Some("/computers?m=connected"));
    let (status, t) = api(e, "POST", "/v1/login/poll", "", &poll).await;
    assert_eq!(status, 200, "{t}");
    assert_eq!(api(e, "POST", "/v1/login/poll", "", &poll).await.0, 400, "a code works once");
    t["token"].as_str().unwrap().to_owned()
}

async fn read_frame(s: &mut TlsStream<TcpStream>, buf: &mut Vec<u8>) {
    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.unwrap();
    let total = proto::frame_len(&head).unwrap();
    buf.clear();
    buf.extend_from_slice(&head);
    buf.resize(total, 0);
    s.read_exact(&mut buf[4..]).await.unwrap();
}

async fn hello(e: &Edge, token: &str, device: &str, name: &str) -> (TlsStream<TcpStream>, Result<String, String>) {
    let mut s = connect(e, proto::ALPN).await;
    let h = Hello { protocol: proto::PROTOCOL, token, device, name, target: "localhost:3000", client: "kiri 0.9.9", features: 0, machine: "m1", host: "<b>john-doe-box</b>" };
    s.write_all(&enc(&Msg::Hello(h))).await.unwrap();
    let mut buf = Vec::new();
    read_frame(&mut s, &mut buf).await;
    let r = match proto::decode(&buf).unwrap() {
        Msg::Welcome(w) => Ok(w.url.to_owned()),
        Msg::Refused(r) => Err(r.to_owned()),
        m => panic!("unexpected {m:?}"),
    };
    (s, r)
}

async fn goodbye(s: &mut TlsStream<TcpStream>) -> (bool, String) {
    let mut buf = Vec::new();
    loop {
        tokio::time::timeout(Duration::from_secs(5), read_frame(s, &mut buf)).await.expect("a goodbye");
        match proto::decode(&buf).unwrap() {
            Msg::Goodbye { reconnect, reason } => return (reconnect, reason.to_owned()),
            Msg::Ping(_) | Msg::Notice(_) | Msg::Reset { .. } | Msg::Close { .. } | Msg::Data { .. } | Msg::Window { .. } => {}
            m => panic!("expected Goodbye, got {m:?}"),
        }
    }
}

#[tokio::test]
async fn invite_sign_up_connect_share_and_manage() {
    let e = start("").await;
    // Nothing is open before there is an admin.
    let nobody = Browser::default();
    assert_eq!(nobody.get(&e, "/admin").await.header("location"), Some("/login"));
    let boss = first_admin(&e).await;
    let (johndoe, _, code) = new_user(&e, &boss, "johndoe", &[]).await;

    // The user's names point here, and no wildcard covers more than that.
    let star = format!("*.{code}.{DOMAIN}");
    for _ in 0..100 {
        if e.cf.dump().iter().any(|r| r.1 == star) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let recs = e.cf.dump();
    for n in [DOMAIN, PORTAL, star.as_str()] {
        assert!(recs.contains(&("A".into(), n.into(), "127.0.0.1".into())), "{n} in {recs:?}");
    }
    assert!(!recs.iter().any(|r| r.1 == format!("*.{DOMAIN}")), "{recs:?}");

    // Connect a computer, share by name: the app registers itself.
    let token = connect_computer(&e, &johndoe, "dev1").await;
    assert_eq!(api(&e, "GET", "/v1/whoami", &token, "").await.1["login"], "johndoe");
    let (status, v) = api(&e, "POST", "/v1/names", &token, r#"{"name":"myapp"}"#).await;
    let url = format!("https://myapp.{code}.{DOMAIN}");
    assert_eq!((status, v["url"].as_str()), (200, Some(url.as_str())));
    let (mut tun, r) = hello(&e, &token, "dev1", "myapp").await;
    assert_eq!(r.unwrap(), url);
    let page = johndoe.get(&e, "/apps").await;
    assert!(page.body.contains(&url) && page.body.contains("Online"), "{}", page.body);
    assert!(page.body.contains("&lt;b&gt;john-doe-box") && !page.body.contains("<b>john-doe-box"), "a computer's name can't put markup on the page");
    assert_eq!(api(&e, "GET", "/v1/tunnels/live", &token, "").await.1["items"][0]["name"], "myapp");

    // A visitor, without any account.
    let host = format!("myapp.{code}.{DOMAIN}");
    let visit = raw(&e, format!("GET /hi HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"));
    let serve = async {
        let mut buf = Vec::new();
        loop {
            read_frame(&mut tun, &mut buf).await;
            if let Msg::Data { stream, .. } = proto::decode(&buf).unwrap() {
                let mut out = enc(&Msg::Data { stream, data: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello" });
                out.extend(enc(&Msg::Close { stream }));
                tun.write_all(&out).await.unwrap();
                return;
            }
        }
    };
    let (p, ()) = tokio::join!(visit, serve);
    assert_eq!((p.status, p.body.as_str()), (200, "hello"));

    // Pause: ends it for good, and it can't come back until resumed.
    assert_eq!(johndoe.post(&e, "/apps/myapp/pause", &[]).await.status, 303);
    assert_eq!(goodbye(&mut tun).await, (false, "paused in the portal".into()));
    let (_, r) = hello(&e, &token, "dev1", "myapp").await;
    assert!(r.unwrap_err().contains("paused"));
    johndoe.post(&e, "/apps/myapp/resume", &[]).await;
    let (mut tun, r) = hello(&e, &token, "dev1", "myapp").await;
    assert_eq!(r.unwrap(), url);

    // Delete: gone from the list and offline.
    johndoe.post(&e, "/apps/myapp/delete", &[]).await;
    assert!(!goodbye(&mut tun).await.0);
    assert!(!johndoe.get(&e, "/apps").await.body.contains(&url));
    assert_eq!(raw(&e, format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n")).await.status, 502);

    // A share without a name is temporary and can be stopped.
    let (mut tun, r) = hello(&e, &token, "dev1", "").await;
    let temp = r.unwrap();
    let leaf = temp.trim_start_matches("https://").split('.').next().unwrap().to_owned();
    assert!(leaf.starts_with("share-") && temp.ends_with(&format!(".{code}.{DOMAIN}")), "{temp}");
    johndoe.post(&e, &format!("/apps/{leaf}/stop"), &[]).await;
    assert!(!goodbye(&mut tun).await.0);

    // Disconnecting the computer kills its token and its shares.
    let (mut tun, _) = hello(&e, &token, "dev1", "again").await;
    let row = johndoe.get(&e, "/computers").await.between("/computers/", "/remove");
    johndoe.post(&e, &format!("/computers/{row}/remove"), &[]).await;
    assert!(!goodbye(&mut tun).await.0);
    assert_eq!(api(&e, "GET", "/v1/whoami", &token, "").await.0, 401);
}

#[tokio::test]
async fn users_cannot_reach_each_other() {
    let e = start("").await;
    let boss = first_admin(&e).await;
    let (ann, ann_id, ann_code) = new_user(&e, &boss, "ann", &[]).await;
    let (bob, bob_id, bob_code) = new_user(&e, &boss, "bob", &[]).await;
    let at = connect_computer(&e, &ann, "same-device").await;
    let bt = connect_computer(&e, &bob, "same-device").await;

    // Both can have the same name.
    for t in [&at, &bt] {
        assert_eq!(api(&e, "POST", "/v1/names", t, r#"{"name":"myapp"}"#).await.0, 200);
    }
    let (mut a_tun, r) = hello(&e, &at, "same-device", "myapp").await;
    assert!(r.unwrap().contains(&ann_code));
    let (_b_tun, r) = hello(&e, &bt, "same-device", "myapp").await;
    assert!(r.unwrap().contains(&bob_code));

    // Asking for someone else's whole label gets an address of one's own.
    let (_x, r) = hello(&e, &bt, "same-device", &format!("myapp.{ann_code}")).await;
    assert!(r.unwrap().ends_with(&format!(".{bob_code}.{DOMAIN}")));

    // Bob's actions only ever touch Bob's things.
    bob.post(&e, "/apps/myapp/delete", &[]).await;
    assert_eq!(api(&e, "DELETE", &format!("/v1/tunnels/myapp.{ann_code}"), &bt, "{}").await.0, 404);
    let row = ann.get(&e, "/computers").await.between("/computers/", "/remove");
    assert_eq!(bob.post(&e, &format!("/computers/{row}/remove"), &[]).await.status, 404);
    assert!(ann.get(&e, "/apps").await.body.contains("Online"));
    assert_eq!(api(&e, "GET", "/v1/whoami", &at, "").await.0, 200);

    // Management is for admins only.
    for p in ["/admin", "/admin/apps", &format!("/admin/users/{ann_id}")] {
        assert_eq!(bob.get(&e, p).await.status, 403, "{p}");
    }
    for p in ["/admin".to_owned(), format!("/admin/users/{ann_id}/suspend"), format!("/admin/users/{bob_id}/link"), format!("/admin/apps/{ann_id}/myapp/stop")] {
        assert_eq!(bob.post(&e, &p, &[("email", "x@example.test"), ("username", "xx"), ("admin", "on")]).await.status, 403, "{p}");
    }

    // The admin can stop one app anywhere.
    assert_eq!(boss.post(&e, &format!("/admin/apps/{ann_id}/myapp/stop"), &[]).await.status, 303);
    assert!(!goodbye(&mut a_tun).await.0);

    // Suspending signs out every browser and computer at once, and undoing
    // it doesn't bring old browser sessions back.
    let (mut a_tun, _) = hello(&e, &at, "same-device", "myapp").await;
    boss.post(&e, &format!("/admin/users/{ann_id}/suspend"), &[]).await;
    assert!(!goodbye(&mut a_tun).await.0);
    assert_eq!(api(&e, "GET", "/v1/whoami", &at, "").await.0, 401);
    assert_eq!(ann.get(&e, "/apps").await.header("location"), Some("/login"));
    assert!(Browser::login(&e, "ann@example.test", PW).await.is_err());
    assert!(hello(&e, &at, "same-device", "myapp").await.1.is_err());
    boss.post(&e, &format!("/admin/users/{ann_id}/activate"), &[]).await;
    assert!(Browser::login(&e, "ann@example.test", PW).await.is_ok());
    assert_eq!(ann.get(&e, "/apps").await.status, 303);

    // Admins can't lock themselves out; deleting needs the name typed.
    let me = boss.get(&e, "/admin").await.between("/admin/users/", ">boss");
    let me = me.rsplit('/').next().unwrap().to_owned();
    assert_eq!(boss.post(&e, &format!("/admin/users/{me}/suspend"), &[]).await.status, 400);
    assert_eq!(boss.post(&e, &format!("/admin/users/{bob_id}/delete"), &[("confirm", "nope")]).await.status, 400);
    boss.post(&e, &format!("/admin/users/{bob_id}/delete"), &[("confirm", "bob")]).await;
    assert_eq!(api(&e, "GET", "/v1/whoami", &bt, "").await.0, 401);
    for _ in 0..100 {
        if !e.cf.dump().iter().any(|r| r.1.contains(&bob_code)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!e.cf.dump().iter().any(|r| r.1.contains(&bob_code)), "a deleted user's DNS record goes");
}

#[tokio::test]
async fn forged_and_stolen_things_are_refused() {
    let e = start("").await;
    let boss = first_admin(&e).await;
    let (johndoe, johndoe_id, code) = new_user(&e, &boss, "johndoe", &[]).await;
    let csrf = boss.csrf(&e).await;
    let form = [("email", "m@example.test"), ("username", "mallory"), ("csrf", csrf.as_str())];

    // A form from a user's app, from nowhere, or without the page's token.
    for origin in [format!("https://evil.{code}.{DOMAIN}"), format!("https://{DOMAIN}"), "null".into(), String::new(), format!("https://{PORTAL}.evil.example"), format!("http://{PORTAL}")] {
        assert_eq!(boss.send(&e, "/admin", &origin, &form).await.status, 403, "{origin:?}");
    }
    assert_eq!(boss.send(&e, "/admin", &format!("https://{PORTAL}"), &form[..2]).await.status, 403, "no token");
    let johndoe_csrf = johndoe.csrf(&e).await;
    assert_eq!(boss.send(&e, "/admin", &format!("https://{PORTAL}"), &[form[0], form[1], ("csrf", &johndoe_csrf)]).await.status, 403, "someone else's token");
    assert!(!boss.get(&e, "/admin").await.body.contains("mallory"));

    // The portal answers only on its own name.
    let p = raw(&e, format!("GET /apps HTTP/1.1\r\nHost: portal.{code}.{DOMAIN}\r\nCookie: {}\r\n\r\n", boss.cookie)).await;
    assert_eq!(p.status, 502);
    let p = raw(&e, format!("GET /apps HTTP/1.1\r\nHost: {DOMAIN}\r\nCookie: {}\r\n\r\n", boss.cookie)).await;
    assert_eq!(p.status, 401);

    // Pages carry the headers that keep them out of frames and caches.
    let p = boss.get(&e, "/apps").await;
    assert!(p.header("content-security-policy").unwrap().contains("frame-ancestors 'none'"));
    assert_eq!((p.header("cache-control"), p.header("x-frame-options")), (Some("no-store"), Some("DENY")));

    // Links: once, only the newest, and not for guessing.
    let l1 = path_of(&boss.post(&e, &format!("/admin/users/{johndoe_id}/link"), &[]).await.between("<pre id=link>", "</pre>"));
    let l2 = path_of(&boss.post(&e, &format!("/admin/users/{johndoe_id}/link"), &[]).await.between("<pre id=link>", "</pre>"));
    let none = Browser::default();
    assert_eq!(none.get(&e, &l1).await.status, 404, "replaced");
    assert_eq!(none.get(&e, "/setup/00").await.status, 404);
    let o = format!("https://{PORTAL}");
    for (a, b) in [("short", "short"), ("long enough one", "different one!!"), ("johndoe@example.test", "johndoe@example.test")] {
        assert_eq!(none.send(&e, &l2, &o, &[("password", a), ("again", b)]).await.status, 400);
    }
    assert_eq!(none.send(&e, &l2, &o, &[("password", "a brand new secret"), ("again", "a brand new secret")]).await.status, 303);
    assert_eq!(none.send(&e, &l2, &o, &[("password", "another new secret"), ("again", "another new secret")]).await.status, 404, "used");
    assert_eq!(johndoe.get(&e, "/apps").await.status, 303, "a reset signs other browsers out");

    // A wrong password and an unknown email look the same.
    let a = Browser::login(&e, "johndoe@example.test", "not the password").await.err().unwrap();
    let b = Browser::login(&e, "ghost@example.test", "not the password").await.err().unwrap();
    assert_eq!((a.status, a.body), (b.status, b.body));

    // Where sign-in goes next is never somewhere else.
    let p = none.send(&e, "/login", &o, &[("email", "johndoe@example.test"), ("password", "a brand new secret"), ("next", "https://evil.example/")]).await;
    assert_eq!(p.header("location"), Some("/apps"));

    // Guessing is cut off, even with the right password in the end.
    for _ in 0..12 {
        let _ = Browser::login(&e, "boss@example.test", "guess guess guess").await;
    }
    assert_eq!(Browser::login(&e, "boss@example.test", PW).await.err().unwrap().status, 429);

    // A refused computer gets nothing; invite codes and GitHub are off.
    let (_, v) = api(&e, "POST", "/v1/login/start", "", "{}").await;
    let uc = v["user_code"].as_str().unwrap();
    boss.post(&e, "/device", &[("code", uc), ("answer", "deny")]).await;
    let (s, _) = api(&e, "POST", "/v1/login/poll", "", &json!({"device_code": v["device_code"], "device": "d"}).to_string()).await;
    assert_eq!(s, 403);
    assert_eq!(boss.post(&e, "/device", &[("code", "BCDF-GHJK"), ("answer", "approve")]).await.status, 400);
    assert_eq!(api(&e, "POST", "/v1/login/dev", "", r#"{"login":"johndoe:x","device":"d"}"#).await.0, 403);
    assert!(share_edge::admin::call(&e.sock, json!({"cmd": "invite", "login": "johndoe"})).await.is_err());
    // A code that was never approved can't be swapped for another's.
    assert_eq!(api(&e, "POST", "/v1/login/poll", "", r#"{"device_code":"","device":"d"}"#).await.0, 400);
}

#[tokio::test]
async fn limits_are_per_user() {
    let e = start("").await;
    let boss = first_admin(&e).await;
    let (johndoe, id, _) = new_user(&e, &boss, "johndoe", &[("names", "1"), ("tunnels", "1"), ("rate_kb", "500")]).await;
    let t = connect_computer(&e, &johndoe, "d1").await;
    assert_eq!(api(&e, "POST", "/v1/names", &t, r#"{"name":"one"}"#).await.0, 200);
    assert_eq!(api(&e, "POST", "/v1/names", &t, r#"{"name":"two"}"#).await.0, 403);
    assert_eq!(johndoe.post(&e, "/apps", &[("name", "two")]).await.status, 400);
    assert_eq!(johndoe.post(&e, "/apps", &[("name", "Bad Name!")]).await.status, 400);
    let (_tun, r) = hello(&e, &t, "d1", "one").await;
    assert!(r.is_ok());
    assert!(hello(&e, &t, "d1", "").await.1.unwrap_err().contains("most this edge allows"));
    assert_eq!(api(&e, "GET", "/v1/whoami", &t, "").await.1["limits"]["rate"], 512_000);
    boss.post(&e, &format!("/admin/users/{id}/limits"), &[("names", "5"), ("tunnels", "5"), ("rate_kb", "0"), ("monthly_mb", "0")]).await;
    assert_eq!(johndoe.post(&e, "/apps", &[("name", "two")]).await.status, 200);
    let (_tun2, r) = hello(&e, &t, "d1", "").await;
    assert!(r.is_ok());
    assert_eq!(boss.post(&e, &format!("/admin/users/{id}/limits"), &[("names", "lots")]).await.status, 400);
}
