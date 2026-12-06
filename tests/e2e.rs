//! End to end, in one process: the real edge (TLS from files, DNS managed
//! through a mock Cloudflare API), a fake `kiri share` client speaking
//! kiri-share/1, visitors fetching through tunnels, and the admin socket.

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

const DOMAIN: &str = "tun.example.test";

struct Edge {
    addr: std::net::SocketAddr,
    roots: RootCertStore,
    sock: PathBuf,
    cf: Mock,
}

/// Starts a mock Cloudflare and an edge configured by `extra` TOML.
async fn start(extra: &str) -> Edge {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("share-edge-e2e-{}-{:x}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();

    // A test CA and a wildcard leaf, as Let's Encrypt would issue.
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec![DOMAIN.to_owned(), format!("*.{DOMAIN}")]).unwrap().signed_by(&leaf_key, &ca).unwrap();
    std::fs::write(dir.join("fullchain.pem"), format!("{}{}", leaf.pem(), ca.as_ref().pem())).unwrap();
    std::fs::write(dir.join("privkey.pem"), leaf_key.serialize_pem()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca.as_ref().der().clone()).unwrap();

    let cf = Mock::new("example.test", "cf-token", None);
    let cf_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_addr = cf_l.local_addr().unwrap();
    tokio::spawn(cf.clone().serve(cf_l));

    let toml = format!(
        r#"
domain = "{DOMAIN}"
state_dir = "{dir}"
[tls]
source = "files"
cert_file = "{dir}/fullchain.pem"
key_file = "{dir}/privkey.pem"
[cloudflare]
api_token = "cf-token"
api_url = "http://{cf_addr}/client/v4"
[dns]
ipv4 = "127.0.0.1"
{extra}
"#,
        dir = dir.display()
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
    // Ready once the admin socket answers and TLS is set.
    for _ in 0..100 {
        if share_edge::admin::call(&sock, json!({"cmd": "ping"})).await.is_ok_and(|v| v["tls"] == true) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Edge { addr, roots, sock, cf }
}

async fn connect(e: &Edge, sni: &str, alpn: &[u8]) -> TlsStream<TcpStream> {
    let mut cfg = ClientConfig::builder().with_root_certificates(e.roots.clone()).with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let tcp = TcpStream::connect(e.addr).await.unwrap();
    TlsConnector::from(Arc::new(cfg)).connect(ServerName::try_from(sni.to_owned()).unwrap(), tcp).await.unwrap()
}

async fn http(e: &Edge, host: &str, raw: &str) -> (u16, Vec<u8>) {
    let mut s = connect(e, host, b"http/1.1").await;
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    share_edge::httpx::parse_response(&out).unwrap()
}

async fn api(e: &Edge, method: &str, path: &str, token: Option<&str>, body: &str) -> (u16, Value) {
    let auth = token.map(|t| format!("Authorization: Bearer {t}\r\n")).unwrap_or_default();
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {DOMAIN}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let (status, body) = http(e, DOMAIN, &raw).await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn admin(e: &Edge, req: Value) -> Value {
    share_edge::admin::call(&e.sock, req).await.unwrap()
}

/// Invite + sign-in in one go; returns the token.
async fn sign_in(e: &Edge, login: &str, device: &str) -> String {
    let code = admin(e, json!({"cmd": "invite", "login": login})).await["code"].as_str().unwrap().to_owned();
    let (status, v) = api(e, "POST", "/v1/login/dev", None, &json!({"login": format!("{login}:{code}"), "device": device}).to_string()).await;
    assert_eq!(status, 200, "{v}");
    v["token"].as_str().unwrap().to_owned()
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

/// Sends Hello; returns the connection and the first answer.
async fn hello(e: &Edge, token: &str, device: &str, name: &str) -> (TlsStream<TcpStream>, Vec<u8>) {
    let mut s = connect(e, DOMAIN, proto::ALPN).await;
    let h = Hello { protocol: proto::PROTOCOL, token, device, name, target: "localhost:3000", client: "kiri 0.9.9", features: 0, machine: "m1", host: "john-doe-box" };
    s.write_all(&enc(&Msg::Hello(h))).await.unwrap();
    let mut buf = Vec::new();
    read_frame(&mut s, &mut buf).await;
    (s, buf)
}

async fn open(e: &Edge, token: &str, device: &str, name: &str) -> (TlsStream<TcpStream>, String) {
    let (s, buf) = hello(e, token, device, name).await;
    match proto::decode(&buf).unwrap() {
        Msg::Welcome(w) => (s, w.url.to_owned()),
        m => panic!("expected Welcome, got {m:?}"),
    }
}

/// Answers one visitor request through the tunnel with `body`.
async fn serve_one(s: &mut TlsStream<TcpStream>, body: &'static [u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut req = Vec::new();
    loop {
        read_frame(s, &mut buf).await;
        match proto::decode(&buf).unwrap() {
            Msg::Open { .. } | Msg::Window { .. } | Msg::Notice(_) => {}
            Msg::Ping(v) => s.write_all(&enc(&Msg::Pong(v))).await.unwrap(),
            Msg::Data { stream, data } => {
                req.extend_from_slice(data);
                if share_edge::httpx::find(&req, b"\r\n\r\n").is_some() {
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let mut out = enc(&Msg::Data { stream, data: head.as_bytes() });
                    out.extend(enc(&Msg::Data { stream, data: body }));
                    out.extend(enc(&Msg::Close { stream }));
                    s.write_all(&out).await.unwrap();
                    return req;
                }
            }
            m => panic!("unexpected {m:?}"),
        }
    }
}

async fn expect_goodbye(s: &mut TlsStream<TcpStream>) -> String {
    let mut buf = Vec::new();
    loop {
        read_frame(s, &mut buf).await;
        match proto::decode(&buf).unwrap() {
            Msg::Goodbye { reason, .. } => return reason.to_owned(),
            Msg::Ping(_) | Msg::Notice(_) => {}
            m => panic!("expected Goodbye, got {m:?}"),
        }
    }
}

#[tokio::test]
async fn wildcard_dns_invites_tunnel_and_visit() {
    let e = start("").await;

    // DNS: the base name and the wildcard point at this server.
    let recs = e.cf.dump();
    assert!(recs.contains(&("A".into(), DOMAIN.into(), "127.0.0.1".into())), "{recs:?}");
    assert!(recs.contains(&("A".into(), format!("*.{DOMAIN}"), "127.0.0.1".into())), "{recs:?}");

    // Sign-in needs a valid invite code; each code works once.
    let (status, _) = api(&e, "POST", "/v1/login/dev", None, r#"{"login":"johndoe","device":"d1"}"#).await;
    assert_eq!(status, 403, "a bare name is refused");
    let code = admin(&e, json!({"cmd": "invite", "login": "johndoe"})).await["code"].as_str().unwrap().to_owned();
    let (status, _) = api(&e, "POST", "/v1/login/dev", None, &json!({"login": format!("mallory:{code}")}).to_string()).await;
    assert_eq!(status, 403, "a code only works for its own name");
    let (status, v) = api(&e, "POST", "/v1/login/dev", None, &json!({"login": format!("johndoe:{code}"), "device": "d1"}).to_string()).await;
    assert_eq!((status, v["login"].as_str()), (200, Some("johndoe")));
    let token = v["token"].as_str().unwrap().to_owned();
    let (status, _) = api(&e, "POST", "/v1/login/dev", None, &json!({"login": format!("johndoe:{code}"), "device": "d2"}).to_string()).await;
    assert_eq!(status, 403, "used up");

    // The account, as `kiri share status` reads it.
    let (status, v) = api(&e, "GET", "/v1/whoami", Some(&token), "").await;
    assert_eq!(status, 200);
    assert_eq!(v["login"], "johndoe");
    assert!(v["limits"]["tunnels"].is_null() && v["usage"]["cap"].is_null(), "no limits configured: {v}");
    assert_eq!(api(&e, "GET", "/v1/whoami", Some("ks_nope"), "").await.0, 401);

    // A tunnel, and a visitor through it.
    let (mut tun, url) = open(&e, &token, "d1", "web").await;
    assert!(url.starts_with("https://web-") && url.ends_with(&format!(".{DOMAIN}")), "{url}");
    let host = url.trim_start_matches("https://").to_owned();
    let backend = tokio::spawn(async move {
        let req = serve_one(&mut tun, b"hello").await;
        (tun, req)
    });
    let (status, body) = http(&e, &host, &format!("GET /hi HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await;
    assert_eq!((status, body.as_slice()), (200, &b"hello"[..]));
    let (_tun, req) = backend.await.unwrap();
    assert!(String::from_utf8_lossy(&req).starts_with("GET /hi HTTP/1.1"));

    // Nothing live at a name: a clear page, not a hang.
    let (status, _) = http(&e, "gone.tun.example.test", "GET / HTTP/1.1\r\nHost: gone.tun.example.test\r\nConnection: close\r\n\r\n").await;
    assert_eq!(status, 502);
    assert_eq!(http(&e, DOMAIN, &format!("GET /healthz HTTP/1.1\r\nHost: {DOMAIN}\r\n\r\n")).await.0, 200);
}

#[tokio::test]
async fn per_tunnel_dns_reserved_names_limits_and_revoke() {
    let e = start("mode = \"per-tunnel\"\nkeep_after_close_mins = 0\n[limits]\ntunnels_per_account = 1\nreserved_names_per_account = 1\nbytes_per_sec = 500000").await;
    let token = sign_in(&e, "johndoe", "d1").await;

    // Base name only; no wildcard in this mode.
    let recs = e.cf.dump();
    assert!(recs.contains(&("A".into(), DOMAIN.into(), "127.0.0.1".into())));
    assert!(!recs.iter().any(|r| r.1.starts_with('*')), "{recs:?}");

    // Reserve one name; the plan allows one.
    let (status, v) = api(&e, "POST", "/v1/names", Some(&token), r#"{"name":"demo"}"#).await;
    assert_eq!((status, v["url"].as_str()), (200, Some("https://demo.tun.example.test")));
    let (status, v) = api(&e, "POST", "/v1/names", Some(&token), r#"{"name":"other"}"#).await;
    assert_eq!(status, 403, "{v}");
    assert_eq!(api(&e, "GET", "/v1/names", Some(&token), "").await.1["limit"], 1);

    // The reserved name is exact, gets its own DNS record, and carries the speed limit.
    let (s, buf) = hello(&e, &token, "d1", "demo").await;
    let Msg::Welcome(w) = proto::decode(&buf).unwrap() else { panic!() };
    assert_eq!((w.url, w.rate), ("https://demo.tun.example.test", 500_000));
    let mut tun = s;
    assert!(e.cf.dump().contains(&("A".into(), "demo.tun.example.test".into(), "127.0.0.1".into())));

    // One tunnel at a time on this plan.
    let (_s2, buf) = hello(&e, &token, "d2", "second").await;
    match proto::decode(&buf).unwrap() {
        Msg::Refused(r) => assert!(r.contains("most this edge allows"), "{r}"),
        m => panic!("expected Refused, got {m:?}"),
    }

    // Revoking the account stops the tunnel and kills the token.
    let v = admin(&e, json!({"cmd": "revoke", "login": "johndoe"})).await;
    assert_eq!(v["stopped"], 1);
    assert!(expect_goodbye(&mut tun).await.contains("admin"));
    assert_eq!(api(&e, "GET", "/v1/whoami", Some(&token), "").await.0, 401);

    // With keep_after_close_mins = 0 the tunnel's record goes right away.
    for _ in 0..50 {
        if !e.cf.dump().iter().any(|r| r.1 == "demo.tun.example.test") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!e.cf.dump().iter().any(|r| r.1 == "demo.tun.example.test"), "{:?}", e.cf.dump());
}

#[tokio::test]
async fn admin_lists_users_and_tunnels() {
    let e = start("").await;
    let token = sign_in(&e, "johndoe", "d1").await;
    let (_tun, url) = open(&e, &token, "d1", "api").await;
    let users = admin(&e, json!({"cmd": "users"})).await;
    assert_eq!(users["users"][0]["login"], "johndoe");
    assert_eq!(users["users"][0]["devices"], 1);
    let t = admin(&e, json!({"cmd": "tunnels"})).await;
    assert_eq!(t["tunnels"][0]["url"], url.as_str());
    assert!(share_edge::admin::call(&e.sock, json!({"cmd": "invite", "login": "bad:name"})).await.is_err());
}

// ---------------------------------------------------------------- limits

async fn hello_with(e: &Edge, token: &str, name: &str, features: u32) -> (TlsStream<TcpStream>, Vec<u8>) {
    let mut s = connect(e, DOMAIN, proto::ALPN).await;
    let h = Hello { protocol: proto::PROTOCOL, token, device: "d1", name, target: "localhost:3000", client: "kiri 0.9.9", features, machine: "m1", host: "john-doe-box" };
    s.write_all(&enc(&Msg::Hello(h))).await.unwrap();
    let mut buf = Vec::new();
    read_frame(&mut s, &mut buf).await;
    (s, buf)
}

/// A visitor that sends a request and then just holds the connection.
async fn visitor(e: &Edge, host: &str) -> TlsStream<TcpStream> {
    let mut v = connect(e, host, b"http/1.1").await;
    v.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes()).await.unwrap();
    v
}

/// The next frame of these kinds, skipping pings and window updates.
async fn next(s: &mut TlsStream<TcpStream>) -> Vec<u8> {
    let mut buf = Vec::new();
    loop {
        tokio::time::timeout(Duration::from_secs(10), read_frame(s, &mut buf)).await.expect("a frame");
        match proto::decode(&buf).unwrap() {
            Msg::Ping(v) => s.write_all(&enc(&Msg::Pong(v))).await.unwrap(),
            Msg::Window { .. } | Msg::Data { .. } => {}
            _ => return buf,
        }
    }
}

async fn opened(s: &mut TlsStream<TcpStream>) -> u32 {
    match proto::decode(&next(s).await).unwrap() {
        Msg::Open { stream, .. } => stream,
        m => panic!("expected Open, got {m:?}"),
    }
}

async fn status_of(v: &mut TlsStream<TcpStream>) -> u16 {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), v.read_to_end(&mut out)).await;
    share_edge::httpx::parse_response(&out).map(|r| r.0).unwrap_or(0)
}

#[tokio::test]
async fn the_bigger_window_goes_only_to_clients_that_use_it() {
    let e = start("[limits]\nwindow_kb = 1024").await;
    let token = sign_in(&e, "johndoe", "d1").await;
    let (_a, buf) = hello_with(&e, &token, "a", proto::FEATURE_WINDOW).await;
    let Msg::Welcome(w) = proto::decode(&buf).unwrap() else { panic!() };
    assert_eq!(w.window, 1024 * 1024);
    let (_b, buf) = hello_with(&e, &token, "b", 0).await;
    let Msg::Welcome(w) = proto::decode(&buf).unwrap() else { panic!() };
    assert_eq!((w.window, w.send_window()), (0, proto::INITIAL_WINDOW), "older clients keep the protocol's window");
}

#[tokio::test]
async fn busy_apps_and_busy_visitors_get_a_page_not_a_hang() {
    let e = start("[limits]\nvisitors_per_app = 2\nvisitors_per_ip = 1").await;
    let token = sign_in(&e, "johndoe", "d1").await;
    let (mut tun, url) = open(&e, &token, "d1", "web").await;
    let host = url.trim_start_matches("https://").to_owned();
    // One per address: the same visitor's second connection is turned away.
    let _first = visitor(&e, &host).await;
    opened(&mut tun).await;
    let mut second = visitor(&e, &host).await;
    assert_eq!(status_of(&mut second).await, 503);
    // When it leaves, its slot comes back.
    drop(_first);
    match proto::decode(&next(&mut tun).await).unwrap() {
        Msg::Close { .. } | Msg::Reset { .. } => {}
        m => panic!("expected the stream to end, got {m:?}"),
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _again = visitor(&e, &host).await;
    opened(&mut tun).await;
}

#[tokio::test]
async fn idle_visitors_are_closed() {
    let e = start("[limits]\nvisitor_idle_secs = 1").await;
    let token = sign_in(&e, "johndoe", "d1").await;
    let (mut tun, url) = open(&e, &token, "d1", "web").await;
    let host = url.trim_start_matches("https://").to_owned();
    let t = std::time::Instant::now();
    let mut v = visitor(&e, &host).await;
    let id = opened(&mut tun).await;
    // The client hears the connection is gone, and the visitor is closed.
    assert_eq!(proto::decode(&next(&mut tun).await).unwrap(), Msg::Reset { stream: id });
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), v.read_to_end(&mut out)).await.expect("closed");
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
}

/// Sends `total` bytes on `stream` in frame-sized pieces; stops at a Reset.
async fn push(tun: &mut TlsStream<TcpStream>, stream: u32, total: usize) -> bool {
    let chunk = vec![b'x'; proto::MAX_CHUNK];
    for _ in 0..total / proto::MAX_CHUNK {
        tun.write_all(&enc(&Msg::Data { stream, data: &chunk })).await.unwrap();
    }
    loop {
        let r = tokio::time::timeout(Duration::from_secs(3), next(tun)).await;
        match r.map(|b| proto::decode(&b).unwrap().clone().eq(&Msg::Reset { stream })) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(_) => return false,
        }
    }
}

#[tokio::test]
async fn a_client_past_its_window_is_reset() {
    // Slow visitors (a speed limit) let bytes pile up here.
    let e = start("[limits]\nbytes_per_sec = 1000").await;
    let token = sign_in(&e, "johndoe", "d1").await;
    let (mut tun, url) = open(&e, &token, "d1", "web").await;
    let host = url.trim_start_matches("https://").to_owned();
    let _v = visitor(&e, &host).await;
    let id = opened(&mut tun).await;
    assert!(push(&mut tun, id, 512 * 1024).await, "256 KB is the window without FEATURE_WINDOW");
}

#[tokio::test]
async fn the_buffer_limit_holds_across_visitors() {
    let e = start("[limits]\nbytes_per_sec = 1000\nbuffer_mb = 1\nwindow_kb = 4096").await;
    let token = sign_in(&e, "johndoe", "d1").await;
    let (mut tun, buf) = hello_with(&e, &token, "web", proto::FEATURE_WINDOW).await;
    let Msg::Welcome(w) = proto::decode(&buf).unwrap() else { panic!() };
    let host = w.url.trim_start_matches("https://").to_owned();
    let _v = visitor(&e, &host).await;
    let id = opened(&mut tun).await;
    // Inside the 4 MB window, but over the edge's 1 MB for everyone.
    assert!(push(&mut tun, id, 2 * 1024 * 1024).await, "reset at the buffer limit");
    // And what was queued is let go again.
    for _ in 0..50 {
        let e2 = share_edge::admin::call(&e.sock, json!({"cmd": "ping"})).await.unwrap();
        assert_eq!(e2["ok"], true);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (_t2, url2) = open(&e, &token, "d1", "other").await;
    let host2 = url2.trim_start_matches("https://").to_owned();
    let _v2 = visitor(&e, &host2).await;
}
