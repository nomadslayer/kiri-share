//! A stand-in for the Cloudflare DNS API, for testing share-edge without a
//! real zone. Not part of the release binary.
//!
//!   cargo run --example mock_cloudflare -- ADDR ZONE TOKEN [CHALLTESTSRV_URL]
//!
//! Serves the calls share-edge makes (token verify, zone lookup, record
//! list/create/update/delete) for one zone, over plain HTTP. With
//! CHALLTESTSRV_URL (Pebble's pebble-challtestsrv management API), TXT
//! records are mirrored into its DNS server, so Pebble can validate real
//! DNS-01 challenges. `GET /_records` dumps the zone.

use serde_json::{json, Value};
use share_edge::httpx::{parse_request, read_body, read_head, respond};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Clone)]
pub struct Mock {
    pub zone: String,
    pub zone_id: String,
    pub token: String,
    pub chall: Option<String>,
    pub records: Arc<Mutex<BTreeMap<String, Value>>>,
    next: Arc<Mutex<u64>>,
}

impl Mock {
    pub fn new(zone: &str, token: &str, chall: Option<String>) -> Self {
        Mock {
            zone: zone.to_owned(),
            zone_id: "zone0123456789abcdef".into(),
            token: token.to_owned(),
            chall,
            records: Arc::new(Mutex::new(BTreeMap::new())),
            next: Arc::new(Mutex::new(1)),
        }
    }

    /// (type, name, content) of every record, sorted.
    pub fn dump(&self) -> Vec<(String, String, String)> {
        let mut v: Vec<_> = self
            .records
            .lock()
            .unwrap()
            .values()
            .map(|r| (r["type"].as_str().unwrap().to_owned(), r["name"].as_str().unwrap().to_owned(), r["content"].as_str().unwrap().to_owned()))
            .collect();
        v.sort();
        v
    }

    async fn sync_txt(&self, name: &str) {
        let Some(base) = &self.chall else { return };
        let values: Vec<String> = self
            .records
            .lock()
            .unwrap()
            .values()
            .filter(|r| r["type"] == "TXT" && r["name"] == name)
            .map(|r| r["content"].as_str().unwrap().to_owned())
            .collect();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let host = format!("{name}.");
        let _ = http.post(format!("{base}/clear-txt")).json(&json!({ "host": host })).send().await;
        for v in values {
            let _ = http.post(format!("{base}/set-txt")).json(&json!({ "host": host, "value": v })).send().await;
        }
    }

    async fn handle(&self, method: &str, path: &str, query: &str, auth: Option<&str>, body: Value) -> (u16, Value) {
        let ok = |r: Value| (200, json!({ "success": true, "errors": [], "result": r }));
        let fail = |code: u16, msg: &str| (code, json!({ "success": false, "errors": [{ "code": 1000, "message": msg }], "result": null }));
        if auth != Some(&format!("Bearer {}", self.token)) {
            return fail(403, "Invalid API Token");
        }
        let q: BTreeMap<String, String> = query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.replace("%2A", "*").replace("%2a", "*")))
            .collect();
        let recs_path = format!("/zones/{}/dns_records", self.zone_id);
        match (method, path) {
            ("GET", "/user/tokens/verify") => ok(json!({ "id": "tok", "status": "active" })),
            ("GET", "/zones") => {
                if q.get("name") == Some(&self.zone) {
                    ok(json!([{ "id": self.zone_id, "name": self.zone }]))
                } else {
                    ok(json!([]))
                }
            }
            ("GET", p) if p == format!("/zones/{}", self.zone_id) => ok(json!({ "id": self.zone_id, "name": self.zone })),
            ("GET", p) if p == recs_path => {
                let page: usize = q.get("page").and_then(|p| p.parse().ok()).unwrap_or(1);
                let all: Vec<Value> = self
                    .records
                    .lock()
                    .unwrap()
                    .values()
                    .filter(|r| q.get("type").is_none_or(|t| r["type"] == t.as_str()))
                    .filter(|r| q.get("name").is_none_or(|n| r["name"] == n.as_str()))
                    .cloned()
                    .collect();
                ok(json!(all.into_iter().skip((page - 1) * 100).take(100).collect::<Vec<_>>()))
            }
            ("POST", p) if p == recs_path => {
                let id = {
                    let mut n = self.next.lock().unwrap();
                    *n += 1;
                    format!("rec{:06}", *n)
                };
                let mut r = body.clone();
                r["id"] = json!(id);
                self.records.lock().unwrap().insert(id, r.clone());
                if r["type"] == "TXT" {
                    self.sync_txt(r["name"].as_str().unwrap_or("")).await;
                }
                ok(r)
            }
            ("PUT", p) if p.starts_with(&format!("{recs_path}/")) => {
                let id = p.rsplit('/').next().unwrap().to_owned();
                let mut r = body.clone();
                r["id"] = json!(id.clone());
                let exists = self.records.lock().unwrap().contains_key(&id);
                if !exists {
                    return fail(404, "Record not found");
                }
                self.records.lock().unwrap().insert(id, r.clone());
                ok(r)
            }
            ("DELETE", p) if p.starts_with(&format!("{recs_path}/")) => {
                let id = p.rsplit('/').next().unwrap().to_owned();
                let gone = self.records.lock().unwrap().remove(&id);
                match gone {
                    Some(r) => {
                        if r["type"] == "TXT" {
                            self.sync_txt(r["name"].as_str().unwrap_or("")).await;
                        }
                        ok(json!({ "id": id }))
                    }
                    None => fail(404, "Record not found"),
                }
            }
            _ => fail(404, "no such route in the mock"),
        }
    }

    /// Serves until the process ends.
    pub async fn serve(self, listener: TcpListener) {
        loop {
            let Ok((mut c, _)) = listener.accept().await else { continue };
            let me = self.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Ok(end) = read_head(&mut c, &mut buf).await else { return };
                let Ok(req) = parse_request(&buf[..end]) else { return };
                let Ok(body) = read_body(&mut c, &req, &buf, end).await else { return };
                let (path, query) = req.path.split_once('?').unwrap_or((req.path.as_str(), ""));
                let path = path.trim_start_matches("/client/v4");
                if path == "/_records" {
                    let dump: Vec<Value> = me.dump().into_iter().map(|(t, n, c)| json!([t, n, c])).collect();
                    let _ = respond(&mut c, 200, "application/json", json!(dump).to_string().as_bytes()).await;
                    return;
                }
                let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let auth = req.headers.get("authorization").map(String::as_str);
                let (status, v) = me.handle(&req.method, path, query, auth, body).await;
                let _ = respond(&mut c, status, "application/json", v.to_string().as_bytes()).await;
            });
        }
    }
}

#[allow(dead_code)]
#[tokio::main]
async fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 3 {
        eprintln!("usage: mock_cloudflare ADDR ZONE TOKEN [CHALLTESTSRV_URL]");
        std::process::exit(2);
    }
    let l = TcpListener::bind(&a[0]).await.expect("bind");
    eprintln!("mock Cloudflare for zone {} on http://{}/client/v4", a[1], a[0]);
    Mock::new(&a[1], &a[2], a.get(3).cloned()).serve(l).await;
}
