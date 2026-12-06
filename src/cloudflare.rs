//! Cloudflare DNS API: find the zone that holds `domain`, and list, create,
//! update and delete records in it. Records this edge creates carry the
//! comment "share-edge", and it only ever deletes records with that comment.

use serde::Deserialize;
use serde_json::{json, Value};
use std::io;

pub const COMMENT: &str = "share-edge";

#[derive(Debug, Clone, Deserialize)]
pub struct Record {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub content: String,
    #[serde(default)]
    pub comment: Option<String>,
}

impl Record {
    pub fn ours(&self) -> bool {
        self.comment.as_deref() == Some(COMMENT)
    }
}

pub struct Cloudflare {
    http: reqwest::Client,
    api: String,
    token: String,
    pub zone_id: String,
    pub zone_name: String,
}

fn err(m: impl Into<String>) -> io::Error {
    io::Error::other(m.into())
}

impl Cloudflare {
    /// Connects and finds the zone: the configured id, or the longest
    /// suffix of `domain` that is a zone on this account
    /// (`a.b.example.com` → tries `a.b.example.com`, `b.example.com`, `example.com`).
    pub async fn connect(http: reqwest::Client, api: &str, token: &str, zone_id: &str, domain: &str) -> io::Result<Self> {
        let mut cf = Cloudflare { http, api: api.to_owned(), token: token.to_owned(), zone_id: String::new(), zone_name: String::new() };
        if !zone_id.is_empty() {
            let z = cf.call(reqwest::Method::GET, &format!("/zones/{zone_id}"), None).await?;
            cf.zone_id = zone_id.to_owned();
            cf.zone_name = z["name"].as_str().unwrap_or_default().to_owned();
        } else {
            let labels: Vec<&str> = domain.split('.').collect();
            for i in 0..labels.len().saturating_sub(1) {
                let candidate = labels[i..].join(".");
                let v = cf.call_query(reqwest::Method::GET, "/zones", &[("name", candidate.as_str())]).await?;
                if let Some(z) = v.as_array().and_then(|a| a.first()) {
                    cf.zone_id = z["id"].as_str().unwrap_or_default().to_owned();
                    cf.zone_name = z["name"].as_str().unwrap_or_default().to_owned();
                    break;
                }
            }
            if cf.zone_id.is_empty() {
                return Err(err(format!(
                    "no Cloudflare zone on this token's account holds {domain}: check the domain, \
                     or the token's Zone:Zone:Read permission"
                )));
            }
        }
        if domain != cf.zone_name && !domain.ends_with(&format!(".{}", cf.zone_name)) {
            return Err(err(format!("{domain} is not inside the Cloudflare zone {}", cf.zone_name)));
        }
        Ok(cf)
    }

    /// Checks the token itself (`/user/tokens/verify`).
    pub async fn verify_token(http: &reqwest::Client, api: &str, token: &str) -> io::Result<String> {
        let rsp = http
            .get(format!("{api}/user/tokens/verify"))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| err(format!("Cloudflare: {e}")))?;
        let v: Value = rsp.json().await.map_err(|e| err(format!("Cloudflare: {e}")))?;
        if v["success"].as_bool() != Some(true) {
            return Err(err(format!("Cloudflare rejected the API token: {}", errors(&v))));
        }
        Ok(v["result"]["status"].as_str().unwrap_or("unknown").to_owned())
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> io::Result<Value> {
        self.send(method_req(&self.http, method, &format!("{}{path}", self.api), &self.token), body).await
    }

    async fn call_query(&self, method: reqwest::Method, path: &str, q: &[(&str, &str)]) -> io::Result<Value> {
        let rb = method_req(&self.http, method, &format!("{}{path}", self.api), &self.token).query(q);
        self.send(rb, None).await
    }

    async fn send(&self, rb: reqwest::RequestBuilder, body: Option<Value>) -> io::Result<Value> {
        let rb = match body {
            Some(b) => rb.json(&b),
            None => rb,
        };
        let rsp = rb.send().await.map_err(|e| err(format!("Cloudflare: {e}")))?;
        let status = rsp.status();
        let v: Value = rsp.json().await.map_err(|e| err(format!("Cloudflare answered {status} with no JSON: {e}")))?;
        if v["success"].as_bool() != Some(true) {
            return Err(err(format!("Cloudflare: {} ({status})", errors(&v))));
        }
        Ok(v["result"].clone())
    }

    /// Records with exactly this name and type.
    pub async fn list(&self, kind: &str, name: &str) -> io::Result<Vec<Record>> {
        let v = self
            .call_query(
                reqwest::Method::GET,
                &format!("/zones/{}/dns_records", self.zone_id),
                &[("type", kind), ("name", name), ("per_page", "100")],
            )
            .await?;
        let all: Vec<Record> = serde_json::from_value(v).map_err(|e| err(format!("Cloudflare: {e}")))?;
        // Filtered here too, so an API that ignores a filter can't make us
        // touch the wrong record.
        Ok(all.into_iter().filter(|r| r.kind == kind && r.name.eq_ignore_ascii_case(name)).collect())
    }

    /// Every record this edge made whose name ends with `suffix`. Pages
    /// through the zone and filters here, so it doesn't depend on the API's
    /// filter syntax. Only used at startup.
    pub async fn list_ours_under(&self, suffix: &str) -> io::Result<Vec<Record>> {
        let mut out = Vec::new();
        let mut page = 1u32;
        loop {
            let p = page.to_string();
            let v = self
                .call_query(
                    reqwest::Method::GET,
                    &format!("/zones/{}/dns_records", self.zone_id),
                    &[("per_page", "100"), ("page", p.as_str())],
                )
                .await?;
            let batch: Vec<Record> = serde_json::from_value(v).map_err(|e| err(format!("Cloudflare: {e}")))?;
            let n = batch.len();
            out.extend(batch.into_iter().filter(|r| r.ours() && r.name.ends_with(suffix)));
            if n < 100 {
                return Ok(out);
            }
            page += 1;
        }
    }

    /// A record body. Address records are always DNS-only ("grey cloud"):
    /// Cloudflare's proxy would end TLS itself and break the tunnel protocol.
    fn body(kind: &str, name: &str, content: &str, ttl: u32) -> Value {
        let mut b = json!({ "type": kind, "name": name, "content": content, "ttl": ttl, "comment": COMMENT });
        if kind == "A" || kind == "AAAA" {
            b["proxied"] = json!(false);
        }
        b
    }

    pub async fn create(&self, kind: &str, name: &str, content: &str, ttl: u32) -> io::Result<Record> {
        let v = self
            .call(reqwest::Method::POST, &format!("/zones/{}/dns_records", self.zone_id), Some(Self::body(kind, name, content, ttl)))
            .await?;
        serde_json::from_value(v).map_err(|e| err(format!("Cloudflare: {e}")))
    }

    pub async fn update(&self, id: &str, kind: &str, name: &str, content: &str, ttl: u32) -> io::Result<()> {
        self.call(reqwest::Method::PUT, &format!("/zones/{}/dns_records/{id}", self.zone_id), Some(Self::body(kind, name, content, ttl)))
            .await
            .map(|_| ())
    }

    pub async fn delete(&self, id: &str) -> io::Result<()> {
        self.call(reqwest::Method::DELETE, &format!("/zones/{}/dns_records/{id}", self.zone_id), None).await.map(|_| ())
    }

    /// Makes `name` (type `kind`) point at exactly `content`: updates an
    /// existing record, creates one if there is none, and removes extra
    /// records of ours with the same name.
    pub async fn upsert(&self, kind: &str, name: &str, content: &str, ttl: u32) -> io::Result<bool> {
        let existing = self.list(kind, name).await?;
        let mut changed = false;
        match existing.first() {
            Some(r) if r.content == content && r.ours() => {}
            Some(r) => {
                self.update(&r.id, kind, name, content, ttl).await?;
                changed = true;
            }
            None => {
                self.create(kind, name, content, ttl).await?;
                changed = true;
            }
        }
        for extra in existing.iter().skip(1) {
            if extra.ours() {
                self.delete(&extra.id).await?;
                changed = true;
            } else {
                tracing::warn!("{name}: leaving a second {kind} record ({}) that share-edge did not create", extra.content);
            }
        }
        Ok(changed)
    }

    /// Removes our records of this name and type.
    pub async fn remove(&self, kind: &str, name: &str) -> io::Result<()> {
        for r in self.list(kind, name).await? {
            if r.ours() {
                self.delete(&r.id).await?;
            }
        }
        Ok(())
    }
}

fn method_req(http: &reqwest::Client, method: reqwest::Method, url: &str, token: &str) -> reqwest::RequestBuilder {
    http.request(method, url).bearer_auth(token)
}

fn errors(v: &Value) -> String {
    let list: Vec<String> = v["errors"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| format!("{} {}", e["code"], e["message"].as_str().unwrap_or("")))
        .collect();
    if list.is_empty() { "unknown error".into() } else { list.join("; ") }
}
