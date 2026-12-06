//! Keeps this edge's DNS records in Cloudflare right.
//!
//! wildcard mode:   DOMAIN and *.DOMAIN  → this server (one pair of records)
//! per-tunnel mode: DOMAIN               → this server, plus NAME.DOMAIN for
//!                  each live tunnel, removed `keep_after_close_mins` after it
//!                  closes (a quick reconnect cancels the removal).
//!
//! The public address is re-checked every `refresh_mins`; when it changes,
//! every record is moved to the new one.

use crate::cloudflare::Cloudflare;
use crate::config::{Dns as DnsCfg, DnsMode};
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Addrs {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

struct Label {
    /// Bumped on every open; a removal only goes ahead if it still matches.
    gen: u64,
    live: bool,
}

pub struct DnsManager {
    cf: Arc<Cloudflare>,
    http: reqwest::Client,
    domain: String,
    cfg: DnsCfg,
    addrs: Mutex<Addrs>,
    labels: Mutex<HashMap<String, Label>>,
    /// Portal mode: the portal's name and every `*.CODE.DOMAIN`.
    extra: Mutex<BTreeSet<String>>,
    portal: bool,
}

/// Reads `ip=...` from a Cloudflare trace page.
fn trace_ip(body: &str) -> Option<&str> {
    body.lines().find_map(|l| l.strip_prefix("ip=")).map(str::trim)
}

async fn fetch_ip(http: &reqwest::Client, urls: &[&str]) -> Option<String> {
    for url in urls {
        if let Ok(rsp) = http.get(*url).timeout(Duration::from_secs(8)).send().await {
            if let Ok(body) = rsp.text().await {
                let ip = if url.contains("cdn-cgi/trace") { trace_ip(&body).map(str::to_owned) } else { Some(body.trim().to_owned()) };
                if ip.is_some() {
                    return ip;
                }
            }
        }
    }
    None
}

/// The public addresses, as `dns.ipv4` / `dns.ipv6` ask.
pub async fn detect(http: &reqwest::Client, cfg: &DnsCfg) -> Addrs {
    let v4 = match cfg.ipv4.as_str() {
        "off" => None,
        "auto" => fetch_ip(http, &["https://1.1.1.1/cdn-cgi/trace", "https://api.ipify.org"]).await.and_then(|s| s.parse().ok()),
        lit => lit.parse().ok(),
    };
    let v6 = match cfg.ipv6.as_str() {
        "off" => None,
        "auto" => fetch_ip(http, &["https://[2606:4700:4700::1111]/cdn-cgi/trace", "https://api6.ipify.org"]).await.and_then(|s| s.parse().ok()),
        lit => lit.parse().ok(),
    };
    Addrs { v4, v6 }
}

impl DnsManager {
    /// Finds the public address, puts the base records in place, clears
    /// leftovers from an earlier run, and starts the refresh loop.
    /// `extra` is Some in portal mode: the names to keep besides DOMAIN.
    pub async fn start(cf: Arc<Cloudflare>, http: reqwest::Client, domain: &str, cfg: DnsCfg, extra: Option<Vec<String>>) -> io::Result<Arc<Self>> {
        let addrs = detect(&http, &cfg).await;
        if addrs.v4.is_none() && addrs.v6.is_none() {
            return Err(io::Error::other(
                "could not find this server's public address: set dns.ipv4 (or dns.ipv6) to it in the config",
            ));
        }
        tracing::info!(
            "public address: {}{}",
            addrs.v4.map(|a| a.to_string()).unwrap_or_else(|| "no IPv4".into()),
            addrs.v6.map(|a| format!(", {a}")).unwrap_or_default()
        );
        let m = Arc::new(DnsManager {
            cf,
            http,
            domain: domain.to_owned(),
            cfg,
            addrs: Mutex::new(addrs),
            labels: Mutex::new(HashMap::new()),
            portal: extra.is_some(),
            extra: Mutex::new(extra.unwrap_or_default().into_iter().collect()),
        });
        m.sync_base().await?;
        m.clear_leftovers().await?;
        let r = m.clone();
        tokio::spawn(async move { r.refresh_loop().await });
        Ok(m)
    }

    fn base_names(&self) -> Vec<String> {
        let mut v = vec![self.domain.clone()];
        if self.portal {
            v.extend(self.extra.lock().unwrap().iter().cloned());
        } else if self.cfg.mode == DnsMode::Wildcard {
            v.push(format!("*.{}", self.domain));
        }
        v
    }

    async fn point(&self, name: &str, a: Addrs) -> io::Result<()> {
        let ttl = self.cfg.ttl;
        match a.v4 {
            Some(ip) => {
                if self.cf.upsert("A", name, &ip.to_string(), ttl).await? {
                    tracing::info!("DNS: {name} A {ip}");
                }
            }
            None => self.cf.remove("A", name).await?,
        }
        match a.v6 {
            Some(ip) => {
                if self.cf.upsert("AAAA", name, &ip.to_string(), ttl).await? {
                    tracing::info!("DNS: {name} AAAA {ip}");
                }
            }
            None => self.cf.remove("AAAA", name).await?,
        }
        Ok(())
    }

    async fn sync_base(&self) -> io::Result<()> {
        let a = *self.addrs.lock().unwrap();
        for name in self.base_names() {
            self.point(&name, a).await?;
        }
        Ok(())
    }

    /// Removes records of ours under DOMAIN that this mode doesn't use: tunnel
    /// records left by a crash, or the other mode's records after a switch.
    async fn clear_leftovers(&self) -> io::Result<()> {
        let keep = self.base_names();
        for r in self.cf.list_ours_under(&self.domain).await? {
            let under = r.name == self.domain || r.name.ends_with(&format!(".{}", self.domain));
            if under && (r.kind == "A" || r.kind == "AAAA") && !keep.contains(&r.name) {
                tracing::info!("DNS: removing leftover {} {}", r.name, r.kind);
                self.cf.delete(&r.id).await?;
            }
        }
        Ok(())
    }

    /// Portal mode: keep `name` pointed here from now on. Each user has their
    /// own `*.CODE.DOMAIN` record because a wildcard higher up stops
    /// matching while a challenge TXT record exists under CODE.DOMAIN.
    pub async fn add_name(&self, name: &str) -> io::Result<()> {
        self.extra.lock().unwrap().insert(name.to_owned());
        let a = *self.addrs.lock().unwrap();
        self.point(name, a).await
    }

    pub async fn remove_name(&self, name: &str) -> io::Result<()> {
        self.extra.lock().unwrap().remove(name);
        self.cf.remove("A", name).await?;
        self.cf.remove("AAAA", name).await
    }

    /// per-tunnel mode: a tunnel went live on `label`.
    pub async fn tunnel_up(&self, label: &str) -> io::Result<()> {
        if self.cfg.mode != DnsMode::PerTunnel {
            return Ok(());
        }
        {
            let mut l = self.labels.lock().unwrap();
            let e = l.entry(label.to_owned()).or_insert(Label { gen: 0, live: false });
            e.gen += 1;
            e.live = true;
        }
        let a = *self.addrs.lock().unwrap();
        self.point(&format!("{label}.{}", self.domain), a).await
    }

    /// per-tunnel mode: the tunnel on `label` closed; remove its record later
    /// unless it comes back first.
    pub fn tunnel_down(self: &Arc<Self>, label: &str) {
        if self.cfg.mode != DnsMode::PerTunnel {
            return;
        }
        let gen = {
            let mut l = self.labels.lock().unwrap();
            match l.get_mut(label) {
                Some(e) => {
                    e.live = false;
                    e.gen
                }
                None => return,
            }
        };
        let (m, label) = (self.clone(), label.to_owned());
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(m.cfg.keep_after_close_mins * 60)).await;
            let still_closed = {
                let mut l = m.labels.lock().unwrap();
                let closed = l.get(&label).is_some_and(|e| e.gen == gen && !e.live);
                if closed {
                    l.remove(&label);
                }
                closed
            };
            if still_closed {
                let name = format!("{label}.{}", m.domain);
                let _ = m.cf.remove("A", &name).await;
                let _ = m.cf.remove("AAAA", &name).await;
                tracing::info!("DNS: removed {name}");
            }
        });
    }

    async fn refresh_loop(self: Arc<Self>) {
        let every = Duration::from_secs(self.cfg.refresh_mins.max(1) * 60);
        loop {
            tokio::time::sleep(every).await;
            let now = detect(&self.http, &self.cfg).await;
            if now.v4.is_none() && now.v6.is_none() {
                tracing::warn!("DNS: could not read the public address this time; keeping the records as they are");
                continue;
            }
            let before = std::mem::replace(&mut *self.addrs.lock().unwrap(), now);
            // Re-assert even when unchanged, so a record edited or deleted by
            // hand in the dashboard comes back.
            if before != now {
                tracing::info!("public address changed: {before:?} -> {now:?}");
            }
            if let Err(e) = self.sync_base().await {
                tracing::warn!("DNS: {e}");
            }
            let labels: Vec<String> = self.labels.lock().unwrap().keys().cloned().collect();
            for label in labels {
                if let Err(e) = self.point(&format!("{label}.{}", self.domain), now).await {
                    tracing::warn!("DNS: {e}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn trace_pages_parse() {
        let body = "fl=12\nh=1.1.1.1\nip=203.0.113.7\nts=1\n";
        assert_eq!(super::trace_ip(body), Some("203.0.113.7"));
        assert_eq!(super::trace_ip("nothing"), None);
    }
}
