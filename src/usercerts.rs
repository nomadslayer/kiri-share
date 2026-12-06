//! Portal mode: one `*.CODE.DOMAIN` certificate and DNS record per user.
//!
//! A single loop looks at every user: whoever has no certificate, or one due
//! for renewal, gets one, one at a time. It runs when a user is added and
//! every ten minutes. Failures are retried with growing pauses, so a bad day
//! at the CA never turns into hammering it; an old certificate stays in use
//! meanwhile. Stored as certs/users/CODE.{pem,key,issuer}.

use crate::acme::{write_atomic, CertManager};
use crate::certs::{certified_key, CertResolver};
use crate::config::{Config, TlsSource};
use crate::db::{Db, User};
use crate::dns::DnsManager;
use crate::state::now_unix;
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

pub struct UserCerts {
    cfg: Arc<Config>,
    db: Arc<Db>,
    certs: Arc<CertManager>,
    resolver: Arc<CertResolver>,
    dns: Option<Arc<DnsManager>>,
    wake: Notify,
    /// code -> (failures in a row, unix time of the next try).
    retry: Mutex<HashMap<String, (u32, u64)>>,
}

pub fn wildcard(code: &str, domain: &str) -> String {
    format!("*.{code}.{domain}")
}

impl UserCerts {
    pub fn new(cfg: Arc<Config>, db: Arc<Db>, certs: Arc<CertManager>, resolver: Arc<CertResolver>, dns: Option<Arc<DnsManager>>) -> Arc<Self> {
        Arc::new(UserCerts { cfg, db, certs, resolver, dns, wake: Notify::new(), retry: Mutex::new(HashMap::new()) })
    }

    fn path(&self, code: &str, ext: &str) -> PathBuf {
        self.cfg.state_dir.join(format!("certs/users/{code}.{ext}"))
    }

    /// Serves what is stored, then keeps everyone's certificate fresh.
    pub fn start(self: &Arc<Self>) {
        for u in self.db.users() {
            // Even one due for renewal is better than none.
            let pem = std::fs::read(self.path(&u.code, "pem"));
            let key = std::fs::read(self.path(&u.code, "key"));
            if let (Ok(pem), Ok(key)) = (pem, key) {
                match certified_key(&pem, &key) {
                    Ok(ck) => self.resolver.set_user(&u.code, ck),
                    Err(e) => tracing::warn!("TLS: the stored certificate of {} can't be used: {e}", u.username),
                }
            }
        }
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                me.round().await;
                tokio::select! {
                    _ = me.wake.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(me.pause())) => {}
                }
            }
        });
    }

    /// Looks at everyone again now (a user was added).
    pub fn kick(&self) {
        self.wake.notify_one();
    }

    /// Seconds until the next try that is due, at most ten minutes.
    fn pause(&self) -> u64 {
        let t = now_unix();
        self.retry.lock().unwrap().values().map(|(_, at)| at.saturating_sub(t)).min().unwrap_or(600).clamp(5, 600)
    }

    async fn round(&self) {
        for u in self.db.users() {
            let due = self.retry.lock().unwrap().get(&u.code).is_none_or(|(_, at)| *at <= now_unix());
            if u.suspended || !due || self.fresh(&u) {
                continue;
            }
            match self.provision(&u).await {
                Ok(()) => {
                    self.retry.lock().unwrap().remove(&u.code);
                    self.db.set_cert(u.id, "ready");
                    // Deleted while this ran: leave nothing behind.
                    if self.db.user(u.id).is_none() {
                        self.remove(&u.code).await;
                    }
                }
                Err(e) => {
                    let wait = {
                        let mut r = self.retry.lock().unwrap();
                        let n = r.get(&u.code).map_or(0, |x| x.0) + 1;
                        // Let's Encrypt allows 5 failed checks per name an hour.
                        let wait = if e.to_string().contains("rateLimited") { 3600 } else { (60u64 << n.min(6)).min(3600) };
                        r.insert(u.code.clone(), (n, now_unix() + wait));
                        wait
                    };
                    tracing::error!("TLS: no certificate for {} yet: {e}; trying again in {wait}s", u.username);
                    self.db.set_cert(u.id, &format!("failed: {e}"));
                }
            }
        }
    }

    fn fresh(&self, u: &User) -> bool {
        if u.cert != "ready" {
            return false;
        }
        match self.cfg.tls.source {
            TlsSource::Files => true,
            TlsSource::Acme => {
                let want = [wildcard(&u.code, &self.cfg.domain)];
                self.resolver.has_user(&u.code)
                    && self.certs.usable(&self.path(&u.code, "pem"), &self.path(&u.code, "key"), &self.path(&u.code, "issuer"), &want).is_some()
            }
        }
    }

    async fn provision(&self, u: &User) -> io::Result<()> {
        let name = wildcard(&u.code, &self.cfg.domain);
        if let Some(dns) = &self.dns {
            dns.add_name(&name).await?;
        }
        // files mode: the supplied certificate has to cover the users' names.
        if self.cfg.tls.source == TlsSource::Files {
            return Ok(());
        }
        // Already stored (a restart between storing and marking it ready).
        let want = [name];
        if let (Some(pem), Ok(key)) = (
            self.certs.usable(&self.path(&u.code, "pem"), &self.path(&u.code, "key"), &self.path(&u.code, "issuer"), &want),
            std::fs::read(self.path(&u.code, "key")),
        ) {
            self.resolver.set_user(&u.code, certified_key(&pem, &key)?);
            return Ok(());
        }
        let (chain, key) = self.certs.order(&want).await?;
        let ck = certified_key(chain.as_bytes(), key.as_bytes())?;
        write_atomic(&self.path(&u.code, "key"), key.as_bytes(), true)?;
        write_atomic(&self.path(&u.code, "pem"), chain.as_bytes(), false)?;
        write_atomic(&self.path(&u.code, "issuer"), self.cfg.acme_directory().as_bytes(), false)?;
        self.resolver.set_user(&u.code, ck);
        tracing::info!("TLS: {}'s apps have a certificate", u.username);
        Ok(())
    }

    /// The user is gone: so are their certificate and DNS record.
    pub async fn remove(&self, code: &str) {
        self.resolver.remove_user(code);
        self.retry.lock().unwrap().remove(code);
        for ext in ["pem", "key", "issuer"] {
            let _ = std::fs::remove_file(self.path(code, ext));
        }
        if let Some(dns) = &self.dns {
            if let Err(e) = dns.remove_name(&wildcard(code, &self.cfg.domain)).await {
                tracing::warn!("DNS: could not remove the record of a deleted user: {e}");
            }
        }
    }
}
