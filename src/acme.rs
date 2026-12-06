//! Certificates: a wildcard certificate for DOMAIN and *.DOMAIN from Let's
//! Encrypt (or any ACME CA) using DNS-01 challenges answered through the
//! Cloudflare API — or certificate files made elsewhere. Renewal runs on its
//! own and swaps the new certificate in without a restart.
//!
//! Stored in the state directory:
//!   certs/fullchain.pem, certs/privkey.pem   the current certificate
//!   certs/issuer.txt                         the ACME directory that issued it
//!   acme/account.json                        the ACME account (one per CA)

use crate::certs::{certified_key, due, names, not_after, validity, CertResolver};
use crate::cloudflare::Cloudflare;
use crate::config::{Config, TlsSource};
use crate::net::AcmeHttp;
use instant_acme::{Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub struct CertManager {
    cfg: Arc<Config>,
    resolver: Arc<CertResolver>,
    http: reqwest::Client,
    cf: Option<Arc<Cloudflare>>,
    /// One order at a time: they share the account and the rate limits.
    gate: tokio::sync::Mutex<()>,
}

#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory: String,
    credentials: AccountCredentials,
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Writes a file via a temporary name and a rename, so a crash never leaves
/// half a certificate. `private` makes it readable by the owner only.
pub fn write_atomic(path: &std::path::Path, data: &[u8], private: bool) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    std::fs::rename(&tmp, path)
}

impl CertManager {
    pub fn new(cfg: Arc<Config>, resolver: Arc<CertResolver>, http: reqwest::Client, cf: Option<Arc<Cloudflare>>) -> Self {
        CertManager { cfg, resolver, http, cf, gate: tokio::sync::Mutex::new(()) }
    }

    fn chain_path(&self) -> PathBuf {
        self.cfg.state_dir.join("certs/fullchain.pem")
    }
    fn key_path(&self) -> PathBuf {
        self.cfg.state_dir.join("certs/privkey.pem")
    }
    fn issuer_path(&self) -> PathBuf {
        self.cfg.state_dir.join("certs/issuer.txt")
    }
    /// What the base certificate covers. With the portal on, apps have
    /// per-user certificates instead of `*.DOMAIN` (see usercerts.rs).
    fn wanted_names(&self) -> [String; 2] {
        if self.cfg.portal.on() {
            [self.cfg.domain.clone(), self.cfg.portal.domain.clone()]
        } else {
            [self.cfg.domain.clone(), format!("*.{}", self.cfg.domain)]
        }
    }

    /// Gets a certificate in place, then keeps it fresh in the background.
    /// Returns once the listener has something to serve.
    pub async fn start(self: Arc<Self>) -> io::Result<()> {
        match self.cfg.tls.source {
            TlsSource::Files => {
                let (chain, key) = self.read_files()?;
                self.resolver.set(certified_key(&chain, &key)?);
                tracing::info!("TLS: serving {} (valid until {})", self.cfg.tls.cert_file, fmt_time(not_after(&chain)?));
                let me = self.clone();
                tokio::spawn(async move { me.watch_files(chain).await });
            }
            TlsSource::Acme => {
                if let Some(chain) = self.stored_usable() {
                    let key = std::fs::read(self.key_path())?;
                    self.resolver.set(certified_key(&chain, &key)?);
                    tracing::info!("TLS: using the stored certificate (valid until {})", fmt_time(not_after(&chain)?));
                } else {
                    let mut wait = Duration::from_secs(60);
                    loop {
                        match self.issue().await {
                            Ok(()) => break,
                            Err(e) => {
                                // Let's Encrypt allows 5 failed validations per
                                // hour, so back off instead of hammering it.
                                tracing::error!("TLS: could not get a certificate: {e}; trying again in {}s", wait.as_secs());
                                tokio::time::sleep(wait).await;
                                wait = (wait * 2).min(Duration::from_secs(1800));
                            }
                        }
                    }
                }
                let me = self.clone();
                tokio::spawn(async move { me.renew_loop().await });
            }
        }
        Ok(())
    }

    fn read_files(&self) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let rd = |p: &str| std::fs::read(p).map_err(|e| io::Error::new(e.kind(), format!("{p}: {e}")));
        Ok((rd(&self.cfg.tls.cert_file)?, rd(&self.cfg.tls.key_file)?))
    }

    /// files mode: re-read the files every 5 minutes; serve them when they change.
    async fn watch_files(&self, mut last: Vec<u8>) {
        loop {
            tokio::time::sleep(Duration::from_secs(300)).await;
            match self.read_files() {
                Ok((chain, key)) if chain != last => match certified_key(&chain, &key) {
                    Ok(ck) => {
                        self.resolver.set(ck);
                        tracing::info!("TLS: reloaded {}", self.cfg.tls.cert_file);
                        last = chain;
                    }
                    Err(e) => tracing::warn!("TLS: {} changed but can't be used: {e}", self.cfg.tls.cert_file),
                },
                Ok(_) => {}
                Err(e) => tracing::warn!("TLS: {e}"),
            }
        }
    }

    /// The stored chain, when it came from the configured CA, covers DOMAIN
    /// and *.DOMAIN, and isn't due for renewal yet. (Switching
    /// `acme.directory` from staging to production gets a new certificate.)
    fn stored_usable(&self) -> Option<Vec<u8>> {
        self.usable(&self.chain_path(), &self.key_path(), &self.issuer_path(), &self.wanted_names())
    }

    /// A stored chain, if it is from the configured CA, covers `want` and
    /// isn't due for renewal.
    pub fn usable(&self, chain: &Path, key: &Path, issuer: &Path, want: &[String]) -> Option<Vec<u8>> {
        if std::fs::read_to_string(issuer).ok()?.trim() != self.cfg.acme_directory() {
            return None;
        }
        let chain = std::fs::read(chain).ok()?;
        let have = names(&chain);
        let covers = want.iter().all(|n| have.contains(n));
        let fresh = !due(validity(&chain).ok()?, self.cfg.acme.renew_days_before, now());
        (covers && fresh && key.exists()).then_some(chain)
    }

    async fn renew_loop(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
            if self.stored_usable().is_some() {
                continue;
            }
            tracing::info!("TLS: certificate is due for renewal");
            if let Err(e) = self.issue().await {
                tracing::error!("TLS: renewal failed: {e}; will try again in 6 hours");
            }
        }
    }

    async fn account(&self) -> io::Result<Account> {
        let dir = self.cfg.acme_directory();
        let path = self.cfg.state_dir.join("acme/account.json");
        if let Ok(raw) = std::fs::read(&path) {
            if let Ok(s) = serde_json::from_slice::<StoredAccount>(&raw) {
                if s.directory == dir {
                    return Account::builder_with_http(Box::new(AcmeHttp(self.http.clone())))
                        .from_credentials(s.credentials)
                        .await
                        .map_err(other);
                }
            }
        }
        let contact = format!("mailto:{}", self.cfg.acme.email);
        let contacts: Vec<&str> = if self.cfg.acme.email.is_empty() { vec![] } else { vec![contact.as_str()] };
        let (account, credentials) = Account::builder_with_http(Box::new(AcmeHttp(self.http.clone())))
            .create(&NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false }, dir.clone(), None)
            .await
            .map_err(|e| other(format!("ACME account at {dir}: {e}")))?;
        let stored = serde_json::to_vec_pretty(&StoredAccount { directory: dir.clone(), credentials }).map_err(other)?;
        write_atomic(&path, &stored, true)?;
        tracing::info!("TLS: created an ACME account at {dir}");
        Ok(account)
    }

    /// Gets the base certificate, stores it and starts serving it.
    pub async fn issue(&self) -> io::Result<()> {
        let (chain_pem, key_pem) = self.order(&self.wanted_names()).await?;
        let ck = certified_key(chain_pem.as_bytes(), key_pem.as_bytes())?;
        write_atomic(&self.key_path(), key_pem.as_bytes(), true)?;
        write_atomic(&self.chain_path(), chain_pem.as_bytes(), false)?;
        write_atomic(&self.issuer_path(), self.cfg.acme_directory().as_bytes(), false)?;
        self.resolver.set(ck);
        tracing::info!("TLS: new certificate in use (valid until {})", fmt_time(not_after(chain_pem.as_bytes())?));
        Ok(())
    }

    /// Runs one ACME order for `want`; the chain and key as PEM.
    pub async fn order(&self, want: &[String]) -> io::Result<(String, String)> {
        let _turn = self.gate.lock().await;
        let cf = self.cf.as_ref().ok_or_else(|| other("ACME needs the Cloudflare API (cloudflare.api_token)"))?;
        tracing::info!("TLS: requesting a certificate for {} from {}", want.join(" and "), self.cfg.acme_directory());
        let account = self.account().await?;
        let ids: Vec<Identifier> = want.iter().cloned().map(Identifier::Dns).collect();
        let mut order = account.new_order(&NewOrder::new(&ids)).await.map_err(other)?;

        // Where each name's challenge goes: a wildcard's on the name itself.
        let txt = |n: &str| format!("_acme-challenge.{}", n.trim_start_matches("*."));
        // Clear challenge records a crashed run may have left.
        let mut spots: Vec<String> = want.iter().map(|n| txt(n)).collect();
        spots.dedup();
        for s in &spots {
            cf.remove("TXT", s).await?;
        }

        let mut created: Vec<String> = Vec::new();
        let outcome: io::Result<(String, String)> = async {
            // Pass 1: publish a TXT record for every pending authorization.
            let mut authzs = order.authorizations();
            while let Some(a) = authzs.next().await {
                let mut a = a.map_err(other)?;
                match a.status {
                    AuthorizationStatus::Pending => {}
                    AuthorizationStatus::Valid => continue,
                    s => return Err(other(format!("authorization is {s:?}"))),
                }
                let Identifier::Dns(name) = a.identifier().identifier else { return Err(other("unexpected identifier")) };
                let txt_name = txt(name);
                let value = a
                    .challenge(ChallengeType::Dns01)
                    .ok_or_else(|| other("the CA offered no dns-01 challenge"))?
                    .key_authorization()
                    .dns_value();
                let rec = cf.create("TXT", &txt_name, &value, 60).await?;
                created.push(rec.id);
            }
            if !created.is_empty() {
                tracing::info!("TLS: published {} TXT record(s); waiting {}s for DNS", created.len(), self.cfg.acme.dns_wait_secs);
                tokio::time::sleep(Duration::from_secs(self.cfg.acme.dns_wait_secs)).await;
            }
            // Pass 2: tell the CA to check them.
            let mut authzs = order.authorizations();
            while let Some(a) = authzs.next().await {
                let mut a = a.map_err(other)?;
                if a.status != AuthorizationStatus::Pending {
                    continue;
                }
                let mut ch = a.challenge(ChallengeType::Dns01).ok_or_else(|| other("the CA offered no dns-01 challenge"))?;
                ch.set_ready().await.map_err(other)?;
            }
            let retry = RetryPolicy::new().initial_delay(Duration::from_secs(2)).timeout(Duration::from_secs(300));
            let status = order.poll_ready(&retry).await.map_err(other)?;
            if status != OrderStatus::Ready {
                let why = order.state().error.as_ref().map(|p| format!("{p:?}")).unwrap_or_default();
                return Err(other(format!("the CA did not accept the DNS challenge ({status:?}) {why}")));
            }
            let key_pem = order.finalize().await.map_err(other)?;
            let chain_pem = order.poll_certificate(&retry).await.map_err(other)?;
            Ok((chain_pem, key_pem))
        }
        .await;

        for id in &created {
            if let Err(e) = cf.delete(id).await {
                tracing::warn!("TLS: could not remove a challenge TXT record: {e}");
            }
        }
        outcome
    }
}

/// Unix seconds as `YYYY-MM-DD HH:MM UTC`.
pub fn fmt_time(secs: i64) -> String {
    let s = crate::state::rfc3339(secs.max(0) as u64);
    format!("{} {} UTC", &s[..10], &s[11..16])
}
