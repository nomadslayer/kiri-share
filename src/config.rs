//! The configuration file (TOML). Every setting has a default except
//! `domain`; secrets can come from the environment instead of the file.
//! See `share-edge.example.toml` for the commented version.

use serde::Deserialize;
use std::io;
use std::path::{Path, PathBuf};

pub const DEFAULT_PATH: &str = "/etc/share-edge/share-edge.toml";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The base name: tunnels are `<name>.<domain>`, the API is `<domain>`.
    pub domain: String,
    #[serde(default = "d_state_dir")]
    pub state_dir: PathBuf,
    #[serde(default)]
    pub listen: Listen,
    #[serde(default)]
    pub tls: Tls,
    #[serde(default)]
    pub acme: Acme,
    #[serde(default)]
    pub cloudflare: Cloudflare,
    #[serde(default)]
    pub dns: Dns,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub http: OutboundHttp,
    #[serde(default)]
    pub portal: Portal,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    /// Tunnels, visitors and the API, all on one TLS port.
    #[serde(default = "d_https")]
    pub https: String,
    /// Plain-HTTP port that redirects visitors to https. Empty: off.
    #[serde(default = "d_http")]
    pub http: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsSource {
    /// Let's Encrypt (or another ACME CA) via Cloudflare DNS, automatic.
    Acme,
    /// Certificate files made by something else, re-read when they change.
    Files,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    #[serde(default = "d_tls_source")]
    pub source: TlsSource,
    #[serde(default)]
    pub cert_file: String,
    #[serde(default)]
    pub key_file: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acme {
    #[serde(default)]
    pub email: String,
    /// `letsencrypt`, `letsencrypt-staging`, or any ACME directory URL.
    #[serde(default = "d_directory")]
    pub directory: String,
    #[serde(default = "d_renew_days")]
    pub renew_days_before: u64,
    /// How long to wait after creating the TXT records before asking the CA
    /// to check them.
    #[serde(default = "d_dns_wait")]
    pub dns_wait_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cloudflare {
    /// API token with Zone:DNS:Edit and Zone:Zone:Read on the zone.
    /// The `CLOUDFLARE_API_TOKEN` environment variable wins over this.
    #[serde(default)]
    pub api_token: String,
    /// Optional: found from `domain` when empty.
    #[serde(default)]
    pub zone_id: String,
    #[serde(default = "d_cf_api")]
    pub api_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    /// One `*.domain` record covers every tunnel.
    Wildcard,
    /// A record per live tunnel, created and removed as tunnels come and go.
    PerTunnel,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// Create and update this edge's DNS records in Cloudflare.
    #[serde(default = "d_true")]
    pub manage: bool,
    #[serde(default = "d_dns_mode")]
    pub mode: DnsMode,
    /// `auto` (ask Cloudflare's trace page), an address, or `off`.
    #[serde(default = "d_auto")]
    pub ipv4: String,
    #[serde(default = "d_off")]
    pub ipv6: String,
    /// Seconds; 1 means Cloudflare's "Auto".
    #[serde(default = "d_ttl")]
    pub ttl: u32,
    /// How often to re-check the public address and fix the records.
    #[serde(default = "d_refresh")]
    pub refresh_mins: u64,
    /// per-tunnel mode: how long a closed tunnel's record stays, so a quick
    /// reconnect doesn't send visitors a cached "no such name".
    #[serde(default = "d_keep")]
    pub keep_after_close_mins: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    /// GitHub OAuth app client id (Device Flow enabled). Turns on
    /// `kiri share login` and the app window's "Continue with GitHub".
    #[serde(default)]
    pub github_client_id: String,
    /// GitHub logins allowed to sign in; `["*"]` lets any GitHub user in.
    #[serde(default)]
    pub github_allow: Vec<String>,
    /// Allow `kiri share login --dev NAME:CODE` with codes from
    /// `share-edge invite NAME`.
    #[serde(default = "d_true")]
    pub invites: bool,
    #[serde(default = "d_invite_hours")]
    pub invite_valid_hours: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// 0 means no limit, for every setting here.
    #[serde(default)]
    pub tunnels_per_account: u64,
    #[serde(default)]
    pub reserved_names_per_account: u64,
    /// Per tunnel, each direction.
    #[serde(default)]
    pub bytes_per_sec: u32,
    /// Per account per calendar month (UTC), both directions together.
    #[serde(default)]
    pub monthly_transfer_mb: u64,
    /// A visitor connection with no traffic either way this long is closed.
    #[serde(default = "d_idle")]
    pub visitor_idle_secs: u64,
    /// Open visitor connections per app; more get "busy". Kiri on macOS
    /// manages about 2,000 (two threads each, 4,096 a program).
    #[serde(default = "d_per_app")]
    pub visitors_per_app: usize,
    /// Open connections one visitor address may have to one app.
    #[serde(default = "d_per_ip")]
    pub visitors_per_ip: u32,
    /// What a Kiri that supports it may send ahead on each visitor
    /// connection, in KB: more is faster over long distances. 0: the
    /// protocol's 256 KB.
    #[serde(default = "d_window")]
    pub window_kb: u32,
    /// Most bytes waiting here for slow visitors, in MB, across all apps.
    /// A connection that would go over is reset.
    #[serde(default = "d_buffer")]
    pub buffer_mb: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            tunnels_per_account: 0,
            reserved_names_per_account: 0,
            bytes_per_sec: 0,
            monthly_transfer_mb: 0,
            visitor_idle_secs: d_idle(),
            visitors_per_app: d_per_app(),
            visitors_per_ip: d_per_ip(),
            window_kb: d_window(),
            buffer_mb: d_buffer(),
        }
    }
}

fn d_idle() -> u64 {
    300
}
fn d_per_app() -> usize {
    1500
}
fn d_per_ip() -> u32 {
    256
}
fn d_window() -> u32 {
    2048
}
fn d_buffer() -> u64 {
    256
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundHttp {
    /// Extra CA certificate (PEM) to trust for outbound HTTPS — only for
    /// test servers such as Pebble. Public CAs are built in.
    #[serde(default)]
    pub extra_ca_file: String,
}

/// The web portal: accounts with email and password, made by an admin.
/// On when `domain` is set; apps are then at `<app>.<code>.<domain>`, where
/// the code is fixed per user.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Portal {
    /// The portal's own name, e.g. `portal.example.com`. Empty: off.
    #[serde(default)]
    pub domain: String,
    /// How long a browser stays signed in.
    #[serde(default = "d_session_hours")]
    pub session_hours: u64,
    /// How long a new user's invite link (or a reset link) works.
    #[serde(default = "d_link_hours")]
    pub link_hours: u64,
}

impl Portal {
    pub fn on(&self) -> bool {
        !self.domain.is_empty()
    }
}

impl Default for Portal {
    fn default() -> Self {
        Portal { domain: String::new(), session_hours: d_session_hours(), link_hours: d_link_hours() }
    }
}

fn d_session_hours() -> u64 {
    168
}
fn d_link_hours() -> u64 {
    72
}
fn d_state_dir() -> PathBuf {
    PathBuf::from("/data")
}
fn d_https() -> String {
    "0.0.0.0:443".into()
}
fn d_http() -> String {
    "0.0.0.0:80".into()
}
fn d_tls_source() -> TlsSource {
    TlsSource::Acme
}
fn d_directory() -> String {
    "letsencrypt".into()
}
fn d_renew_days() -> u64 {
    30
}
fn d_dns_wait() -> u64 {
    30
}
fn d_cf_api() -> String {
    "https://api.cloudflare.com/client/v4".into()
}
fn d_true() -> bool {
    true
}
fn d_dns_mode() -> DnsMode {
    DnsMode::Wildcard
}
fn d_auto() -> String {
    "auto".into()
}
fn d_off() -> String {
    "off".into()
}
fn d_ttl() -> u32 {
    300
}
fn d_refresh() -> u64 {
    10
}
fn d_keep() -> u64 {
    60
}
fn d_invite_hours() -> u64 {
    24
}

impl Default for Listen {
    fn default() -> Self {
        Listen { https: d_https(), http: d_http() }
    }
}
impl Default for Tls {
    fn default() -> Self {
        Tls { source: d_tls_source(), cert_file: String::new(), key_file: String::new() }
    }
}
impl Default for Acme {
    fn default() -> Self {
        Acme { email: String::new(), directory: d_directory(), renew_days_before: d_renew_days(), dns_wait_secs: d_dns_wait() }
    }
}
impl Default for Cloudflare {
    fn default() -> Self {
        Cloudflare { api_token: String::new(), zone_id: String::new(), api_url: d_cf_api() }
    }
}
impl Default for Dns {
    fn default() -> Self {
        Dns {
            manage: true,
            mode: d_dns_mode(),
            ipv4: d_auto(),
            ipv6: d_off(),
            ttl: d_ttl(),
            refresh_mins: d_refresh(),
            keep_after_close_mins: d_keep(),
        }
    }
}
impl Default for Auth {
    fn default() -> Self {
        Auth { github_client_id: String::new(), github_allow: Vec::new(), invites: true, invite_valid_hours: d_invite_hours() }
    }
}

impl Config {
    /// Reads, fills in from the environment, and checks the config file.
    pub fn load(path: &Path) -> io::Result<Config> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        let mut cfg: Config =
            toml::from_str(&raw).map_err(|e| io::Error::other(format!("{}: {e}", path.display())))?;
        if let Ok(t) = std::env::var("CLOUDFLARE_API_TOKEN") {
            if !t.trim().is_empty() {
                cfg.cloudflare.api_token = t.trim().to_owned();
            }
        }
        if let Ok(id) = std::env::var("GITHUB_CLIENT_ID") {
            if !id.trim().is_empty() {
                cfg.auth.github_client_id = id.trim().to_owned();
            }
        }
        cfg.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    fn normalize(&mut self) {
        self.domain = self.domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.portal.domain = self.portal.domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.cloudflare.api_url = self.cloudflare.api_url.trim_end_matches('/').to_owned();
        self.auth.github_allow = self.auth.github_allow.iter().map(|s| s.trim().to_ascii_lowercase()).collect();
    }

    pub fn validate(&self) -> io::Result<()> {
        let bad = |m: String| Err(io::Error::other(m));
        let d = &self.domain;
        if d.is_empty() || !d.contains('.') {
            return bad(format!("domain = {d:?}: give the base name for tunnels, e.g. \"tunnel.example.com\""));
        }
        if !d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
            return bad(format!("domain = {d:?} is not a valid DNS name"));
        }
        if self.portal.on() {
            let p = &self.portal.domain;
            if !p.contains('.') || !p.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
                return bad(format!("portal.domain = {p:?} is not a valid DNS name"));
            }
            // User codes live directly under `domain`, so the portal can't.
            if p == d || p.ends_with(&format!(".{d}")) {
                return bad(format!("portal.domain = {p:?} must be outside domain = {d:?}, e.g. \"portal.example.com\""));
            }
            if self.dns.manage && self.dns.mode == DnsMode::PerTunnel {
                return bad("the portal needs dns.mode = \"wildcard\"".into());
            }
            if !self.auth.github_client_id.is_empty() {
                return bad("the portal replaces GitHub sign-in: leave auth.github_client_id (and GITHUB_CLIENT_ID) empty".into());
            }
        }
        let needs_cf = self.tls.source == TlsSource::Acme || self.dns.manage;
        if needs_cf && self.cloudflare.api_token.is_empty() {
            return bad("a Cloudflare API token is needed (tls.source = \"acme\" or dns.manage = true): \
                 set CLOUDFLARE_API_TOKEN or cloudflare.api_token"
                .into());
        }
        if self.tls.source == TlsSource::Files && (self.tls.cert_file.is_empty() || self.tls.key_file.is_empty()) {
            return bad("tls.source = \"files\" needs tls.cert_file and tls.key_file".into());
        }
        if !self.portal.on() && !self.auth.invites && self.auth.github_client_id.is_empty() {
            return bad("no way to sign in: set auth.github_client_id, or keep auth.invites = true".into());
        }
        if !self.auth.github_client_id.is_empty() && self.auth.github_allow.is_empty() {
            return bad("auth.github_client_id is set but auth.github_allow is empty, so nobody could sign in with \
                 GitHub: list the GitHub logins, or [\"*\"] for anyone"
                .into());
        }
        for (k, v) in [("dns.ipv4", &self.dns.ipv4), ("dns.ipv6", &self.dns.ipv6)] {
            let ok = matches!(v.as_str(), "auto" | "off")
                || (k == "dns.ipv4" && v.parse::<std::net::Ipv4Addr>().is_ok())
                || (k == "dns.ipv6" && v.parse::<std::net::Ipv6Addr>().is_ok());
            if !ok {
                return bad(format!("{k} = {v:?}: use \"auto\", \"off\" or an address"));
            }
        }
        if self.limits.window_kb > 16 * 1024 {
            return bad(format!("limits.window_kb = {}: at most 16384 (16 MB)", self.limits.window_kb));
        }
        if self.dns.ttl != 1 && !(60..=86_400).contains(&self.dns.ttl) {
            return bad(format!("dns.ttl = {}: use 1 (Cloudflare's \"Auto\") or 60 to 86400 seconds", self.dns.ttl));
        }
        if self.dns.manage && self.dns.ipv4 == "off" && self.dns.ipv6 == "off" {
            return bad("dns.manage = true but dns.ipv4 and dns.ipv6 are both \"off\"".into());
        }
        Ok(())
    }

    /// The ACME directory URL `acme.directory` names.
    pub fn acme_directory(&self) -> String {
        match self.acme.directory.as_str() {
            "letsencrypt" | "" => instant_acme::LetsEncrypt::Production.url().to_owned(),
            "letsencrypt-staging" => instant_acme::LetsEncrypt::Staging.url().to_owned(),
            url => url.to_owned(),
        }
    }

    pub fn github_allowed(&self, login: &str) -> bool {
        self.auth.github_allow.iter().any(|a| a == "*" || a.eq_ignore_ascii_case(login))
    }

    pub fn admin_socket(&self) -> PathBuf {
        self.state_dir.join("admin.sock")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> io::Result<Config> {
        let mut c: Config = toml::from_str(s).map_err(io::Error::other)?;
        c.normalize();
        c.validate().map(|_| c)
    }

    #[test]
    fn minimal_config_takes_defaults() {
        let c = parse("domain = \"Tunnel.Example.com.\"\n[cloudflare]\napi_token = \"t\"").unwrap();
        assert_eq!(c.domain, "tunnel.example.com");
        assert_eq!(c.listen.https, "0.0.0.0:443");
        assert_eq!(c.tls.source, TlsSource::Acme);
        assert_eq!(c.dns.mode, DnsMode::Wildcard);
        assert_eq!(c.acme_directory(), "https://acme-v02.api.letsencrypt.org/directory");
    }

    #[test]
    fn mistakes_are_caught() {
        assert!(parse("domain = \"example\"").is_err(), "one label");
        assert!(parse("domain = \"t.example.com\"").is_err(), "acme needs a token");
        assert!(parse("domain = \"t.example.com\"\ntypo = 1").is_err(), "unknown key");
        assert!(parse("domain = \"t.example.com\"\n[cloudflare]\napi_token=\"t\"\n[auth]\ngithub_client_id=\"x\"").is_err(), "github without allow list");
        assert!(parse("domain = \"t.example.com\"\n[cloudflare]\napi_token=\"t\"\n[dns]\nipv4=\"nope\"").is_err());
    }

    #[test]
    fn portal_config_is_checked() {
        let base = "domain = \"kiri.example.com\"\n[cloudflare]\napi_token = \"t\"\n";
        let ok = parse(&format!("{base}[portal]\ndomain = \"Portal.Example.com\"")).unwrap();
        assert!(ok.portal.on());
        assert_eq!(ok.portal.domain, "portal.example.com");
        assert!(!parse(base).unwrap().portal.on(), "off by default");
        assert!(parse(&format!("{base}[portal]\ndomain = \"p.kiri.example.com\"")).is_err(), "inside the app domain");
        assert!(parse(&format!("{base}[portal]\ndomain = \"kiri.example.com\"")).is_err(), "same as the app domain");
        assert!(parse(&format!("{base}[dns]\nmode = \"per-tunnel\"\n[portal]\ndomain = \"portal.example.com\"")).is_err());
    }

    #[test]
    fn files_mode_needs_no_cloudflare_when_dns_is_unmanaged() {
        let c = parse("domain = \"t.example.com\"\n[tls]\nsource = \"files\"\ncert_file=\"/c\"\nkey_file=\"/k\"\n[dns]\nmanage = false").unwrap();
        assert_eq!(c.tls.source, TlsSource::Files);
    }
}

#[cfg(test)]
mod example_file {
    /// The shipped example must always load (with a token supplied).
    #[test]
    fn example_config_parses() {
        let raw = include_str!("../share-edge.example.toml").replace("api_token = \"\"", "api_token = \"t\"");
        let mut c: super::Config = toml::from_str(&raw).unwrap();
        c.normalize();
        c.validate().unwrap();
        assert_eq!(c.domain, "tunnel.example.com");
    }
}
