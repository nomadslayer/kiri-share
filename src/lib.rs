//! share-edge: a self-hosted tunnel edge the stock `kiri share` client can
//! use instead of edge.runkiri.com.
//!
//! One TLS port does everything, told apart by ALPN as the real edge does:
//!   kiri-share/1  a tunnel client                          (tunnel.rs)
//!   http/1.1      a visitor or an API call, by Host:
//!                   <name>.DOMAIN → relayed through that tunnel  (visitor.rs)
//!                   DOMAIN        → the JSON API                  (api.rs)
//! Around it: Cloudflare DNS records (dns.rs), a Let's Encrypt wildcard
//! certificate via DNS-01 (acme.rs), sign-in state (state.rs), the admin
//! socket (admin.rs) and a port-80 redirect. With `portal.domain` set, also
//! accounts and a web portal (portal.rs, db.rs) and a certificate per user
//! (usercerts.rs).

pub mod acme;
pub mod admin;
pub mod api;
pub mod certs;
pub mod cloudflare;
pub mod config;
pub mod db;
pub mod dns;
pub mod github;
pub mod httpx;
pub mod limits;
pub mod net;
pub mod portal;
pub mod proto;
pub mod state;
pub mod tunnel;
pub mod usercerts;
pub mod visitor;

use certs::CertResolver;
use config::{Config, TlsSource};
use dns::DnsManager;
use state::State;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tunnel::Registry;

/// Everything a connection handler may need.
pub struct Edge {
    pub cfg: Arc<Config>,
    pub state: Arc<State>,
    pub reg: Arc<Registry>,
    pub dns: Option<Arc<DnsManager>>,
    pub http: reqwest::Client,
    pub resolver: Arc<CertResolver>,
    /// Set when `portal.domain` is: accounts then live there.
    pub portal: Option<Arc<portal::Portal>>,
}

/// Who a computer's token signs for, and what they may use.
#[derive(Debug, Clone)]
pub struct Account {
    pub login: String,
    pub limits: db::Limits,
    /// The portal user; None without the portal.
    pub user: Option<db::User>,
}

impl Account {
    /// The address of `leaf` without `.DOMAIN`.
    pub fn label(&self, leaf: &str) -> String {
        match &self.user {
            Some(u) => format!("{leaf}.{}", u.code),
            None => leaf.to_owned(),
        }
    }
}

/// The limits in the config: for everyone without the portal, and what a new
/// portal user starts with.
pub fn default_limits(cfg: &Config) -> db::Limits {
    let l = &cfg.limits;
    db::Limits { tunnels: l.tunnels_per_account, names: l.reserved_names_per_account, rate: l.bytes_per_sec, monthly_mb: l.monthly_transfer_mb }
}

impl Edge {
    pub fn account(&self, token: &str) -> Option<Account> {
        match &self.portal {
            Some(p) => p.db.user_for_token(token).map(|u| Account { login: u.username.clone(), limits: u.limits.clone(), user: Some(u) }),
            None => self.state.login_for(token).map(|login| Account { login, limits: default_limits(&self.cfg), user: None }),
        }
    }

    pub fn used_this_month(&self, a: &Account) -> u64 {
        match (&self.portal, &a.user) {
            (Some(p), Some(u)) => p.db.used_this_month(u.id),
            _ => self.state.used_this_month(&a.login),
        }
    }

    /// Moves a session's uncounted bytes to its account.
    pub fn add_usage(&self, s: &tunnel::Session) {
        let n = s.bytes.swap(0, std::sync::atomic::Ordering::Relaxed);
        match (&self.portal, s.user) {
            (Some(p), Some(u)) => p.db.add_usage(u, &s.leaf, n),
            _ => self.state.add_usage(&s.login, n),
        }
    }

    pub fn tls_ready(&self) -> bool {
        self.resolver.is_set()
    }
}

/// `share-edge serve`: binds the configured ports and runs until SIGTERM or
/// Ctrl+C.
pub async fn serve(cfg: Config) -> io::Result<()> {
    let https = listener(&cfg.listen.https).map_err(|e| io::Error::new(e.kind(), format!("listen.https = {}: {e}", cfg.listen.https)))?;
    let http = match cfg.listen.http.as_str() {
        "" => None,
        addr => Some(TcpListener::bind(addr).await.map_err(|e| io::Error::new(e.kind(), format!("listen.http = {addr}: {e}")))?),
    };
    serve_with(cfg, https, http).await
}

/// Binds with a deep accept queue (the system may cap it: net.core.somaxconn),
/// so a burst of new visitors waits instead of being turned away.
fn listener(addr: &str) -> io::Result<TcpListener> {
    let a: std::net::SocketAddr = addr.parse().map_err(|_| io::Error::other("use an address and port, e.g. 0.0.0.0:443"))?;
    let s = if a.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    s.set_reuseaddr(true)?;
    s.bind(a)?;
    s.listen(8192)
}

/// Same, on listeners the caller bound (tests use port 0).
pub async fn serve_with(cfg: Config, https: TcpListener, http_listener: Option<TcpListener>) -> io::Result<()> {
    let cfg = Arc::new(cfg);
    let state = Arc::new(State::load(&cfg.state_dir)?);
    let http = net::client(&cfg.http.extra_ca_file)?;

    // Cloudflare: needed for ACME and for managed DNS.
    let cf = if cfg.tls.source == TlsSource::Acme || cfg.dns.manage {
        let status = cloudflare::Cloudflare::verify_token(&http, &cfg.cloudflare.api_url, &cfg.cloudflare.api_token).await?;
        let cf = cloudflare::Cloudflare::connect(http.clone(), &cfg.cloudflare.api_url, &cfg.cloudflare.api_token, &cfg.cloudflare.zone_id, &cfg.domain).await?;
        tracing::info!("Cloudflare: token {status}, zone {} ({})", cf.zone_name, cf.zone_id);
        Some(Arc::new(cf))
    } else {
        None
    };
    let db = match cfg.portal.on() {
        true => Some(Arc::new(db::Db::open(&cfg.state_dir.join("portal.db"))?)),
        false => None,
    };
    if let (Some(cf), true) = (&cf, cfg.portal.on()) {
        if !cf.zone_name.is_empty() && !cfg.portal.domain.ends_with(&format!(".{}", cf.zone_name)) {
            return Err(io::Error::other(format!("portal.domain = {} is not inside the Cloudflare zone {}", cfg.portal.domain, cf.zone_name)));
        }
    }
    let extra = db.as_ref().map(|db| {
        let mut v = vec![cfg.portal.domain.clone()];
        v.extend(db.users().iter().map(|u| usercerts::wildcard(&u.code, &cfg.domain)));
        v
    });
    let dns = match (&cf, cfg.dns.manage) {
        (Some(cf), true) => Some(DnsManager::start(cf.clone(), http.clone(), &cfg.domain, cfg.dns.clone(), extra).await?),
        _ => None,
    };

    let resolver = Arc::new(if cfg.portal.on() { CertResolver::with_users(&cfg.domain) } else { CertResolver::default() });
    let certs = Arc::new(acme::CertManager::new(cfg.clone(), resolver.clone(), http.clone(), cf.clone()));
    let portal = db.map(|db| {
        let uc = usercerts::UserCerts::new(cfg.clone(), db.clone(), certs.clone(), resolver.clone(), dns.clone());
        Arc::new(portal::Portal::new(db, uc))
    });
    let edge = Arc::new(Edge { cfg: cfg.clone(), state: state.clone(), reg: Registry::new(), dns, http: http.clone(), resolver: resolver.clone(), portal: portal.clone() });

    // Admin socket and the state writer run from the start, so
    // `share-edge invite` works while the certificate is still on its way.
    let sock = cfg.admin_socket();
    let admin_listener = admin::listen(&sock).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", sock.display())))?;
    tokio::spawn(admin::serve(admin_listener, edge.clone()));
    let (st, pt) = (state.clone(), portal.clone());
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            st.flush();
            if let Some(p) = &pt {
                p.db.flush_usage();
            }
        }
    });
    if let Some(l) = http_listener {
        tokio::spawn(redirect(l, cfg.domain.clone(), cfg.portal.domain.clone()));
    }

    let main = async {
        certs.start().await?;
        if let Some(p) = &portal {
            p.certs.start();
        }
        let tls = certs::server_config(resolver.clone())?;
        tracing::info!(
            "share-edge {} ready on {}: tunnels at https://<name>.{}, sign-in by {}",
            env!("CARGO_PKG_VERSION"),
            https.local_addr().map(|a| a.to_string()).unwrap_or_default(),
            cfg.domain,
            match (cfg.auth.invites, !cfg.auth.github_client_id.is_empty()) {
                _ if cfg.portal.on() => "the portal",
                (true, true) => "invite codes and GitHub",
                (true, false) => "invite codes",
                _ => "GitHub",
            }
        );
        accept_loop(https, TlsAcceptor::from(tls), edge.clone()).await
    };
    let result = tokio::select! {
        r = main => r,
        _ = shutdown_signal() => {
            tracing::info!("shutting down");
            Ok(())
        }
    };
    edge.reg.close_all("edge restarting").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    state.flush();
    if let Some(p) = &edge.portal {
        p.db.flush_usage();
    }
    let _ = std::fs::remove_file(&sock);
    result
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            },
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn accept_loop(listener: TcpListener, acceptor: TlsAcceptor, edge: Arc<Edge>) -> io::Result<()> {
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                // Out of file descriptors and the like: pause, don't die.
                tracing::warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let (acceptor, edge) = (acceptor.clone(), edge.clone());
        tokio::spawn(async move {
            let _ = tcp.set_nodelay(true);
            let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(15), acceptor.accept(tcp)).await else { return };
            if tls.get_ref().1.alpn_protocol() == Some(proto::ALPN) {
                tunnel::run_session(tls, edge, peer).await;
            } else {
                serve_http(tls, peer, edge).await;
            }
        });
    }
}

/// One visitor or API connection: read the request head, route by Host.
async fn serve_http<S>(mut conn: S, peer: std::net::SocketAddr, edge: Arc<Edge>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = Vec::new();
    let head_end = match tokio::time::timeout(Duration::from_secs(20), httpx::read_head(&mut conn, &mut buf)).await {
        Ok(Ok(n)) => n,
        _ => return,
    };
    let Ok(req) = httpx::parse_request(&buf[..head_end]) else { return };
    let host = httpx::host_of(&req);
    if let Some(label) = host.strip_suffix(&format!(".{}", edge.cfg.domain)) {
        match edge.reg.get(label) {
            Some(sess) => visitor::relay(&edge, sess, conn, buf, peer).await,
            None => visitor::no_tunnel(&mut conn, &host).await,
        }
        return;
    }
    let body = tokio::time::timeout(Duration::from_secs(20), httpx::read_body(&mut conn, &req, &buf, head_end)).await;
    let Ok(Ok(body)) = body else { return };
    match &edge.portal {
        // Boxed: their state would otherwise be part of every connection's,
        // visitors' included, for as long as each one lasts.
        Some(p) if host == edge.cfg.portal.domain => Box::pin(p.clone().serve(&edge, req, body, peer.ip(), &mut conn)).await,
        _ => Box::pin(api::serve(&edge, req, body, peer.ip(), &mut conn)).await,
    }
}

/// Port 80: send visitors of DOMAIN and *.DOMAIN to https.
async fn redirect(listener: TcpListener, domain: String, portal: String) {
    loop {
        let Ok((mut tcp, _)) = listener.accept().await else { continue };
        let (domain, portal) = (domain.clone(), portal.clone());
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let Ok(Ok(end)) = tokio::time::timeout(Duration::from_secs(10), httpx::read_head(&mut tcp, &mut buf)).await else { return };
            let Ok(req) = httpx::parse_request(&buf[..end]) else { return };
            let host = httpx::host_of(&req);
            if host == domain || (!portal.is_empty() && host == portal) || host.ends_with(&format!(".{domain}")) {
                let loc = format!("https://{host}{}", req.path);
                let head = format!("HTTP/1.1 301 Moved Permanently\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = tokio::io::AsyncWriteExt::write_all(&mut tcp, head.as_bytes()).await;
            } else {
                let _ = httpx::respond(&mut tcp, 404, "text/plain", b"not found\n").await;
            }
        });
    }
}
