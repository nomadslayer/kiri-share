//! The certificate the TLS listener serves, swappable while running so a
//! renewal takes effect without a restart.

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, RwLock};

#[derive(Debug, Default)]
pub struct CertResolver {
    current: RwLock<Option<Arc<CertifiedKey>>>,
    /// Portal mode: `*.CODE.DOMAIN` certificates by user code.
    users: RwLock<HashMap<String, Arc<CertifiedKey>>>,
    /// `.DOMAIN`, to find the code in a name. Empty: no user certificates.
    suffix: String,
}

/// The user code in `app.CODE.DOMAIN` (or `CODE.DOMAIN`).
pub fn code_in<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    if suffix.is_empty() {
        return None;
    }
    let rest = name.strip_suffix(suffix)?;
    Some(rest.rsplit('.').next().unwrap_or(rest))
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(name) = hello.server_name() {
            let name = name.to_ascii_lowercase();
            if let Some(code) = code_in(&name, &self.suffix) {
                if let Some(ck) = self.users.read().unwrap().get(code) {
                    return Some(ck.clone());
                }
            }
        }
        self.current.read().unwrap().clone()
    }
}

impl CertResolver {
    /// A resolver that also serves per-user certificates under `domain`.
    pub fn with_users(domain: &str) -> Self {
        CertResolver { suffix: format!(".{domain}"), ..Default::default() }
    }

    pub fn set_user(&self, code: &str, ck: Arc<CertifiedKey>) {
        self.users.write().unwrap().insert(code.to_owned(), ck);
    }

    pub fn remove_user(&self, code: &str) {
        self.users.write().unwrap().remove(code);
    }

    pub fn has_user(&self, code: &str) -> bool {
        self.users.read().unwrap().contains_key(code)
    }

    pub fn set(&self, ck: Arc<CertifiedKey>) {
        *self.current.write().unwrap() = Some(ck);
    }

    pub fn is_set(&self) -> bool {
        self.current.read().unwrap().is_some()
    }
}

/// Parses a PEM chain and key into what rustls serves.
pub fn certified_key(chain_pem: &[u8], key_pem: &[u8]) -> io::Result<Arc<CertifiedKey>> {
    let certs: Vec<_> = rustls_pemfile::certs(&mut &chain_pem[..]).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(io::Error::other("no certificate in the PEM data"));
    }
    let key = rustls_pemfile::private_key(&mut &key_pem[..])?.ok_or_else(|| io::Error::other("no private key in the PEM data"))?;
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).map_err(io::Error::other)?;
    Ok(Arc::new(CertifiedKey::new(certs, signer)))
}

/// When the first certificate in a PEM chain stops being valid (unix seconds).
pub fn not_after(chain_pem: &[u8]) -> io::Result<i64> {
    validity(chain_pem).map(|(_, end)| end)
}

/// Whether a certificate valid from `start` to `end` is due for renewal:
/// `days` before it ends, or with a third of its life left if that is later.
/// (A short-lived certificate would otherwise be due the moment it's made.)
pub fn due((start, end): (i64, i64), days: u64, now: i64) -> bool {
    end - now <= (days as i64 * 86_400).min((end - start) / 3)
}

/// When the first certificate in a PEM chain is valid (unix seconds).
pub fn validity(chain_pem: &[u8]) -> io::Result<(i64, i64)> {
    let der = rustls_pemfile::certs(&mut &chain_pem[..])
        .next()
        .ok_or_else(|| io::Error::other("no certificate in the PEM data"))??;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).map_err(|e| io::Error::other(format!("bad certificate: {e}")))?;
    Ok((cert.validity().not_before.timestamp(), cert.validity().not_after.timestamp()))
}

/// The DNS names the first certificate in a PEM chain covers.
pub fn names(chain_pem: &[u8]) -> Vec<String> {
    let Some(Ok(der)) = rustls_pemfile::certs(&mut &chain_pem[..]).next() else { return Vec::new() };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(&der) else { return Vec::new() };
    let mut out = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(d) = n {
                out.push(d.to_ascii_lowercase());
            }
        }
    }
    out
}

/// TLS server settings around a resolver. ALPN in server preference order:
/// browsers offer http/1.1 and get it; tunnel clients offer only
/// `kiri-share/1` and get that.
pub fn server_config(resolver: Arc<CertResolver>) -> io::Result<Arc<rustls::ServerConfig>> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(crate::net::crypto())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec(), crate::proto::ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::{code_in, due};

    #[test]
    fn renewal_fits_the_lifetime() {
        const D: i64 = 86_400;
        assert!(!due((0, 90 * D), 30, 59 * D) && due((0, 90 * D), 30, 60 * D));
        // Six days long: not at once, but with two days left.
        assert!(!due((0, 6 * D), 30, 0) && !due((0, 6 * D), 30, 3 * D) && due((0, 6 * D), 30, 4 * D));
        // 45 days long: at a third, not after 15 days.
        assert!(!due((0, 45 * D), 30, 29 * D) && due((0, 45 * D), 30, 30 * D));
        assert!(due((0, D), 30, 2 * D), "expired");
    }

    #[test]
    fn codes_are_found_in_names() {
        assert_eq!(code_in("myapp.k3x9.kiri.example.com", ".kiri.example.com"), Some("k3x9"));
        assert_eq!(code_in("a.b.k3x9.kiri.example.com", ".kiri.example.com"), Some("k3x9"));
        assert_eq!(code_in("kiri.example.com", ".kiri.example.com"), None);
        assert_eq!(code_in("portal.example.com", ".kiri.example.com"), None);
        assert_eq!(code_in("x.kiri.example.com", ""), None);
    }
}
