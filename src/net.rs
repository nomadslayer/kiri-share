//! Outbound HTTPS, shared by the Cloudflare API, GitHub sign-in, the public
//! address lookup and the ACME client. Trusts the public CAs built into the
//! binary (webpki-roots) plus, for test setups, `http.extra_ca_file` — so the
//! container image needs no system certificate bundle.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use instant_acme::{BodyWrapper, BytesResponse, HttpClient};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

pub fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// rustls client settings: built-in public roots plus an optional extra CA.
pub fn tls_client_config(extra_ca_file: &str) -> io::Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if !extra_ca_file.is_empty() {
        let mut rd = io::BufReader::new(
            std::fs::File::open(extra_ca_file).map_err(|e| io::Error::new(e.kind(), format!("{extra_ca_file}: {e}")))?,
        );
        for c in rustls_pemfile::certs(&mut rd) {
            roots.add(c?).map_err(|e| io::Error::other(format!("{extra_ca_file}: {e}")))?;
        }
    }
    Ok(rustls::ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// The one outbound HTTP client.
pub fn client(extra_ca_file: &str) -> io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_client_config(extra_ca_file)?)
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(concat!("share-edge/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(io::Error::other)
}

/// The same client, as instant-acme's HTTP transport.
pub struct AcmeHttp(pub reqwest::Client);

impl HttpClient for AcmeHttp {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let body = body.collect().await.map(|c| c.to_bytes()).unwrap_or_default();
            let req = http::Request::from_parts(parts, body);
            let req = reqwest::Request::try_from(req).map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let rsp = client.execute(req).await.map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let mut out = http::Response::builder().status(rsp.status());
            for (k, v) in rsp.headers() {
                out = out.header(k, v);
            }
            let bytes = rsp.bytes().await.map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let out = out.body(Full::new(bytes)).map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            Ok(BytesResponse::from(out))
        })
    }
}
