//! Minimal HTTPS client built on hyper + rustls (Mozilla roots plus an optional extra CA).

use magicpipes_core::mux::Patient;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use bytes::Bytes;
use http::{Request, Response, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub fn tls_config(extra_ca_pem: Option<&str>) -> anyhow::Result<Arc<ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_ca_pem {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(cert.map_err(|e| anyhow!("invalid CA certificate: {e}"))?)?;
        }
    }
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Trusting only the CA certificates in `pem` (at most a few, and nothing that isn't one): for
/// checking a certificate the server says one of its own authorities issued.
pub fn tls_config_trusting(pem: &str) -> anyhow::Result<Arc<ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()).take(8) {
        roots.add(cert.map_err(|e| anyhow!("invalid CA certificate: {e}"))?)?;
    }
    if roots.is_empty() {
        anyhow::bail!("no CA certificate in it");
    }
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// `https://host[:port]` -> `(host, port)`.
pub fn parse_server(url: &str) -> anyhow::Result<(String, u16)> {
    let uri: Uri = url.parse().with_context(|| format!("invalid URL {url}"))?;
    if uri.scheme_str() != Some("https") {
        bail!("server URL must start with https:// (got {url})");
    }
    let host = uri.host().ok_or_else(|| anyhow!("server URL has no host"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    Ok((host, uri.port_u16().unwrap_or(443)))
}

/// Opens a TLS connection to `host:port`, verifying the certificate for `host`.
/// `addr` overrides DNS resolution (connects to that IP, still verifying `host`).
pub async fn connect(host: &str, port: u16, tls: &Arc<ClientConfig>, addr: Option<IpAddr>) -> anyhow::Result<TlsStream<Patient<TcpStream>>> {
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, async {
        match addr {
            Some(ip) => TcpStream::connect(SocketAddr::new(ip, port)).await,
            None => crate::platform::connect_app(host, port).await,
        }
    })
    .await
    .map_err(|_| anyhow!("timed out connecting to {host}:{port}"))?
    .with_context(|| format!("connecting to {host}:{port}"))?;
    let _ = tcp.set_nodelay(true);
    crate::platform::limit_send_queue(&tcp, magicpipes_core::mux::SEND_QUEUE);
    let name = ServerName::try_from(host.to_string()).map_err(|_| anyhow!("invalid server name {host}"))?;
    // A passing shortage of network buffers doesn't end the agent's session (SEC-088).
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TlsConnector::from(tls.clone()).connect(name, Patient::new(tcp)))
        .await
        .map_err(|_| anyhow!("TLS handshake with {host}:{port} timed out"))?
        .with_context(|| format!("TLS handshake with {host}:{port}"))?;
    Ok(stream)
}

/// Sends one request over a fresh connection. The connection task supports upgrades.
pub async fn send(stream: TlsStream<Patient<TcpStream>>, req: Request<Full<Bytes>>) -> anyhow::Result<Response<Incoming>> {
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    Ok(sender.send_request(req).await?)
}

pub fn host_header(host: &str, port: u16) -> String {
    let h = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    if port == 443 { h } else { format!("{h}:{port}") }
}

/// Largest JSON answer `post_json` reads (enrollment and device-login answers are tiny).
const MAX_JSON_RESPONSE: usize = 64 * 1024;

pub const USER_AGENT: &str = concat!("magicpipes/", env!("CARGO_PKG_VERSION"));

/// POSTs JSON to `<server><path>` and returns the status and parsed JSON body. The whole
/// exchange, body included, has 30 s and reads at most 64 KiB.
pub async fn post_json(
    server: &str,
    path: &str,
    tls: &Arc<ClientConfig>,
    body: &serde_json::Value,
) -> anyhow::Result<(http::StatusCode, serde_json::Value)> {
    call(server, http::Method::POST, path, tls, None, Some(body)).await
}

/// One request to `<server><path>`, with a bearer token and a JSON body if given, as [`post_json`].
pub async fn call(
    server: &str,
    method: http::Method,
    path: &str,
    tls: &Arc<ClientConfig>,
    bearer: Option<&str>,
    body: Option<&serde_json::Value>,
) -> anyhow::Result<(http::StatusCode, serde_json::Value)> {
    call_reading(server, method, path, tls, bearer, body, MAX_JSON_RESPONSE).await
}

/// As [`call`], reading at most `limit` bytes of the answer: for lists.
pub async fn call_reading(
    server: &str,
    method: http::Method,
    path: &str,
    tls: &Arc<ClientConfig>,
    bearer: Option<&str>,
    body: Option<&serde_json::Value>,
    limit: usize,
) -> anyhow::Result<(http::StatusCode, serde_json::Value)> {
    exchange(server, method, path, tls, bearer, body, limit).await.map(|(status, _, v)| (status, v))
}

/// As [`call_reading`], with the protocol version the server's answer says it speaks
/// ([`proto::PROTOCOL_HEADER`](magicpipes_core::proto::PROTOCOL_HEADER)), if it says one. The
/// request says this version's, which the Apps list depends on (protocol 16: each app's `host`).
pub async fn exchange(
    server: &str,
    method: http::Method,
    path: &str,
    tls: &Arc<ClientConfig>,
    bearer: Option<&str>,
    body: Option<&serde_json::Value>,
    limit: usize,
) -> anyhow::Result<(http::StatusCode, Option<u32>, serde_json::Value)> {
    let (host, port) = parse_server(server)?;
    let stream = connect(&host, port, tls, None).await?;
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header(http::header::HOST, host_header(&host, port))
        .header(http::header::USER_AGENT, USER_AGENT)
        .header(magicpipes_core::proto::PROTOCOL_HEADER, magicpipes_core::proto::PROTOCOL_VERSION);
    if let Some(token) = bearer {
        req = req.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = match body {
        Some(b) => req.header(http::header::CONTENT_TYPE, "application/json").body(Full::new(Bytes::from(serde_json::to_vec(b)?)))?,
        None => req.body(Full::new(Bytes::new()))?,
    };
    let exchange = async {
        let resp = send(stream, req).await?;
        let status = resp.status();
        let protocol = resp.headers().get(magicpipes_core::proto::PROTOCOL_HEADER).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse().ok());
        let body = http_body_util::Limited::new(resp.into_body(), limit).collect().await.map_err(|e| match e.downcast::<http_body_util::LengthLimitError>() {
            Ok(_) => anyhow::Error::new(TooLarge(limit)),
            Err(e) => anyhow!("reading the server's answer: {e}"),
        })?;
        anyhow::Ok((status, protocol, serde_json::from_slice(&body.to_bytes()).unwrap_or(serde_json::Value::Null)))
    };
    tokio::time::timeout(Duration::from_secs(30), exchange).await.map_err(|_| anyhow!("request timed out"))?
}

/// An answer longer than the limit [`exchange`] was given: the server's doing, not the network's.
#[derive(Debug)]
pub struct TooLarge(pub usize);

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the server's answer is longer than {} KiB", self.0 / 1024)
    }
}

impl std::error::Error for TooLarge {}

/// A response's JSON body, at most 64 KiB; `null` if it isn't JSON.
pub async fn read_json(resp: Response<Incoming>) -> anyhow::Result<serde_json::Value> {
    read_json_at_most(resp, MAX_JSON_RESPONSE).await
}

async fn read_json_at_most(resp: Response<Incoming>, limit: usize) -> anyhow::Result<serde_json::Value> {
    let body = http_body_util::Limited::new(resp.into_body(), limit);
    let bytes = body.collect().await.map_err(|e| anyhow!("reading the server's answer: {e}"))?.to_bytes();
    Ok(serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}
