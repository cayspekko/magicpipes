//! A minimal Kubernetes API client, for the Ingress watcher (`agent::ingress`): the few calls it
//! makes, over the agent's own HTTPS stack, as the pod's service account. It trusts only the
//! cluster's CA and parses only the fields it uses, so an object it doesn't understand is skipped,
//! never a reason to stop.
//!
//! In a pod, the API is at `KUBERNETES_SERVICE_HOST:KUBERNETES_SERVICE_PORT`, and the token and CA
//! are in `/var/run/secrets/kubernetes.io/serviceaccount` (`MAGICPIPES_KUBE_DIR` names another
//! folder, for tests or running outside the cluster). The token is read again for every request,
//! since the kubelet replaces it as it expires.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use bytes::{Bytes, BytesMut};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use rustls::ClientConfig;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Deserialize;
use serde::de::DeserializeOwned;

pub const KUBE_DIR_ENV: &str = "MAGICPIPES_KUBE_DIR";
const SERVICE_ACCOUNT_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";
/// A list answer bigger than this is a mistake, or a cluster too big for one gateway.
const MAX_LIST: usize = 16 * 1024 * 1024;
/// One watch event; Ingress objects are small.
const MAX_EVENT: usize = 1024 * 1024;
/// Gets and patches.
const MAX_ANSWER: usize = 256 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// The server ends a watch after this long, and the watcher starts another.
pub const WATCH_SECS: u64 = 290;

pub struct Kube {
    host: String,
    port: u16,
    tls: Arc<ClientConfig>,
    token: PathBuf,
}

/// A refusal from the API server: its status code and what it said.
#[derive(Debug)]
pub struct KubeError {
    pub status: Option<StatusCode>,
    pub message: String,
}

impl std::fmt::Display for KubeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.status {
            Some(s) => write!(f, "{} ({s})", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl From<anyhow::Error> for KubeError {
    fn from(e: anyhow::Error) -> Self {
        Self { status: None, message: format!("{e:#}") }
    }
}

impl Kube {
    /// The API of the cluster this pod runs in.
    pub fn in_cluster() -> anyhow::Result<Self> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").context("KUBERNETES_SERVICE_HOST isn't set: is this running in a Kubernetes pod?")?;
        let port: u16 = std::env::var("KUBERNETES_SERVICE_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(443);
        let dir = std::env::var_os(KUBE_DIR_ENV).map_or_else(|| PathBuf::from(SERVICE_ACCOUNT_DIR), PathBuf::from);
        let ca = std::fs::read_to_string(dir.join("ca.crt")).with_context(|| format!("reading {}", dir.join("ca.crt").display()))?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca.as_bytes()) {
            roots.add(cert.map_err(|e| anyhow!("the cluster's CA certificate: {e}"))?)?;
        }
        if roots.is_empty() {
            bail!("{} holds no certificate", dir.join("ca.crt").display());
        }
        let mut tls = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self { host: host.trim_start_matches('[').trim_end_matches(']').to_string(), port, tls: Arc::new(tls), token: dir.join("token") })
    }

    async fn send(&self, method: Method, path: &str, patch: Option<&serde_json::Value>) -> Result<hyper::Response<Incoming>, KubeError> {
        let token = std::fs::read_to_string(&self.token).with_context(|| format!("reading {}", self.token.display()))?;
        let stream = crate::https::connect(&self.host, self.port, &self.tls, None).await?;
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, crate::https::host_header(&self.host, self.port))
            .header(http::header::USER_AGENT, crate::https::USER_AGENT)
            .header(http::header::ACCEPT, "application/json")
            .header(http::header::AUTHORIZATION, format!("Bearer {}", token.trim()));
        let req = match patch {
            Some(body) => req.header(http::header::CONTENT_TYPE, "application/merge-patch+json").body(Full::new(Bytes::from(serde_json::to_vec(body).map_err(anyhow::Error::from)?))),
            None => req.body(Full::new(Bytes::new())),
        }
        .map_err(anyhow::Error::from)?;
        let resp = crate::https::send(stream, req).await?;
        if resp.status().is_success() {
            return Ok(resp);
        }
        let status = resp.status();
        let said = read_at_most(resp, MAX_ANSWER).await.ok().and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
        let message = said.as_ref().and_then(|v| v["message"].as_str()).unwrap_or("the API server refused").to_string();
        Err(KubeError { status: Some(status), message })
    }

    /// A GET that answers JSON, at most `limit` bytes of it.
    async fn get_at_most<T: DeserializeOwned>(&self, path: &str, limit: usize) -> Result<T, KubeError> {
        let exchange = async {
            let resp = self.send(Method::GET, path, None).await?;
            let body = read_at_most(resp, limit).await?;
            serde_json::from_slice(&body).map_err(|e| KubeError { status: None, message: format!("an answer that isn't what was asked for: {e}") })
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange).await.map_err(|_| KubeError { status: None, message: "the API server didn't answer in time".into() })?
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, KubeError> {
        self.get_at_most(path, MAX_ANSWER).await
    }

    /// Every object at `path`, a page at a time, and the version to watch from.
    pub async fn list<T: DeserializeOwned>(&self, path: &str) -> Result<(Vec<T>, String), KubeError> {
        let mut items = Vec::new();
        let mut cont = String::new();
        loop {
            let sep = if path.contains('?') { '&' } else { '?' };
            let page_path = if cont.is_empty() { format!("{path}{sep}limit=500") } else { format!("{path}{sep}limit=500&continue={}", magicpipes_core::url::encode(&cont)) };
            let page: List<T> = self.get_at_most(&page_path, MAX_LIST).await?;
            items.extend(page.items);
            if page.metadata.cont.is_empty() {
                return Ok((items, page.metadata.resource_version));
            }
            cont = page.metadata.cont;
        }
    }

    /// Changes at `path` from `version` on, until the server ends the watch (after [`WATCH_SECS`]).
    pub async fn watch(&self, path: &str, version: &str) -> Result<Watch, KubeError> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let path = format!("{path}{sep}watch=1&allowWatchBookmarks=true&timeoutSeconds={WATCH_SECS}&resourceVersion={}", magicpipes_core::url::encode(version));
        let resp = tokio::time::timeout(REQUEST_TIMEOUT, self.send(Method::GET, &path, None))
            .await
            .map_err(|_| KubeError { status: None, message: "the API server didn't answer in time".into() })??;
        Ok(Watch { body: resp.into_body(), buf: BytesMut::new() })
    }

    /// A JSON merge patch.
    pub async fn merge_patch(&self, path: &str, patch: &serde_json::Value) -> Result<(), KubeError> {
        let exchange = async {
            let resp = self.send(Method::PATCH, path, Some(patch)).await?;
            read_at_most(resp, MAX_ANSWER).await?;
            Ok(())
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange).await.map_err(|_| KubeError { status: None, message: "the API server didn't answer in time".into() })?
    }
}

async fn read_at_most(resp: hyper::Response<Incoming>, limit: usize) -> anyhow::Result<Bytes> {
    let body = http_body_util::Limited::new(resp.into_body(), limit);
    Ok(body.collect().await.map_err(|e| anyhow!("reading the API server's answer: {e}"))?.to_bytes())
}

/// A watch's events, one JSON line each.
pub struct Watch {
    body: Incoming,
    buf: BytesMut,
}

impl Watch {
    /// The next event; `None` when the server ended the watch.
    pub async fn next(&mut self) -> Result<Option<WatchEvent>, KubeError> {
        loop {
            if let Some(at) = self.buf.iter().position(|b| *b == b'\n') {
                let line = self.buf.split_to(at + 1);
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                return serde_json::from_slice(&line).map(Some).map_err(|e| KubeError { status: None, message: format!("a watch event that isn't one: {e}") });
            }
            if self.buf.len() > MAX_EVENT {
                return Err(KubeError { status: None, message: format!("a watch event longer than {} KiB", MAX_EVENT / 1024) });
            }
            // The server sends at least a bookmark now and then; past its own timeout, it's gone.
            let frame = tokio::time::timeout(Duration::from_secs(WATCH_SECS + 60), self.body.frame()).await;
            match frame {
                Err(_) => return Err(KubeError { status: None, message: "the watch went quiet".into() }),
                Ok(None) => return Ok(None),
                Ok(Some(Err(e))) => return Err(KubeError { status: None, message: format!("the watch broke off: {e}") }),
                Ok(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data() {
                        self.buf.extend_from_slice(&data);
                    }
                }
            }
        }
    }
}

// ---- the objects, as far as they're used ------------------------------------------------------

#[derive(Debug, Deserialize)]
struct List<T> {
    #[serde(default = "Vec::new")]
    items: Vec<T>,
    #[serde(default)]
    metadata: ListMeta,
}

#[derive(Debug, Default, Deserialize)]
struct ListMeta {
    #[serde(default, rename = "resourceVersion")]
    resource_version: String,
    #[serde(default, rename = "continue")]
    cont: String,
}

#[derive(Debug, Deserialize)]
pub struct WatchEvent {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub object: serde_json::Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ObjectMeta {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub namespace: String,
    #[serde(default)]
    pub uid: String,
    #[serde(default, rename = "resourceVersion")]
    pub resource_version: String,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Ingress {
    #[serde(default)]
    pub metadata: ObjectMeta,
    #[serde(default)]
    pub spec: IngressSpec,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct IngressSpec {
    #[serde(default, rename = "ingressClassName")]
    pub class: Option<String>,
    #[serde(default, rename = "defaultBackend")]
    pub default_backend: Option<Backend>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Rule {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub http: Option<HttpRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct HttpRule {
    #[serde(default)]
    pub paths: Vec<HttpPath>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct HttpPath {
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub backend: Backend,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Backend {
    #[serde(default)]
    pub service: Option<ServiceBackend>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ServiceBackend {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub port: ServicePort,
}

/// A Service's port, by number or by name.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ServicePort {
    #[serde(default)]
    pub number: Option<u16>,
    #[serde(default)]
    pub name: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Service {
    #[serde(default)]
    pub spec: ServiceSpec,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServiceSpec {
    /// `ClusterIP` when absent.
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    #[serde(default, rename = "clusterIP")]
    pub cluster_ip: Option<String>,
    #[serde(default)]
    pub ports: Vec<ServicePortSpec>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServicePortSpec {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub port: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_read_with_only_what_is_used() {
        let ing: Ingress = serde_json::from_str(
            r#"{"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"shop","namespace":"web","uid":"u1","resourceVersion":"7","annotations":{"magicpipes.io/visibility":"public"},"labels":{"a":"b"}},
            "spec":{"ingressClassName":"magicpipes","tls":[{"hosts":["x"]}],"rules":[{"host":"shop.t.example.com","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"front","port":{"name":"http"}}}}]}}]},"status":{}}"#,
        )
        .unwrap();
        assert_eq!((ing.metadata.name.as_str(), ing.metadata.namespace.as_str(), ing.spec.class.as_deref()), ("shop", "web", Some("magicpipes")));
        let backend = ing.spec.rules[0].http.as_ref().unwrap().paths[0].backend.service.clone().unwrap();
        assert_eq!((backend.name.as_str(), backend.port.name.as_deref(), backend.port.number), ("front", Some("http"), None));
        let empty: Ingress = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, Ingress::default(), "nothing is required");
        let svc: Service = serde_json::from_str(r#"{"spec":{"clusterIP":"10.0.0.7","ports":[{"name":"http","port":80,"targetPort":8080}]}}"#).unwrap();
        assert_eq!((svc.spec.cluster_ip.as_deref(), svc.spec.ports[0].port), (Some("10.0.0.7"), 80));
    }
}

/// Seeded mutation tests: whatever the API server answers, the agent reads an object, skips it, or
/// ends the watch, and never panics.
#[cfg(test)]
mod mutation_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// SplitMix64: small, seeded and the same on every platform, so a failure names its case.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            if n == 0 { 0 } else { (self.next() % n as u64) as usize }
        }
    }

    /// One of `seeds`, changed one to four times: flip a bit, set, insert, delete, duplicate, truncate,
    /// splice in a token or a piece of another seed, or repeat a byte many times.
    fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], tokens: &[&[u8]]) -> Vec<u8> {
        let mut v = seeds[rng.below(seeds.len())].clone();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(v.len() + 1);
            match rng.below(10) {
                0 if !v.is_empty() => {
                    let i = rng.below(v.len());
                    v[i] ^= 1 << rng.below(8);
                }
                1 if !v.is_empty() => {
                    let i = rng.below(v.len());
                    v[i] = rng.next() as u8;
                }
                2 => {
                    for _ in 0..1 + rng.below(8) {
                        v.insert(at, rng.next() as u8);
                    }
                }
                3 => {
                    let end = (at + 1 + rng.below(16)).min(v.len());
                    v.drain(at.min(end)..end);
                }
                4 => {
                    let end = (at + 1 + rng.below(32)).min(v.len());
                    let piece = v[at.min(end)..end].to_vec();
                    v.splice(at..at, piece);
                }
                5 => v.truncate(at),
                6 => {
                    let t = tokens[rng.below(tokens.len())];
                    v.splice(at..at, t.iter().copied());
                }
                7 => {
                    let o = &seeds[rng.below(seeds.len())];
                    let s = rng.below(o.len() + 1);
                    let e = s + rng.below(o.len() - s + 1);
                    v.splice(at..at, o[s..e].iter().copied());
                }
                8 => {
                    let b = rng.next() as u8;
                    let n = 1 + rng.below(2048);
                    v.splice(at..at, std::iter::repeat_n(b, n));
                }
                _ if !v.is_empty() => {
                    let i = rng.below(v.len());
                    v[i] = INTERESTING[rng.below(INTERESTING.len())];
                }
                _ => v.push(rng.next() as u8),
            }
        }
        v
    }

    /// Runs one case; a panic names the seed, the case and the input.
    fn case(seed: u64, i: usize, input: &[u8], f: impl FnOnce()) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err() {
            panic!("seed {seed:#x}, case {i}: panicked on {} bytes: \"{}\"", input.len(), input.escape_ascii());
        }
    }


    const INTERESTING: &[u8] = b"\n\r \"\\{}[]:,0-\x00\x7f\x80\xff";

    const TOKENS: &[&[u8]] = &[
        b"\n",
        b"\n\n  \n",
        b"65536",
        b"-1",
        b"1e999",
        b"18446744073709551616",
        b"null",
        b"\"\\ud800\"",
        b"\"\\u0000\"",
        b"{\"type\":\"BOOKMARK\",\"object\":{\"metadata\":{\"resourceVersion\":\"9\"}}}\n",
        b"\"port\":{\"number\":70000}",
        b"\"annotations\":{\"a\":1}",
        b"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[",
        b"{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":",
        b"\xff\xfe",
        b"\xed\xa0\x80",
    ];

    const INGRESS: &str = r#"{"apiVersion":"networking.k8s.io/v1","kind":"Ingress","metadata":{"name":"shop","namespace":"web","uid":"u1","resourceVersion":"7","annotations":{"magicpipes.io/visibility":"public"}},"spec":{"ingressClassName":"magicpipes","defaultBackend":{"service":{"name":"front","port":{"number":80}}},"rules":[{"host":"shop.t.example.com","http":{"paths":[{"path":"/","pathType":"Prefix","backend":{"service":{"name":"front","port":{"name":"http"}}}}]}}]}}"#;
    const SERVICE: &str = r#"{"spec":{"type":"ClusterIP","clusterIP":"10.0.0.7","ports":[{"name":"http","port":80,"targetPort":8080}]}}"#;

    fn seeds() -> Vec<Vec<u8>> {
        vec![
            INGRESS.as_bytes().to_vec(),
            SERVICE.as_bytes().to_vec(),
            format!(r#"{{"metadata":{{"resourceVersion":"12","continue":"abc"}},"items":[{INGRESS},{INGRESS}]}}"#).into_bytes(),
            format!(r#"{{"metadata":{{"resourceVersion":"12"}},"items":[{SERVICE}]}}"#).into_bytes(),
            format!("{{\"type\":\"ADDED\",\"object\":{INGRESS}}}\n{{\"type\":\"BOOKMARK\",\"object\":{{\"metadata\":{{\"resourceVersion\":\"8\"}}}}}}\n").into_bytes(),
            format!("{{\"type\":\"DELETED\",\"object\":{INGRESS}}}\n\n{{\"type\":\"ERROR\",\"object\":{{\"code\":410}}}}\n").into_bytes(),
        ]
    }

    /// ISO-Q6, L33
    #[test]
    fn no_api_server_json_panics_the_object_readers() {
        let seeds = seeds();
        for seed in [0x6b75u64, 0x9b05_688c_2b3e_6c1f, 8] {
            let mut rng = Rng(seed);
            for i in 0..2000 {
                let input = mutate(&mut rng, &seeds, TOKENS);
                case(seed, i, &input, || {
                    let _ = serde_json::from_slice::<Ingress>(&input);
                    let _ = serde_json::from_slice::<Service>(&input);
                    let _ = serde_json::from_slice::<List<Ingress>>(&input);
                    let _ = serde_json::from_slice::<List<Service>>(&input);
                    for line in input.split(|b| *b == b'\n') {
                        // What the Ingress watcher does with an event.
                        if let Ok(ev) = serde_json::from_slice::<WatchEvent>(line) {
                            let _ = ev.object["metadata"]["resourceVersion"].as_str();
                            let _ = serde_json::from_value::<Ingress>(ev.object);
                        }
                    }
                });
            }
        }
    }

    /// What [`Watch::next`] should give for `stream`: its whole lines, blank ones skipped, and a
    /// broken one ends it.
    fn events_in(stream: &[u8]) -> Vec<Result<(String, serde_json::Value), ()>> {
        let mut out = Vec::new();
        let Some(end) = stream.iter().rposition(|b| *b == b'\n') else { return out };
        for line in stream[..end].split(|b| *b == b'\n') {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match serde_json::from_slice::<WatchEvent>(line) {
                Ok(ev) => out.push(Ok((ev.kind, ev.object))),
                Err(_) => {
                    out.push(Err(()));
                    break;
                }
            }
        }
        out
    }

    /// Serves `stream` as a chunked watch answer, in pieces cut at `cuts`, and reads it as the agent
    /// does, until the end or the first error.
    async fn watch_over(stream: &[u8], cuts: &[usize]) -> Vec<Result<(String, serde_json::Value), ()>> {
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        let mut pieces = Vec::new();
        let mut at = 0;
        for &c in cuts.iter().chain([&stream.len()]) {
            let c = c.clamp(at, stream.len());
            pieces.push(&stream[at..c]);
            at = c;
        }
        let api = async move {
            let mut head = Vec::new();
            let mut b = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match far.read(&mut b).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => head.extend_from_slice(&b[..n]),
                }
            }
            let _ = far.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n").await;
            for p in pieces.iter().filter(|p| !p.is_empty()) {
                let _ = far.write_all(format!("{:x}\r\n", p.len()).as_bytes()).await;
                let _ = far.write_all(p).await;
                let _ = far.write_all(b"\r\n").await;
            }
            let _ = far.write_all(b"0\r\n\r\n").await;
            let _ = far.shutdown().await;
        };
        let agent = async {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(near)).await.unwrap();
            tokio::spawn(conn);
            let req = Request::get("/apis/networking.k8s.io/v1/ingresses?watch=1").header(http::header::HOST, "kube").body(Full::new(Bytes::new())).unwrap();
            let resp = sender.send_request(req).await.unwrap();
            let mut watch = Watch { body: resp.into_body(), buf: BytesMut::new() };
            let mut out = Vec::new();
            while out.len() < 64 {
                match watch.next().await {
                    Ok(Some(ev)) => out.push(Ok((ev.kind, ev.object))),
                    Ok(None) => break,
                    Err(_) => {
                        out.push(Err(()));
                        break;
                    }
                }
            }
            out
        };
        tokio::join!(api, agent).1
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    /// ISO-Q6, L33
    #[test]
    fn no_watch_stream_bytes_panic_the_event_reader_and_any_split_reads_the_same() {
        let rt = runtime();
        let seeds = seeds();
        for seed in [0x3a7cu64, 0x5be0_cd19, 4] {
            let mut rng = Rng(seed);
            for i in 0..300 {
                let input = if i % 4 == 0 { seeds[4 + rng.below(2)].clone() } else { mutate(&mut rng, &seeds, TOKENS) };
                let mut cuts: Vec<usize> = (0..rng.below(6)).map(|_| rng.below(input.len() + 1)).collect();
                cuts.sort_unstable();
                case(seed, i, &input, || {
                    let got = rt.block_on(watch_over(&input, &cuts));
                    assert_eq!(got, events_in(&input), "cut at {cuts:?}");
                });
            }
        }
        // An event that never ends is refused once it is longer than one may be.
        let endless = vec![b' '; MAX_EVENT + 2];
        let cuts: Vec<usize> = (1..=17).map(|k| k * 64 * 1024).collect();
        assert_eq!(rt.block_on(watch_over(&endless, &cuts)), [Err(())]);
    }
}
