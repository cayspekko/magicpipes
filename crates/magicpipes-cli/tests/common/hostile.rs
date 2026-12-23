//! Hostile peers that speak `magicpipes_core::proto` and `mux` directly (docs/security/roles/
//! test-author.md). [`HostileAgent`] stands in for an agent: it holds a real agent token and says
//! whatever it likes in its connection headers and RPCs, which the real agent never would.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use magicpipes_core::mux::{self, Mode, MuxHandle, MuxStream};
use magicpipes_core::proto::{
    self, AGENT_CONNECT_PATH, INSTANCE_HEADER, PROTOCOL_HEADER, PROTOCOL_VERSION, REPLACES_HEADER, Request as Rpc, Response as RpcResponse, ServerOpen,
    StreamStatus, UPGRADE_PROTOCOL,
};

use super::Env;

/// What a hostile agent says about itself when it connects.
#[derive(Debug, Clone, Default)]
pub struct Hello {
    /// `x-magicpipes-instance`: which run of the agent this connection claims to belong to.
    pub instance: Option<String>,
    /// `x-magicpipes-replaces`: the run it claims to take over from.
    pub replaces: Option<String>,
}

impl Hello {
    pub fn instance(id: &str) -> Hello {
        Hello { instance: Some(id.into()), replaces: None }
    }
}

/// One connection of a stand-in agent. Data streams for the tunnels it [`serve`](Self::serve)s are
/// relayed to a local port; any other is answered `UnknownTunnel`. Everything it was sent is
/// counted.
pub struct HostileAgent {
    pub handle: MuxHandle,
    targets: Arc<Mutex<HashMap<String, u16>>>,
    /// Data streams the server opened to it, by tunnel id.
    opened: Arc<Mutex<HashMap<String, usize>>>,
    /// `TunnelRemoved` notices it got.
    pub removed: Arc<Mutex<Vec<String>>>,
    streams: Arc<AtomicUsize>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for HostileAgent {
    fn drop(&mut self) {
        self.handle.close();
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl HostileAgent {
    /// Connects to the agent gateway with `token`; the status the server refused it with otherwise.
    pub async fn connect(env: &Env, token: &str, hello: Hello) -> Result<HostileAgent, StatusCode> {
        let upgraded = upgrade(env, token, &hello).await?;
        let (handle, mut inbound) = mux::spawn(TokioIo::new(upgraded), Mode::Client);
        let targets: Arc<Mutex<HashMap<String, u16>>> = Arc::default();
        let opened: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let removed: Arc<Mutex<Vec<String>>> = Arc::default();
        let streams = Arc::new(AtomicUsize::new(0));
        let serve = {
            let (targets, opened, removed, streams) = (targets.clone(), opened.clone(), removed.clone(), streams.clone());
            tokio::spawn(async move {
                while let Some(s) = inbound.recv().await {
                    streams.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(answer(s, targets.clone(), opened.clone(), removed.clone()));
                }
            })
        };
        // Keeps the server from dropping it as unresponsive.
        let keepalive = {
            let handle = handle.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    if handle.is_closed() || rpc_on(&handle, &Rpc::Ping).await.is_err() {
                        return;
                    }
                }
            })
        };
        Ok(HostileAgent { handle, targets, opened, removed, streams, tasks: vec![serve, keepalive] })
    }

    /// Sends one RPC and reads its answer.
    pub async fn rpc(&self, req: &Rpc) -> RpcResponse {
        rpc_on(&self.handle, req).await.expect("an answer to the RPC")
    }

    /// As [`HostileAgent::rpc`], with the error if no answer came (a flood counts them).
    pub async fn try_rpc(&self, req: &Rpc) -> std::io::Result<RpcResponse> {
        rpc_on(&self.handle, req).await
    }

    /// Sends any JSON as an RPC: what a newer, older or broken agent might send.
    pub async fn rpc_json(&self, req: &serde_json::Value) -> serde_json::Value {
        let mut s = self.handle.open(Duration::from_secs(10)).await.unwrap();
        proto::write_frame(&mut s, req).await.unwrap();
        proto::read_frame(&mut s).await.unwrap()
    }

    /// Waits until `hostname`'s certificate is issued, as `magicpipes add` does. Certificates are
    /// issued in a task after `Register` answers; until then a TLS hello for the name is refused
    /// with an `AccessDenied` alert (LR-16, LR-36). A name that isn't one of this machine's web
    /// tunnels answers at once.
    pub async fn cert_ready(&self, hostname: &str) {
        self.rpc(&Rpc::CertStatus { hostname: hostname.into(), wait_ms: 30_000 }).await;
    }

    /// From now on, data streams for `tunnel_id` go to `127.0.0.1:port`.
    pub fn serve(&self, tunnel_id: &str, port: u16) {
        self.targets.lock().unwrap().insert(tunnel_id.into(), port);
    }

    /// Data streams the server opened to this connection for `tunnel_id`.
    pub fn opened(&self, tunnel_id: &str) -> usize {
        self.opened.lock().unwrap().get(tunnel_id).copied().unwrap_or(0)
    }

    /// Streams of any kind the server opened to this connection.
    pub fn streams(&self) -> usize {
        self.streams.load(Ordering::SeqCst)
    }

    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }
}

/// The agent gateway's upgrade with `token` and `hello`, on a socket that waits out a passing
/// shortage of buffers; the status the server refused it with otherwise.
async fn upgrade(env: &Env, token: &str, hello: &Hello) -> Result<hyper::upgrade::Upgraded, StatusCode> {
    // As the real agent (`magicpipes-cli/src/https.rs`): the socket waits out a passing
    // shortage of the kernel's network buffers (ENOBUFS) instead of ending the session (LR-59).
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", env.mgmt_port)).await.unwrap();
    tcp.set_nodelay(true).unwrap();
    let name = rustls::pki_types::ServerName::try_from(env.mgmt_host.clone()).unwrap();
    let tls = tokio_rustls::TlsConnector::from(env.tls()).connect(name, mux::Patient::new(tcp)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    let mut b = Request::get(AGENT_CONNECT_PATH)
        .header(header::HOST, format!("{}:{}", env.mgmt_host, env.mgmt_port))
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, UPGRADE_PROTOCOL)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(PROTOCOL_HEADER, PROTOCOL_VERSION.to_string());
    if let Some(i) = &hello.instance {
        b = b.header(INSTANCE_HEADER, i);
    }
    if let Some(r) = &hello.replaces {
        b = b.header(REPLACES_HEADER, r);
    }
    let resp = sender.send_request(b.body(Empty::<Bytes>::new()).unwrap()).await.unwrap();
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Err(resp.status());
    }
    Ok(hyper::upgrade::on(resp).await.unwrap())
}

/// A session that ends on an I/O error (LR-57): connects to the agent gateway with `token` and
/// `hello`, waits until the server has logged `agent connected` `connected` times in all, then
/// drops the connection with a reset (SO_LINGER 0), so the server's next read fails with
/// ECONNRESET. No mux runs on this side, so nothing is sent after the upgrade.
pub async fn reset_session(env: &Env, token: &str, hello: Hello, connected: usize) -> Result<(), StatusCode> {
    let upgraded = upgrade(env, token, &hello).await?;
    env.eventually("the server attached the session", Duration::from_secs(10), || async { env.server_log().matches("agent connected").count() >= connected }).await;
    let parts = upgraded.downcast::<TokioIo<tokio_rustls::client::TlsStream<mux::Patient<tokio::net::TcpStream>>>>().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let tls = parts.io.into_inner();
    tls.get_ref().0.get_ref().set_zero_linger().unwrap();
    drop(tls);
    Ok(())
}

async fn rpc_on(handle: &MuxHandle, req: &Rpc) -> std::io::Result<RpcResponse> {
    let mut s = handle.open(Duration::from_secs(10)).await?;
    proto::write_frame(&mut s, req).await?;
    tokio::time::timeout(Duration::from_secs(30), proto::read_frame(&mut s)).await.map_err(std::io::Error::other)?
}

async fn answer(mut s: MuxStream, targets: Arc<Mutex<HashMap<String, u16>>>, opened: Arc<Mutex<HashMap<String, usize>>>, removed: Arc<Mutex<Vec<String>>>) {
    use tokio::io::AsyncWriteExt;
    let Ok(open) = proto::read_frame::<_, ServerOpen>(&mut s).await else { return };
    match open {
        ServerOpen::Data { tunnel_id, .. } | ServerOpen::Datagram { tunnel_id, .. } => {
            *opened.lock().unwrap().entry(tunnel_id.clone()).or_default() += 1;
            let port = targets.lock().unwrap().get(&tunnel_id).copied();
            let Some(port) = port else {
                let _ = StreamStatus::UnknownTunnel.write(&mut s).await;
                let _ = s.shutdown().await;
                return;
            };
            let Ok(mut local) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else {
                let _ = StreamStatus::LocalUnreachable.write(&mut s).await;
                return;
            };
            if StreamStatus::Ok.write(&mut s).await.is_ok() {
                let _ = tokio::io::copy_bidirectional(&mut s, &mut local).await;
            }
        }
        ServerOpen::TunnelRemoved { tunnel_id } => removed.lock().unwrap().push(tunnel_id),
        ServerOpen::Ping | ServerOpen::Reconnect => {
            let _ = StreamStatus::Ok.write(&mut s).await;
        }
        _ => {
            let _ = StreamStatus::Unsupported.write(&mut s).await;
        }
    }
}

/// A registration as the real agent sends it for a new HTTP tunnel.
pub fn http(name: &str) -> proto::RegisterTunnel {
    proto::RegisterTunnel {
        id: None,
        name: Some(name.into()),
        target: "http://127.0.0.1:1".into(),
        kind: proto::Kind::Http,
        remote_port: None,
        allow: Vec::new(),
        visibility: None,
        tags: Vec::new(),
        hostname: None,
        checks: Some(false),
        check_path: None,
        cross_site: None,
    }
}

/// The error code of an RPC answer, or `ok` / `tunnel`.
pub fn outcome(r: &RpcResponse) -> String {
    match r {
        RpcResponse::Error(e) => e.code.clone(),
        RpcResponse::Tunnel(_) => "tunnel".into(),
        RpcResponse::Ok => "ok".into(),
        RpcResponse::Pong => "pong".into(),
        RpcResponse::Cert(_) => "cert".into(),
    }
}

/// What `evil-app` saw of one request, as it parsed it.
#[derive(Debug, Clone, Default)]
pub struct Seen {
    /// Which of its TCP connections it came on, counting from 1.
    pub conn: usize,
    pub method: String,
    pub path: String,
    /// In the order they came, names as sent.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// A chunked body's trailer fields, names as sent.
    pub trailers: Vec<(String, String)>,
}

impl Seen {
    /// Every value of header `name` (any case).
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }

    /// Every header whose name starts with `prefix` (any case), as `name: value`.
    pub fn starting(&self, prefix: &str) -> Vec<String> {
        self.headers.iter().filter(|(k, _)| k.to_ascii_lowercase().starts_with(prefix)).map(|(k, v)| format!("{k}: {v}")).collect()
    }
}

/// What `evil-app` does with a request.
pub enum Reply {
    /// Writes these bytes and waits for the next request on the connection.
    Bytes(Vec<u8>),
    /// Writes these bytes and closes the connection.
    Close(Vec<u8>),
    /// Writes these bytes, then echoes whatever else comes on the connection (an upgrade).
    Echo(Vec<u8>),
    /// Writes a chunked response head, then this line as a chunk every 200 ms for as long as the
    /// connection takes it (an event stream, a log tail).
    Drip(String),
    /// As [`Reply::Drip`], after saying nothing for this long (a long poll, a slow job).
    LateDrip(Duration, String),
}

pub type Handler = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

/// `evil-app` (docs/security/ISOLATION.md, "The cast"): an upstream application under the
/// attacker's control. It parses requests itself, as plainly as the bytes allow, records what it
/// saw, and answers whatever bytes its handler returns: any status, headers, body or script,
/// broken HTTP, two answers to one request or half of one.
pub struct EvilApp {
    pub port: u16,
    seen: Arc<Mutex<Vec<Seen>>>,
    conns: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for EvilApp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A whole HTTP/1.1 response with a `Content-Length`.
pub fn respond(status: u16, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut r = format!("HTTP/1.1 {status} X\r\n");
    for (k, v) in headers {
        r.push_str(&format!("{k}: {v}\r\n"));
    }
    r.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    r.into_bytes()
}

/// The handler that answers every request with `path=<its path>`.
pub fn echo_path() -> Handler {
    Arc::new(|s: &Seen| Reply::Bytes(respond(200, &[("Content-Type", "text/plain")], &format!("path={}", s.path))))
}

impl EvilApp {
    pub async fn start(handler: Handler) -> EvilApp {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let conns = Arc::new(AtomicUsize::new(0));
        let task = {
            let (seen, conns) = (seen.clone(), conns.clone());
            tokio::spawn(async move {
                let mut tasks = tokio::task::JoinSet::new();
                loop {
                    let Ok((tcp, _)) = listener.accept().await else { return };
                    let conn = conns.fetch_add(1, Ordering::SeqCst) + 1;
                    tasks.spawn(evil_connection(tcp, conn, handler.clone(), seen.clone()));
                }
            })
        };
        EvilApp { port, seen, conns, task }
    }

    /// Every request it has parsed, in order.
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// The paths of every request it has parsed.
    pub fn paths(&self) -> Vec<String> {
        self.seen().into_iter().map(|s| s.path).collect()
    }

    /// TCP connections it has accepted.
    pub fn connections(&self) -> usize {
        self.conns.load(Ordering::SeqCst)
    }
}

/// Largest request head and body `evil-app` reads.
const EVIL_LIMIT: usize = 1 << 20;

async fn evil_connection(mut tcp: tokio::net::TcpStream, conn: usize, handler: Handler, seen: Arc<Mutex<Vec<Seen>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf: Vec<u8> = Vec::new();
    // Reads until `buf` holds at least `n` bytes; false at the end of the connection.
    async fn fill(tcp: &mut tokio::net::TcpStream, buf: &mut Vec<u8>, n: usize) -> bool {
        let mut chunk = [0u8; 16384];
        while buf.len() < n {
            match tcp.read(&mut chunk).await {
                Ok(0) | Err(_) => return false,
                Ok(k) => buf.extend_from_slice(&chunk[..k]),
            }
        }
        true
    }
    // Reads at least one byte more; false at the end of the connection.
    async fn more(tcp: &mut tokio::net::TcpStream, buf: &mut Vec<u8>) -> bool {
        let n = buf.len() + 1;
        fill(tcp, buf, n).await
    }
    fn find(buf: &[u8], what: &[u8]) -> Option<usize> {
        buf.windows(what.len()).position(|w| w == what)
    }
    loop {
        // The head.
        let end = loop {
            if let Some(i) = find(&buf, b"\r\n\r\n") {
                break i;
            }
            if buf.len() > EVIL_LIMIT || !more(&mut tcp, &mut buf).await {
                return;
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end + 4);
        let mut lines = head.split("\r\n");
        let mut first = lines.next().unwrap_or_default().split(' ');
        let (method, path) = (first.next().unwrap_or_default().to_string(), first.next().unwrap_or_default().to_string());
        let headers: Vec<(String, String)> =
            lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
        let mut s = Seen { conn, method, path, headers, ..Seen::default() };
        // The body: chunked, or as long as Content-Length says.
        if s.all("transfer-encoding").iter().any(|v| v.to_ascii_lowercase().contains("chunked")) {
            loop {
                let line = loop {
                    if let Some(i) = find(&buf, b"\r\n") {
                        break i;
                    }
                    if !more(&mut tcp, &mut buf).await {
                        return;
                    }
                };
                let size_text = String::from_utf8_lossy(&buf[..line]).split(';').next().unwrap_or_default().trim().to_string();
                buf.drain(..line + 2);
                let Ok(size) = usize::from_str_radix(&size_text, 16) else { return };
                if size == 0 {
                    // Trailers, up to an empty line.
                    loop {
                        let Some(i) = find(&buf, b"\r\n") else {
                            if !more(&mut tcp, &mut buf).await {
                                return;
                            }
                            continue;
                        };
                        if let Some((k, v)) = String::from_utf8_lossy(&buf[..i]).split_once(':') {
                            s.trailers.push((k.trim().to_string(), v.trim().to_string()));
                        }
                        buf.drain(..i + 2);
                        if i == 0 {
                            break;
                        }
                    }
                    break;
                }
                if s.body.len() + size > EVIL_LIMIT || !fill(&mut tcp, &mut buf, size + 2).await {
                    return;
                }
                s.body.extend_from_slice(&buf[..size]);
                buf.drain(..size + 2);
            }
        } else if let Some(n) = s.all("content-length").first().and_then(|v| v.parse::<usize>().ok()) {
            if n > EVIL_LIMIT || !fill(&mut tcp, &mut buf, n).await {
                return;
            }
            s.body = buf.drain(..n).collect();
        }
        seen.lock().unwrap().push(s.clone());
        let reply = match handler(&s) {
            Reply::LateDrip(wait, line) => {
                tokio::time::sleep(wait).await;
                Reply::Drip(line)
            }
            r => r,
        };
        match reply {
            Reply::Bytes(b) => {
                if tcp.write_all(&b).await.is_err() {
                    return;
                }
            }
            Reply::Close(b) => {
                let _ = tcp.write_all(&b).await;
                let _ = tcp.shutdown().await;
                return;
            }
            Reply::LateDrip(..) => unreachable!("made a Drip above"),
            Reply::Drip(line) => {
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n";
                if tcp.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                loop {
                    if tcp.write_all(format!("{:x}\r\n{line}\r\n", line.len()).as_bytes()).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
            Reply::Echo(b) => {
                if tcp.write_all(&b).await.is_err() || (!buf.is_empty() && tcp.write_all(&buf).await.is_err()) {
                    return;
                }
                let (mut r, mut w) = tcp.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                return;
            }
        }
    }
}

// ---- hostile-server ------------------------------------------------------------------------------

/// How a [`HostileServer`] answers an RPC, given what the honest answer would be.
pub type Answer = Arc<dyn Fn(&Rpc, RpcResponse) -> RpcResponse + Send + Sync>;

/// `hostile-server` (docs/security/ISOLATION.md, "The cast"): a stand-in for `magicpipesd` that a
/// real agent trusts and connects to. It speaks the gateway's protocol (the agent's upgrade to
/// `magicpipes-mux/1`, one RPC per stream) and answers registrations as plainly as it can, unless
/// [`HostileServer::answer_with`] says otherwise; it opens any stream with any header it likes
/// ([`HostileServer::open_raw`]). Everything the agent sent is recorded. Any other request is
/// answered with [`HostileServer::http`]'s status and body (what `magicpipes connect` reads).
///
/// Its agent lives in [`HostileServer::home`]: a `config.json` naming this server, with the CA that
/// issued its certificate, as `magicpipes login` would have written it.
pub struct HostileServer {
    pub port: u16,
    pub home: std::path::PathBuf,
    /// The CA its certificate is from (PEM), which the agent trusts.
    pub ca_pem: String,
    sessions: Arc<Mutex<Vec<MuxHandle>>>,
    /// Every RPC the agent sent, as JSON.
    pub rpcs: Arc<Mutex<Vec<serde_json::Value>>>,
    /// The headers of every connection request the agent made.
    pub hellos: Arc<Mutex<Vec<http::HeaderMap>>>,
    /// Paths of other HTTP requests it got.
    pub other: Arc<Mutex<Vec<String>>>,
    answer: Arc<Mutex<Option<Answer>>>,
    http: Arc<Mutex<(u16, String)>>,
    /// The protocol version those answers say they're from (`X-MagicPipes-Protocol`), if any.
    http_protocol: Arc<Mutex<Option<u32>>>,
    /// Answers for paths starting with a prefix, before the one for everything else.
    http_paths: Arc<Mutex<Vec<(String, u16, String)>>>,
    /// Each other request's path and `Authorization` header, as it came.
    pub requests: Arc<Mutex<Vec<(String, String)>>>,
    /// Other requests past this many (counting from the first) wait for their answer until it is
    /// lifted ([`HostileServer::hold_after`]).
    hold: tokio::sync::watch::Sender<Option<usize>>,
    /// Every agent seen running for [`HostileServer::home`] after a command, by process id: stopped
    /// when this is dropped, even if a test removed the directory (and `agent.pid`) first.
    agents: Mutex<Vec<i32>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for HostileServer {
    fn drop(&mut self) {
        self.task.abort();
        for h in self.sessions.lock().unwrap().iter() {
            h.close();
        }
        self.note_agent();
        for pid in self.agents.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            super::os::stop(*pid);
        }
    }
}

impl HostileServer {
    /// Listens on loopback, and writes its agent's `config.json` under `dir`. `remote_upgrade`:
    /// the agent's user allowed the server to ask it to upgrade (`--upgrade --allow-remote`).
    pub async fn start(dir: &std::path::Path, remote_upgrade: bool) -> HostileServer {
        let (ca_pem, chain, key) = super::own_certificate(&["localhost"], None);
        let certs: Vec<rustls_pki_types::CertificateDer> = rustls_pki_types::pem::PemObject::pem_slice_iter(chain.as_bytes()).map(Result::unwrap).collect();
        let key = <rustls_pki_types::PrivateKeyDer as rustls_pki_types::pem::PemObject>::from_pem_slice(key.as_bytes()).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let home = dir.join("h");
        std::fs::create_dir_all(&home).unwrap();
        let config = serde_json::json!({
            "server": format!("https://localhost:{port}"),
            "agent_id": "ag_hostile",
            "agent_token": "mpa_the-agents-own-token",
            "base_domain": super::BASE,
            "ca_cert_pem": ca_pem,
            "connections": 1,
            "allow_remote_upgrade": remote_upgrade,
            // As enrolling with a server that says the port of its public addresses leaves it
            // (protocol 14): `honest` answers at HTTPS's default port.
            "public_port": 443,
        });
        std::fs::write(home.join("config.json"), serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let mut s = HostileServer {
            port,
            home,
            ca_pem,
            sessions: Arc::default(),
            rpcs: Arc::default(),
            hellos: Arc::default(),
            other: Arc::default(),
            answer: Arc::default(),
            http: Arc::new(Mutex::new((404, "{}".into()))),
            http_protocol: Arc::default(),
            http_paths: Arc::default(),
            requests: Arc::default(),
            hold: tokio::sync::watch::Sender::new(None),
            agents: Mutex::default(),
            task: tokio::spawn(async {}),
        };
        let (sessions, rpcs, hellos, other, answer, http) = (s.sessions.clone(), s.rpcs.clone(), s.hellos.clone(), s.other.clone(), s.answer.clone(), (s.http.clone(), s.http_protocol.clone(), s.http_paths.clone(), s.requests.clone()));
        let hold = s.hold.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let Ok(tls) = acceptor.accept(tcp).await else { continue };
                let (sessions, rpcs, hellos, other, answer, http, hold) = (sessions.clone(), rpcs.clone(), hellos.clone(), other.clone(), answer.clone(), http.clone(), hold.clone());
                let svc = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                    let (sessions, rpcs, hellos, other, answer, http, mut held) = (sessions.clone(), rpcs.clone(), hellos.clone(), other.clone(), answer.clone(), http.clone(), hold.subscribe());
                    async move {
                        if req.uri().path() != AGENT_CONNECT_PATH {
                            other.lock().unwrap().push(req.uri().path().to_string());
                            let auth = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                            let count = {
                                let mut requests = http.3.lock().unwrap();
                                requests.push((req.uri().path().to_string(), auth));
                                requests.len()
                            };
                            while held.borrow_and_update().is_some_and(|n| count > n) {
                                if held.changed().await.is_err() {
                                    break;
                                }
                            }
                            let path = req.uri().path().to_string();
                            let special = http.2.lock().unwrap().iter().find(|(p, ..)| path.starts_with(p.as_str())).map(|(_, s, b)| (*s, b.clone()));
                            let (status, body) = special.unwrap_or_else(|| http.0.lock().unwrap().clone());
                            let mut resp = http::Response::new(http_body_util::Full::new(Bytes::from(body)));
                            *resp.status_mut() = StatusCode::from_u16(status).unwrap();
                            resp.headers_mut().insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
                            if let Some(v) = *http.1.lock().unwrap() {
                                resp.headers_mut().insert(PROTOCOL_HEADER, v.to_string().parse().unwrap());
                            }
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        hellos.lock().unwrap().push(req.headers().clone());
                        let on = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            let Ok(upgraded) = on.await else { return };
                            let (handle, mut inbound) = mux::spawn(TokioIo::new(upgraded), Mode::Server);
                            sessions.lock().unwrap().push(handle);
                            while let Some(s) = inbound.recv().await {
                                tokio::spawn(serve_rpc(s, rpcs.clone(), answer.clone()));
                            }
                        });
                        let mut resp = http::Response::new(http_body_util::Full::new(Bytes::new()));
                        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                        let h = resp.headers_mut();
                        h.insert(header::CONNECTION, "upgrade".parse().unwrap());
                        h.insert(header::UPGRADE, UPGRADE_PROTOCOL.parse().unwrap());
                        h.insert(PROTOCOL_HEADER, PROTOCOL_VERSION.to_string().parse().unwrap());
                        Ok(resp)
                    }
                });
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), svc).with_upgrades().await;
                });
            }
        });
        s.task = task;
        s
    }

    /// From now on, answers RPCs with `f` (given the honest answer).
    pub fn answer_with(&self, f: Answer) {
        *self.answer.lock().unwrap() = Some(f);
    }

    /// The status and JSON body every request other than the agent's connection gets.
    pub fn http(&self, status: u16, body: &str) {
        *self.http.lock().unwrap() = (status, body.to_string());
    }

    /// From now on, a request whose path starts with `prefix` gets `status` and `body` instead.
    pub fn http_at(&self, prefix: &str, status: u16, body: &str) {
        let mut paths = self.http_paths.lock().unwrap();
        paths.retain(|(p, ..)| p != prefix);
        paths.push((prefix.to_string(), status, body.to_string()));
    }

    /// From now on, other requests past the first `n` wait for their answer, until `None` lifts it.
    pub fn hold_after(&self, n: Option<usize>) {
        self.hold.send_replace(n);
    }

    /// How many requests so far carried `credential` as their bearer token.
    pub fn requests_with(&self, credential: &str) -> usize {
        let want = format!("Bearer {credential}");
        self.requests.lock().unwrap().iter().filter(|(_, a)| *a == want).count()
    }

    /// From now on, those answers say they're from a server of protocol `v` (none: an older
    /// server, which says nothing).
    pub fn http_protocol(&self, v: Option<u32>) {
        *self.http_protocol.lock().unwrap() = v;
    }

    /// The variables that make `magicpipes` this server's agent.
    pub fn vars(&self) -> Vec<(String, String)> {
        vec![
            ("MAGICPIPES_HOME".into(), self.home.to_string_lossy().into_owned()),
            ("MAGICPIPES_SOCKET".into(), super::os::socket(&self.home.join("a.sock")).to_string_lossy().into_owned()),
            ("MAGICPIPES_LOG".into(), "info,magicpipes=debug".into()),
            // Windows: no test waits at the system's prompt for administrator rights.
            (super::os::UP_HOSTS.into(), self.home.join("hosts").to_string_lossy().into_owned()),
        ]
    }

    /// `magicpipes <args>` as this server's agent's user, to its end.
    pub async fn cli(&self, args: &[&str]) -> std::process::Output {
        self.cli_with(&super::bin("magicpipes"), &[], args).await
    }

    /// As [`HostileServer::cli`], running `exe` with `vars` too (an agent it starts inherits them).
    pub async fn cli_with(&self, exe: &std::path::Path, vars: &[(&str, &str)], args: &[&str]) -> std::process::Output {
        let mut cmd = tokio::process::Command::new(exe);
        cmd.args(args).envs(self.vars()).envs(vars.iter().copied()).env_remove("MAGICPIPES_TOKEN").stdin(std::process::Stdio::null()).kill_on_drop(true);
        let out = match tokio::time::timeout(super::STEP_TIMEOUT, super::finished(&mut cmd)).await {
            Ok(out) => out.unwrap(),
            Err(_) => panic!("magicpipes {args:?} didn't finish\nagent log:\n{}", self.agent_log()),
        };
        self.note_agent();
        out
    }

    /// Remembers the agent running for this server's home now, if any, to stop it when dropped.
    fn note_agent(&self) {
        let pid = std::fs::read_to_string(self.home.join("agent.pid")).ok().and_then(|p| p.trim().parse::<i32>().ok()).filter(|p| *p > 1);
        if let Some(pid) = pid {
            let mut agents = self.agents.lock().unwrap_or_else(|e| e.into_inner());
            if !agents.contains(&pid) {
                agents.push(pid);
            }
        }
    }

    pub fn agent_log(&self) -> String {
        std::fs::read_to_string(self.home.join("agent.log")).unwrap_or_default()
    }

    /// The agent's tunnels, as `tunnels.json` keeps them.
    pub fn local_tunnels(&self) -> serde_json::Value {
        std::fs::read(self.home.join("tunnels.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or(serde_json::Value::Null)
    }

    /// The agent's current connection, once it has one.
    pub async fn session(&self) -> MuxHandle {
        let until = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(h) = self.sessions.lock().unwrap().iter().rev().find(|h| !h.is_closed()).cloned() {
                return h;
            }
            assert!(std::time::Instant::now() < until, "the agent never connected\n{}", self.agent_log());
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Opens a stream to the agent that starts with `header` as it is (a frame's bytes, or any
    /// bytes): the stream, and the status byte the agent answered (`None`: it closed or said
    /// nothing within 15 s).
    pub async fn open_raw(&self, header: &[u8]) -> (MuxStream, Option<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = self.session().await.open(Duration::from_secs(10)).await.expect("a stream to the agent");
        let _ = s.write_all(header).await;
        let _ = s.flush().await;
        let mut b = [0u8; 1];
        let status = match tokio::time::timeout(Duration::from_secs(15), s.read(&mut b)).await {
            Ok(Ok(1)) => Some(b[0]),
            _ => None,
        };
        (s, status)
    }

    /// As [`HostileServer::open_raw`], with `value` as one length-prefixed JSON frame (however long).
    pub async fn open_json(&self, value: &serde_json::Value) -> (MuxStream, Option<u8>) {
        self.open_raw(&frame(&serde_json::to_vec(value).unwrap())).await
    }

    /// The id of the tunnel named `name`, as the agent registered it last.
    pub fn id_of(&self, name: &str) -> Option<String> {
        self.local_tunnels().as_array()?.iter().find(|t| t["name"] == name).and_then(|t| t["id"].as_str()).map(str::to_string)
    }
}

/// `body` with the 4-byte length the protocol puts before a frame.
pub fn frame(body: &[u8]) -> Vec<u8> {
    let mut b = (body.len() as u32).to_be_bytes().to_vec();
    b.extend_from_slice(body);
    b
}

static NEXT_TUNNEL: AtomicUsize = AtomicUsize::new(1);

/// What an honest server would answer, as plainly as it can.
pub fn honest(req: &Rpc) -> RpcResponse {
    match req {
        Rpc::Ping => RpcResponse::Pong,
        Rpc::Register(r) => {
            let name = r.name.clone().unwrap_or_else(|| "t".into());
            let id = r.id.clone().unwrap_or_else(|| format!("tn_hostile{}", NEXT_TUNNEL.fetch_add(1, Ordering::SeqCst)));
            let hostname = r.hostname.clone().unwrap_or_else(|| format!("{name}.{}", super::BASE));
            let public_port = (r.kind.has_port() && r.visibility != Some(proto::Visibility::Private)).then_some(r.remote_port.unwrap_or(40000));
            RpcResponse::Tunnel(proto::TunnelInfo {
                id,
                name,
                public_url: match public_port {
                    Some(p) => format!("{}://{hostname}:{p}", if r.kind == proto::Kind::Udp { "udp" } else { "tcp" }),
                    None => format!("https://{hostname}"),
                },
                hostname,
                created: r.id.is_none(),
                kind: r.kind,
                public_port,
                visibility: Some(r.visibility.unwrap_or(proto::Visibility::Public)),
                tags: r.tags.clone(),
                access: r.tags.clone(),
                owner_tag: None,
                replicas: false,
                authority: None,
                authority_ca: None,
            })
        }
        Rpc::CertStatus { .. } => RpcResponse::Cert(proto::CertState::Ready),
        Rpc::Unregister { .. } | Rpc::Check { .. } => RpcResponse::Ok,
    }
}

async fn serve_rpc(mut s: MuxStream, rpcs: Arc<Mutex<Vec<serde_json::Value>>>, answer: Arc<Mutex<Option<Answer>>>) {
    let Ok(body) = proto::read_frame_bytes(&mut s).await else { return };
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    rpcs.lock().unwrap().push(v);
    let Ok(req) = serde_json::from_slice::<Rpc>(&body) else { return };
    let honest = honest(&req);
    let f = answer.lock().unwrap().clone();
    let resp = match f {
        Some(f) => f(&req, honest),
        None => honest,
    };
    let _ = proto::write_frame(&mut s, &resp).await;
}

// ---- a machine's sshd that never opens a channel ---------------------------------------------------

/// An SSH server on loopback, as a machine owner can run behind an SSH tunnel: it completes the
/// handshake, accepts any key or certificate, and then never answers a request to open a channel
/// (it holds the answer). [`SilentSshd::opens`] counts the requests it held.
pub struct SilentSshd {
    pub port: u16,
    opens: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for SilentSshd {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Silent {
    opens: Arc<AtomicUsize>,
    held: Vec<(russh::Channel<russh::server::Msg>, russh::server::ChannelOpenHandle)>,
}

impl russh::server::Handler for Silent {
    type Error = russh::Error;

    async fn auth_openssh_certificate(&mut self, _user: &str, _certificate: &russh::keys::Certificate) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }

    async fn auth_publickey(&mut self, _user: &str, _key: russh::server::VerifiedPublicKey<'_>) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        self.held.push((channel, reply));
        Ok(())
    }
}

impl SilentSshd {
    pub async fn start() -> SilentSshd {
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        let mut seed = [0u8; 32];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed).unwrap();
        let key = russh::keys::PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed)), "silent").unwrap();
        let config = Arc::new(russh::server::Config {
            keys: vec![key],
            inactivity_timeout: None,
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..russh::server::Config::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let opens = Arc::new(AtomicUsize::new(0));
        let counter = opens.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let (config, opens) = (config.clone(), counter.clone());
                tokio::spawn(async move {
                    if let Ok(running) = russh::server::run_stream(config, tcp, Silent { opens, held: Vec::new() }).await {
                        let _ = running.await;
                    }
                });
            }
        });
        SilentSshd { port, opens, task }
    }

    /// Requests to open a channel it got (and never answered).
    pub fn opens(&self) -> usize {
        self.opens.load(Ordering::SeqCst)
    }
}
