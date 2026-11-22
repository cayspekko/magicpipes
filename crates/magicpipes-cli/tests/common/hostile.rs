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
        let tls = env.connect(&env.mgmt_host, env.mgmt_port).await;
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
        let upgraded = hyper::upgrade::on(resp).await.unwrap();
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

    /// Sends any JSON as an RPC: what a newer, older or broken agent might send.
    pub async fn rpc_json(&self, req: &serde_json::Value) -> serde_json::Value {
        let mut s = self.handle.open(Duration::from_secs(10)).await.unwrap();
        proto::write_frame(&mut s, req).await.unwrap();
        proto::read_frame(&mut s).await.unwrap()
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
        let mut s = Seen { conn, method, path, headers, body: Vec::new() };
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
        match handler(&s) {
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
