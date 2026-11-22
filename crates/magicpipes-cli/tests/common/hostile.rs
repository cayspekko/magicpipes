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
        let tls = env.connect("localhost", env.mgmt_port).await;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let mut b = Request::get(AGENT_CONNECT_PATH)
            .header(header::HOST, format!("localhost:{}", env.mgmt_port))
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
