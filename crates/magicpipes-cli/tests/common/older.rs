//! A server from an earlier release, for the agent to meet: [`OlderServer`] speaks the agent
//! gateway as [`super::hostile::HostileServer`] does (the upgrade to `magicpipes-mux/1`, one RPC per
//! stream, answered as plainly as [`super::hostile::honest`] can), but says the protocol version it
//! is given in `X-MagicPipes-Protocol`, where `HostileServer` always says this build's, and can
//! say another to the agent's next connection ([`OlderServer::set_protocol`]). What a real server
//! of that version would answer differently is for the test to say ([`OlderServer::answer_with`]).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use magicpipes_core::mux::{self, Mode, MuxStream};
use magicpipes_core::proto::{self, AGENT_CONNECT_PATH, PROTOCOL_HEADER, Request as Rpc, Response as RpcResponse, UPGRADE_PROTOCOL};

/// What the server answers a request with, given what [`super::hostile::honest`] would.
pub type Answer = Arc<dyn Fn(&Rpc, RpcResponse) -> RpcResponse + Send + Sync>;

pub struct OlderServer {
    pub port: u16,
    /// The home of its agent: a `config.json` naming this server, as `magicpipes login` writes it.
    pub home: std::path::PathBuf,
    /// Every RPC the agent sent, as JSON.
    pub rpcs: Arc<Mutex<Vec<serde_json::Value>>>,
    protocol: Arc<AtomicU32>,
    answer: Arc<Mutex<Option<Answer>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for OlderServer {
    fn drop(&mut self) {
        self.task.abort();
        let pid = std::fs::read_to_string(self.home.join("agent.pid")).ok().and_then(|p| p.trim().parse::<i32>().ok()).filter(|p| *p > 1);
        if let Some(pid) = pid {
            super::os::stop(pid);
        }
    }
}

impl OlderServer {
    /// Listens on loopback as a server of `protocol`, and writes its agent's `config.json` under
    /// `dir`.
    pub async fn start(dir: &std::path::Path, protocol: u32) -> OlderServer {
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
            "agent_id": "ag_older",
            "agent_token": "mpa_the-agents-own-token",
            "base_domain": super::BASE,
            "ca_cert_pem": ca_pem,
            "connections": 1,
            "public_port": 443,
        });
        std::fs::write(home.join("config.json"), serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        let rpcs: Arc<Mutex<Vec<serde_json::Value>>> = Arc::default();
        let answer: Arc<Mutex<Option<Answer>>> = Arc::default();
        let protocol = Arc::new(AtomicU32::new(protocol));
        let (seen, refusing, says) = (rpcs.clone(), answer.clone(), protocol.clone());
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let Ok(tls) = acceptor.accept(tcp).await else { continue };
                let (seen, refusing, says) = (seen.clone(), refusing.clone(), says.clone());
                let svc = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                    let (seen, refusing, says) = (seen.clone(), refusing.clone(), says.clone());
                    async move {
                        let mut resp = http::Response::new(http_body_util::Full::new(Bytes::new()));
                        resp.headers_mut().insert(PROTOCOL_HEADER, says.load(Ordering::SeqCst).to_string().parse().unwrap());
                        if req.uri().path() != AGENT_CONNECT_PATH {
                            *resp.status_mut() = StatusCode::NOT_FOUND;
                            return Ok::<_, std::convert::Infallible>(resp);
                        }
                        let on = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            let Ok(upgraded) = on.await else { return };
                            let (_handle, mut inbound) = mux::spawn(TokioIo::new(upgraded), Mode::Server);
                            while let Some(s) = inbound.recv().await {
                                tokio::spawn(serve_rpc(s, seen.clone(), refusing.clone()));
                            }
                        });
                        *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                        let h = resp.headers_mut();
                        h.insert(header::CONNECTION, "upgrade".parse().unwrap());
                        h.insert(header::UPGRADE, UPGRADE_PROTOCOL.parse().unwrap());
                        Ok(resp)
                    }
                });
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), svc).with_upgrades().await;
                });
            }
        });
        OlderServer { port, home, rpcs, protocol, answer, task }
    }

    /// From now on, requests are answered with what `f` makes of the plain answer, as the real
    /// server of this version would.
    pub fn answer_with(&self, f: Answer) {
        *self.answer.lock().unwrap() = Some(f);
    }

    /// The protocol version it says to connections from now on: the server was replaced by
    /// another release.
    pub fn set_protocol(&self, protocol: u32) {
        self.protocol.store(protocol, Ordering::SeqCst);
    }

    /// The RPCs so far whose `op` is `op`.
    pub fn asked(&self, op: &str) -> Vec<serde_json::Value> {
        self.rpcs.lock().unwrap().iter().filter(|r| r["op"] == op).cloned().collect()
    }

    /// `magicpipes <args>` as this server's agent's user, to its end.
    pub async fn cli(&self, args: &[&str]) -> std::process::Output {
        let mut cmd = tokio::process::Command::new(super::bin("magicpipes"));
        cmd.args(args)
            .env("MAGICPIPES_HOME", &self.home)
            .env("MAGICPIPES_SOCKET", super::os::socket(&self.home.join("a.sock")))
            .env("MAGICPIPES_LOG", "info,magicpipes=debug")
            .env(super::os::UP_HOSTS, self.home.join("hosts"))
            .env_remove("MAGICPIPES_TOKEN")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        match tokio::time::timeout(super::STEP_TIMEOUT, super::finished(&mut cmd)).await {
            Ok(out) => out.unwrap(),
            Err(_) => panic!("magicpipes {args:?} didn't finish\nagent log:\n{}", self.agent_log()),
        }
    }

    pub fn agent_log(&self) -> String {
        std::fs::read_to_string(self.home.join("agent.log")).unwrap_or_default()
    }
}

async fn serve_rpc(mut s: MuxStream, rpcs: Arc<Mutex<Vec<serde_json::Value>>>, answer: Arc<Mutex<Option<Answer>>>) {
    let Ok(body) = proto::read_frame_bytes(&mut s).await else { return };
    rpcs.lock().unwrap().push(serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null));
    let Ok(req) = serde_json::from_slice::<Rpc>(&body) else { return };
    let plain = super::hostile::honest(&req);
    let f = answer.lock().unwrap().clone();
    let resp = match f {
        Some(f) => f(&req, plain),
        None => plain,
    };
    let _ = proto::write_frame(&mut s, &resp).await;
}
