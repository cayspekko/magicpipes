//! Clients for the entry points that aren't a tunnel's own hostname (docs/security/ISOLATION.md,
//! ISO-R6, ISO-I6, ISO-I7): `magicpipes connect`'s handshake (`/api/v1/connect/<name>`), the
//! browser terminal and remote desktop WebSockets on the management host, and stand-ins for the
//! machines behind them. Each speaks the bytes a real client sends, so a test can also send what a
//! real client never would.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

use super::{App, Env};

pub type Tls = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
pub type Ws = tokio_tungstenite::WebSocketStream<Tls>;

/// The management host's origin, as its own pages send it in `Origin`.
pub fn origin(env: &Env) -> String {
    format!("https://{}:{}", env.mgmt_host, env.mgmt_port)
}

/// A connect pass made with an API token, as `magicpipes connect --api-token` gets one; the status
/// it was refused with otherwise.
pub async fn pass(env: &Env, api_token: &str) -> Result<String, StatusCode> {
    let (s, v) = env.api("POST", "/api/v1/passes", Some(api_token)).await;
    match v["pass"].as_str() {
        Some(p) if s == StatusCode::CREATED => Ok(p.to_string()),
        _ => Err(s),
    }
}

/// Reads a response head, byte by byte, so nothing after it is taken from the stream.
async fn head<S: AsyncRead + Unpin>(s: &mut S) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 65536 {
        match tokio::time::timeout(Duration::from_secs(30), s.read(&mut byte)).await {
            Ok(Ok(1)) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// Opens a connection to `name` as `magicpipes connect` does, sending `headers` (the credential
/// among them, or none): the upgraded stream, whose bytes are the tunnel's, or the status and what
/// came with it.
pub async fn connect(env: &Env, name: &str, headers: &[(&str, &str)]) -> Result<Tls, (u16, String)> {
    let mut tls = env.connect(&env.mgmt_host, env.mgmt_port).await;
    let mut req = format!(
        "GET /api/v1/connect/{name} HTTP/1.1\r\nHost: {}:{}\r\nConnection: upgrade\r\nUpgrade: {}\r\n",
        env.mgmt_host,
        env.mgmt_port,
        magicpipes_core::proto::CONNECT_PROTOCOL
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    let head = head(&mut tls).await;
    let status = head.get(9..12).and_then(|s| s.parse().ok()).unwrap_or(0);
    if status == 101 {
        return Ok(tls);
    }
    let mut body = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut body)).await.ok().and_then(Result::ok).unwrap_or(0);
    Err((status, format!("{head}{}", String::from_utf8_lossy(&body[..n]))))
}

/// [`connect`] with a pass, as the CLI sends it.
pub async fn connect_with(env: &Env, pass: &str, name: &str) -> Result<Tls, (u16, String)> {
    connect(env, name, &[("Authorization", &format!("Bearer {pass}"))]).await
}

/// Whether bytes written come back: the stream reaches an echoing machine and is still open.
pub async fn echoes<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> bool {
    if s.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut got = [0u8; 4];
    matches!(tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got)).await, Ok(Ok(_)) if &got == b"ping")
}

/// Whether the server closes the stream within 20 s (written to meanwhile, so a quiet stream's
/// idle timeout isn't what closes it).
pub async fn ends<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> bool {
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < until {
        if !echoes(s).await {
            return true;
        }
    }
    false
}

/// A WebSocket on the management host at `path`, sent with `headers` only (no `Origin` unless
/// they name one): the socket, or the status the server refused the handshake with.
pub async fn ws(env: &Env, path: &str, headers: &[(&str, &str)]) -> Result<Ws, StatusCode> {
    let tls = env.connect(&env.mgmt_host, env.mgmt_port).await;
    let mut req = format!("wss://{}:{}{path}", env.mgmt_host, env.mgmt_port).into_client_request().unwrap();
    for (k, v) in headers {
        req.headers_mut().insert(header::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
    }
    match tokio_tungstenite::client_async(req, tls).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status()),
        Err(e) => panic!("{path}: {e}"),
    }
}

/// A WebSocket from a page on the management host, by a browser signed in with `cookie`.
pub async fn ws_as(env: &Env, path: &str, cookie: &str) -> Result<Ws, StatusCode> {
    let origin = origin(env);
    ws(env, path, &[("cookie", cookie), ("origin", &origin)]).await
}

/// Sends the terminal page's hello, logging in as `login`; returns once a shell is ready, or the
/// message saying why not.
pub async fn log_in(ws: &mut Ws, hello: Value) -> Result<(), Value> {
    ws.send(Message::text(hello.to_string())).await.unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(30), ws.next()).await.expect("an answer") {
            Some(Ok(Message::Text(t))) => {
                let m: Value = serde_json::from_str(&t).unwrap();
                return if m["type"] == "ready" { Ok(()) } else { Err(m) };
            }
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(json!({ "error": e.to_string() })),
            None => return Err(Value::Null),
        }
    }
}

/// The terminal page's hello.
pub fn hello(login: &str) -> Value {
    json!({ "type": "hello", "login": login, "cols": 100, "rows": 30 })
}

/// Types `line` into a terminal and collects output until it contains `want`: the output, or the
/// last JSON message if the session ended first.
pub async fn type_and_see(ws: &mut Ws, line: &str, want: &str) -> Result<String, Value> {
    ws.send(Message::binary(format!("{line}\r").into_bytes())).await.map_err(|_| Value::Null)?;
    let mut seen = String::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(20), ws.next()).await {
            Err(_) => return Err(json!({ "timeout": seen })),
            Ok(Some(Ok(Message::Binary(b)))) => {
                seen.push_str(&String::from_utf8_lossy(&b));
                if seen.contains(want) {
                    return Ok(seen);
                }
            }
            Ok(Some(Ok(Message::Text(t)))) => return Err(serde_json::from_str(&t).unwrap_or(Value::Null)),
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_)) | None) => return Err(Value::Null),
        }
    }
}

/// Bytes through a desktop's WebSocket until `want` came back, or `None` once it closes.
pub async fn desktop_echo(ws: &mut Ws, send: &[u8], want: &[u8]) -> Option<Vec<u8>> {
    if !send.is_empty() && ws.send(Message::binary(send.to_vec())).await.is_err() {
        return None;
    }
    let mut seen = Vec::new();
    while seen.len() < want.len() {
        match tokio::time::timeout(Duration::from_secs(20), ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) => seen.extend_from_slice(&b),
            Ok(Some(Ok(Message::Close(_))) | Some(Err(_)) | None) | Err(_) => return None,
            Ok(Some(Ok(_))) => {}
        }
    }
    Some(seen)
}

/// Whether a terminal or desktop WebSocket is ended by the server within 20 s: closed, or told the
/// session ended. A terminal is sent a keystroke, a desktop a byte, so it isn't waiting on us.
pub async fn ws_ends(ws: &mut Ws, terminal: bool) -> bool {
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while std::time::Instant::now() < until {
        let poke = if terminal { b"\r".to_vec() } else { b"p".to_vec() };
        if ws.send(Message::binary(poke)).await.is_err() {
            return true;
        }
        match tokio::time::timeout(Duration::from_secs(2), ws.next()).await {
            Err(_) => {}
            Ok(Some(Ok(Message::Text(t)))) => {
                let m: Value = serde_json::from_str(&t).unwrap_or(Value::Null);
                if ["ended", "exit", "error"].contains(&m["type"].as_str().unwrap_or_default()) {
                    return true;
                }
            }
            Ok(Some(Ok(Message::Close(_))) | Some(Err(_)) | None) => return true,
            Ok(Some(Ok(_))) => {}
        }
    }
    false
}

/// A VNC server on any port: it greets as VNC servers do, then echoes.
pub async fn vnc_app() -> App {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                if tcp.write_all(b"RFB 003.008\n").await.is_err() {
                    return;
                }
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = tcp.read(&mut buf).await {
                    if tcp.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    App { port, task }
}

/// A TCP listener that counts the connections it accepts and echoes what they send.
pub struct CountingTcp {
    pub port: u16,
    accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CountingTcp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CountingTcp {
    pub async fn start() -> CountingTcp {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = accepted.clone();
        let task = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let (mut r, mut w) = tcp.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        CountingTcp { port, accepted, task }
    }

    pub fn accepted(&self) -> usize {
        self.accepted.load(std::sync::atomic::Ordering::SeqCst)
    }
}
