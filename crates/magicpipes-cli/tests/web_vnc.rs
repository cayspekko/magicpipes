//! A VNC desktop the agent serves (`add <port> --vnc --web`): the end-to-end cases of
//! docs/test-plans/agent-served-vnc.md, each test naming the cases it holds. The unit-level cases
//! are next to the code (`a2_`, `b5_`, `c7_`, `d4_`, `e1_`, `e2_`).
//!
//! The people: Ann owns the machine that publishes and holds `team:dev`; Cy holds `team:dev` too,
//! and is whom a desktop is shared with; Bob holds nothing. The VNC server is a stand-in ([`Vnc`]):
//! it greets as one, then sends back what it gets, and counts who came and who went. No real VNC
//! server or browser is needed, so every case runs on every system.
//!
//! A case that doesn't hold is kept and said when its test ends ([`Plan`]), so that it doesn't
//! hide the cases after it.

mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use common::cast::{api_token, hostname, sign_in, tunnel_cookie};
use common::certsshd::CertSshd;
use common::{BASE, Env, Tls, entry};
use futures_util::{SinkExt, Stream, StreamExt};
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

/// Where the desktop page of this build keeps its scripts: under a version, a digest of them all,
/// as the server's own page does. That the page says so itself is asked in D2.
fn script_dir() -> String {
    format!("/assets/vnc/{}", magicpipes_core::vnc::version())
}

type TlsStream = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;
type Socket = tokio_tungstenite::WebSocketStream<TlsStream>;

/// How a VNC server starts, and so the first thing a desktop's socket carries.
const GREETING: &[u8] = b"RFB 003.008\n";
/// What a desktop sends the stand-in to have it hang up, as a VNC server that closes does.
const HANG_UP: &[u8] = b"\x00stand-in: hang up\x00";
/// How long "within a few seconds" may take here before it counts as not at all.
const SOON: Duration = Duration::from_secs(10);
/// "Within about 15 seconds", with a command's own start and end in it.
const ABOUT_15: Duration = Duration::from_secs(20);
const TEAM: &str = "team:dev";

// ---- what held ----------------------------------------------------------------------------------

/// What a test found, case by case.
#[derive(Default)]
struct Plan {
    failed: Vec<String>,
}

impl Plan {
    /// `case` expects `holds`; `otherwise` says what was seen instead.
    fn expect(&mut self, case: &str, holds: bool, otherwise: impl std::fmt::Display) {
        if !holds {
            eprintln!("{case} does not hold: {otherwise}");
            self.failed.push(format!("{case}: {otherwise}"));
        }
    }

    /// Fails the test if a case didn't hold, saying each.
    fn end(self) {
        assert!(self.failed.is_empty(), "{} expectation(s) of the plan did not hold:\n{}", self.failed.len(), self.failed.join("\n"));
    }
}

// ---- the server, the people and the machine -------------------------------------------------------

struct Who {
    id: String,
    /// Their session on the management host.
    cookie: String,
}

struct World {
    env: Env,
    admin: String,
    ann: Who,
    bob: Who,
    cy: Who,
}

/// A server with Ann, Bob and Cy on it, and Ann's machine enrolled where this test's agent runs.
async fn world() -> World {
    let env = Env::new(Tls::DevCa).await;
    let admin = env.admin_token();
    let (s, v) = env.api_json("POST", "/api/v1/tags", Some(&admin), json!({ "name": TEAM })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut people = Vec::new();
    for (email, tags) in [("ann@example.com", vec![TEAM]), ("bob@example.com", vec![]), ("cy@example.com", vec![TEAM])] {
        let (s, v) = env.api_json("POST", "/api/v1/users", Some(&admin), json!({ "email": email, "password": "correct horse battery" })).await;
        assert_eq!(s, StatusCode::CREATED, "{email}: {v}");
        let id = v["user"]["id"].as_str().unwrap().to_string();
        let (s, v) = env.api_json("PATCH", &format!("/api/v1/users/{id}"), Some(&admin), json!({ "tags": tags })).await;
        assert_eq!(s, StatusCode::OK, "{email}: {v}");
        let cookie = sign_in(&env, email, "correct horse battery").await;
        people.push(Who { id, cookie });
    }
    let (s, v) = env.api_json("POST", "/api/v1/enrollments", Some(&admin), json!({ "owner_user_id": people[0].id })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (url, ca) = (env.server_url(), env.ca_path.to_string_lossy().to_string());
    env.cli_ok(&["login", "--server", &url, "--token", v["enrollment_token"].as_str().unwrap(), "--ca-cert", &ca, "--name", "dev"]).await;
    let mut people = people.into_iter();
    World { ann: people.next().unwrap(), bob: people.next().unwrap(), cy: people.next().unwrap(), env, admin }
}

/// What a `magicpipes ... --json` that ended printed on stdout: its one document, or the last of
/// its lines. `Null`: nothing that is JSON.
fn last_json(out: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).or_else(|_| serde_json::from_str(stdout.lines().last().unwrap_or_default())).unwrap_or(Value::Null)
}

fn said(out: &std::process::Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

impl World {
    /// `magicpipes add <args> --json` on Ann's machine: its exit code and the JSON it printed.
    async fn add(&self, args: &[&str]) -> (Option<i32>, Value) {
        let mut a = vec!["add"];
        a.extend_from_slice(args);
        a.push("--json");
        let out = self.env.cli(&a).await;
        (out.status.code(), last_json(&out))
    }

    /// As [`World::add`], which must succeed: nothing after it can be tried otherwise.
    async fn added(&self, args: &[&str]) -> Value {
        let (code, t) = self.add(args).await;
        assert!(code == Some(0) && t["status"] == "ready", "add {args:?}: {code:?} {t}\nagent log:\n{}\nserver log:\n{}", self.env.agent_log(), self.env.server_log());
        t
    }

    /// The tunnel `name` in `magicpipes list --json` on Ann's machine.
    async fn listed(&self, name: &str) -> Option<Value> {
        self.env.cli_json(&["list", "--json"]).await["tunnels"].as_array().and_then(|l| l.iter().find(|t| t["name"] == name).cloned())
    }

    /// Every tunnel the server has, as its administrator reads them.
    async fn tunnels(&self) -> Vec<Value> {
        let (s, v) = self.env.api("GET", "/api/v1/tunnels", Some(&self.admin)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["tunnels"].as_array().cloned().unwrap_or_default()
    }

    /// Gives `who` these tags and no others.
    async fn tag(&self, who: &Who, tags: &[&str]) {
        let (s, v) = self.env.api_json("PATCH", &format!("/api/v1/users/{}", who.id), Some(&self.admin), json!({ "tags": tags })).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

/// Waits until `holds` does, for `wait` at most: whether it did.
async fn until(wait: Duration, holds: impl Fn() -> bool) -> bool {
    let end = Instant::now() + wait;
    while !holds() {
        if Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

/// As [`until`], for something that has to be asked for.
async fn eventually(wait: Duration, mut holds: impl AsyncFnMut() -> bool) -> bool {
    let end = Instant::now() + wait;
    while !holds().await {
        if Instant::now() >= end {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    true
}

// ---- the VNC server -----------------------------------------------------------------------------

/// What the stand-in saw.
#[derive(Default)]
struct Seen {
    /// Connections it accepted.
    accepted: AtomicUsize,
    /// Connections the other side ended: end of stream, or an error reading.
    ended: AtomicUsize,
    /// Connections that are over, whoever ended them.
    over: AtomicUsize,
    /// From now on it accepts and says nothing.
    silent: AtomicBool,
    /// From now on it echoes in step, as `web_apps.rs`'s stand-in does: it reads, writes all of
    /// that back, and only then reads again.
    in_step: AtomicBool,
    /// Every byte connections sent it, as they came.
    got: Mutex<Vec<u8>>,
}

/// A stand-in for a VNC server: it greets as one, then sends back whatever it gets, reading on
/// while what it sends waits to be taken (as a server with a queue does). [`HANG_UP`] makes it
/// close the connection that sent it.
struct Vnc {
    port: u16,
    seen: Arc<Seen>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Vnc {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Vnc {
    async fn start() -> Vnc {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Seen::default());
        let all = seen.clone();
        let task = tokio::spawn(async move {
            // Stopping the server closes its connections too.
            let mut sessions = tokio::task::JoinSet::new();
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                all.accepted.fetch_add(1, Ordering::SeqCst);
                let seen = all.clone();
                sessions.spawn(async move {
                    Self::session(tcp, seen.clone()).await;
                    seen.over.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Vnc { port, seen, task }
    }

    async fn session(tcp: tokio::net::TcpStream, seen: Arc<Seen>) {
        let (mut from, mut to) = tcp.into_split();
        let mut buf = vec![0u8; 64 * 1024];
        if seen.silent.load(Ordering::SeqCst) {
            while let Ok(1..) = from.read(&mut buf).await {}
            seen.ended.fetch_add(1, Ordering::SeqCst);
            return;
        }
        if to.write_all(GREETING).await.is_err() {
            seen.ended.fetch_add(1, Ordering::SeqCst);
            return;
        }
        if seen.in_step.load(Ordering::SeqCst) {
            loop {
                match from.read(&mut buf).await {
                    Ok(n @ 1..) => {
                        seen.got.lock().unwrap().extend_from_slice(&buf[..n]);
                        if to.write_all(&buf[..n]).await.is_err() {
                            return;
                        }
                    }
                    _ => {
                        seen.ended.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                }
            }
        }
        let (echo, mut waiting) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let writing = tokio::spawn(async move {
            while let Some(bytes) = waiting.recv().await {
                if to.write_all(&bytes).await.is_err() {
                    return;
                }
            }
        });
        let mut last = Vec::new();
        loop {
            match from.read(&mut buf).await {
                Ok(n @ 1..) => {
                    seen.got.lock().unwrap().extend_from_slice(&buf[..n]);
                    last.extend_from_slice(&buf[..n]);
                    last.drain(..last.len().saturating_sub(HANG_UP.len()));
                    if last == HANG_UP || echo.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                _ => {
                    seen.ended.fetch_add(1, Ordering::SeqCst);
                    break;
                }
            }
        }
        writing.abort();
        let _ = writing.await;
    }

    fn accepted(&self) -> usize {
        self.seen.accepted.load(Ordering::SeqCst)
    }

    fn ended(&self) -> usize {
        self.seen.ended.load(Ordering::SeqCst)
    }

    /// Connections it has now.
    fn open(&self) -> usize {
        self.seen.accepted.load(Ordering::SeqCst) - self.seen.over.load(Ordering::SeqCst)
    }

    /// Waits until it has `n` connections, so that the next to end is the one a case is about.
    /// Setup: without it the case can't be told from the one before.
    async fn has(&self, n: usize) {
        assert!(until(Duration::from_secs(20), || self.open() == n).await, "the VNC server has {} connection(s), not {n}", self.open());
    }

    /// The machine goes: nothing listens at its port any more, and its connections end.
    async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

/// Something that isn't a VNC server: it says `banner` (nothing, if that is empty) to whoever
/// connects and holds the connection. Its port, and the task serving it.
struct Other {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Other {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn other_service(banner: &'static [u8]) -> Other {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut held = tokio::task::JoinSet::new();
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else { return };
            held.spawn(async move {
                let _ = tcp.write_all(banner).await;
                let mut buf = [0u8; 1024];
                while let Ok(1..) = tcp.read(&mut buf).await {}
            });
        }
    });
    Other { port, task }
}

// ---- a browser ------------------------------------------------------------------------------------

/// A tunnel's address as a browser has it, with the port the test's server listens on.
fn origin(env: &Env, host: &str) -> String {
    format!("https://{host}:{}", env.https_port)
}

/// The handshake of the page's WebSocket (`/ws`) on `tls`, for the page at `authority`, as a
/// browser on that page sends it: its `Origin` is the page's unless `headers` name another. The
/// status instead, if the handshake is refused.
async fn handshake(tls: TlsStream, authority: &str, headers: &[(&str, &str)]) -> Result<Socket, StatusCode> {
    let mut req = format!("wss://{authority}/ws").into_client_request().unwrap();
    req.headers_mut().insert(header::ORIGIN, format!("https://{authority}").parse().unwrap());
    for (name, value) in headers {
        req.headers_mut().insert(header::HeaderName::from_bytes(name.as_bytes()).unwrap(), value.parse().unwrap());
    }
    match tokio::time::timeout(Duration::from_secs(30), tokio_tungstenite::client_async(req, tls)).await.expect("an answer to the handshake") {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status()),
        Err(e) => panic!("{e}"),
    }
}

/// The page's WebSocket at the tunnel's public address, with `headers`.
async fn open_with(env: &Env, host: &str, headers: &[(&str, &str)]) -> Result<Socket, StatusCode> {
    handshake(env.connect(host, env.https_port).await, &format!("{host}:{}", env.https_port), headers).await
}

/// The page's WebSocket as a browser holding `cookie` opens it, from the tunnel's own page.
async fn open(env: &Env, host: &str, cookie: &str) -> Result<Socket, StatusCode> {
    open_with(env, host, &[("cookie", cookie)]).await
}

/// How a socket went on without bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    /// It closed with this code.
    Code(u16),
    /// It closed without one, or its connection went.
    Gone,
    /// Neither bytes nor an end within the wait.
    Quiet,
}

/// The next binary message within `wait`, or how the socket went on without one.
async fn next_within<S>(ws: &mut S, wait: Duration) -> Result<Vec<u8>, End>
where
    S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let end = tokio::time::Instant::now() + wait;
    loop {
        match tokio::time::timeout_at(end, ws.next()).await {
            Err(_) => return Err(End::Quiet),
            Ok(Some(Ok(Message::Binary(b)))) => return Ok(b.to_vec()),
            Ok(Some(Ok(Message::Close(frame)))) => return Err(frame.map_or(End::Gone, |f| End::Code(f.code.into()))),
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_)) | None) => return Err(End::Gone),
        }
    }
}

async fn next_bytes(ws: &mut Socket) -> Result<Vec<u8>, End> {
    next_within(ws, Duration::from_secs(20)).await
}

/// Binary messages until they are `len` bytes together, or how the socket went on before that.
async fn read_exactly<S>(ws: &mut S, len: usize, wait: Duration) -> Result<Vec<u8>, (End, usize)>
where
    S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let (end, mut got) = (Instant::now() + wait, Vec::new());
    while got.len() < len {
        match next_within(ws, end.saturating_duration_since(Instant::now())).await {
            Ok(bytes) => got.extend(bytes),
            Err(e) => return Err((e, got.len())),
        }
    }
    Ok(got)
}

/// Whether `bytes` sent through a desktop come back as they went.
async fn echoes(ws: &mut Socket, bytes: &[u8]) -> bool {
    ws.send(Message::binary(bytes.to_vec())).await.is_ok() && read_exactly(ws, bytes.len(), Duration::from_secs(20)).await.is_ok_and(|back| back == bytes)
}

/// How long a socket takes to end, if it does within `wait`. What it carries meanwhile is dropped.
async fn ends_within(ws: &mut Socket, wait: Duration) -> Option<Duration> {
    let (start, end) = (Instant::now(), Instant::now() + wait);
    loop {
        match next_within(ws, end.saturating_duration_since(Instant::now())).await {
            Ok(_) => {}
            Err(End::Quiet) => return None,
            Err(_) => return Some(start.elapsed()),
        }
    }
}

/// A desktop for whoever holds `cookie`: the socket once the VNC server's greeting came as its
/// first message, or what happened instead.
async fn desktop(env: &Env, host: &str, cookie: &str) -> Result<Socket, String> {
    let mut ws = open(env, host, cookie).await.map_err(|status| format!("the handshake was answered {status}"))?;
    match tokio::time::timeout(Duration::from_secs(20), ws.next()).await {
        Ok(Some(Ok(Message::Binary(b)))) if b.as_ref() == GREETING => Ok(ws),
        other => Err(format!("its first message was {other:?}")),
    }
}

/// An answer to a request, whole.
struct Got {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl Got {
    fn header(&self, name: &str) -> &str {
        self.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn is_script(&self) -> bool {
        self.status == 200 && is_javascript(self.header("content-type"))
    }
}

fn is_javascript(content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or_default().trim();
    kind.eq_ignore_ascii_case("text/javascript") || kind.eq_ignore_ascii_case("application/javascript")
}

/// A request for `path` at a tunnel's public address, with `headers`.
async fn fetch(env: &Env, host: &str, method: &str, path: &str, headers: &[(&str, &str)]) -> Got {
    let mut b = Request::builder().method(method).uri(path).header(header::HOST, format!("{host}:{}", env.https_port));
    for (name, value) in headers {
        b = b.header(*name, *value);
    }
    let resp = env.send(host, env.https_port, b.body(Full::new(Bytes::new())).unwrap()).await;
    let (status, headers) = (resp.status(), resp.headers().clone());
    Got { status, headers, body: common::body(resp, path).await }
}

/// The relative modules a script names: the `"./x.js"` of its `import … from`, `export … from`,
/// `import "…"` and `import("…")`, outside comments.
fn imports(script: &str) -> Vec<String> {
    let mut found = Vec::new();
    for line in script.lines() {
        let code = line.trim_start();
        if code.starts_with("//") || code.starts_with('*') || code.starts_with("/*") {
            continue;
        }
        for word in ["from", "import"] {
            let mut rest = code;
            while let Some(at) = rest.find(word) {
                let a_word = rest[..at].chars().next_back().is_none_or(|c| !(c.is_alphanumeric() || "_$.".contains(c)));
                let after = rest[at + word.len()..].trim_start();
                let after = after.strip_prefix('(').map_or(after, str::trim_start);
                if a_word
                    && let Some(quote) = after.chars().next().filter(|c| *c == '"' || *c == '\'')
                    && let Some(module) = after[1..].split(quote).next().filter(|m| m.starts_with("./") || m.starts_with("../"))
                {
                    found.push(module.to_string());
                }
                rest = &rest[at + word.len()..];
            }
        }
    }
    found
}

/// Where the module `named` by the script at `from` is.
fn resolve(from: &str, named: &str) -> String {
    let mut parts: Vec<&str> = from.split('/').collect();
    parts.pop();
    for part in named.split('/') {
        match part {
            "." => {}
            ".." => drop(parts.pop()),
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// Every script a page needs, from the one at `start` on, following what each imports: the paths
/// asked for, and those among them that weren't answered 200 with a JavaScript content type.
/// `get` answers a path with its status, content type and text.
async fn every_import(start: &str, get: impl AsyncFn(&str) -> (StatusCode, String, String)) -> (BTreeSet<String>, Vec<String>) {
    let (mut asked, mut next, mut wrong) = (BTreeSet::new(), vec![start.to_string()], Vec::new());
    while let Some(path) = next.pop() {
        if asked.len() >= 500 || !asked.insert(path.clone()) {
            continue;
        }
        let (status, kind, text) = get(&path).await;
        if status != 200 || !is_javascript(&kind) {
            wrong.push(format!("{path}: {status} {kind:?}"));
            continue;
        }
        next.extend(imports(&text).iter().map(|module| resolve(&path, module)));
    }
    (asked, wrong)
}

// ---- someone's own computer, where `magicpipes up` runs -------------------------------------------

/// A computer with no machine enrolled on it: `magicpipes up` runs here, in an agent of its own,
/// which is stopped when the test ends.
struct Computer {
    home: PathBuf,
    socket: String,
}

impl Drop for Computer {
    fn drop(&mut self) {
        if let Some(pid) = std::fs::read_to_string(self.home.join("agent.pid")).ok().and_then(|p| p.trim().parse::<i32>().ok()) {
            common::os::stop(pid);
        }
    }
}

impl Computer {
    fn new(env: &Env, name: &str) -> Computer {
        let home = env.root.join(name);
        Computer { socket: common::os::socket(&env.root.join(format!("{name}.sock"))).to_string_lossy().into_owned(), home }
    }

    /// `magicpipes up <names> --no-admin --detach --json` with an API token of someone's: the line
    /// saying where the apps are, or the error.
    async fn up(&self, env: &Env, token: &str, names: &[&str]) -> Result<Value, Value> {
        let (url, ca, home) = (env.server_url(), env.ca_path.to_string_lossy().into_owned(), self.home.to_string_lossy().into_owned());
        let mut args = vec!["up"];
        args.extend_from_slice(names);
        args.extend_from_slice(&["--no-admin", "--detach", "--server", &url, "--ca-cert", &ca, "--api-token", token, "--json"]);
        let out = env.cli_with(&[("MAGICPIPES_HOME", home.as_str()), ("MAGICPIPES_SOCKET", self.socket.as_str())], &args).await;
        let v = last_json(&out);
        if out.status.success() && v["apps"].is_array() { Ok(v) } else { Err(json!({ "exit": out.status.code(), "error": v["error"], "stderr": String::from_utf8_lossy(&out.stderr) })) }
    }
}

/// A TLS connection to `at` that names `host`, trusting the server's authority: how a program told
/// the name opens a website through `up --no-admin`.
async fn tls_at(env: &Env, at: std::net::SocketAddr, host: &str) -> Result<TlsStream, String> {
    let connecting = async {
        let tcp = tokio::net::TcpStream::connect(at).await.map_err(|e| format!("connect: {e}"))?;
        let name = rustls_pki_types::ServerName::try_from(host.to_string()).unwrap();
        tokio_rustls::TlsConnector::from(env.tls()).connect(name, tcp).await.map_err(|e| format!("handshake: {e}"))
    };
    tokio::time::timeout(Duration::from_secs(20), connecting).await.unwrap_or_else(|_| Err("timed out".into()))
}

/// A GET for `path` of the website `host` on `tls`.
async fn get_on(tls: TlsStream, host: &str, path: &str) -> Result<Got, String> {
    let asking = async {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.map_err(|e| e.to_string())?;
        tokio::spawn(conn);
        let req = Request::get(path).header(header::HOST, host).body(Full::new(Bytes::new())).unwrap();
        let resp = sender.send_request(req).await.map_err(|e| e.to_string())?;
        let (status, headers) = (resp.status(), resp.headers().clone());
        Ok(Got { status, headers, body: common::body(resp, path).await })
    };
    tokio::time::timeout(Duration::from_secs(30), asking).await.unwrap_or_else(|_| Err("no answer in 30 s".into()))
}

// ---- A. Publishing it -----------------------------------------------------------------------------

/// A1, A2, A3, A6, A7, A8 and A9 (and E1, as the agent itself writes the file): what `add <port>
/// --vnc --web` answers and lists; what it refuses as a usage error, and for a port that isn't a
/// VNC server's; that it never puts a desktop page where a public website is; that it comes back
/// with the agent; where Apps lists it; and that a plain `--vnc` tunnel beside it is as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_desktop_page_is_published_protected_and_a_plain_vnc_tunnel_is_as_before() {
    let w = world().await;
    let (env, mut plan) = (&w.env, Plan::default());
    let vnc = Vnc::start().await;
    let port = vnc.port.to_string();

    // A2: usage errors, each with exit code 2. (`--serve` takes no port, so with one and without.)
    let dir = env.root.to_string_lossy().into_owned();
    for args in [
        &["add", &port, "--vnc", "--web", "--public"][..],
        &["add", &port, "--rdp", "--web"],
        &["add", "--vnc", "--web", "--serve", &dir],
        &["add", &port, "--vnc", "--web", "--serve", &dir],
        &["add", &port, "--vnc", "--web", "--local-https"],
    ] {
        let out = env.cli(args).await;
        plan.expect("A2", out.status.code() == Some(2), format!("{args:?} ended with {:?}: {}", out.status.code(), said(&out)));
    }

    // A3: a port where something else answers, one where nothing listens, one that says nothing.
    let (not_vnc, quiet, nobody) = (other_service(b"SSH-2.0-OpenSSH_9.9\r\n").await, other_service(b"").await, common::free_port());
    for (what, at) in [("something that isn't VNC answers", not_vnc.port), ("nothing listens", nobody), ("it accepts and says nothing", quiet.port)] {
        let started = Instant::now();
        let out = env.cli(&["add", &at.to_string(), "--vnc", "--web", "--name", "wrong", "--json"]).await;
        let (took, e) = (started.elapsed(), last_json(&out));
        eprintln!("A3: {what}: {:?} after {took:?}", e["error"]["code"]);
        plan.expect("A3", !out.status.success() && e["error"]["code"] == "local_unreachable", format!("{what}: exit {:?}: {}", out.status.code(), said(&out)));
        plan.expect("A3", took <= ABOUT_15, format!("{what}: answered after {took:?}"));
        let (here, there) = (env.cli_json(&["list", "--json"]).await, w.tunnels().await);
        plan.expect("A3", here["tunnels"].as_array().is_some_and(Vec::is_empty) && there.is_empty(), format!("{what}: left behind: {here} {there:?}"));
    }

    // A1: as the plan types it, with no tag.
    let t = w.added(&[&port, "--vnc", "--web", "--name", "pi"]).await;
    let url = t["public_url"].as_str().unwrap_or_default().to_string();
    let host = hostname(&url);
    plan.expect("A1", (t["status"].as_str(), t["kind"].as_str(), t["visibility"].as_str()) == (Some("ready"), Some("http"), Some("protected")), &t);
    plan.expect("A1", url.starts_with("https://") && host == format!("pi.{BASE}"), format!("public_url is {url:?}"));
    plan.expect("A1", t.get("ssh_ca").is_none() && t.get("host_key").is_none(), &t);
    let listed = w.listed("pi").await.unwrap_or_default();
    let target = listed["target"].as_str().unwrap_or_default();
    plan.expect("A1", target.contains("desktop") && target.contains(&format!("vnc://127.0.0.1:{port}")), format!("list --json: {listed}"));
    plan.expect("A1", listed["visibility"] == "protected" && listed["kind"] == "http", format!("list --json: {listed}"));
    // E1, as the agent wrote it: a page for that VNC server, with no host key.
    let kept: Value = serde_json::from_str(&std::fs::read_to_string(env.home().join("tunnels.json")).unwrap()).unwrap();
    let kept = kept.as_array().and_then(|l| l.iter().find(|t| t["name"] == "pi").cloned()).unwrap_or_default();
    plan.expect("E1", (kept["web"].as_str(), kept["host"].as_str(), kept["port"].as_u64(), kept.get("host_key")) == (Some("vnc"), Some("127.0.0.1"), Some(vnc.port.into()), None), format!("tunnels.json: {kept}"));
    // The same command with a tag shares the same tunnel, still protected.
    let shared = w.added(&[&port, "--vnc", "--web", "--name", "pi", "--tag", TEAM]).await;
    plan.expect("A1", (shared["id"].clone(), shared["visibility"].as_str(), shared["created"].as_bool()) == (t["id"].clone(), Some("protected"), Some(false)), format!("added again with a tag: {shared}"));

    // A8: Apps, as Cy, who it is shared with: among the desktops, opened at its own address.
    let cys = api_token(env, &w.cy.cookie, "apps").await;
    let (_, apps) = env.api("GET", "/api/v1/apps", Some(&cys)).await;
    let app = apps["apps"].as_array().and_then(|l| l.iter().find(|a| a["name"] == "pi").cloned()).unwrap_or_default();
    plan.expect("A8", app["category"] == "desktop" && app["url"].as_str() == Some(url.as_str()), format!("pi in Apps: {app} of {apps}"));
    let (_, bobs) = env.api("GET", "/api/v1/apps", Some(&api_token(env, &w.bob.cookie, "apps").await)).await;
    plan.expect("A8", !bobs.to_string().contains("\"pi\""), format!("Bob, who it isn't shared with, is shown it: {bobs}"));

    // A9: a plain --vnc tunnel to the same VNC server, on the same server: the server's own page.
    let (code, plain) = w.add(&[&port, "--vnc", "--name", "plain", "--tag", TEAM]).await;
    plan.expect("A9", code == Some(0) && (plain["kind"].as_str(), plain["visibility"].as_str()) == (Some("vnc"), Some("protected")), format!("add --vnc: {code:?} {plain}"));
    plan.expect("A9", plain["public_url"].as_str() == Some(format!("{}/desktop/plain", env.server_url()).as_str()), &plain);
    let page = env.ui("/desktop/plain", Some(&w.cy.cookie), None).await;
    let at = page.html.split(r#"<script type="module" src=""#).nth(1).and_then(|s| s.split("/page.mjs").next()).unwrap_or_default().to_string();
    plan.expect("A9", page.status == 200 && at.starts_with("/assets/vnc/") && at.len() > "/assets/vnc/".len(), format!("/desktop/plain: {} {}", page.status, page.html));
    for file in ["page.mjs", "novnc/core/rfb.js"] {
        let (status, kind, _) = env.mgmt_text(&format!("{at}/{file}"), None, None).await;
        plan.expect("A9", status == 200 && is_javascript(&kind), format!("{at}/{file}: {status} {kind:?}"));
    }
    // And everything those import, as for the agent's page (D2).
    let (asked, wrong) = every_import(&format!("{at}/page.mjs"), async |path: &str| env.mgmt_text(path, None, None).await).await;
    plan.expect("A9", wrong.is_empty() && asked.len() > 2, format!("of the {} scripts the server's page needs: {wrong:?}", asked.len()));
    match entry::ws_as(env, "/desktop/plain/ws", &w.cy.cookie).await {
        Ok(mut ws) => {
            let greeting = entry::desktop_echo(&mut ws, b"", GREETING).await;
            let back = entry::desktop_echo(&mut ws, b"through the server's page", b"through the server's page").await;
            plan.expect("A9", greeting.as_deref() == Some(GREETING) && back.as_deref() == Some(&b"through the server's page"[..]), format!("its desktop carried {greeting:?} then {back:?}"));
        }
        Err(status) => plan.expect("A9", false, format!("/desktop/plain/ws: {status}")),
    }
    // The two are apart: the page's tunnel has no desktop on the management host.
    plan.expect("A9", env.ui("/desktop/pi", Some(&w.cy.cookie), None).await.status == StatusCode::NOT_FOUND, "the management host has a /desktop/pi page for the agent's own page");

    // A6: a public website named `site`, then a desktop page asked for under its name.
    let app = common::http_app(Arc::new(tokio::sync::Notify::new())).await;
    let site = w.added(&[&app.port.to_string(), "--name", "site", "--public"]).await;
    assert_eq!(site["visibility"], "public", "{site}");
    let site_host = hostname(site["public_url"].as_str().unwrap());
    let (code, over) = w.add(&[&port, "--vnc", "--web", "--name", "site"]).await;
    let after = w.listed("site").await.unwrap_or_default();
    eprintln!("A6: add --vnc --web over a public website: exit {code:?} {over}; then {after}");
    plan.expect("A6", code != Some(0) || after["visibility"] != "public", format!("it took the name and is public: {over} {after}"));
    let anonymous = fetch(env, &site_host, "GET", "/", &[("accept", "text/html")]).await;
    plan.expect("A6", !(anonymous.status == 200 && anonymous.text().contains("/assets/vnc/")), format!("anyone gets a desktop page at {site_host}: {}", anonymous.text()));
    let came = vnc.accepted();
    let socket = match open_with(env, &site_host, &[]).await {
        Ok(mut ws) => format!("opened, then {:?}", next_within(&mut ws, Duration::from_secs(5)).await),
        Err(status) => format!("refused: {status}"),
    };
    plan.expect("A6", socket.starts_with("refused") && vnc.accepted() == came, format!("anyone's WebSocket at {site_host}/ws: {socket}; the VNC server saw {} connection(s)", vnc.accepted() - came));
    if code != Some(0) {
        // Refused: the website is what it was.
        plan.expect("A6", anonymous.status == 200 && anonymous.text() == "hello from app" && after["visibility"] == "public", format!("{} {:?}; {after}", anonymous.status, anonymous.text()));
    }

    // A7: the agent stops and starts again: the tunnel is back, still protected, and a desktop
    // opens with no other `add`.
    let cookie = tunnel_cookie(env, &host, &w.cy.cookie).await.expect("Cy may open it");
    match desktop(env, &host, &cookie).await {
        Ok(mut ws) => plan.expect("A7", echoes(&mut ws, b"before").await, "before the agent stops, a desktop carries nothing"),
        Err(e) => plan.expect("A7", false, format!("before the agent stops: {e}")),
    }
    let pid = env.agent_pid();
    env.cli_ok(&["agent", "stop"]).await;
    let gone = eventually(SOON, async || desktop(env, &host, &cookie).await.is_err()).await;
    plan.expect("A7", gone, "a desktop still opens with the agent stopped");
    env.cli_ok(&["agent", "start"]).await;
    plan.expect("A7", env.agent_pid().is_some() && env.agent_pid() != pid, format!("the agent is {:?}, and was {pid:?}", env.agent_pid()));
    let back = eventually(Duration::from_secs(30), async || desktop(env, &host, &cookie).await.is_ok()).await;
    plan.expect("A7", back, format!("no desktop within 30 s of the agent starting again: {:?}", desktop(env, &host, &cookie).await.err()));
    if let Ok(mut ws) = desktop(env, &host, &cookie).await {
        plan.expect("A7", echoes(&mut ws, b"and after").await, "after the agent started again, a desktop carries nothing");
    }
    let again = w.listed("pi").await.unwrap_or_default();
    plan.expect("A7", (again["id"].clone(), again["visibility"].as_str(), again["kind"].as_str()) == (t["id"].clone(), Some("protected"), Some("http")), format!("list --json: {again}"));
    plan.expect("A7", again["target"].as_str().is_some_and(|t| t.contains("desktop") && t.contains(&format!("vnc://127.0.0.1:{port}"))), format!("list --json: {again}"));
    let anonymous = fetch(env, &host, "GET", "/", &[("accept", "text/html")]).await;
    plan.expect("A7", anonymous.status == StatusCode::SEE_OTHER, format!("without signing in, its page is answered {}", anonymous.status));

    env.cli_ok(&["agent", "stop"]).await;
    plan.end();
}

/// A4 and A5: `--private` makes a page with no address from outside, which opens through
/// `magicpipes up --no-admin` for someone it is shared with and carries a desktop there; and
/// `--protected` over it is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_desktop_page_opens_only_through_up() {
    let w = world().await;
    let (env, mut plan) = (&w.env, Plan::default());
    let vnc = Vnc::start().await;
    let port = vnc.port.to_string();

    let t = w.added(&[&port, "--vnc", "--web", "--private", "--name", "vault", "--tag", TEAM]).await;
    plan.expect("A4", (t["visibility"].as_str(), t["up_only"].as_bool(), t["kind"].as_str()) == (Some("private"), Some(true), Some("http")), &t);
    let host = hostname(t["public_url"].as_str().unwrap_or_default());
    plan.expect("A4", host == format!("vault.{BASE}"), &t);
    let came = vnc.accepted();

    // From outside there is no page: its address answers as one nobody has, signed in or not.
    let outside = async || -> Result<(), String> {
        let (it, nobody) = (env.try_connect(&host, env.https_port).await, env.try_connect(&format!("ghost.{BASE}"), env.https_port).await);
        match (it, nobody) {
            (Err(_), Err(_)) => Ok(()),
            (Ok(_), Err(_)) => {
                let page = fetch(env, &host, "GET", "/", &[("accept", "text/html")]).await;
                Err(format!("{host} answers a TLS handshake, which a name nobody has doesn't; GET / is {} {:?}", page.status, page.header("location")))
            }
            (_, Ok(_)) => Err(format!("the control: a name nobody has (ghost.{BASE}) answers a TLS handshake")),
        }
    };
    let none = outside().await;
    plan.expect("A4", none.is_ok(), format!("from outside: {none:?}"));

    // Through `up --no-admin`, as Cy, on a computer of Cy's: the page, and a desktop.
    let (cys, bobs) = (api_token(env, &w.cy.cookie, "up").await, api_token(env, &w.bob.cookie, "up").await);
    let computer = Computer::new(env, "cys-computer");
    match computer.up(env, &cys, &[]).await {
        Err(e) => plan.expect("A4", false, format!("up --no-admin as Cy: {e}")),
        Ok(line) => match line["apps"].as_array().and_then(|l| l.iter().find(|a| a["name"] == "vault").cloned()) {
            None => plan.expect("A4", false, format!("up --no-admin as Cy doesn't reach vault: {line}")),
            Some(app) => {
                let at: std::net::SocketAddr = format!("{}:{}", app["address"].as_str().unwrap_or_default(), app["port"]).parse().unwrap_or_else(|_| panic!("{app}"));
                let page = match tls_at(env, at, &host).await {
                    Ok(tls) => get_on(tls, &host, "/").await.map(|got| (got.status, got.text())),
                    Err(e) => Err(e),
                };
                plan.expect("A4", page.as_ref().is_ok_and(|(status, html)| *status == 200 && html.contains(&format!(r#"src="{}/page.mjs""#, script_dir()))), format!("the page through up, at {at}: {page:?}"));
                let script = match tls_at(env, at, &host).await {
                    Ok(tls) => get_on(tls, &host, &format!("{}/novnc/core/rfb.js", script_dir())).await.map(|got| got.is_script()),
                    Err(e) => Err(e),
                };
                plan.expect("A4", script == Ok(true), format!("noVNC through up: {script:?}"));
                let carried = match tls_at(env, at, &host).await {
                    Err(e) => Err(e),
                    Ok(tls) => match handshake(tls, &host, &[]).await {
                        Err(status) => Err(format!("the handshake was answered {status}")),
                        Ok(mut ws) => match next_bytes(&mut ws).await {
                            Ok(first) if first == GREETING => Ok(echoes(&mut ws, &[7u8; 50_000]).await),
                            other => Err(format!("its first message was {other:?}")),
                        },
                    },
                };
                plan.expect("A4", carried == Ok(true), format!("a desktop through up: {carried:?}"));
                plan.expect("A4", vnc.accepted() == came + 1, format!("the VNC server saw {} connection(s) for one desktop", vnc.accepted() - came));
                // A page of another site can't open one through it either.
                if let Ok(tls) = tls_at(env, at, &host).await {
                    let other = handshake(tls, &host, &[("origin", "https://evil.example")]).await.err();
                    plan.expect("A4", other == Some(StatusCode::FORBIDDEN), format!("a WebSocket from another site's page, through up: {other:?}"));
                }
            }
        },
    }
    // Bob, who it isn't shared with, is given nothing to reach.
    let bob = Computer::new(env, "bobs-computer").up(env, &bobs, &["vault"]).await;
    plan.expect("A4", bob.is_err(), format!("up vault --no-admin as Bob: {bob:?}"));

    // A5: `--protected` over it is refused, and it stays private.
    let (code, e) = w.add(&[&port, "--vnc", "--web", "--protected", "--name", "vault"]).await;
    plan.expect("A5", code.is_some_and(|c| c != 0) && e["error"]["code"].is_string(), format!("--protected over it: exit {code:?} {e}"));
    let listed = w.listed("vault").await.unwrap_or_default();
    plan.expect("A5", listed["visibility"] == "private", format!("list --json: {listed}"));
    let kept = w.tunnels().await.into_iter().find(|t| t["name"] == "vault").unwrap_or_default();
    plan.expect("A5", kept["visibility"] == "private" && kept["up_only"] == true, format!("the server has: {kept}"));
    let none = outside().await;
    plan.expect("A5", none.is_ok(), format!("from outside, after --protected was refused: {none:?}"));

    env.cli_ok(&["agent", "stop"]).await;
    plan.end();
}

// ---- B. Who gets a desktop ------------------------------------------------------------------------

/// B1, B2, B3, B4 and B6: nobody gets a desktop without signing in, without one of the tunnel's
/// tags or from a page of another origin, and the VNC server sees none of them; someone it is
/// shared with gets the greeting first, on one connection; and losing the tag ends an open desktop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_people_a_desktop_is_shared_with_get_one() {
    let w = world().await;
    let (env, mut plan) = (&w.env, Plan::default());
    let vnc = Vnc::start().await;
    let t = w.added(&[&vnc.port.to_string(), "--vnc", "--web", "--name", "pi", "--tag", TEAM]).await;
    let host = hostname(t["public_url"].as_str().unwrap());
    let here = origin(env, &host);
    // What `add` itself asked the VNC server is behind us.
    let came = vnc.accepted();
    let no_connection = |plan: &mut Plan, case: &str| plan.expect(case, vnc.accepted() == came, format!("the VNC server saw {} connection(s)", vnc.accepted() - came));

    // B1: not signed in. The page is a sign-in; the socket is refused, whatever it says of itself.
    let page = fetch(env, &host, "GET", "/", &[("accept", "text/html")]).await;
    let to = page.header("location").to_string();
    plan.expect("B1", page.status == StatusCode::SEE_OTHER && to.starts_with(&env.server_url()), format!("GET / without signing in: {} to {to:?}", page.status));
    let ws = open_with(env, &host, &[]).await.err();
    eprintln!("B1: a WebSocket without signing in is answered {ws:?}");
    plan.expect("B1", ws.is_some_and(|s| s.is_redirection() || s == StatusCode::UNAUTHORIZED), format!("a WebSocket without signing in: {ws:?}"));
    let forged = open_with(env, &host, &[("x-magicpipes-user", "cy@example.com"), ("x-magicpipes-user-id", w.cy.id.as_str())]).await.err();
    plan.expect("B1", forged.is_some(), "a WebSocket without signing in that names someone itself was opened");
    for path in [format!("{}/page.mjs", script_dir()), format!("{}/novnc/core/rfb.js", script_dir())] {
        let script = fetch(env, &host, "GET", &path, &[]).await;
        plan.expect("B1", script.status != 200, format!("{path} without signing in: {}", script.status));
    }
    no_connection(&mut plan, "B1");

    // B2: Bob is signed in and holds none of its tags.
    let bob = tunnel_cookie(env, &host, &w.bob.cookie).await;
    eprintln!("B2: someone without its tags is answered {:?}", bob.as_ref().err().map(|r| r.status));
    plan.expect("B2", bob.as_ref().is_err_and(|r| r.status.is_client_error()), format!("Bob was let in: {:?}", bob.as_ref().map_err(|r| r.status)));
    let ws = open(env, &host, &w.bob.cookie).await.err();
    plan.expect("B2", ws.is_some(), "Bob's WebSocket was opened");
    no_connection(&mut plan, "B2");

    // B4: a page of another origin, with Cy's valid cookie.
    let cookie = tunnel_cookie(env, &host, &w.cy.cookie).await.expect("Cy may open it");
    for other in ["https://evil.example".to_string(), format!("https://other.{BASE}:{}", env.https_port), format!("https://{host}"), format!("http://{host}:{}", env.https_port), "null".to_string()] {
        let ws = open_with(env, &host, &[("cookie", &cookie), ("origin", &other)]).await.err();
        plan.expect("B4", ws == Some(StatusCode::FORBIDDEN), format!("a WebSocket from a page of {other}, where the page is {here}: {ws:?}"));
    }
    no_connection(&mut plan, "B4");

    // B3: Cy, who it is shared with: the page, then the greeting as the socket's first message.
    let page = fetch(env, &host, "GET", "/", &[("cookie", &cookie), ("accept", "text/html")]).await;
    plan.expect("B3", page.status == 200 && page.text().contains(&format!(r#"src="{}/page.mjs""#, script_dir())), format!("the page: {} {}", page.status, page.text()));
    let mut cys = match open(env, &host, &cookie).await {
        Err(status) => {
            plan.expect("B3", false, format!("Cy's WebSocket: {status}"));
            None
        }
        Ok(mut ws) => {
            let first = tokio::time::timeout(Duration::from_secs(20), ws.next()).await;
            plan.expect("B3", matches!(&first, Ok(Some(Ok(Message::Binary(b)))) if b.as_ref() == GREETING), format!("its first message: {first:?}"));
            plan.expect("B3", echoes(&mut ws, b"hello over vnc").await, "the desktop doesn't carry bytes");
            Some(ws)
        }
    };
    plan.expect("B3", vnc.accepted() == came + 1, format!("the VNC server saw {} connection(s) for one desktop", vnc.accepted() - came));
    // The names a client sends of itself are not who it is: Cy stays Cy, as the agent's log has it.
    let opened = |log: &str| log.lines().filter(|l| l.contains("VNC desktop opened")).map(str::to_string).collect::<Vec<_>>();
    let before = opened(&env.agent_log()).len();
    match open_with(env, &host, &[("cookie", &cookie), ("x-magicpipes-user", "root@example.com"), ("x-magicpipes-user-id", "us_forged")]).await {
        Err(status) => eprintln!("B3: a WebSocket that names someone itself is answered {status}"),
        Ok(mut ws) => {
            let first = next_bytes(&mut ws).await;
            let logged = until(SOON, || opened(&env.agent_log()).len() > before).await;
            plan.expect("B3", first.as_deref() == Ok(GREETING) && logged, format!("a desktop for Cy, whose browser also sent names of its own: {first:?}"));
        }
    }
    let log = env.agent_log();
    plan.expect("B3", !log.contains("root@example.com") && !log.contains("us_forged"), "the agent was told a name the client sent");
    let lines = opened(&log);
    plan.expect("B3", !lines.is_empty() && lines.iter().all(|l| l.contains("cy@example.com") && l.contains(&w.cy.id)), format!("the agent's log of desktops opened, all of them Cy's: {lines:?}"));

    // B6: the tag is taken from Cy while that desktop is open, which it is until then.
    if let Some(ws) = cys.as_mut() {
        plan.expect("B6", echoes(ws, b"still open").await, "the desktop had ended before the tag was removed");
    }
    if cys.is_some() {
        vnc.has(1).await;
    }
    let came = vnc.accepted();
    let went = vnc.ended();
    let removed = Instant::now();
    w.tag(&w.cy, &[]).await;
    match cys.as_mut() {
        None => plan.expect("B6", false, "no desktop was open to end (B3)"),
        Some(ws) => {
            let ended = ends_within(ws, SOON).await;
            eprintln!("B6: the open desktop ended {:?} after the tag was removed: {ended:?}", removed.elapsed());
            plan.expect("B6", ended.is_some(), format!("the desktop was still open {SOON:?} after the tag was removed"));
            let left = until(SOON, || vnc.ended() > went && vnc.open() == 0).await;
            plan.expect("B6", left, "the agent kept its connection to the VNC server");
        }
    }
    let ws = open(env, &host, &cookie).await.err();
    plan.expect("B6", ws.is_some(), "another desktop opened with the cookie Cy had");
    let again = tunnel_cookie(env, &host, &w.cy.cookie).await;
    plan.expect("B6", again.is_err(), "Cy was let in again without the tag");
    plan.expect("B6", vnc.accepted() == came, format!("the VNC server saw {} more connection(s)", vnc.accepted() - came));

    env.cli_ok(&["agent", "stop"]).await;
    plan.end();
}

// ---- C. The desktop -------------------------------------------------------------------------------

/// C1, C2, C3, C4 and C6: a desktop carries bytes whole and in order, each way; it ends at the
/// VNC server when the browser closes, and in the browser when the VNC server closes or the tunnel
/// is removed; and one that can't open closes with 4502.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_desktop_carries_bytes_and_ends_with_either_side() {
    let w = world().await;
    let (env, mut plan) = (&w.env, Plan::default());
    let vnc = Vnc::start().await;
    let t = w.added(&[&vnc.port.to_string(), "--vnc", "--web", "--name", "pi", "--tag", TEAM]).await;
    let host = hostname(t["public_url"].as_str().unwrap());
    let cookie = tunnel_cookie(env, &host, &w.cy.cookie).await.expect("Cy may open it");

    // C1: about 700 kB each way, in messages of many sizes up to the largest the page may send
    // (64 KiB; noVNC's are 10 KiB at most), sent while what comes back is read.
    let sizes = [1usize, 2, 7, 4096, 10_240, 65_535, 65_536, 60_000, 65_536, 65_536, 65_536, 65_536, 65_536, 65_536, 65_536, 65_536];
    let sent: Vec<u8> = (0..sizes.iter().sum::<usize>() as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    vnc.seen.got.lock().unwrap().clear();
    match desktop(env, &host, &cookie).await {
        Err(e) => plan.expect("C1", false, e),
        Ok(ws) => {
            let (mut to, mut from) = ws.split();
            let sending = async {
                let mut at = 0;
                for size in sizes {
                    tokio::time::timeout(Duration::from_secs(60), to.send(Message::binary(sent[at..at + size].to_vec()))).await.map_err(|_| format!("the message of {size} bytes wasn't taken in 60 s"))?.map_err(|e| format!("{size} bytes: {e}"))?;
                    at += size;
                }
                Ok::<_, String>(())
            };
            let (went, back) = tokio::join!(sending, read_exactly(&mut from, sent.len(), Duration::from_secs(90)));
            plan.expect("C1", went.is_ok(), format!("sending: {went:?}"));
            let arrived = until(SOON, || vnc.seen.got.lock().unwrap().len() >= sent.len()).await;
            let got = vnc.seen.got.lock().unwrap().clone();
            plan.expect("C1", arrived && got == sent, format!("to the VNC server: {} of {} bytes, {}", got.len(), sent.len(), if sent.starts_with(&got) { "in order as far as they go" } else { "not as they were sent" }));
            match back {
                Ok(back) => plan.expect("C1", back == sent, format!("from the VNC server: {} bytes, not as they were sent", back.len())),
                Err((end, n)) => plan.expect("C1", false, format!("from the VNC server: {n} of {} bytes, then {end:?}", sent.len())),
            }
        }
    }

    // C1 again, with a VNC server that echoes in step (the stand-in of `web_apps.rs`): a few
    // hundred kilobytes in the largest messages, on a desktop of its own, read while it is sent.
    vnc.seen.in_step.store(true, Ordering::SeqCst);
    for size in [200_000usize, 400_000, 800_000] {
        let sent: Vec<u8> = (0..size as u32).map(|i| (i.wrapping_mul(2_246_822_519) >> 24) as u8).collect();
        match desktop(env, &host, &cookie).await {
            Err(e) => plan.expect("C1 (a server that echoes in step)", false, e),
            Ok(ws) => {
                let (mut to, mut from) = ws.split();
                let started = Instant::now();
                let sending = async {
                    for part in sent.chunks(65_536) {
                        to.send(Message::binary(part.to_vec())).await?;
                    }
                    Ok::<_, tokio_tungstenite::tungstenite::Error>(())
                };
                let (went, back) = tokio::join!(tokio::time::timeout(Duration::from_secs(60), sending), read_exactly(&mut from, size, Duration::from_secs(60)));
                let took = started.elapsed();
                eprintln!("C1: {size} bytes to a server that echoes in step: sent {went:?}, back {:?} after {took:?}", back.as_ref().map(Vec::len));
                match back {
                    Ok(back) => plan.expect("C1 (a server that echoes in step)", back == sent, format!("{size} bytes came back, not as they were sent")),
                    Err((end, n)) => plan.expect("C1 (a server that echoes in step)", false, format!("{size} bytes: {n} came back, then {end:?} after {took:?}")),
                }
            }
        }
    }
    vnc.seen.in_step.store(false, Ordering::SeqCst);

    // C2: the browser closes the socket: with a close frame, and by going without one.
    for how in ["closes", "goes"] {
        vnc.has(0).await;
        let went = vnc.ended();
        match desktop(env, &host, &cookie).await {
            Err(e) => plan.expect("C2", false, e),
            Ok(mut ws) => {
                plan.expect("C2", echoes(&mut ws, b"open").await && vnc.open() == 1 && vnc.ended() == went, "the desktop doesn't carry bytes");
                if how == "closes" {
                    let _ = tokio::time::timeout(SOON, ws.close(None)).await;
                }
                drop(ws);
                let left = until(SOON, || vnc.ended() == went + 1 && vnc.open() == 0).await;
                plan.expect("C2", left, format!("the browser {how}: the VNC server saw no end of stream within {SOON:?}"));
            }
        }
    }

    // C3: the VNC server closes.
    match desktop(env, &host, &cookie).await {
        Err(e) => plan.expect("C3", false, e),
        Ok(mut ws) => {
            plan.expect("C3", echoes(&mut ws, b"open").await, "the desktop doesn't carry bytes");
            ws.send(Message::binary(HANG_UP.to_vec())).await.unwrap();
            let ended = ends_within(&mut ws, SOON).await;
            eprintln!("C3: the WebSocket closed {ended:?} after the VNC server did");
            plan.expect("C3", ended.is_some(), format!("the WebSocket was still open {SOON:?} after the VNC server closed"));
        }
    }

    // C4: a VNC server that accepts and never greets: 4502, within about 15 seconds.
    vnc.seen.silent.store(true, Ordering::SeqCst);
    match open(env, &host, &cookie).await {
        Err(status) => plan.expect("C4", false, format!("the handshake was answered {status}")),
        Ok(mut ws) => {
            let started = Instant::now();
            let end = next_within(&mut ws, Duration::from_secs(40)).await;
            eprintln!("C4: a VNC server that never greets: {end:?} after {:?}", started.elapsed());
            plan.expect("C4", end == Err(End::Code(4502)), format!("a VNC server that never greets: {end:?}"));
            plan.expect("C4", started.elapsed() <= ABOUT_15, format!("a VNC server that never greets: {end:?} after {:?}", started.elapsed()));
        }
    }
    vnc.seen.silent.store(false, Ordering::SeqCst);
    // And one that is gone when a desktop is opened: another tunnel, whose VNC server then stops.
    let other = Vnc::start().await;
    let gone = w.added(&[&other.port.to_string(), "--vnc", "--web", "--name", "gone", "--tag", TEAM]).await;
    let gone_host = hostname(gone["public_url"].as_str().unwrap());
    let gone_cookie = tunnel_cookie(env, &gone_host, &w.cy.cookie).await.expect("Cy may open it");
    other.stop().await;
    match open(env, &gone_host, &gone_cookie).await {
        Err(status) => plan.expect("C4", false, format!("the handshake was answered {status}")),
        Ok(mut ws) => {
            let started = Instant::now();
            let end = next_within(&mut ws, Duration::from_secs(40)).await;
            eprintln!("C4: a VNC server that is gone: {end:?} after {:?}", started.elapsed());
            plan.expect("C4", end == Err(End::Code(4502)), format!("a VNC server that is gone: {end:?}"));
        }
    }

    // C6: the tunnel is removed while a desktop is open.
    vnc.has(0).await;
    let went = vnc.ended();
    match desktop(env, &host, &cookie).await {
        Err(e) => plan.expect("C6", false, e),
        Ok(mut ws) => {
            plan.expect("C6", echoes(&mut ws, b"open").await && vnc.open() == 1 && vnc.ended() == went, "the desktop doesn't carry bytes");
            let removed = Instant::now();
            env.cli_ok(&["remove", "pi"]).await;
            let ended = ends_within(&mut ws, SOON).await;
            eprintln!("C6: the desktop ended {:?} after `remove pi` was typed: {ended:?}", removed.elapsed());
            plan.expect("C6", ended.is_some(), format!("the desktop was still open {SOON:?} after `remove pi`"));
            let left = until(SOON, || vnc.ended() == went + 1 && vnc.open() == 0).await;
            plan.expect("C6", left, format!("the VNC server saw no end of stream within {SOON:?} of `remove pi`"));
        }
    }

    env.cli_ok(&["agent", "stop"]).await;
    plan.end();
}

/// The terminal page's hello as `login`: `Ok` once a shell is ready, or the message saying why
/// there is none.
async fn log_in(ws: &mut Socket, login: &str) -> Result<(), Value> {
    ws.send(Message::text(json!({ "type": "hello", "login": login, "cols": 100, "rows": 30 }).to_string())).await.map_err(|e| json!({ "sending": e.to_string() }))?;
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        match tokio::time::timeout_at(end, ws.next()).await {
            Err(_) => return Err(json!({ "nothing": "in 30 s" })),
            Ok(Some(Ok(Message::Text(t)))) => {
                let m: Value = serde_json::from_str(&t).unwrap_or(Value::Null);
                return if m["type"] == "ready" { Ok(()) } else { Err(m) };
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_)) | None) => return Err(Value::Null),
        }
    }
}

/// One desktop more, when there should be no room for it: how its socket ended without carrying
/// anything, or what happened instead.
async fn one_more(env: &Env, host: &str, cookie: &str) -> Result<End, String> {
    match open(env, host, cookie).await {
        Err(status) => Err(format!("the handshake was answered {status}")),
        Ok(mut ws) => match next_bytes(&mut ws).await {
            Ok(bytes) => Err(format!("it carried {:?}", String::from_utf8_lossy(&bytes))),
            Err(end) => Ok(end),
        },
    }
}

/// C5: one person has 8 sessions on an agent. The 9th desktop closes with 4429; closing one makes
/// room for another; and a terminal the same agent serves (`--ssh --web`) counts toward the same 8,
/// both ways.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_has_eight_desktops_and_terminals_on_an_agent() {
    let w = world().await;
    let (env, mut plan) = (&w.env, Plan::default());
    let vnc = Vnc::start().await;
    let t = w.added(&[&vnc.port.to_string(), "--vnc", "--web", "--name", "pi", "--tag", TEAM]).await;
    let host = hostname(t["public_url"].as_str().unwrap());
    let cookie = tunnel_cookie(env, &host, &w.cy.cookie).await.expect("Cy may open it");

    // Nine as Cy: eight carry bytes, the ninth closes with 4429.
    let mut open_ones = Vec::new();
    for n in 1..=8 {
        match desktop(env, &host, &cookie).await {
            Ok(ws) => open_ones.push(ws),
            Err(e) => plan.expect("C5", false, format!("desktop {n} of 8: {e}")),
        }
    }
    for (n, ws) in open_ones.iter_mut().enumerate() {
        let carries = echoes(ws, format!("desktop {n}").as_bytes()).await;
        plan.expect("C5", carries, format!("desktop {} of 8 doesn't carry bytes with the others open", n + 1));
    }
    assert_eq!(open_ones.len(), 8, "the rest of C5 needs eight open desktops");
    let no_room = Ok(End::Code(4429));
    let ninth = one_more(env, &host, &cookie).await;
    plan.expect("C5", ninth == no_room, format!("the 9th desktop: {ninth:?}"));
    // It took nobody's place: the eight still carry bytes.
    for (n, ws) in open_ones.iter_mut().enumerate() {
        let carries = echoes(ws, b"still here").await;
        plan.expect("C5", carries, format!("desktop {} of 8 stopped carrying bytes when a 9th was refused", n + 1));
    }
    // Someone else is not held up by Cy's eight.
    let anns = tunnel_cookie(env, &host, &w.ann.cookie).await.expect("Ann may open it");
    let ann = desktop(env, &host, &anns).await;
    plan.expect("C5", ann.is_ok(), format!("Ann's desktop, with eight of Cy's open: {:?}", ann.as_ref().err()));
    drop(ann);

    // After closing one, another opens.
    let mut closing = open_ones.remove(0);
    let _ = tokio::time::timeout(SOON, closing.close(None)).await;
    drop(closing);
    let mut another = None;
    let opened = eventually(Duration::from_secs(15), async || {
        another = desktop(env, &host, &cookie).await.ok();
        another.is_some()
    })
    .await;
    plan.expect("C5", opened, format!("after closing one, no other opened within 15 s: {:?}", one_more(env, &host, &cookie).await));
    open_ones.extend(another);
    let ninth = one_more(env, &host, &cookie).await;
    plan.expect("C5", ninth == no_room, format!("with eight open again, one more: {ninth:?}"));

    // A terminal the same agent serves, for the same person.
    let sshd = CertSshd::start().await;
    let term = w.added(&[&sshd.port.to_string(), "--ssh", "--web", "--name", "box", "--tag", TEAM]).await;
    let term_host = hostname(term["public_url"].as_str().unwrap());
    sshd.authorize("doug", &format!("cert-authority,principals=\"cy@example.com\" {}", term["ssh_ca"].as_str().expect("the authority's line")));
    let term_cookie = tunnel_cookie(env, &term_host, &w.cy.cookie).await.expect("Cy may open it");
    // With eight desktops open there is no room for it.
    assert_eq!(open_ones.len(), 8, "the rest of C5 needs eight open desktops");
    let mut ws = open(env, &term_host, &term_cookie).await.expect("the terminal's socket");
    let refused = log_in(&mut ws, "doug").await;
    eprintln!("C5: a terminal with eight desktops open: {refused:?}");
    plan.expect("C5", refused.is_err() && sshd.logins().is_empty(), format!("a terminal session started with eight desktops open: {refused:?}, {} login(s)", sshd.logins().len()));
    drop(ws);
    // With seven desktops and one terminal there is no room for a desktop.
    let mut closing = open_ones.remove(0);
    let _ = tokio::time::timeout(SOON, closing.close(None)).await;
    drop(closing);
    let mut terminal = None;
    let mut last = Value::Null;
    let logged_in = eventually(Duration::from_secs(15), async || {
        let mut ws = open(env, &term_host, &term_cookie).await.expect("the terminal's socket");
        match log_in(&mut ws, "doug").await {
            Ok(()) => terminal = Some(ws),
            Err(why) => last = why,
        }
        terminal.is_some()
    })
    .await;
    plan.expect("C5", logged_in, format!("with seven desktops open, no terminal session started within 15 s: {last}"));
    if logged_in {
        let ninth = one_more(env, &host, &cookie).await;
        plan.expect("C5", ninth == no_room, format!("a desktop with seven desktops and a terminal open: {ninth:?}"));
        // The terminal ends: room for a desktop again.
        drop(terminal);
        let opened = eventually(Duration::from_secs(15), async || desktop(env, &host, &cookie).await.is_ok()).await;
        plan.expect("C5", opened, "after the terminal closed, no desktop opened within 15 s");
    }

    drop(open_ones);
    env.cli_ok(&["agent", "stop"]).await;
    plan.end();
}

// ---- D. The page and its files --------------------------------------------------------------------

/// What a `Content-Security-Policy` says for `directive`, if it names it.
fn policy<'a>(csp: &'a str, directive: &str) -> Option<Vec<&'a str>> {
    csp.split(';').map(|d| d.split_whitespace().collect::<Vec<_>>()).find(|d| d.first().is_some_and(|name| name.eq_ignore_ascii_case(directive))).map(|d| d[1..].to_vec())
}

/// D1, D2, D3 and D5: the page's headers; every script it imports, followed to the end; what isn't
/// one of its files; and a script compressed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_desktop_page_serves_its_scripts_and_nothing_else() {
    let w = world().await;
    let (env, mut plan) = (&w.env, Plan::default());
    let vnc = Vnc::start().await;
    let t = w.added(&[&vnc.port.to_string(), "--vnc", "--web", "--name", "pi", "--tag", TEAM]).await;
    let host = hostname(t["public_url"].as_str().unwrap());
    let cookie = tunnel_cookie(env, &host, &w.cy.cookie).await.expect("Cy may open it");
    let get = async |path: &str| fetch(env, &host, "GET", path, &[("cookie", &cookie)]).await;

    // D1: the page.
    let page = fetch(env, &host, "GET", "/", &[("cookie", &cookie), ("accept", "text/html")]).await;
    let html = page.text();
    plan.expect("D1", page.status == 200 && page.header("content-type").starts_with("text/html"), format!("GET /: {} {:?}", page.status, page.header("content-type")));
    // Scripts from the page's own origin only: no other source, nothing inline, nothing evaluated.
    let csp = page.header("content-security-policy");
    let scripts = policy(csp, "script-src").or_else(|| policy(csp, "default-src"));
    plan.expect("D1", page.headers.get_all("content-security-policy").iter().count() == 1 && scripts == Some(vec!["'self'"]), format!("Content-Security-Policy: {csp:?}"));
    let tags: Vec<&str> = html.split("<script").skip(1).map(|tag| tag.split("</script>").next().unwrap_or_default()).collect();
    let from_here = |tag: &&str| tag.split_once('>').is_some_and(|(attrs, inline)| inline.trim().is_empty() && attrs.contains(r#" src="/"#) && !attrs.contains(r#" src="//"#));
    plan.expect("D1", !tags.is_empty() && tags.iter().all(from_here), format!("the page's scripts: {tags:?}"));
    let handlers: Vec<String> = html
        .match_indices(" on")
        .filter_map(|(at, _)| {
            let name: String = html[at + 3..].chars().take_while(char::is_ascii_lowercase).collect();
            (!name.is_empty() && html[at + 3 + name.len()..].starts_with('=')).then(|| format!("on{name}"))
        })
        .collect();
    plan.expect("D1", handlers.is_empty() && !html.contains("javascript:"), format!("inline handlers: {handlers:?}"));
    // Not for a shared cache to keep and hand to someone else.
    let cache = page.header("cache-control").to_ascii_lowercase();
    eprintln!("D1: the page's Cache-Control is {cache:?}");
    let directives: Vec<&str> = cache.split(',').map(str::trim).collect();
    plan.expect("D1 (cache)", directives.contains(&"no-store") || directives.contains(&"private"), format!("Cache-Control: {cache:?} lets a shared cache store the page (neither no-store nor private)"));
    plan.expect("D1 (cache)", !directives.contains(&"public") && !directives.iter().any(|d| d.starts_with("s-maxage")), format!("Cache-Control: {cache:?}"));

    // D2: every import, from the page's script on.
    let start = tags.first().and_then(|tag| tag.split(r#" src=""#).nth(1)).and_then(|s| s.split('"').next()).unwrap_or_default().to_string();
    plan.expect("D2", start == format!("{}/page.mjs", script_dir()), format!("the page's script is at {start:?}"));
    let (asked, wrong) = every_import(&start, async |path: &str| {
        let got = get(path).await;
        (got.status, got.header("content-type").to_string(), got.text())
    })
    .await;
    eprintln!("D2: {} scripts asked for, from {start} on", asked.len());
    plan.expect("D2", wrong.is_empty(), format!("of {} scripts the page needs: {wrong:?}", asked.len()));
    plan.expect("D2", asked.contains(&format!("{}/novnc/core/rfb.js", script_dir())) && asked.len() > 20, format!("only these were found to follow: {asked:?}"));
    // And what its markup and styles name under /assets/.
    let named: BTreeSet<String> = html.split("/assets/").skip(1).map(|rest| format!("/assets/{}", rest.split(['"', '\'', ')', ' ', '>']).next().unwrap_or_default())).collect();
    for path in &named {
        let got = get(path).await;
        plan.expect("D2", got.status == 200, format!("{path}, which the page names: {}", got.status));
    }

    // D3: paths that are not files of the page.
    let versioned = |paths: &[&str]| -> Vec<String> { paths.iter().flat_map(|p| [p.to_string(), p.replacen("/assets/vnc", &script_dir(), 1)]).collect() };
    for path in versioned(&["/assets/vnc/novnc/../../page.mjs", "/assets/vnc/novnc/LICENSE.txt", "/assets/vnc/", "/etc/passwd"]) {
        let got = get(&path).await;
        plan.expect("D3", got.status == StatusCode::NOT_FOUND, format!("GET {path}: {}", got.status));
    }
    // Nor a script under no version or another's: its address would keep it for good.
    for path in ["/assets/vnc/page.mjs", "/assets/vnc/novnc/core/rfb.js", "/assets/vnc/0123456789abcdef/page.mjs"] {
        let got = get(path).await;
        plan.expect("D3", got.status == StatusCode::NOT_FOUND, format!("GET {path}: {}", got.status));
    }
    let post = fetch(env, &host, "POST", "/", &[("cookie", &cookie), ("origin", &origin(env, &host))]).await;
    plan.expect("D3", post.status == StatusCode::METHOD_NOT_ALLOWED, format!("POST /: {}", post.status));
    // Nor is anything else that came with noVNC, or a folder, or a script by another spelling.
    let others = ["/assets/vnc/README", "/assets/vnc/novnc/AUTHORS", "/assets/vnc/novnc/docs/LICENSE.MPL-2.0", "/assets/vnc/novnc/vendor/pako/LICENSE", "/assets/vnc/novnc", "/assets/vnc/novnc/core/", "/assets/vnc/page.mjs/", "/assets/vnc/PAGE.MJS", "/assets/vnc/novnc/core/rfb.js.map", "/assets/vnc", "/assets/", "/page.mjs", "/novnc/core/rfb.js", "/ws/", "/index.html"];
    for path in versioned(&others) {
        let got = get(&path).await;
        plan.expect("D3", got.status == StatusCode::NOT_FOUND, format!("GET {path}: {}", got.status));
    }
    for (method, path) in [("PUT", format!("{}/page.mjs", script_dir())), ("DELETE", "/".to_string()), ("POST", format!("{}/novnc/core/rfb.js", script_dir()))] {
        let got = fetch(env, &host, method, &path, &[("cookie", &cookie), ("origin", &origin(env, &host))]).await;
        plan.expect("D3", got.status == StatusCode::METHOD_NOT_ALLOWED, format!("{method} {path}: {}", got.status));
    }
    // "Nothing outside the listed scripts is served": the terminal page's files aren't a desktop's,
    // unless the page names them (its font).
    for path in ["/assets/xterm.mjs", "/assets/addon-fit.mjs", "/assets/addon-unicode11.mjs", "/assets/xterm.css", "/assets/symbols-nerd-font-mono.woff2"] {
        let got = get(path).await;
        eprintln!("D3: {path} on a desktop page: {} ({})", got.status, if named.contains(path) { "the page names it" } else { "the page doesn't name it" });
        plan.expect("D3 (nothing else)", named.contains(path) || got.status == StatusCode::NOT_FOUND, format!("GET {path}, which the desktop page doesn't use: {} {:?}, {} bytes", got.status, got.header("content-type"), got.body.len()));
    }

    // D5: a script compressed is the script.
    for path in [format!("{}/novnc/core/rfb.js", script_dir()), format!("{}/page.mjs", script_dir())] {
        let path = path.as_str();
        let (plain, packed) = (get(path).await, fetch(env, &host, "GET", path, &[("cookie", &cookie), ("accept-encoding", "gzip")]).await);
        plan.expect("D5", plain.is_script() && plain.header("content-encoding").is_empty() && !plain.body.is_empty(), format!("{path}, plain: {} {:?}", plain.status, plain.header("content-encoding")));
        let mut unpacked = Vec::new();
        let read = std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&packed.body[..]), &mut unpacked);
        plan.expect("D5", packed.is_script() && packed.header("content-encoding") == "gzip", format!("{path}, with Accept-Encoding: gzip: {} {:?}", packed.status, packed.header("content-encoding")));
        plan.expect("D5", read.is_ok() && unpacked == plain.body, format!("{path}: {} bytes unpack ({read:?}) to {}, and plain it is {}", packed.body.len(), unpacked.len(), plain.body.len()));
        plan.expect("D5", packed.body.len() < plain.body.len(), format!("{path}: {} bytes compressed, {} plain", packed.body.len(), plain.body.len()));
        eprintln!("D5: {path}: {} bytes plain, {} compressed; Cache-Control {:?}, Vary {:?}", plain.body.len(), packed.body.len(), packed.header("cache-control"), packed.header("vary"));
    }

    env.cli_ok(&["agent", "stop"]).await;
    plan.end();
}

// ---- E. Stored and wire formats -------------------------------------------------------------------

/// E2, from the command: an agent still running from 0.5.0 (IPC 18) is asked nothing but its
/// status. `add --vnc --web` says `agent_outdated`, and the VNC server's port is not handed to it to
/// publish as a web app. (The unit-level half is `e2_` in `src/main.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_from_0_5_0_is_not_asked_for_a_desktop_page() {
    use tokio::io::AsyncBufReadExt;
    let env = Env::new(Tls::DevCa).await;
    env.login().await;
    let mut plan = Plan::default();
    assert!(env.agent_pid().is_none(), "no agent of this build runs yet");
    let vnc = Vnc::start().await;
    let mut agent = common::os::FakeAgent::bind(&env.root.join("a.sock"));
    let asked = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = asked.clone();
    let fake = tokio::spawn(async move {
        while let Ok(stream) = agent.accept().await {
            let (r, mut w) = tokio::io::split(stream);
            let mut line = String::new();
            if tokio::io::BufReader::new(r).read_line(&mut line).await.unwrap_or(0) == 0 {
                continue;
            }
            let op = serde_json::from_str::<Value>(&line).unwrap()["op"].as_str().unwrap_or_default().to_string();
            let answer = match op.as_str() {
                "status" => r#"{"event":"ok","data":{"agent":{"running":true,"ipc_version":18},"tunnels":0}}"#,
                // What an agent at 18 would do with it: publish the port as a web app, and say so.
                "add" => r#"{"event":"ok","data":{"id":"tn_1","name":"pi","kind":"http","public_url":"https://pi.t.test","status":"ready","visibility":"public"}}"#,
                _ => r#"{"event":"error","code":"bad_request","message":"unknown variant"}"#,
            };
            seen.lock().unwrap().push(op);
            let _ = w.write_all(format!("{answer}\n").as_bytes()).await;
        }
    });
    let port = vnc.port.to_string();
    for args in [&["add", &port, "--vnc", "--web", "--name", "pi", "--json"][..], &["add", &port, "--vnc", "--web", "--json"]] {
        let out = env.cli(args).await;
        let e = last_json(&out);
        plan.expect("E2", (out.status.code(), e["error"]["code"].as_str()) == (Some(5), Some("agent_outdated")), format!("{args:?}: exit {:?}: {}", out.status.code(), said(&out)));
        plan.expect("E2", e.get("public_url").is_none() && e.get("status").is_none(), format!("{args:?}: {e}"));
    }
    let asked = asked.lock().unwrap().clone();
    plan.expect("E2", asked == ["status", "status"], format!("the older agent was asked {asked:?}"));
    let (_, v) = env.api("GET", "/api/v1/tunnels", Some(&env.admin_token())).await;
    plan.expect("E2", v["tunnels"].as_array().is_some_and(Vec::is_empty), format!("the server has {v}"));
    plan.expect("E2", vnc.accepted() == 0, format!("the VNC server saw {} connection(s)", vnc.accepted()));
    fake.abort();
    plan.end();
}
