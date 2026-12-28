//! End-to-end tests of the pages the agent serves for a machine it reaches (`add --ssh --web`,
//! `add --vnc --web`), with real `magicpipesd` and `magicpipes` processes and stand-ins for the
//! machine's sshd (`common/certsshd.rs`) and its VNC server, so they run on every system.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::cast::{api_token, hostname, sign_in, tunnel_cookie};
use common::certsshd::CertSshd;
use common::{Env, Tls};
use futures_util::{SinkExt, StreamExt};
use http::{StatusCode, header};
use serde_json::{Value, json};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

type Socket = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

async fn add_json(env: &Env, args: &[&str]) -> Value {
    let mut a = vec!["add", "--json"];
    a.extend_from_slice(args);
    env.cli_json(&a).await
}

/// The last line of a command's output, which for `--json` is its result or its error.
fn last_json(out: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(stdout.lines().last().unwrap_or_default()).unwrap_or_else(|_| panic!("{stdout}{}", String::from_utf8_lossy(&out.stderr)))
}

/// A server with two people: Ann, who holds `team:dev` and owns the machine this test's agent
/// runs on, and Bob, who holds nothing. Their management sessions.
async fn people(env: &Env) -> (String, String) {
    let admin = env.admin_token();
    env.api_json("POST", "/api/v1/tags", Some(&admin), json!({ "name": "team:dev" })).await;
    let mut ann_id = String::new();
    for (email, tags) in [("ann@example.com", vec!["team:dev"]), ("bob@example.com", vec![])] {
        let (_, v) = env.api_json("POST", "/api/v1/users", Some(&admin), json!({ "email": email, "password": "correct horse battery" })).await;
        let id = v["user"]["id"].as_str().unwrap().to_string();
        env.api_json("PATCH", &format!("/api/v1/users/{id}"), Some(&admin), json!({ "tags": tags })).await;
        if email.starts_with("ann") {
            ann_id = id;
        }
    }
    let ann = sign_in(env, "ann@example.com", "correct horse battery").await;
    let bob = sign_in(env, "bob@example.com", "correct horse battery").await;
    let (_, v) = env.api_json("POST", "/api/v1/enrollments", Some(&admin), json!({ "owner_user_id": ann_id })).await;
    let (url, ca) = (env.server_url(), env.ca_path.to_string_lossy().to_string());
    env.cli_ok(&["login", "--server", &url, "--token", v["enrollment_token"].as_str().unwrap(), "--ca-cert", &ca, "--name", "dev"]).await;
    (ann, bob)
}

/// The page's WebSocket, as a browser on that page opens it (or on a page of `origin`), with
/// `cookie` if any. The status instead, if the handshake is refused.
async fn open(env: &Env, host: &str, cookie: Option<&str>, origin: Option<&str>) -> Result<Socket, StatusCode> {
    let tls = env.connect(host, env.https_port).await;
    let mut req = format!("wss://{host}/ws").into_client_request().unwrap();
    let here = format!("https://{host}");
    req.headers_mut().insert(header::ORIGIN, origin.unwrap_or(&here).parse().unwrap());
    if let Some(cookie) = cookie {
        req.headers_mut().insert(header::COOKIE, cookie.parse().unwrap());
    }
    match tokio_tungstenite::client_async(req, tls).await {
        Ok((ws, _)) => Ok(ws),
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err(resp.status()),
        Err(e) => panic!("{e}"),
    }
}

/// Says hello as `login`: `Ok` once a shell is ready, or the message saying why there is none.
async fn log_in(ws: &mut Socket, login: &str) -> Result<(), Value> {
    ws.send(Message::text(json!({ "type": "hello", "login": login, "cols": 100, "rows": 30 }).to_string())).await.unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(30), ws.next()).await.expect("an answer").expect("open") {
            Ok(Message::Text(t)) => {
                let m: Value = serde_json::from_str(&t).unwrap();
                return if m["type"] == "ready" { Ok(()) } else { Err(m) };
            }
            Ok(_) => {}
            Err(e) => panic!("{e}"),
        }
    }
}

/// Types `line`, then reads until `want` shows (`Ok`, with what was shown) or the session says
/// something else (`Err`: that message, or null if it just closed).
async fn type_and_see(ws: &mut Socket, line: &str, want: &str) -> Result<String, Value> {
    ws.send(Message::binary(format!("{line}\r").into_bytes())).await.unwrap();
    let mut seen = String::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(20), ws.next()).await.unwrap_or_else(|_| panic!("never saw {want:?}: {seen}")) {
            Some(Ok(Message::Binary(b))) => {
                seen.push_str(&String::from_utf8_lossy(&b));
                if seen.contains(want) {
                    return Ok(seen);
                }
            }
            Some(Ok(Message::Text(t))) => return Err(serde_json::from_str(&t).unwrap()),
            Some(Ok(_)) => {}
            _ => return Err(Value::Null),
        }
    }
}

/// `add <port> --ssh --web`: a protected website of its own that the agent serves, where people
/// the tunnel is shared with log in to the machine's sshd with a certificate from the agent's own
/// authority, naming them by the address the server signed them in with. The machine decides who
/// may be which account, and a machine with another host key is not typed into.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_serves_a_terminal_that_logs_in_with_its_own_certificates() {
    let env = Env::new(Tls::DevCa).await;
    let (ann, bob) = people(&env).await;
    let sshd = CertSshd::start().await;
    let port = sshd.port.to_string();

    let t = add_json(&env, &[&port, "--ssh", "--web", "--name", "box", "--tag", "team:dev"]).await;
    assert_eq!((t["status"].as_str(), t["kind"].as_str(), t["up_only"].as_bool()), (Some("ready"), Some("http"), None), "{t}");
    assert_eq!(t["host_key"], sshd.host_key.as_str(), "{t}");
    assert!(t["target"].as_str().is_some_and(|target| target == format!("terminal:ssh://127.0.0.1:{port}")), "{t}");
    let ca = t["ssh_ca"].as_str().expect("the authority's public key").to_string();
    assert!(ca.starts_with("ssh-ed25519 AAAA"), "{ca}");
    let host = hostname(t["public_url"].as_str().unwrap());

    // A website like any other protected one: a sign-in first, and only for people it's shared with.
    assert_eq!(env.tunnel_get(&host, "/", "", true).await.status, StatusCode::SEE_OTHER);
    assert_eq!(open(&env, &host, None, None).await.err().map(|s| s.is_success()), Some(false), "no session without signing in");
    assert!(tunnel_cookie(&env, &host, &bob).await.is_err(), "Bob holds none of its tags");
    let cookie = tunnel_cookie(&env, &host, &ann).await.expect("Ann may open it");
    let page = env.tunnel_get(&host, "/", &cookie, true).await;
    assert!(page.status == 200 && page.body.contains(r#"data-access="login""#) && page.body.contains(r#"placeholder="ann""#), "{}", page.body);
    assert!(!page.body.contains("ssh-ed25519"), "the page holds no key");
    assert_eq!(env.tunnel_get(&host, "/assets/xterm.mjs", &cookie, false).await.status, 200);
    assert_eq!(env.tunnel_get(&host, "/etc/passwd", &cookie, false).await.status, 404);

    // Only from its own page.
    assert_eq!(open(&env, &host, Some(&cookie), Some("https://evil.example")).await.err(), Some(StatusCode::FORBIDDEN));

    // The machine hasn't said Ann may be anyone there: refused, with the line that would say so.
    let mut ws = open(&env, &host, Some(&cookie), None).await.expect("a session for Ann");
    let refused = log_in(&mut ws, "doug").await.expect_err("no account trusts the agent yet");
    let line = format!("cert-authority,principals=\"ann@example.com\" {ca}");
    assert!(refused["code"] == "forbidden" && refused["message"].as_str().unwrap().contains(&line), "{refused}");
    assert!(sshd.logins().is_empty() && !sshd.refused().is_empty() && sshd.refused().iter().all(|r| r.starts_with("doug: ")), "{:?}", sshd.refused());

    // The account's owner adds that line, for Ann and for nobody else.
    sshd.authorize("doug", &line);
    let mut ws = open(&env, &host, Some(&cookie), None).await.unwrap();
    log_in(&mut ws, "doug").await.expect("Ann is doug there now");
    assert!(type_and_see(&mut ws, "whoami", "\r\ndoug\r\n").await.is_ok());
    ws.send(Message::text(json!({ "type": "resize", "cols": 132, "rows": 43 }).to_string())).await.unwrap();
    assert!(type_and_see(&mut ws, "size", "132x43").await.is_ok());
    let logins = sshd.logins();
    assert_eq!((logins.len(), logins[0].account.as_str(), logins[0].principals.as_slice()), (1, "doug", &["ann@example.com".to_string()][..]));
    assert!(logins[0].key_id.starts_with("magicpipes us_") && logins[0].key_id.ends_with(&format!(" {}", t["id"].as_str().unwrap())), "{:?}", logins[0]);
    assert!(logins[0].valid_secs <= 600 && logins[0].extensions == ["permit-pty"], "{:?}", logins[0]);
    // Another account there doesn't trust it, and a name that isn't one never reaches the machine.
    let mut other = open(&env, &host, Some(&cookie), None).await.unwrap();
    assert_eq!(log_in(&mut other, "root").await.expect_err("root has no such line")["code"], "forbidden");
    let mut odd = open(&env, &host, Some(&cookie), None).await.unwrap();
    assert_eq!(log_in(&mut odd, "doug;id").await.expect_err("not a user name")["code"], "invalid_request");
    assert_eq!(sshd.logins().len(), 1);
    // The shell's end is the session's.
    let ended = type_and_see(&mut ws, "exit 3", "no such output").await.expect_err("the session ends");
    assert_eq!((ended["type"].as_str(), ended["code"].as_u64()), (Some("exit"), Some(3)), "{ended}");

    // The machine shows another host key (reinstalled, or something in between): nobody is logged
    // in, until whoever published it runs the same command again and the new key is kept.
    let old_key = sshd.host_key.clone();
    sshd.stop().await;
    let sshd = CertSshd::start_on(port.parse().unwrap()).await;
    sshd.authorize("doug", &line);
    let mut ws = open(&env, &host, Some(&cookie), None).await.unwrap();
    let refused = log_in(&mut ws, "doug").await.expect_err("another host key");
    assert!(refused["code"] == "forbidden" && refused["message"].as_str().unwrap().contains("host key"), "{refused}");
    assert!(sshd.logins().is_empty() && sshd.refused().is_empty(), "nothing was offered to it");
    let again = add_json(&env, &[&port, "--ssh", "--web", "--name", "box"]).await;
    assert_eq!((again["id"].clone(), again["host_key"].as_str(), again["replaced_host_key"].as_str()), (t["id"].clone(), Some(sshd.host_key.as_str()), Some(old_key.as_str())), "{again}");
    assert_eq!(again["ssh_ca"], ca.as_str(), "the authority stays");
    let mut ws = open(&env, &host, Some(&cookie), None).await.unwrap();
    log_in(&mut ws, "doug").await.expect("the new key is the kept one");
    // Removing the tunnel ends the session open on it.
    env.cli_ok(&["remove", "box"]).await;
    let last = type_and_see(&mut ws, "whoami", "no such output").await.expect_err("ended");
    assert!(last.is_null() || last["type"] == "ended", "{last}");
    env.cli_ok(&["agent", "stop"]).await;
}

/// Such a page is never public, takes `--private`, and isn't what `--web` alone or a desktop asks
/// for; and a port that isn't sshd's is refused before anything is published.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_page_is_protected_or_private_and_only_for_sshd() {
    let env = Env::new(Tls::DevCa).await;
    people(&env).await;
    let sshd = CertSshd::start().await;
    let port = sshd.port.to_string();

    // Usage errors, before the agent is asked anything.
    for args in [&["add", &port, "--web"][..], &["add", &port, "--ssh", "--web", "--public"], &["add", &port, "--vnc", "--web", "--public"], &["add", &port, "--rdp", "--web"]] {
        assert_eq!(env.cli(args).await.status.code(), Some(2), "{args:?}");
    }
    // A port where something else answers, or nothing does.
    let app = common::tcp_echo_app().await;
    let out = env.cli(&["add", &app.port.to_string(), "--ssh", "--web", "--name", "not-ssh", "--json"]).await;
    assert_eq!(last_json(&out)["error"]["code"], "local_unreachable", "{}", String::from_utf8_lossy(&out.stdout));
    assert!(env.cli_json(&["list", "--json"]).await["tunnels"].as_array().unwrap().is_empty(), "nothing was published");

    // Private: only through `magicpipes up`, so the public listener answers as for a name nobody
    // has, which is not at all.
    let t = add_json(&env, &[&port, "--ssh", "--web", "--private", "--name", "vault"]).await;
    assert_eq!((t["status"].as_str(), t["up_only"].as_bool(), t["visibility"].as_str()), (Some("ready"), Some(true), Some("private")), "{t}");
    let host = hostname(t["public_url"].as_str().unwrap());
    assert!(env.try_connect(&host, env.https_port).await.is_err(), "no page, and no sign-in, from outside");
    assert!(env.try_connect(&format!("ghost.{}", common::BASE), env.https_port).await.is_err(), "the control");
    // And it stays so: `--protected` over it is refused.
    let out = env.cli(&["add", &port, "--ssh", "--web", "--protected", "--name", "vault", "--json"]).await;
    assert!(!out.status.success() && last_json(&out)["error"]["message"].as_str().unwrap().contains("remove it first"), "{}", String::from_utf8_lossy(&out.stdout));
    env.cli_ok(&["agent", "stop"]).await;
}

// ---- docs/test-plans/agent-served-terminal.md, case by case ---------------------------------
//
// Each test below says which of the plan's cases it covers. A case whose "Expect" doesn't hold is
// a finding: it is noted with what was seen and the test goes on, so that one finding doesn't hide
// the next, and the test fails at its end with all of them. `assert!` is only for what a test
// needs before it can ask its question at all.

/// What a test found against the plan.
#[derive(Default)]
struct Findings(Vec<String>);

impl Findings {
    fn note(&mut self, id: &str, holds: bool, what: String) {
        if !holds {
            eprintln!("FINDING {id}: {what}");
            self.0.push(format!("{id}: {what}"));
        }
    }

    fn done(self) {
        assert!(self.0.is_empty(), "{} of the plan's expectations do not hold:\n{}", self.0.len(), self.0.join("\n"));
    }
}

/// `expect!(findings, "A1", holds, "what was seen: {}", …)`: the plan's case `A1` expects `holds`.
macro_rules! expect {
    ($f:expr, $id:expr, $holds:expr, $($what:tt)+) => {{
        let holds: bool = $holds;
        $f.note($id, holds, format!($($what)+));
    }};
}

/// Something seen that the plan doesn't decide, for the report (`--nocapture` shows it).
fn observed(id: &str, what: impl std::fmt::Display) {
    eprintln!("NOTE {id}: {what}");
}

/// Someone with an account on the server, signed in to its pages.
struct Who {
    id: String,
    email: &'static str,
    cookie: String,
}

/// Ann, who holds `team:dev` and owns the machine the test's agent runs on (`dev`); Bob, who holds
/// no tag; Cy, who holds `team:dev` too.
struct Cast {
    admin: String,
    ann: Who,
    bob: Who,
    cy: Who,
}

/// The cast, with Ann's machine enrolled: `machine` adds to what its enrollment says.
async fn cast(env: &Env, machine: Value) -> Cast {
    let admin = env.admin_token();
    let (s, v) = env.api_json("POST", "/api/v1/tags", Some(&admin), json!({ "name": "team:dev" })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut people = Vec::new();
    for (email, tags) in [("ann@example.com", &["team:dev"][..]), ("bob@example.com", &[]), ("cy@example.com", &["team:dev"])] {
        let (s, v) = env.api_json("POST", "/api/v1/users", Some(&admin), json!({ "email": email, "password": "correct horse battery" })).await;
        assert_eq!(s, StatusCode::CREATED, "{email}: {v}");
        let id = v["user"]["id"].as_str().unwrap().to_string();
        let (s, v) = env.api_json("PATCH", &format!("/api/v1/users/{id}"), Some(&admin), json!({ "tags": tags })).await;
        assert_eq!(s, StatusCode::OK, "{email}: {v}");
        people.push(Who { id, email, cookie: sign_in(env, email, "correct horse battery").await });
    }
    let (cy, bob, ann) = (people.pop().unwrap(), people.pop().unwrap(), people.pop().unwrap());
    let mut body = json!({ "owner_user_id": ann.id });
    body.as_object_mut().unwrap().extend(machine.as_object().cloned().unwrap_or_default());
    let (s, v) = env.api_json("POST", "/api/v1/enrollments", Some(&admin), body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (url, ca) = (env.server_url(), env.ca_path.to_string_lossy().to_string());
    env.cli_ok(&["login", "--server", &url, "--token", v["enrollment_token"].as_str().unwrap(), "--ca-cert", &ca, "--name", "dev"]).await;
    Cast { admin, ann, bob, cy }
}

/// Another machine of Ann's: a home and an agent of its own, which is stopped when this goes.
struct Machine {
    home: std::path::PathBuf,
    vars: Vec<(String, String)>,
}

impl Machine {
    async fn enroll(env: &Env, cast: &Cast, name: &str) -> Machine {
        let (s, v) = env.api_json("POST", "/api/v1/enrollments", Some(&cast.admin), json!({ "owner_user_id": cast.ann.id })).await;
        assert_eq!(s, StatusCode::CREATED, "{name}: {v}");
        let home = env.root.join(name);
        std::fs::create_dir_all(&home).unwrap();
        let socket = common::os::socket(&home.join("a.sock")).to_string_lossy().into_owned();
        let m = Machine { vars: vec![("MAGICPIPES_HOME".into(), home.to_string_lossy().into_owned()), ("MAGICPIPES_SOCKET".into(), socket)], home };
        let (url, ca) = (env.server_url(), env.ca_path.to_string_lossy().to_string());
        let out = m.cli(env, &["login", "--server", &url, "--token", v["enrollment_token"].as_str().unwrap(), "--ca-cert", &ca, "--name", name]).await;
        assert!(out.status.success(), "login on {name}: {}", said(&out));
        m
    }

    /// `magicpipes <args>` on this machine.
    async fn cli(&self, env: &Env, args: &[&str]) -> std::process::Output {
        let vars: Vec<(&str, &str)> = self.vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        env.cli_from(&common::bin("magicpipes"), &vars, args).await
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if let Some(pid) = std::fs::read_to_string(self.home.join("agent.pid")).ok().and_then(|p| p.trim().parse().ok()) {
            common::os::stop(pid);
        }
    }
}

/// What a command printed as JSON, null if it is none: all of it, or its last line (for `--json`,
/// the error).
fn answer(out: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).or_else(|_| serde_json::from_str(stdout.lines().last().unwrap_or_default())).unwrap_or(Value::Null)
}

/// How a command ended and what it printed, for a finding.
fn said(out: &std::process::Output) -> String {
    format!("exit code {:?}; stdout: {}; stderr: {}", out.status.code(), String::from_utf8_lossy(&out.stdout).trim(), String::from_utf8_lossy(&out.stderr).trim())
}

/// The tunnel called `name` in a list of them (`list --json`, `GET /api/v1/tunnels`, Apps), or null.
fn named(list: &Value, name: &str) -> Value {
    list.as_array().and_then(|all| all.iter().find(|t| t["name"] == name)).cloned().unwrap_or(Value::Null)
}

/// The line an account's owner adds to `authorized_keys` to let `who` in with certificates from
/// the authority `ca`.
fn trust(ca: &str, who: &[&str]) -> String {
    format!("cert-authority,principals=\"{}\" {ca}", who.join(","))
}

/// What the machine has seen of anyone: logins it let in and certificates it turned away.
fn reached(sshd: &CertSshd) -> (usize, usize) {
    (sshd.logins().len(), sshd.refused().len())
}

/// Waits until `f` holds, for at most `within`: whether it did.
async fn until<F, Fut>(within: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + within;
    loop {
        if f().await {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A WebSocket handshake for `/ws` on a connection to `host`, as its own page makes it (or a page
/// of `origin`), with `cookie` and `more` request headers. The socket, or why there is none: the
/// status of a refused handshake, as `"403"`.
async fn upgrade(tls: tokio_rustls::client::TlsStream<tokio::net::TcpStream>, host: &str, cookie: Option<&str>, origin: Option<&str>, more: &[(&str, &str)]) -> Result<Socket, String> {
    let mut req = format!("wss://{host}/ws").into_client_request().unwrap();
    let here = format!("https://{host}");
    req.headers_mut().insert(header::ORIGIN, origin.unwrap_or(&here).parse().unwrap());
    if let Some(cookie) = cookie {
        req.headers_mut().insert(header::COOKIE, cookie.parse().unwrap());
    }
    for (name, value) in more {
        req.headers_mut().append(http::HeaderName::from_bytes(name.as_bytes()).unwrap(), value.parse().unwrap());
    }
    match tokio::time::timeout(Duration::from_secs(30), tokio_tungstenite::client_async(req, tls)).await {
        Err(_) => Err("no answer to the handshake in 30 s".into()),
        Ok(Ok((ws, _))) => Ok(ws),
        Ok(Err(tokio_tungstenite::tungstenite::Error::Http(resp))) => Err(resp.status().as_u16().to_string()),
        Ok(Err(e)) => Err(format!("handshake: {e}")),
    }
}

/// [`upgrade`] at the tunnel's public address.
async fn open_with(env: &Env, host: &str, cookie: Option<&str>, origin: Option<&str>, more: &[(&str, &str)]) -> Result<Socket, String> {
    let tls = env.try_connect(host, env.https_port).await.map_err(|e| format!("no TLS connection: {e}"))?;
    upgrade(tls, host, cookie, origin, more).await
}

/// The next thing a session's page is told: a message (`ready`, `exit`, `ended`, `error`), null
/// when the socket closes without one, or `None` when nothing is said within `within`.
async fn told(ws: &mut Socket, within: Duration) -> Option<Value> {
    let deadline = Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => return None,
            Ok(Some(Ok(Message::Text(t)))) => return Some(serde_json::from_str(&t).unwrap_or(Value::Null)),
            Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => return Some(Value::Null),
            Ok(Some(Ok(_))) => {}
        }
    }
}

/// [`told`], in words for a finding.
fn in_words(told: &Option<Value>) -> String {
    match told {
        None => "nothing: the session is still open".into(),
        Some(Value::Null) => "the socket closed without a message".into(),
        Some(m) => m.to_string(),
    }
}

/// Says hello as `login` and gives the answer: `ready`, or what the session ended with instead.
async fn hello(ws: &mut Socket, login: &str) -> Value {
    if let Err(e) = ws.send(Message::text(json!({ "type": "hello", "login": login, "cols": 100, "rows": 30 }).to_string())).await {
        return json!({ "type": "the hello could not be sent", "why": e.to_string() });
    }
    told(ws, Duration::from_secs(40)).await.unwrap_or_else(|| json!({ "type": "no answer to the hello in 40 s" }))
}

/// A new session as `login` for whoever `cookie` is: the socket once a shell is ready, or what
/// was said instead (a refused handshake as `{"type":"no socket","why":…}`).
async fn ask(env: &Env, host: &str, cookie: &str, login: &str) -> Result<Socket, Value> {
    let mut ws = open_with(env, host, Some(cookie), None, &[]).await.map_err(|why| json!({ "type": "no socket", "why": why }))?;
    let answer = hello(&mut ws, login).await;
    if answer["type"] == "ready" { Ok(ws) } else { Err(answer) }
}

/// [`ask`], when the answer is what matters: `{"type":"ready"}`, or why there is no session.
async fn asked(env: &Env, host: &str, cookie: &str, login: &str) -> Value {
    ask(env, host, cookie, login).await.err().unwrap_or_else(|| json!({ "type": "ready" }))
}

/// Types `line` and reads output until `want` shows: all that was shown, or what happened instead.
async fn typed(ws: &mut Socket, line: &str, want: &str) -> Result<String, String> {
    ws.send(Message::binary(format!("{line}\r").into_bytes())).await.map_err(|e| format!("could not type: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut seen = String::new();
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => return Err(format!("never showed {want:?} in 20 s, only {seen:?}")),
            Ok(Some(Ok(Message::Binary(b)))) => {
                seen.push_str(&String::from_utf8_lossy(&b));
                if seen.contains(want) {
                    return Ok(seen);
                }
            }
            Ok(Some(Ok(Message::Text(t)))) => return Err(format!("the session said {t} after showing {seen:?}")),
            Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => return Err(format!("the socket closed after showing {seen:?}")),
            Ok(Some(Ok(_))) => {}
        }
    }
}

/// What someone outside gets at `host`, over TLS and on the plain HTTP port, with the name itself
/// left out so that two names' answers can be compared.
async fn outside(env: &Env, host: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let get = format!("GET / HTTP/1.1\r\nHost: {host}\r\nAccept: text/html\r\nConnection: close\r\n\r\n");
    let brief = |got: &[u8]| {
        let text = String::from_utf8_lossy(got).replace(host, "HOST");
        let header = |name: &str| text.lines().find(|l| l.to_ascii_lowercase().starts_with(name)).unwrap_or_default().to_string();
        format!("{} [{}] [{}]", text.lines().next().unwrap_or("no answer"), header("x-magicpipes-error"), header("location"))
    };
    let mut got = Vec::new();
    let tls = match env.try_connect(host, env.https_port).await {
        Ok(mut s) => {
            let _ = s.write_all(get.as_bytes()).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await;
            brief(&got)
        }
        Err(_) => "no TLS connection".to_string(),
    };
    got.clear();
    let plain = match tokio::net::TcpStream::connect(("127.0.0.1", env.http_port)).await {
        Ok(mut s) => {
            let _ = s.write_all(get.as_bytes()).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut got)).await;
            brief(&got)
        }
        Err(_) => "no connection".to_string(),
    };
    format!("https: {tls}; http: {plain}")
}

/// A TLS connection to `at` that names `host` and trusts only `ca_pem`: how a program told the
/// name reaches a website through `up --no-admin`.
async fn connect_at(at: std::net::SocketAddr, host: &str, ca_pem: &str) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(c.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connecting = async {
        let tcp = tokio::net::TcpStream::connect(at).await.map_err(|e| format!("connect: {e}"))?;
        let name = rustls_pki_types::ServerName::try_from(host.to_string()).unwrap();
        tokio_rustls::TlsConnector::from(Arc::new(tls)).connect(name, tcp).await.map_err(|e| format!("handshake: {e}"))
    };
    tokio::time::timeout(Duration::from_secs(20), connecting).await.unwrap_or_else(|_| Err("timed out".into()))
}

/// The line `magicpipes up --json` prints once its apps can be reached; null if it prints none
/// within a minute.
async fn up_line(child: &mut tokio::process::Child) -> Value {
    use tokio::io::AsyncBufReadExt;
    let mut line = String::new();
    let mut stdout = tokio::io::BufReader::new(child.stdout.as_mut().unwrap());
    let _ = tokio::time::timeout(Duration::from_secs(60), stdout.read_line(&mut line)).await;
    serde_json::from_str(&line).unwrap_or(Value::Null)
}

/// Whether `hay` holds `needle` anywhere.
fn holds(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Every file under `dir`, with its bytes.
fn files_under(dir: &std::path::Path, into: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_under(&path, into);
        } else if let Ok(bytes) = std::fs::read(&path) {
            into.push((path, bytes));
        }
    }
}

/// Plan A1, A3, A4, A8, A9, A10 and A11, and E1 as the agent's own folder shows it: publishing a
/// terminal page on a server with no SSH gateway. Usage errors publish nothing; the tunnel is a
/// protected website with the agent's authority and the machine's host key; a second `add` is the
/// same tunnel; a port that isn't sshd's leaves nothing behind; Apps lists it among terminals at
/// its own address; and it comes back with the same authority when the agent starts again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_a_publishing_a_terminal_page() {
    let mut f = Findings::default();
    // A10: `Env::new` configures no `[ssh]` gateway (the control is further down).
    let env = Env::new(Tls::DevCa).await;
    let cast = cast(&env, json!({})).await;
    let sshd = CertSshd::start().await;
    let port = sshd.port.to_string();
    let dir = env.root.to_string_lossy().to_string();
    let tunnels = || async { env.api("GET", "/api/v1/tunnels", Some(&cast.admin)).await.1["tunnels"].clone() };

    // A3: each a usage error, before anything is published.
    let usage: [&[&str]; 11] = [
        &["add", &port, "--ssh", "--web", "--public"],
        &["add", &port, "--web"],
        &["add", &port, "--tcp", "--web"],
        &["add", &port, "--rdp", "--web"],
        &["add", "--serve", &dir, "--web"],
        &["add", "--shell", "--web"],
        // And with `--ssh` beside them.
        &["add", &port, "--ssh", "--web", "--tcp"],
        &["add", &port, "--ssh", "--web", "--rdp"],
        &["add", &port, "--ssh", "--web", "--vnc"],
        &["add", "--ssh", "--web", "--serve", &dir],
        &["add", "--ssh", "--web", "--shell"],
    ];
    for args in usage {
        let out = env.cli(args).await;
        expect!(f, "A3", out.status.code() == Some(2), "{args:?} is no usage error: {}", said(&out));
    }
    let published = tunnels().await;
    expect!(f, "A3", published.as_array().is_some_and(|t| t.is_empty()), "a refused command published something: {published}");

    // A1 (and A10: it works here).
    let t = add_json(&env, &[&port, "--ssh", "--web", "--name", "box"]).await;
    let url = t["public_url"].as_str().unwrap_or_default().to_string();
    let at = format!("https://box.{}", common::BASE);
    expect!(f, "A1", t["status"] == "ready" && t["kind"] == "http", "status and kind: {t}");
    expect!(f, "A1", url == at || url.starts_with(&format!("{at}:")), "public_url isn't an {at} address: {t}");
    expect!(f, "A1", t["visibility"] == "protected", "visibility: {t}");
    let ca = t["ssh_ca"].as_str().unwrap_or_default().to_string();
    expect!(f, "A1", ca.starts_with("ssh-ed25519 AAAA"), "ssh_ca is no ssh-ed25519 public key: {t}");
    expect!(f, "A1", t["host_key"] == sshd.host_key.as_str(), "host_key is {}; the machine's is {}", t["host_key"], sshd.host_key);
    let list = env.cli_json(&["list", "--json"]).await;
    let listed = named(&list["tunnels"], "box");
    expect!(f, "A1", list["tunnels"].as_array().is_some_and(|all| all.len() == 1) && listed["id"] == t["id"] && listed["kind"] == "http", "list --json: {list}");
    expect!(f, "A1", listed["public_url"] == t["public_url"] && listed["visibility"] == "protected", "list --json: {listed}");
    let target = listed["target"].as_str().unwrap_or_default();
    expect!(f, "A1", target.contains("terminal") && target.contains(&format!("127.0.0.1:{port}")), "the listed target doesn't say it is a terminal for that sshd: {listed}");
    observed("A1", format!("list --json says target {target:?}"));
    // A10's control: this server does have no gateway, which a plain `--ssh` tunnel needs.
    let out = env.cli(&["add", &port, "--ssh", "--name", "gateway-box", "--json"]).await;
    expect!(f, "A10", answer(&out)["error"]["code"] == "ssh_disabled", "the control: this server was meant to have no SSH gateway, yet a plain --ssh tunnel gave {}", said(&out));
    expect!(f, "A10", t["status"] == "ready", "on a server with no gateway: {t}");

    // E1, as far as the agent's own folder shows it: the authority is a file there, an OpenSSH
    // private key of which `ssh_ca` is the public half, for its owner only.
    let file = env.home().join("ssh-user-ca");
    let text = std::fs::read_to_string(&file).unwrap_or_default();
    expect!(f, "E1", text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"), "{} is no OpenSSH private key (or isn't there)", file.display());
    let public = russh::keys::PrivateKey::from_openssh(&text).ok().and_then(|key| key.public_key().to_openssh().ok()).unwrap_or_default();
    let blob = |line: &str| line.split_whitespace().nth(1).unwrap_or_default().to_string();
    expect!(f, "E1", !blob(&ca).is_empty() && blob(&public) == blob(&ca), "ssh_ca ({ca}) isn't the public half of the key in the file ({public})");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
        expect!(f, "E1", mode == 0o600, "the file's mode is {mode:o}");
    }
    #[cfg(windows)]
    {
        // Windows has no mode: nobody but the owner, the system and administrators is named in
        // its access list. (Here that is also what the test's folder gives every file in it.)
        let acl = String::from_utf8_lossy(&std::process::Command::new("icacls.exe").arg(&file).output().unwrap().stdout).into_owned();
        expect!(f, "E1", acl.contains(":(") && !["Everyone", r"BUILTIN\Users", "Authenticated Users"].iter().any(|group| acl.contains(group)), "the file's access list: {acl}");
    }

    // A8: the same command again is the same tunnel.
    let again = add_json(&env, &[&port, "--ssh", "--web", "--name", "box"]).await;
    expect!(f, "A8", again["id"] == t["id"] && again["ssh_ca"] == t["ssh_ca"], "the second add: {again}; the first: {t}");
    expect!(f, "A8", again.get("replaced_host_key").is_none() && again["host_key"] == t["host_key"], "the second add: {again}");
    let list = env.cli_json(&["list", "--json"]).await;
    expect!(f, "A8", list["tunnels"].as_array().is_some_and(|all| all.len() == 1), "list --json after the second add: {list}");

    // A4: something that isn't SSH listens (an echo server, a web app), or nothing does.
    let (echo, web) = (common::tcp_echo_app().await, common::http_app(Arc::new(tokio::sync::Notify::new())).await);
    for (what, at) in [("an echo server", echo.port), ("a web app", web.port), ("a port nothing listens on", common::free_port())] {
        let out = env.cli(&["add", &at.to_string(), "--ssh", "--web", "--name", "stray", "--json"]).await;
        expect!(f, "A4", !out.status.success() && answer(&out)["error"]["code"] == "local_unreachable", "{what}: {}", said(&out));
        let list = env.cli_json(&["list", "--json"]).await;
        expect!(f, "A4", list["tunnels"].as_array().is_some_and(|all| all.len() == 1 && all[0]["name"] == "box"), "{what}: list --json afterwards: {list}");
        let published = tunnels().await;
        expect!(f, "A4", named(&published, "stray").is_null(), "{what}: the server has a tunnel for it: {published}");
    }

    // A11: Apps, as Cy, once it is shared with `team:dev`.
    let shared = add_json(&env, &[&port, "--ssh", "--web", "--name", "box", "--tag", "team:dev"]).await;
    assert_eq!(shared["id"], t["id"], "sharing it is the same tunnel: {shared}");
    let token = api_token(&env, &cast.cy.cookie, "apps").await;
    let (status, apps) = env.api("GET", "/api/v1/apps", Some(&token)).await;
    let app = named(&apps["apps"], "box");
    expect!(f, "A11", app["category"] == "terminal", "GET /api/v1/apps as Cy ({status}): {apps}");
    expect!(f, "A11", app["url"] == t["public_url"] && app.get("command").is_none(), "what it opens isn't its own address {url}: {app}");
    let page = env.ui("/?show=terminal", Some(&cast.cy.cookie), None).await;
    expect!(f, "A11", page.status == 200 && page.html.contains(&format!(r#"href="{url}""#)), "the Apps page's terminals don't open {url}: {} {}", page.status, page.html);
    expect!(f, "A11", !page.html.contains("/terminal/box"), "the Apps page opens the server's own terminal for it");
    let page = env.ui("/?show=web", Some(&cast.cy.cookie), None).await;
    expect!(f, "A11", page.status == 200 && !page.html.contains(&format!(r#"href="{url}""#)), "the Apps page lists it among web apps");

    // A9: the agent stops and starts again.
    let host = hostname(&url);
    let cookie = tunnel_cookie(&env, &host, &cast.ann.cookie).await.expect("Ann may open her own terminal");
    sshd.authorize("doug", &trust(&ca, &[cast.ann.email]));
    let before = ask(&env, &host, &cookie, "doug").await.err();
    assert!(before.is_none(), "A9 needs a session that works before the agent stops: {before:?}");
    let key = std::fs::read(&file).unwrap_or_default();
    env.cli_ok(&["agent", "stop"]).await;
    env.cli_ok(&["agent", "start"]).await;
    let back = until(Duration::from_secs(60), || async { env.tunnel_get(&host, "/", &cookie, true).await.status == 200 }).await;
    let list = env.cli_json(&["list", "--json"]).await;
    let listed = named(&list["tunnels"], "box");
    expect!(f, "A9", back, "the page didn't come back within 60 s of the agent starting: list --json says {list}");
    expect!(f, "A9", listed["id"] == t["id"] && listed["visibility"] == "protected" && listed["target"] == target, "the tunnel after the restart: {list}");
    expect!(f, "A9", env.tunnel_get(&host, "/", "", true).await.status == StatusCode::SEE_OTHER, "it isn't behind a sign-in after the restart");
    expect!(f, "A9", !key.is_empty() && std::fs::read(&file).unwrap_or_default() == key, "the authority's file changed over the restart");
    // The line made from the first add's `ssh_ca` still lets Ann in, with no other `add`; and an
    // account without one is told the same authority.
    let after = ask(&env, &host, &cookie, "doug").await.err();
    expect!(f, "A9", after.is_none(), "a session after the restart, without another add: {after:?}");
    let no = asked(&env, &host, &cookie, "root").await;
    expect!(f, "A9", no["message"].as_str().is_some_and(|m| m.contains(&ca)), "the authority after the restart isn't {ca}: {no}");

    env.cli_ok(&["agent", "stop"]).await;
    f.done();
}

/// Plan A2 and A7: never public. On a machine whose new tunnels are public unless told otherwise,
/// a terminal page is protected all the same; and `add --ssh --web` over a public website's name
/// doesn't leave a terminal page at a public address, whether it is refused or goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_a_a_terminal_page_is_never_public() {
    let mut f = Findings::default();
    let env = Env::new(Tls::DevCa).await;
    let cast = cast(&env, json!({ "allow_public": true, "default_private": false })).await;
    let sshd = CertSshd::start().await;
    let port = sshd.port.to_string();
    let tunnels = || async { env.api("GET", "/api/v1/tunnels", Some(&cast.admin)).await.1["tunnels"].clone() };

    // The control, and A7's website: here a tunnel is public when nothing else is said.
    let web = common::http_app(Arc::new(tokio::sync::Notify::new())).await;
    let site = add_json(&env, &[&web.port.to_string(), "--name", "site"]).await;
    let site_host = hostname(site["public_url"].as_str().unwrap());
    let open = env.tunnel_get(&site_host, "/", "", true).await;
    assert!(site["visibility"] == "public" && open.status == 200, "A2 and A7 need a machine whose tunnels are public by default: {site}, GET / {}", open.status);

    // A2
    let t = add_json(&env, &[&port, "--ssh", "--web", "--name", "box"]).await;
    expect!(f, "A2", t["visibility"] == "protected", "where tunnels are public by default: {t}");
    let host = hostname(t["public_url"].as_str().unwrap());
    let page = env.tunnel_get(&host, "/", "", true).await;
    expect!(f, "A2", page.status == StatusCode::SEE_OTHER && !page.body.contains("data-access"), "GET / without signing in: {} {}", page.status, page.body);
    let kept = named(&tunnels().await, "box");
    expect!(f, "A2", kept["visibility"] == "protected", "the server's record of it: {kept}");
    let nobody = open_with(&env, &host, None, None, &[]).await;
    expect!(f, "A2", nobody.is_err(), "a WebSocket opened without signing in");

    // A7
    let out = env.cli(&["add", &port, "--ssh", "--web", "--name", "site", "--json"]).await;
    let (result, kept) = (answer(&out), named(&tunnels().await, "site"));
    if out.status.success() {
        observed("A7", format!("the command went through: {result}"));
        expect!(f, "A7", result["visibility"] == "protected" && kept["visibility"] == "protected", "it went through and the tunnel is: {result}; on the server: {kept}");
    } else {
        observed("A7", format!("the command was refused: {}", result["error"]));
        expect!(f, "A7", kept["target"].as_str().is_some_and(|target| !target.starts_with("terminal:")), "it was refused, yet the server's record of site is: {kept}");
    }
    // In no case is a terminal page served at a public address.
    let page = env.tunnel_get(&site_host, "/", "", true).await;
    expect!(f, "A7", !(page.status == 200 && (page.body.contains("data-access") || page.body.contains("xterm"))), "a terminal page for anyone at {site_host}: {}", page.body);
    let nobody = open_with(&env, &site_host, None, None, &[]).await;
    expect!(f, "A7", nobody.is_err(), "a WebSocket opened at {site_host}/ws for nobody");
    let all = tunnels().await;
    for t in all.as_array().into_iter().flatten() {
        let terminal = t["target"].as_str().is_some_and(|target| target.starts_with("terminal:"));
        expect!(f, "A7", !(terminal && t["visibility"] != "protected" && t["visibility"] != "private"), "a public terminal page on the server: {t}");
    }

    env.cli_ok(&["agent", "stop"]).await;
    f.done();
}

/// Plan B1 to B9 and B11: who gets a session. Nobody without signing in, nobody without one of
/// the tunnel's tags, and nobody from another origin's page; someone it is shared with only as an
/// account whose owner trusts the agent's certificates for their address, which is the one the
/// server signed them in with whatever headers they send; a login that isn't a user name, or a
/// first message that isn't a hello, never reaches the machine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_b_who_gets_a_session() {
    let mut f = Findings::default();
    let env = Env::new(Tls::DevCa).await;
    let cast = cast(&env, json!({})).await;
    let sshd = CertSshd::start().await;
    let port = sshd.port.to_string();
    let t = add_json(&env, &[&port, "--ssh", "--web", "--name", "box", "--tag", "team:dev"]).await;
    let (host, ca, id) = (hostname(t["public_url"].as_str().unwrap()), t["ssh_ca"].as_str().unwrap().to_string(), t["id"].as_str().unwrap().to_string());
    // B2's control: an ordinary protected website with the same tag.
    let web = common::http_app(Arc::new(tokio::sync::Notify::new())).await;
    let wiki = add_json(&env, &[&web.port.to_string(), "--name", "wiki", "--tag", "team:dev"]).await;
    let wiki_host = hostname(wiki["public_url"].as_str().unwrap());
    assert_eq!(wiki["visibility"], "protected", "{wiki}");
    let management = format!("https://{}:{}/", env.mgmt_host, env.mgmt_port);

    // B1: not signed in.
    let page = env.tunnel_get(&host, "/", "", true).await;
    let sent_to_sign_in = page.status == StatusCode::SEE_OTHER && page.location.as_deref().is_some_and(|l| l.starts_with(&management));
    expect!(f, "B1", sent_to_sign_in && !page.body.contains("data-access"), "GET / signed out: {} to {:?}", page.status, page.location);
    let nobody = open_with(&env, &host, None, None, &[]).await;
    expect!(f, "B1", nobody.is_err(), "a WebSocket opened for someone who hasn't signed in");
    observed("B1", format!("the WebSocket handshake without a cookie was answered {:?}", nobody.as_ref().err()));
    drop(nobody);
    expect!(f, "B1", reached(&sshd) == (0, 0), "something reached the machine: {:?} {:?}", sshd.logins(), sshd.refused());

    // B2: signed in, with none of its tags.
    let (refused, control) = (tunnel_cookie(&env, &host, &cast.bob.cookie).await, tunnel_cookie(&env, &wiki_host, &cast.bob.cookie).await);
    let statuses = (refused.as_ref().err().map(|page| page.status), control.as_ref().err().map(|page| page.status));
    expect!(f, "B2", refused.is_err(), "Bob, who holds none of its tags, was let in to the page");
    expect!(f, "B2", statuses.0 == statuses.1, "Bob is refused {:?} here and {:?} at an ordinary protected website", statuses.0, statuses.1);
    // Neither his management session nor a cookie he made up opens a session.
    for (what, cookie) in [("his management session's cookie", cast.bob.cookie.as_str()), ("a cookie he made up", "__Host-mp_tunnel=made-up")] {
        let ws = open_with(&env, &host, Some(cookie), None, &[]).await;
        expect!(f, "B2", ws.is_err(), "a WebSocket opened for Bob with {what}");
    }
    let log = env.agent_log();
    expect!(f, "B2", !log.contains(cast.bob.email) && !log.contains(&cast.bob.id), "the agent's log names Bob");
    expect!(f, "B2", reached(&sshd) == (0, 0), "something reached the machine: {:?} {:?}", sshd.logins(), sshd.refused());

    // B3: shared with, and the account has no trust line.
    let cookie = tunnel_cookie(&env, &host, &cast.ann.cookie).await.expect("Ann, who holds its tag, may open it");
    let page = env.tunnel_get(&host, "/", &cookie, true).await;
    expect!(f, "B3", page.status == 200 && page.body.contains(r#"data-access="login""#), "the page for Ann: {} {}", page.status, page.body);
    let ann_line = trust(&ca, &[cast.ann.email]);
    let no = asked(&env, &host, &cookie, "doug").await;
    expect!(f, "B3", no["type"] == "error" && no["code"] == "forbidden", "an account with no trust line: {no}");
    expect!(f, "B3", no["message"].as_str().is_some_and(|m| m.contains(&ann_line)), "the message doesn't hold the exact line {ann_line:?}: {no}");
    expect!(f, "B3", sshd.logins().is_empty(), "the machine let someone in: {:?}", sshd.logins());

    // B4: the account's owner adds that line.
    sshd.authorize("doug", &ann_line);
    match ask(&env, &host, &cookie, "doug").await {
        Ok(mut ws) => {
            let who = typed(&mut ws, "whoami", "\r\ndoug\r\n").await;
            expect!(f, "B4", who.is_ok(), "whoami: {who:?}");
        }
        Err(no) => expect!(f, "B4", false, "with the line in place: {no}"),
    }
    let logins = sshd.logins();
    expect!(f, "B4", logins.len() == 1, "the machine's logins: {logins:?}");
    if let Some(login) = logins.last() {
        expect!(f, "B4", login.account == "doug" && login.principals == [cast.ann.email], "the account and the certificate's principals: {login:?}");
        expect!(f, "B4", login.valid_secs > 0 && login.valid_secs <= 600, "the certificate is good for {} s", login.valid_secs);
        expect!(f, "B4", login.extensions == ["permit-pty"], "the certificate's extensions: {:?}", login.extensions);
        expect!(f, "B4", login.key_id.contains(&cast.ann.id) && login.key_id.contains(&id), "the key id {:?} doesn't name user {} and tunnel {id}", login.key_id, cast.ann.id);
    }

    // B2's control: the agent's log does name someone whose session it served, and still not Bob.
    let log = env.agent_log();
    expect!(f, "B2", log.contains(cast.ann.email) && !log.contains(cast.bob.email), "the control: the agent's log should name Ann, whose session it served, and not Bob");

    // B5: another account, with no line for her.
    let no = asked(&env, &host, &cookie, "root").await;
    expect!(f, "B5", no["type"] == "error" && no["code"] == "forbidden", "Ann as root: {no}");
    expect!(f, "B5", sshd.logins().len() == logins.len(), "the machine's logins: {:?}", sshd.logins());

    // B6: a second person, shared with, whose address isn't in the line.
    let cy = tunnel_cookie(&env, &host, &cast.cy.cookie).await.expect("Cy, who holds its tag, may open it");
    let no = asked(&env, &host, &cy, "doug").await;
    expect!(f, "B6", no["type"] == "error" && no["code"] == "forbidden", "Cy as doug, whose line names only Ann: {no}");
    expect!(f, "B6", sshd.logins().len() == logins.len(), "the machine's logins: {:?}", sshd.logins());
    sshd.forget("doug");
    sshd.authorize("doug", &trust(&ca, &[cast.ann.email, cast.cy.email]));
    match ask(&env, &host, &cy, "doug").await {
        Ok(_) => {
            let login = sshd.logins().last().cloned();
            let as_himself = login.as_ref().is_some_and(|l| l.account == "doug" && l.principals == [cast.cy.email] && l.key_id.contains(&cast.cy.id));
            expect!(f, "B6", as_himself, "Cy's login isn't as himself: {login:?}");
        }
        Err(no) => expect!(f, "B6", false, "with his address added to the line: {no}"),
    }
    let ann_still = ask(&env, &host, &cookie, "doug").await.err();
    expect!(f, "B6", ann_still.is_none(), "Ann, the other address in the line: {ann_still:?}");

    // B7: logins that aren't user names.
    let was = reached(&sshd);
    let (long, longer) = ("a".repeat(33), "a".repeat(200));
    for login in ["", "doug;id", "../x", long.as_str(), longer.as_str(), "doug smith", "doug\nroot", "doug\n", "-oProxyCommand=id"] {
        let no = asked(&env, &host, &cookie, login).await;
        expect!(f, "B7", no["type"] == "error" && no["code"] == "invalid_request", "login {login:?}: {no}");
    }
    expect!(f, "B7", reached(&sshd) == was, "something reached the machine: logins {:?}, refused {:?}", sshd.logins(), sshd.refused());
    // The control: the longest user name there is does reach it, where no account has it.
    let no = asked(&env, &host, &cookie, &"a".repeat(32)).await;
    let now = reached(&sshd);
    expect!(f, "B7", no["code"] == "forbidden" && now.0 == was.0 && now.1 > was.1, "the control, a login of 32 characters, should reach the machine and be turned away there: {no}");

    // B8: Ann sends identity headers of her own. An account trusts the address she sends, so a
    // certificate naming it would be let in and show among the logins.
    sshd.authorize("boss", &trust(&ca, &["root@example.com"]));
    for (how, names) in [("beside the server's", ["X-MagicPipes-User", "X-MagicPipes-User-Id"]), ("with underscores", ["X_MagicPipes_User", "X_MagicPipes_User_Id"])] {
        let forged = [(names[0], "root@example.com"), (names[1], "us_root")];
        match open_with(&env, &host, Some(&cookie), None, &forged).await {
            Ok(mut ws) => {
                let no = hello(&mut ws, "boss").await;
                let hers = no["message"].as_str().is_some_and(|m| m.contains(&ann_line));
                expect!(f, "B8", no["type"] == "error" && no["code"] == "forbidden" && hers, "{how}, as the account that trusts the address she sent: {no}");
            }
            Err(why) => expect!(f, "B8", false, "{how}: Ann's WebSocket was refused ({why}), so no certificate names her"),
        }
        let before = sshd.logins().len();
        match open_with(&env, &host, Some(&cookie), None, &forged).await {
            Ok(mut ws) => {
                let answer = hello(&mut ws, "doug").await;
                let logins = sshd.logins();
                let hers = logins.len() == before + 1 && logins.last().is_some_and(|l| l.principals == [cast.ann.email] && l.key_id.contains(&cast.ann.id));
                expect!(f, "B8", answer["type"] == "ready" && hers, "{how}, as her own account: {answer}; the last login: {:?}", logins.last());
            }
            Err(why) => expect!(f, "B8", false, "{how}: Ann's WebSocket was refused ({why}), so no certificate names her"),
        }
    }
    let logins = sshd.logins();
    let sent = logins.iter().any(|l| l.account == "boss" || l.key_id.contains("us_root") || l.principals.iter().any(|p| p == "root@example.com"));
    expect!(f, "B8", !sent, "a certificate named what the client sent: {logins:?}");

    // B9: from a page of another origin, with Ann's cookie: a stranger's, and a sibling tunnel's.
    let was = reached(&sshd);
    for origin in ["https://evil.example".to_string(), format!("https://{wiki_host}")] {
        let ws = open_with(&env, &host, Some(&cookie), Some(&origin), &[]).await;
        expect!(f, "B9", ws.as_ref().err().map(String::as_str) == Some("403"), "from a page of {origin}: {}", ws.as_ref().err().map_or("a WebSocket opened", String::as_str));
    }
    expect!(f, "B9", reached(&sshd) == was, "something reached the machine: {:?} {:?}", sshd.logins(), sshd.refused());

    // B11: the first message is not a hello, or there is none. The silent one waits its ten
    // seconds while the others are tried.
    let silent = open_with(&env, &host, Some(&cookie), None, &[]).await;
    let since = Instant::now();
    let firsts = [
        ("binary data", Message::binary(b"whoami\r".to_vec())),
        ("a resize", Message::text(json!({ "type": "resize", "cols": 80, "rows": 24 }).to_string())),
        ("JSON cut short", Message::text(r#"{"type":"hello","login":"#)),
        ("text that isn't JSON", Message::text("hello")),
        ("JSON of another shape", Message::text(json!(["hello", "doug"]).to_string())),
        ("a hello with no login", Message::text(json!({ "type": "hello", "cols": 80, "rows": 24 }).to_string())),
    ];
    for (what, first) in firsts {
        match open_with(&env, &host, Some(&cookie), None, &[]).await {
            Ok(mut ws) => {
                let _ = ws.send(first).await;
                let end = told(&mut ws, Duration::from_secs(20)).await;
                expect!(f, "B11", end.as_ref().is_some_and(|m| m["type"] == "error"), "{what} first: the page is told {}", in_words(&end));
            }
            Err(why) => expect!(f, "B11", false, "{what}: no socket to send it on: {why}"),
        }
    }
    match silent {
        Ok(mut ws) => {
            let end = told(&mut ws, Duration::from_secs(40)).await;
            expect!(f, "B11", end.as_ref().is_some_and(|m| m["type"] == "error"), "nothing sent: after {:.0?} the page is told {}", since.elapsed(), in_words(&end));
            observed("B11", format!("with nothing sent, the session ended {:.1?} after it opened: {}", since.elapsed(), in_words(&end)));
        }
        Err(why) => expect!(f, "B11", false, "no socket to say nothing on: {why}"),
    }
    expect!(f, "B11", reached(&sshd) == was, "something reached the machine: {:?} {:?}", sshd.logins(), sshd.refused());

    env.cli_ok(&["agent", "stop"]).await;
    f.done();
}

/// Plan C1 to C4 and C8: one session. What is typed comes back and a resize reaches the machine;
/// the shell's end is the session's, with its exit code; a browser that just goes ends the
/// machine's session and gives its place back; a person has eight at once; and megabytes of output
/// arrive whole and in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_c_a_session() {
    let mut f = Findings::default();
    let env = Env::new(Tls::DevCa).await;
    let cast = cast(&env, json!({})).await;
    let sshd = CertSshd::start().await;
    let port = sshd.port.to_string();
    let t = add_json(&env, &[&port, "--ssh", "--web", "--name", "box"]).await;
    let host = hostname(t["public_url"].as_str().unwrap());
    sshd.authorize("doug", &trust(t["ssh_ca"].as_str().unwrap(), &[cast.ann.email]));
    let cookie = tunnel_cookie(&env, &host, &cast.ann.cookie).await.expect("Ann may open her own terminal");

    // C1: type, resize, `size`.
    let mut ws = ask(&env, &host, &cookie, "doug").await.expect("C1 to C3 need a session: Ann as doug");
    let first = typed(&mut ws, "size", "100x30").await;
    expect!(f, "C1", first.is_ok(), "the size the hello gave: {first:?}");
    let who = typed(&mut ws, "whoami", "\r\ndoug\r\n").await;
    expect!(f, "C1", who.is_ok(), "whoami: {who:?}");
    let _ = ws.send(Message::text(json!({ "type": "resize", "cols": 132, "rows": 43 }).to_string())).await;
    let resized = typed(&mut ws, "size", "132x43").await;
    expect!(f, "C1", resized.is_ok(), "the machine's size after a resize to 132x43: {resized:?}");

    // C2: the shell ends with a code.
    let _ = ws.send(Message::binary(b"exit 3\r".to_vec())).await;
    let end = told(&mut ws, Duration::from_secs(20)).await;
    expect!(f, "C2", end.as_ref().is_some_and(|m| m["type"] == "exit" && m["code"] == 3), "after exit 3 the page is told {}", in_words(&end));
    let closed = told(&mut ws, Duration::from_secs(10)).await;
    expect!(f, "C2", closed == Some(Value::Null), "after the exit message: {}", in_words(&closed));
    drop(ws);
    let gone = until(Duration::from_secs(15), || async { sshd.open() == 0 }).await;
    expect!(f, "C2", gone, "the machine still has {} shell(s) after exit", sshd.open());

    // C3: the browser just closes the socket: no close frame, no word.
    let ws = ask(&env, &host, &cookie, "doug").await.expect("C3 needs a session");
    expect!(f, "C3", sshd.open() == 1, "the machine has {} shells with one session open", sshd.open());
    drop(ws);
    let gone = until(Duration::from_secs(15), || async { sshd.open() == 0 }).await;
    expect!(f, "C3", gone, "the machine still has {} shell(s) 15 s after the socket closed", sshd.open());

    // C4: nine sessions as one person. That all of the first eight are ready also says that the
    // sessions above gave their places back (C3: the per-person count goes back down).
    let mut open = Vec::new();
    for n in 1..=8 {
        match ask(&env, &host, &cookie, "doug").await {
            Ok(ws) => open.push(ws),
            Err(no) => expect!(f, "C4", false, "session {n} of 8 (with {} open): {no}", open.len()),
        }
    }
    expect!(f, "C4", sshd.open() == open.len(), "the machine has {} shells for {} sessions", sshd.open(), open.len());
    let ninth = asked(&env, &host, &cookie, "doug").await;
    expect!(f, "C4", ninth["type"] == "error" && ninth["code"] == "busy", "the ninth: {ninth}");
    // After closing one, another opens: as soon as the agent has seen it close.
    if let Some(mut one) = open.pop() {
        let _ = one.close(None).await;
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    let another = loop {
        match ask(&env, &host, &cookie, "doug").await {
            Ok(ws) => break Ok(ws),
            Err(no) if Instant::now() >= deadline => break Err(no),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    };
    expect!(f, "C4", another.is_ok(), "15 s after one of the eight closed, another is told {}", another.as_ref().err().unwrap_or(&Value::Null));
    drop((another, open));
    let gone = until(Duration::from_secs(15), || async { sshd.open() == 0 }).await;
    expect!(f, "C3", gone, "the machine still has {} shell(s) 15 s after nine sockets closed", sshd.open());

    // C8: three megabytes of numbered lines.
    const KIB: usize = 3 * 1024;
    let mut ws = ask(&env, &host, &cookie, "doug").await.expect("C8 needs a session");
    let _ = ws.send(Message::binary(format!("burst {KIB}\r").into_bytes())).await;
    let end = b"\r\nburst done\r\n$ ";
    // All a new session shows: the shell's greeting, what was typed, the lines, and the prompt.
    let mut whole = format!("stand-in sshd, doug\r\n$ burst {KIB}\r\n").into_bytes();
    whole.extend_from_slice(&common::certsshd::burst(KIB));
    whole.extend_from_slice(end);
    let mut got = Vec::with_capacity(whole.len());
    let deadline = Instant::now() + Duration::from_secs(180);
    let stopped = loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => break "it stopped coming (180 s)".to_string(),
            Ok(Some(Ok(Message::Binary(b)))) => {
                got.extend_from_slice(&b);
                if got.ends_with(end) {
                    break String::new();
                }
            }
            Ok(Some(Ok(Message::Text(t)))) => break format!("the session said {t}"),
            Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => break "the socket closed".to_string(),
            Ok(Some(Ok(_))) => {}
        }
    };
    expect!(f, "C8", stopped.is_empty(), "after {} of {} bytes: {stopped}", got.len(), whole.len());
    let differs = got.iter().zip(&whole).position(|(a, b)| a != b);
    expect!(f, "C8", got == whole, "{} bytes arrived of {}; the first that differs is at {differs:?}", got.len(), whole.len());
    observed("C8", format!("{} bytes of output arrived, the same as the machine wrote: {}", got.len(), got == whole));

    env.cli_ok(&["agent", "stop"]).await;
    f.done();
}

/// Plan C5, C6, C7, D1 and D2: what ends a session, and the machine's host key. Losing the tag
/// or the account ends a person's session and keeps them from another; so does removing the
/// tunnel; a machine that stops is said to have stopped; one that comes back with another host key
/// is offered nothing until the same `add` keeps the new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_c_d_what_ends_a_session_and_the_host_key() {
    let mut f = Findings::default();
    let env = Env::new(Tls::DevCa).await;
    let cast = cast(&env, json!({})).await;
    let sshd = CertSshd::start().await;
    let port = sshd.port.to_string();
    let add: [&str; 7] = [&port, "--ssh", "--web", "--name", "box", "--tag", "team:dev"];
    let t = add_json(&env, &add).await;
    let (host, ca) = (hostname(t["public_url"].as_str().unwrap()), t["ssh_ca"].as_str().unwrap().to_string());
    let line = trust(&ca, &[cast.ann.email, cast.cy.email]);
    sshd.authorize("doug", &line);
    let ann = tunnel_cookie(&env, &host, &cast.ann.cookie).await.expect("Ann may open it");
    let cy = tunnel_cookie(&env, &host, &cast.cy.cookie).await.expect("Cy may open it");
    let cy_path = format!("/api/v1/users/{}", cast.cy.id);

    // C5: Cy's tag is removed while his session is open.
    match ask(&env, &host, &cy, "doug").await {
        Ok(mut ws) => {
            let (s, v) = env.api_json("PATCH", &cy_path, Some(&cast.admin), json!({ "tags": [] })).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            let since = Instant::now();
            let end = told(&mut ws, Duration::from_secs(10)).await;
            expect!(f, "C5", end.is_some(), "10 s after Cy's tag was removed his session is still open");
            observed("C5", format!("tag removed: after {:.1?} the page is told {}", since.elapsed(), in_words(&end)));
            let gone = until(Duration::from_secs(10), || async { sshd.open() == 0 }).await;
            expect!(f, "C5", gone, "the machine still has Cy's shell 10 s later");
        }
        Err(no) => expect!(f, "C5", false, "no session for Cy to lose: {no}"),
    }
    let again = asked(&env, &host, &cy, "doug").await;
    expect!(f, "C5", again["type"] != "ready", "without the tag, Cy opened another session");
    observed("C5", format!("without the tag, Cy's next session is told {again}"));
    expect!(f, "C5", tunnel_cookie(&env, &host, &cast.cy.cookie).await.is_err(), "without the tag, Cy was let in to the page again");

    // C5, the other way: his account is disabled. He has the tag again first.
    let (s, v) = env.api_json("PATCH", &cy_path, Some(&cast.admin), json!({ "tags": ["team:dev"] })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    match tunnel_cookie(&env, &host, &cast.cy.cookie).await {
        Ok(cy) => {
            match ask(&env, &host, &cy, "doug").await {
                Ok(mut ws) => {
                    let (s, v) = env.api_json("PATCH", &cy_path, Some(&cast.admin), json!({ "disabled": true })).await;
                    assert_eq!(s, StatusCode::OK, "{v}");
                    let since = Instant::now();
                    let end = told(&mut ws, Duration::from_secs(10)).await;
                    expect!(f, "C5", end.is_some(), "10 s after Cy's account was disabled his session is still open");
                    observed("C5", format!("account disabled: after {:.1?} the page is told {}", since.elapsed(), in_words(&end)));
                }
                Err(no) => expect!(f, "C5", false, "with the tag again, no session for Cy: {no}"),
            }
            let again = asked(&env, &host, &cy, "doug").await;
            expect!(f, "C5", again["type"] != "ready", "with his account disabled, Cy opened another session");
        }
        Err(page) => expect!(f, "C5", false, "with the tag again, Cy isn't let in to the page: {}", page.status),
    }
    let gone = until(Duration::from_secs(10), || async { sshd.open() == 0 }).await;
    expect!(f, "C5", gone, "the machine still has {} shell(s) of Cy's", sshd.open());

    // C6, its second half: a tunnel isn't moved to another port in place (`name_conflict`: remove
    // it first), so nothing ends; added again with other settings is further down.
    let other = CertSshd::start().await;
    other.authorize("doug", &line);
    match ask(&env, &host, &ann, "doug").await {
        Ok(mut ws) => {
            let out = env.cli(&["add", &other.port.to_string(), "--ssh", "--web", "--name", "box", "--tag", "team:dev", "--json"]).await;
            let end = told(&mut ws, Duration::from_secs(10)).await;
            let how = if out.status.success() { "went through".to_string() } else { format!("was refused: {}", answer(&out)["error"]) };
            expect!(f, "C6", answer(&out)["error"]["code"] == "name_conflict" && end.is_none(), "added again to another port (the command {how}): the session's page is told {}", in_words(&end));
            if out.status.success() {
                // Back to the first machine, for what follows.
                add_json(&env, &add).await;
            }
        }
        Err(no) => expect!(f, "C6", false, "no session to add over: {no}"),
    }
    drop(other);

    // C7: the machine's sshd stops while a session is open.
    let open = ask(&env, &host, &ann, "doug").await;
    sshd.stop().await;
    match open {
        Ok(mut ws) => {
            let end = told(&mut ws, Duration::from_secs(15)).await;
            expect!(f, "C7", end.as_ref().is_some_and(|m| !m.is_null()), "after sshd stopped the page is told {}", in_words(&end));
            observed("C7", format!("sshd stopped: the open session's page is told {}", in_words(&end)));
        }
        Err(no) => expect!(f, "C7", false, "no session to stop sshd under: {no}"),
    }
    let no = asked(&env, &host, &ann, "doug").await;
    expect!(f, "C7", no["type"] == "error" && no["message"].as_str().is_some_and(|m| m.contains("did not answer")), "a new session while sshd is stopped: {no}");
    observed("C7", format!("a new session while sshd is stopped is told {no}"));

    // D1: a machine with another host key answers on the same port.
    let old_key = t["host_key"].as_str().unwrap().to_string();
    let sshd = CertSshd::start_on(port.parse().unwrap()).await;
    assert_ne!(sshd.host_key, old_key);
    sshd.authorize("doug", &line);
    let no = asked(&env, &host, &ann, "doug").await;
    let message = no["message"].as_str().unwrap_or_default();
    expect!(f, "D1", no["type"] == "error" && no["code"] == "forbidden", "a machine with another host key: {no}");
    expect!(f, "D1", message.contains("host key") && message.contains("magicpipes add") && message.contains("again"), "the message doesn't say the host key changed and to run the same add again: {message}");
    expect!(f, "D1", reached(&sshd) == (0, 0), "the new machine was offered a certificate: logins {:?}, refused {:?}", sshd.logins(), sshd.refused());

    // D2: the same `add` again keeps the new key.
    let again = add_json(&env, &add).await;
    expect!(f, "D2", again["host_key"] == sshd.host_key.as_str() && again["replaced_host_key"] == old_key.as_str(), "host_key {} and replaced_host_key {}, for the new {} and the old {old_key}", again["host_key"], again["replaced_host_key"], sshd.host_key);
    expect!(f, "D2", again["id"] == t["id"] && again["ssh_ca"] == t["ssh_ca"], "the same add again: {again}; the first: {t}");
    let mut session = ask(&env, &host, &ann, "doug").await;
    match &mut session {
        Ok(ws) => {
            let who = typed(ws, "whoami", "\r\ndoug\r\n").await;
            expect!(f, "D2", who.is_ok(), "whoami on the new machine: {who:?}");
        }
        Err(no) => expect!(f, "D2", false, "a session once the new key is kept: {no}"),
    }

    // Beyond the plan's C6, the one way a tunnel is added again with other settings while a
    // session is open (to another port it is refused, above): sshd is restarted with another host
    // key, which leaves its sessions running, and the same `add` keeps the new key.
    let second_key = sshd.host_key.clone();
    sshd.stop_listening().await;
    let sshd = CertSshd::start_on(port.parse().unwrap()).await;
    sshd.authorize("doug", &line);
    let again = add_json(&env, &add).await;
    assert_eq!(again["replaced_host_key"], second_key.as_str(), "the same add once more: {again}");
    if let Ok(ws) = &mut session {
        let end = told(ws, Duration::from_secs(10)).await;
        expect!(f, "C6 (added again with another host key)", end.is_some(), "10 s after the tunnel was added again with a new host key, the session on the machine with the old one is still open");
        observed("C6", format!("added again with another host key: the open session's page is told {}", in_words(&end)));
    }
    drop(session);

    let session = ask(&env, &host, &ann, "doug").await;
    match session {
        Ok(mut ws) => {
            // C6, its first half: the tunnel is removed while this session is open.
            env.cli_ok(&["remove", "box"]).await;
            let end = told(&mut ws, Duration::from_secs(10)).await;
            expect!(f, "C6", end.is_some(), "10 s after remove box the session is still open");
            observed("C6", format!("remove box: the open session's page is told {}", in_words(&end)));
            let gone = until(Duration::from_secs(10), || async { sshd.open() == 0 }).await;
            expect!(f, "C6", gone, "the machine still has the shell of a removed tunnel's session");
        }
        Err(no) => expect!(f, "C6", false, "no session to remove the tunnel under: {no}"),
    }

    env.cli_ok(&["agent", "stop"]).await;
    f.done();
}

/// Plan A5 and A6: `--private`. Nothing outside answers for the name, as for one nobody has;
/// through `magicpipes up --no-admin`, at the address it prints, the page opens and a session
/// works; `--protected` over it is refused and it stays private, until it is removed and added
/// protected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_a_a_private_terminal_page_opens_only_through_up() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut f = Findings::default();
    let env = Env::new(Tls::DevCa).await;
    let cast = cast(&env, json!({})).await;
    let sshd = CertSshd::start().await;
    let port = sshd.port.to_string();
    let ghost = format!("ghost.{}", common::BASE);

    // A5
    let t = add_json(&env, &[&port, "--ssh", "--web", "--private", "--name", "vault"]).await;
    expect!(f, "A5", t["status"] == "ready" && t["kind"] == "http" && t["visibility"] == "private" && t["up_only"] == true, "add --private: {t}");
    let host = hostname(t["public_url"].as_str().unwrap());
    sshd.authorize("doug", &trust(t["ssh_ca"].as_str().unwrap(), &[cast.ann.email]));
    let (there, nowhere) = (outside(&env, &host).await, outside(&env, &ghost).await);
    expect!(f, "A5", there == nowhere, "from outside, {host} answers [{there}] and a name nobody has [{nowhere}]");
    observed("A5", format!("from outside, {host} answers [{there}]"));
    // Through `up`, as Ann.
    let token = api_token(&env, &cast.ann.cookie, "up").await;
    let mut up = env.cli_spawn(&["up", "--no-admin", "--api-token", &token, "--json"]);
    let line = up_line(&mut up).await;
    let app = named(&line["apps"], "vault");
    let at: Option<std::net::SocketAddr> = format!("{}:{}", app["address"].as_str().unwrap_or_default(), app["port"]).parse().ok();
    expect!(f, "A5", at.is_some(), "magicpipes up --no-admin gives vault no address: {line}");
    if let Some(at) = at {
        let trusted = std::fs::read_to_string(&env.ca_path).unwrap();
        match connect_at(at, &host, &trusted).await {
            Ok(mut tls) => {
                let mut got = Vec::new();
                let _ = tls.write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\nAccept: text/html\r\nConnection: close\r\n\r\n").as_bytes()).await;
                let _ = tokio::time::timeout(Duration::from_secs(20), tls.read_to_end(&mut got)).await;
                let page = String::from_utf8_lossy(&got);
                expect!(f, "A5", page.starts_with("HTTP/1.1 200") && page.contains(r#"data-access="login""#), "the page through up, at {at}: {page}");
            }
            Err(why) => expect!(f, "A5", false, "no connection to {host} at {at}, where up says it is ({app}): {why}"),
        }
        match connect_at(at, &host, &trusted).await {
            Ok(tls) => match upgrade(tls, &host, None, None, &[]).await {
                Ok(mut ws) => {
                    let answer = hello(&mut ws, "doug").await;
                    expect!(f, "A5", answer["type"] == "ready", "a session through up: {answer}");
                    let who = typed(&mut ws, "whoami", "\r\ndoug\r\n").await;
                    expect!(f, "A5", who.is_ok(), "whoami through up: {who:?}");
                    let login = sshd.logins().last().cloned();
                    expect!(f, "A5", login.as_ref().is_some_and(|l| l.principals == [cast.ann.email] && l.key_id.contains(&cast.ann.id)), "the login through up isn't Ann's: {login:?}");
                }
                Err(why) => expect!(f, "A5", false, "no WebSocket through up at {at}: {why}"),
            },
            Err(why) => expect!(f, "A5", false, "no second connection to {host} at {at}: {why}"),
        }
    }
    let down = env.cli(&["down"]).await;
    assert!(down.status.success(), "magicpipes down: {}", said(&down));
    let _ = tokio::time::timeout(Duration::from_secs(20), up.wait()).await;

    // A6: `--protected` over it.
    let out = env.cli(&["add", &port, "--ssh", "--web", "--protected", "--name", "vault", "--json"]).await;
    expect!(f, "A6", !out.status.success(), "--protected over the private one went through: {}", said(&out));
    observed("A6", format!("--protected over the private one: {}", answer(&out)["error"]));
    let list = env.cli_json(&["list", "--json"]).await;
    let kept = named(&list["tunnels"], "vault");
    expect!(f, "A6", kept["id"] == t["id"] && kept["visibility"] == "private", "it didn't stay private: {list}");
    let there = outside(&env, &host).await;
    expect!(f, "A6", there == nowhere, "from outside, {host} now answers [{there}] and a name nobody has [{nowhere}]");
    // Removed, then added protected.
    env.cli_ok(&["remove", "vault"]).await;
    let out = env.cli(&["add", &port, "--ssh", "--web", "--protected", "--name", "vault", "--json"]).await;
    let made = answer(&out);
    expect!(f, "A6", out.status.success() && made["visibility"] == "protected" && made["up_only"] != true, "remove, then add --protected: {}", said(&out));
    if out.status.success() {
        let host = hostname(made["public_url"].as_str().unwrap_or_default());
        let page = env.tunnel_get(&host, "/", "", true).await;
        expect!(f, "A6", page.status == StatusCode::SEE_OTHER, "the protected one, from outside without signing in: {}", page.status);
        match tunnel_cookie(&env, &host, &cast.ann.cookie).await {
            Ok(cookie) => {
                let session = ask(&env, &host, &cookie, "doug").await.err();
                expect!(f, "A6", session.is_none(), "a session on the protected one: {session:?}");
            }
            Err(page) => expect!(f, "A6", false, "Ann isn't let in to the protected one: {}", page.status),
        }
    }

    env.cli_ok(&["agent", "stop"]).await;
    f.done();
}

/// Plan E2 (end to end), E3, E4 and F3, on a server that has an SSH gateway of its own: each
/// machine's agent has its own authority, and a line that trusts one lets nobody in through the
/// other; a file that is no key is an error and stays; nothing on the server holds the authority's
/// private key or a certificate; and `list`, `status`, the Tunnels list and the tunnel's page name
/// it as a terminal for that sshd, show no key, and don't offer the server's own terminal for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_e_f_the_authority_is_each_agents_own_and_the_server_holds_none() {
    let mut f = Findings::default();
    let gateway = common::free_port();
    let env = Env::with_config(Tls::DevCa, &format!("[ssh]\nlisten = \"127.0.0.1:{gateway}\"\n")).await;
    let cast = cast(&env, json!({})).await;
    let sshd = CertSshd::start().await;
    let port = sshd.port.to_string();
    let tunnels = || async { env.api("GET", "/api/v1/tunnels", Some(&cast.admin)).await.1["tunnels"].clone() };
    let blob = |line: &str| line.split_whitespace().nth(1).unwrap_or_default().to_string();

    // E3: two machines' agents each publish one.
    let one = add_json(&env, &[&port, "--ssh", "--web", "--name", "box", "--tag", "team:dev"]).await;
    let second = Machine::enroll(&env, &cast, "second").await;
    let out = second.cli(&env, &["add", &port, "--ssh", "--web", "--name", "box2", "--tag", "team:dev", "--json"]).await;
    let two = answer(&out);
    assert!(out.status.success() && two["status"] == "ready", "E3 needs a second machine's terminal: {}", said(&out));
    let (ca1, ca2) = (one["ssh_ca"].as_str().unwrap_or_default().to_string(), two["ssh_ca"].as_str().unwrap_or_default().to_string());
    expect!(f, "E3", ca1.starts_with("ssh-ed25519 ") && ca2.starts_with("ssh-ed25519 ") && blob(&ca1) != blob(&ca2), "the two agents' authorities: {ca1} and {ca2}");
    let (host1, host2) = (hostname(one["public_url"].as_str().unwrap()), hostname(two["public_url"].as_str().unwrap()));
    let cookie1 = tunnel_cookie(&env, &host1, &cast.ann.cookie).await.expect("Ann may open the first");
    let cookie2 = tunnel_cookie(&env, &host2, &cast.ann.cookie).await.expect("Ann may open the second");
    sshd.authorize("doug", &trust(&ca1, &[cast.ann.email]));
    let through_first = ask(&env, &host1, &cookie1, "doug").await.err();
    expect!(f, "E3", through_first.is_none(), "through the agent the line trusts: {through_first:?}");
    let through_second = asked(&env, &host2, &cookie2, "doug").await;
    expect!(f, "E3", through_second["type"] == "error" && through_second["code"] == "forbidden", "through the other agent, with a line that trusts the first: {through_second}");
    let logins = sshd.logins();
    let only_first = !logins.is_empty() && logins.iter().all(|l| one["id"].as_str().is_some_and(|id| l.key_id.ends_with(id)));
    expect!(f, "E3", only_first, "the machine's logins aren't all through the first agent's tunnel {}: {logins:?}", one["id"]);
    expect!(f, "E3", !sshd.refused().is_empty(), "the other agent's certificate never reached the machine to be turned away there");
    observed("E3", format!("the machine turned away: {:?}", sshd.refused()));

    // E2, end to end: a third machine whose authority file is no key.
    let third = Machine::enroll(&env, &cast, "third").await;
    let file = third.home.join("ssh-user-ca");
    std::fs::write(&file, "not a key\n").unwrap();
    let out = third.cli(&env, &["add", &port, "--ssh", "--web", "--name", "box3", "--json"]).await;
    let error = answer(&out)["error"].clone();
    expect!(f, "E2", !out.status.success(), "add went through with an authority file that is no key: {}", said(&out));
    expect!(f, "E2", error["message"].as_str().is_some_and(|m| m.contains("ssh-user-ca")), "the error doesn't name the file: {}", said(&out));
    expect!(f, "E2", std::fs::read_to_string(&file).ok().as_deref() == Some("not a key\n"), "the file was replaced or changed");
    let published = tunnels().await;
    expect!(f, "E2", named(&published, "box3").is_null(), "it was published all the same: {published}");
    let listed = answer(&third.cli(&env, &["list", "--json"]).await);
    expect!(f, "E2", listed["tunnels"].as_array().is_some_and(|all| all.is_empty()), "that machine's list --json: {listed}");
    observed("E2", format!("the error: {error}"));

    // F3. The control: a plain `--ssh` tunnel, which the server does offer its own terminal for.
    add_json(&env, &[&port, "--ssh", "--name", "plain", "--tag", "team:dev"]).await;
    let terminal = format!("terminal:ssh://127.0.0.1:{port}");
    let names_it = |text: &str| text.contains("terminal") && text.contains(&format!("127.0.0.1:{port}"));
    let key_in = |text: &str| ["ssh-ed25519", "AAAAC3Nza", "PRIVATE KEY", "cert-authority"].into_iter().find(|key| text.contains(key));
    let text = String::from_utf8_lossy(&env.cli_ok(&["list"]).await.stdout).into_owned();
    let row = text.lines().find(|l| l.trim_start().starts_with("box ")).unwrap_or_default();
    expect!(f, "F3", names_it(row), "magicpipes list doesn't name it as a terminal for that sshd: {text}");
    expect!(f, "F3", key_in(&text).is_none(), "magicpipes list shows a key ({:?}): {text}", key_in(&text));
    let listed = env.cli_json(&["list", "--json"]).await;
    expect!(f, "F3", named(&listed["tunnels"], "box")["target"] == terminal.as_str() && key_in(&listed.to_string()).is_none(), "magicpipes list --json: {listed}");
    let text = String::from_utf8_lossy(&env.cli_ok(&["status"]).await.stdout).into_owned();
    let json = env.cli_json(&["status", "--json"]).await;
    // `status` names no tunnel of any kind: a count.
    expect!(f, "F3", key_in(&text).is_none() && key_in(&json.to_string()).is_none(), "magicpipes status shows a key: {text} {json}");
    // The management UI, as Ann, whose machine it is.
    let id = one["id"].as_str().unwrap();
    let plain_id = named(&tunnels().await, "plain")["id"].as_str().unwrap_or_default().to_string();
    let list = env.ui("/tunnels", Some(&cast.ann.cookie), None).await;
    let rows: Vec<&str> = list.html.split("<tr>").collect();
    let row = rows.iter().find(|r| r.contains(&format!(r#"href="/tunnels/{id}""#))).copied().unwrap_or_default();
    expect!(f, "F3", list.status == 200 && names_it(row), "the Tunnels list doesn't name it as a terminal for that sshd: {} {row}", list.status);
    expect!(f, "F3", key_in(row).is_none() && !row.contains("SHA256:"), "the Tunnels list shows a key for it: {row}");
    expect!(f, "F3", !row.contains("Open terminal") && !row.contains("/terminal/box"), "the Tunnels list offers the server's own terminal for it: {row}");
    let control = rows.iter().find(|r| r.contains(&format!(r#"href="/tunnels/{plain_id}""#))).copied().unwrap_or_default();
    assert!(control.contains("Open terminal"), "F3's control: the Tunnels list offers the server's terminal for a plain --ssh tunnel: {}", list.html);
    let kind = row.split(r#"<span class="kind" title=""#).nth(1).and_then(|rest| rest.split('"').next());
    expect!(f, "F3", kind == Some("Terminal page (SSH)"), "the Tunnels list calls its kind {kind:?} beside the target {terminal}");
    let page = env.ui(&format!("/tunnels/{id}"), Some(&cast.ann.cookie), None).await;
    expect!(f, "F3", page.status == 200 && page.html.contains(&format!("<code>{terminal}</code>")), "the tunnel's page doesn't name it as a terminal for that sshd: {} {}", page.status, page.html);
    expect!(f, "F3", key_in(&page.html).is_none() && !page.html.contains("SHA256:"), "the tunnel's page shows a key ({:?})", key_in(&page.html));
    expect!(f, "F3", !page.html.contains("Open terminal") && !page.html.contains("/terminal/box"), "the tunnel's page offers the server's own terminal for it");
    let control = env.ui(&format!("/tunnels/{plain_id}"), Some(&cast.ann.cookie), None).await;
    assert!(control.html.contains("Open terminal"), "F3's control: the page of a plain --ssh tunnel offers the server's terminal: {}", control.html);
    expect!(f, "F3", !page.html.contains("<code>--public</code>"), "the tunnel's page says it can be changed with --public, which add --ssh --web refuses");
    // And the server's own terminal isn't there for it at all.
    let own = env.ui("/terminal/box", Some(&cast.ann.cookie), None).await;
    let control = env.ui("/terminal/plain", Some(&cast.ann.cookie), None).await;
    expect!(f, "F3", own.status == StatusCode::NOT_FOUND, "the server's own terminal page for it answers {} (for a plain --ssh tunnel: {})", own.status, control.status);

    // E4: nothing on the server holds the authority's private key or a certificate. Sessions have
    // been opened by now, so certificates have been made.
    let key_text = std::fs::read_to_string(env.home().join("ssh-user-ca")).unwrap();
    let key = russh::keys::PrivateKey::from_openssh(&key_text).expect("the agent's authority");
    let seed = key.key_data().ed25519().expect("an Ed25519 key").private.to_bytes();
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    let mut secrets: Vec<(String, Vec<u8>)> = vec![
        ("the authority's private key".into(), seed.to_vec()),
        ("the authority's private key in hex".into(), hex.into_bytes()),
        ("the authority's private key in base64".into(), base64::Engine::encode(&base64::engine::general_purpose::STANDARD, seed).into_bytes()),
        ("a certificate".into(), b"ssh-ed25519-cert-v01@openssh.com".to_vec()),
        // A certificate's first bytes in base64, as a line of text holds one.
        ("a certificate in base64".into(), b"AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29t".to_vec()),
    ];
    // The file's own lines, from where they differ from any other key's (its first 83 characters
    // are the same for every Ed25519 key).
    for (n, line) in key_text.lines().filter(|l| !l.starts_with("-----")).enumerate().skip(2) {
        if line.len() >= 40 {
            secrets.push((format!("line {} of the authority's file", n + 2), line.as_bytes().to_vec()));
        }
    }
    let mut places = Vec::new();
    files_under(&env.root.join("server"), &mut places);
    places.push((env.root.join("server.log"), std::fs::read(env.root.join("server.log")).unwrap_or_default()));
    let files = places.len();
    assert!(places.iter().any(|(_, bytes)| bytes.starts_with(b"SQLite format 3")), "E4 looks through the server's database, which isn't among {:?}", places.iter().map(|(p, _)| p).collect::<Vec<_>>());
    let (_, agents) = env.api("GET", "/api/v1/agents", Some(&cast.admin)).await;
    let agent = agents["agents"].as_array().and_then(|all| all.iter().find(|a| a["name"] == "dev")).map(|a| a["id"].as_str().unwrap_or_default().to_string()).unwrap_or_default();
    let mut api = vec!["/api/v1/status", "/api/v1/tunnels", "/api/v1/shared", "/api/v1/apps", "/api/v1/agents", "/api/v1/ssh-ca", "/api/v1/ssh-keys", "/api/v1/audit", "/api/v1/authorities"].into_iter().map(String::from).collect::<Vec<_>>();
    api.extend(["/api/v1/users", "/api/v1/me", "/api/v1/tags", "/api/v1/hostnames", "/api/v1/held-names", "/metrics"].map(String::from));
    api.push(format!("/api/v1/tunnels/{id}"));
    for path in &api {
        let (status, _, body) = env.mgmt_text(path, Some(&cast.admin), None).await;
        if status != 200 {
            observed("E4", format!("GET {path} with the admin token answered {status}"));
        }
        places.push((path.into(), body.into_bytes()));
    }
    let pages = ["/".to_string(), "/tunnels".into(), format!("/tunnels/{id}"), "/machines".into(), format!("/machines/{agent}"), "/health".into(), "/account".into()];
    for path in &pages {
        let page = env.ui(path, Some(&cast.ann.cookie), None).await;
        if page.status != 200 {
            observed("E4", format!("GET {path} as Ann answered {}", page.status));
        }
        places.push((path.into(), page.html.into_bytes()));
    }
    for (what, secret) in &secrets {
        let found: Vec<String> = places.iter().filter(|(_, bytes)| holds(bytes, secret)).map(|(place, _)| place.display().to_string()).collect();
        expect!(f, "E4", found.is_empty(), "{what} is in {found:?}");
    }
    observed("E4", format!("looked for {} byte strings in {files} files of the server, {} API answers and {} pages", secrets.len(), api.len(), pages.len()));
    let (status, own) = env.api("GET", "/api/v1/ssh-ca", Some(&cast.admin)).await;
    let own = own["public_key"].as_str().unwrap_or_default().to_string();
    expect!(f, "E4", status == 200 && own.starts_with("ssh-ed25519 ") && blob(&own) != blob(&ca1) && blob(&own) != blob(&ca2), "GET /api/v1/ssh-ca ({status}) gives {own}; the agents' authorities are {ca1} and {ca2}");

    for machine in [&second, &third] {
        let _ = machine.cli(&env, &["agent", "stop"]).await;
    }
    env.cli_ok(&["agent", "stop"]).await;
    f.done();
}

/// Plan F2, from the command's side: an agent still running from 0.5.0 (IPC 18) is asked only how
/// old it is. The command says the agent is outdated and how to restart it, and sshd's port is
/// not published as a plain web app.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plan_f2_an_agent_from_before_is_asked_nothing() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let mut f = Findings::default();
    let env = Env::new(Tls::DevCa).await;
    env.login().await;
    // Whatever `login` started is this build's agent: from here on the one that answers is older.
    if env.agent_pid().is_some_and(common::os::alive) {
        env.cli_ok(&["agent", "stop"]).await;
    }
    let mut agent = common::os::FakeAgent::bind(&env.root.join("a.sock"));
    let ops = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = ops.clone();
    let fake = tokio::spawn(async move {
        while let Ok(stream) = agent.accept().await {
            let (r, mut w) = tokio::io::split(stream);
            let mut line = String::new();
            if tokio::io::BufReader::new(r).read_line(&mut line).await.unwrap_or(0) == 0 {
                continue;
            }
            let op = serde_json::from_str::<Value>(&line).unwrap_or(Value::Null)["op"].as_str().unwrap_or_default().to_string();
            let answer = match op.as_str() {
                "status" => r#"{"event":"ok","data":{"agent":{"running":true,"ipc_version":18},"tunnels":0}}"#,
                _ => r#"{"event":"error","code":"bad_request","message":"unknown variant"}"#,
            };
            seen.lock().unwrap().push(op);
            let _ = w.write_all(format!("{answer}\n").as_bytes()).await;
        }
    });
    let sshd = CertSshd::start().await;
    let out = env.cli(&["add", &sshd.port.to_string(), "--ssh", "--web", "--name", "box", "--json"]).await;
    let error = answer(&out)["error"].clone();
    expect!(f, "F2", !out.status.success() && error["code"] == "agent_outdated", "add --ssh --web with an agent of IPC 18: {}", said(&out));
    expect!(f, "F2", error["message"].as_str().is_some_and(|m| m.contains("magicpipes agent stop")), "the advice to restart the agent: {error}");
    let ops = ops.lock().unwrap().clone();
    expect!(f, "F2", !ops.is_empty() && ops.iter().all(|op| op == "status"), "the older agent was asked {ops:?}");
    let (_, published) = env.api("GET", "/api/v1/tunnels", Some(&env.admin_token())).await;
    expect!(f, "F2", published["tunnels"].as_array().is_some_and(|all| all.is_empty()), "something was published: {published}");
    expect!(f, "F2", reached(&sshd) == (0, 0), "something reached the machine");
    fake.abort();
    f.done();
}

/// Plan B3, B4, B6 and D1 again, against OpenSSH's own sshd where there is one (Linux and macOS):
/// the trust line goes in the test account's `authorized_keys`, and sshd decides. Windows has no
/// sshd to start as an ordinary user, so there this test only says that it didn't run.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_b_d_against_a_real_sshd() {
    let env = Env::new(Tls::DevCa).await;
    let Some(mut sshd) = common::Sshd::start(&env.root, "").await else {
        assert!(common::os::may_lack_sshd(), "CI needs OpenSSH's server for this test");
        return observed("B3, B4, B6, D1 against a real sshd", "no OpenSSH server here: not run");
    };
    let mut f = Findings::default();
    let cast = cast(&env, json!({})).await;
    let me = common::Sshd::login();
    let port = sshd.port.to_string();
    let add: [&str; 7] = [&port, "--ssh", "--web", "--name", "box", "--tag", "team:dev"];
    let t = add_json(&env, &add).await;
    let (host, ca) = (hostname(t["public_url"].as_str().unwrap()), t["ssh_ca"].as_str().unwrap().to_string());
    let ann = tunnel_cookie(&env, &host, &cast.ann.cookie).await.expect("Ann may open it");
    let cy = tunnel_cookie(&env, &host, &cast.cy.cookie).await.expect("Cy may open it");
    let keys = sshd.dir.join("authorized_keys");
    let shown = format!("hello-42 {me}");

    // B3: no trust line.
    let ann_line = trust(&ca, &[cast.ann.email]);
    let no = asked(&env, &host, &ann, &me).await;
    expect!(f, "B3", no["type"] == "error" && no["code"] == "forbidden", "sshd, with no trust line: {no}");
    expect!(f, "B3", no["message"].as_str().is_some_and(|m| m.contains(&ann_line)), "the message doesn't hold the exact line {ann_line:?}: {no}");

    // B4: the line, in the account's authorized_keys.
    std::fs::write(&keys, format!("{ann_line}\n")).unwrap();
    match ask(&env, &host, &ann, &me).await {
        Ok(mut ws) => {
            let who = typed(&mut ws, "echo hello-$((6*7)) $(whoami)", &shown).await;
            expect!(f, "B4", who.is_ok(), "a shell from sshd as {me}: {who:?}");
        }
        Err(no) => expect!(f, "B4", false, "sshd, with the line in authorized_keys: {no}"),
    }

    // B6: Cy isn't in the line; then he is, comma-separated.
    let no = asked(&env, &host, &cy, &me).await;
    expect!(f, "B6", no["type"] == "error" && no["code"] == "forbidden", "sshd, for Cy, whom the line doesn't name: {no}");
    std::fs::write(&keys, format!("{}\n", trust(&ca, &[cast.ann.email, cast.cy.email]))).unwrap();
    match ask(&env, &host, &cy, &me).await {
        Ok(mut ws) => {
            let who = typed(&mut ws, "echo hello-$((6*7)) $(whoami)", &shown).await;
            expect!(f, "B6", who.is_ok(), "a shell from sshd for Cy: {who:?}");
        }
        Err(no) => expect!(f, "B6", false, "sshd, for Cy, once the line names him: {no}"),
    }

    // D1: the machine is reinstalled: another host key on the same port.
    sshd.reinstall().await;
    let no = asked(&env, &host, &ann, &me).await;
    let message = no["message"].as_str().unwrap_or_default();
    expect!(f, "D1", no["type"] == "error" && no["code"] == "forbidden", "sshd with another host key: {no}");
    expect!(f, "D1", message.contains("host key") && message.contains("magicpipes add") && message.contains("again"), "the message doesn't say the host key changed and to run the same add again: {message}");
    // And the way out of it (D2).
    let again = add_json(&env, &add).await;
    expect!(f, "D2", again["id"] == t["id"] && again["replaced_host_key"] == t["host_key"] && again["host_key"] != t["host_key"], "the same add again: {again}");
    let session = ask(&env, &host, &ann, &me).await.err();
    expect!(f, "D2", session.is_none(), "a session once the new key is kept: {session:?}");

    sshd.stop().await;
    env.cli_ok(&["agent", "stop"]).await;
    f.done();
}

/// A paste larger than everything between the page and the machine can hold, into a shell that
/// sends it all back (as a shell echoing input does): it arrives whole. Output has to be taken
/// while input is still on its way, or the SSH session, which hands both through bounded queues
/// and stops taking input while output waits, and the page's side wait for each other until the
/// session is ended for not taking input.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_paste_that_is_echoed_comes_back_whole() {
    let env = Env::new(Tls::DevCa).await;
    let (ann, _bob) = people(&env).await;
    let sshd = CertSshd::start().await;
    let t = add_json(&env, &[&sshd.port.to_string(), "--ssh", "--web", "--name", "box", "--tag", "team:dev"]).await;
    sshd.authorize("doug", &format!(r#"cert-authority,principals="ann@example.com" {}"#, t["ssh_ca"].as_str().unwrap()));
    let host = hostname(t["public_url"].as_str().unwrap());
    let cookie = tunnel_cookie(&env, &host, &ann).await.expect("Ann may open it");
    let mut ws = open(&env, &host, Some(&cookie), None).await.expect("the page's WebSocket");
    log_in(&mut ws, "doug").await.expect("logged in");
    type_and_see(&mut ws, "raw", "raw from here").await.expect("the stand-in sends back what it gets");
    // Several large messages one after the other, so that the echo of one is on its way back
    // while the next is being written. Sent and read at once, as a browser does.
    let paste: Vec<u8> = (0..3_000_000u32).map(|i| b'a' + (i % 23) as u8).collect();
    let (mut to_page, mut from_page) = ws.split();
    let parts: Vec<Vec<u8>> = paste.chunks(500_000).map(<[u8]>::to_vec).collect();
    let sending = tokio::spawn(async move {
        for part in parts {
            to_page.send(Message::binary(part)).await.map_err(|e| e.to_string())?;
        }
        Ok::<_, String>(to_page)
    });
    // What is left of the answer to `raw` (its prompt) comes first: a few bytes.
    let mut back = Vec::with_capacity(paste.len() + 64);
    while back.len() < paste.len() || !back.ends_with(&paste) {
        match tokio::time::timeout(Duration::from_secs(20), from_page.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) => back.extend_from_slice(&b),
            Ok(Some(Ok(Message::Text(t)))) => panic!("the session ended {} bytes in: {t}", back.len()),
            Ok(Some(Ok(_))) => {}
            Ok(other) => panic!("the connection ended {} bytes in: {other:?}", back.len()),
            Err(_) => panic!("nothing more came: {} of {} bytes are back", back.len(), paste.len()),
        }
        assert!(back.len() <= paste.len() + 64, "more came back than was sent: {}", back.len());
    }
    // And the session is still one: what is typed after it comes back too.
    let mut to_page = sending.await.unwrap().expect("all of it was sent");
    to_page.send(Message::binary(b"still here".to_vec())).await.unwrap();
    let mut seen = Vec::new();
    while !seen.ends_with(b"still here") {
        match tokio::time::timeout(Duration::from_secs(20), from_page.next()).await.expect("the session went quiet") {
            Some(Ok(Message::Binary(b))) => seen.extend_from_slice(&b),
            Some(Ok(Message::Text(t))) => panic!("the session ended: {t}"),
            Some(Ok(_)) => {}
            other => panic!("the connection ended: {other:?}"),
        }
    }
    sshd.stop().await;
}

/// Logins that go well are never held against a person, however many; six that the machine
/// refuses in a minute are, and then a seventh isn't tried at all, nor one that would go well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_logins_are_counted_and_good_ones_are_not() {
    let env = Env::new(Tls::DevCa).await;
    let (ann, _bob) = people(&env).await;
    let sshd = CertSshd::start().await;
    let t = add_json(&env, &[&sshd.port.to_string(), "--ssh", "--web", "--name", "box", "--tag", "team:dev"]).await;
    sshd.authorize("doug", &format!(r#"cert-authority,principals="ann@example.com" {}"#, t["ssh_ca"].as_str().unwrap()));
    let host = hostname(t["public_url"].as_str().unwrap());
    let cookie = tunnel_cookie(&env, &host, &ann).await.expect("Ann may open it");
    let login = async |account: &str| {
        let mut ws = open(&env, &host, Some(&cookie), None).await.expect("the page's WebSocket");
        log_in(&mut ws, account).await
    };
    // More good logins than the limit, one after the other.
    for i in 0..10 {
        login("doug").await.unwrap_or_else(|e| panic!("good login {i}: {e}"));
    }
    // Six the machine refuses (an account that doesn't trust the authority), each tried there.
    let before = sshd.refused().len();
    for i in 0..6 {
        let e = login("mallory").await.expect_err("an account that trusts nobody");
        assert!(e["code"] != "rate_limited" && e["message"].as_str().unwrap_or_default().contains("cert-authority"), "refused login {i}: {e}");
    }
    assert_eq!(sshd.refused().len() - before, 6, "each reached the machine");
    // The seventh doesn't, and neither does a login that would go well.
    for account in ["mallory", "doug"] {
        let e = login(account).await.expect_err("held up");
        assert!(e["code"] == "rate_limited" && e["message"].as_str().unwrap_or_default().contains("Wait a minute"), "{account}: {e}");
    }
    assert_eq!(sshd.refused().len() - before, 6, "nothing more reached the machine");
    sshd.stop().await;
}

// ---- the desktop page (`add --vnc --web`) ----------------------------------------------------

/// A stand-in for a VNC server: it greets as one, then sends back whatever it gets. Its port, and
/// the task serving it (aborting it stops the machine).
async fn vnc_server() -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else { return };
            sessions.spawn(async move {
                if tcp.write_all(b"RFB 003.008\n").await.is_err() {
                    return;
                }
                let mut buf = vec![0u8; 64 * 1024];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 || tcp.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, task)
}

/// The next binary message, or the close code the socket ended with.
async fn next_bytes(ws: &mut Socket) -> Result<Vec<u8>, Option<u16>> {
    loop {
        match tokio::time::timeout(Duration::from_secs(20), ws.next()).await.expect("an answer") {
            Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
            Some(Ok(Message::Close(frame))) => return Err(frame.map(|f| f.code.into())),
            Some(Ok(_)) => {}
            _ => return Err(None),
        }
    }
}

/// `add <port> --vnc --web`: the machine's VNC desktop as a protected website the agent serves,
/// with noVNC in the page and the agent carrying its bytes to the VNC server, for people the tunnel
/// is shared with and nobody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_serves_a_vnc_desktop() {
    let env = Env::new(Tls::DevCa).await;
    let (ann, bob) = people(&env).await;
    let (port, machine) = vnc_server().await;
    let port = port.to_string();

    // A port that isn't a VNC server's is said when it is added.
    let sshd = CertSshd::start().await;
    let out = env.cli(&["add", &sshd.port.to_string(), "--vnc", "--web", "--name", "not-vnc", "--json"]).await;
    assert_eq!(last_json(&out)["error"]["code"], "local_unreachable", "{}", String::from_utf8_lossy(&out.stdout));

    let t = add_json(&env, &[&port, "--vnc", "--web", "--name", "pi", "--tag", "team:dev"]).await;
    assert_eq!((t["status"].as_str(), t["kind"].as_str(), t["up_only"].as_bool()), (Some("ready"), Some("http"), None), "{t}");
    assert!(t["target"].as_str().is_some_and(|target| target == format!("desktop:vnc://127.0.0.1:{port}")), "{t}");
    assert!(t.get("ssh_ca").is_none() && t.get("host_key").is_none(), "{t}");
    let host = hostname(t["public_url"].as_str().unwrap());

    // A protected website: a sign-in first, and only for people it's shared with.
    assert_eq!(env.tunnel_get(&host, "/", "", true).await.status, StatusCode::SEE_OTHER);
    assert_eq!(open(&env, &host, None, None).await.err().map(|s| s.is_success()), Some(false), "no desktop without signing in");
    assert!(tunnel_cookie(&env, &host, &bob).await.is_err(), "Bob holds none of its tags");
    let cookie = tunnel_cookie(&env, &host, &ann).await.expect("Ann may open it");
    let page = env.tunnel_get(&host, "/", &cookie, true).await;
    assert!(page.status == 200 && page.body.contains(r#"data-ws="/ws""#), "{}", page.body);
    // The files are under this build's version, as the server's own page's are.
    let at = page.body.split(r#"<script type="module" src=""#).nth(1).and_then(|s| s.split_once(r#"/page.mjs""#)).map(|(at, _)| at.to_string()).expect("the page's script");
    assert!(at.strip_prefix("/assets/vnc/").is_some_and(|v| v.len() == 16 && v.bytes().all(|b| b.is_ascii_hexdigit())), "{at}");
    let script = env.tunnel_get(&host, &format!("{at}/page.mjs"), &cookie, false).await;
    assert!(script.status == 200 && script.body.contains("./novnc/core/rfb.js"), "{}", script.status);
    assert_eq!(env.tunnel_get(&host, &format!("{at}/novnc/core/rfb.js"), &cookie, false).await.status, 200);
    assert_eq!(env.tunnel_get(&host, &format!("{at}/novnc/vendor/pako/lib/zlib/inflate.js"), &cookie, false).await.status, 200);
    assert_eq!(env.tunnel_get(&host, &format!("{at}/novnc/../../page.mjs"), &cookie, false).await.status, 404);
    assert_eq!(env.tunnel_get(&host, &format!("{at}/novnc/core/nothing.js"), &cookie, false).await.status, 404);
    // Not under another version's address, which would keep them for good; and nothing of the
    // terminal page's but the font its layout names.
    assert_eq!(env.tunnel_get(&host, "/assets/vnc/page.mjs", &cookie, false).await.status, 404);
    assert_eq!(env.tunnel_get(&host, "/assets/vnc/0123456789abcdef/page.mjs", &cookie, false).await.status, 404);
    assert_eq!(env.tunnel_get(&host, "/assets/xterm.mjs", &cookie, false).await.status, 404);
    assert_eq!(env.tunnel_get(&host, "/assets/symbols-nerd-font-mono.woff2", &cookie, false).await.status, 200);

    // The desktop: the machine's greeting first, then bytes both ways, whole.
    assert_eq!(open(&env, &host, Some(&cookie), Some("https://evil.example")).await.err(), Some(StatusCode::FORBIDDEN));
    let mut ws = open(&env, &host, Some(&cookie), None).await.expect("a desktop for Ann");
    assert_eq!(next_bytes(&mut ws).await.unwrap(), b"RFB 003.008\n");
    // In messages a few times the size of noVNC's largest (10 KiB), several on the way at once.
    let sent: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    for part in sent.chunks(40_000) {
        ws.send(Message::binary(part.to_vec())).await.unwrap();
    }
    let mut back = Vec::new();
    while back.len() < sent.len() {
        back.extend(next_bytes(&mut ws).await.expect("the machine's answer"));
    }
    assert!(back == sent, "what the machine sent came back whole and in order");

    // The machine goes: the open desktop ends, and the next is told it isn't answering (4000 + 502).
    machine.abort();
    let _ = machine.await;
    assert!(next_bytes(&mut ws).await.is_err(), "the session ends with the machine");
    let mut ws = open(&env, &host, Some(&cookie), None).await.unwrap();
    assert_eq!(next_bytes(&mut ws).await, Err(Some(4502)));
    env.cli_ok(&["agent", "stop"]).await;
}
