//! Private SSH machines and desktops under the server's own domain (protocol 18, IPC 19): the
//! end-to-end cases of docs/test-plans/private-machines.md, each test naming the cases it holds.
//! The unit-level cases are next to the code (`a6_`, `c7_`, `d3_`, `d4_`, `e2_`, `e3_`, `e5_`).
//!
//! The cast (tests/common/cast.rs): Alice owns `laptop-a`, which publishes; Carol holds `team:a`
//! as she does; Bob holds `team:b`, which Alice doesn't; Mallory holds nothing and has a machine of
//! her own, `laptop-m`. People run `magicpipes up` on a [`Computer`]: a home with no machine in it.
//!
//! No real `sshd` or OpenSSH client is needed, so every case runs on Windows too. The SSH gateway
//! is asked by a stand-in client ([`Gateway`]: russh, the library the gateway is built on), which
//! signs in with a key on an account, reads the list a session channel gets (`ssh -p <gateway>
//! <host>`) and opens the `direct-tcpip` channel that `ssh -J` opens. The machines behind the
//! tunnels are stand-ins as well: an echoing port, [`EchoSshd`] where a browser terminal has to
//! log in, a VNC greeting and an RDP answer. `openssh_finds_no_private_machine_at_the_gateway`
//! asks the gateway with the real `ssh` where there is one (`common::Sshd`: Linux and macOS).

mod common;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::cast::{self, Cast, Machine, Person, TEAM_A, TEAM_B};
use common::{BASE, Env, Tls, entry, hostile};
use futures_util::{SinkExt, StreamExt};
use http::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;

/// How long "within a few seconds" may take here before it counts as not at all.
const SOON: Duration = Duration::from_secs(10);

// ---- the server, the cast and Alice's laptop ---------------------------------------------------

/// A server (with an SSH gateway on `gateway`, unless made without), and the cast on it.
struct World {
    // Before `env`: the cast's agents stop before the server and its directory go.
    cast: Cast,
    env: Env,
    gateway: u16,
}

async fn world() -> World {
    world_with(true).await
}

async fn world_with(gateway: bool) -> World {
    let port = common::free_port();
    let config = if gateway { format!("[ssh]\nlisten = \"127.0.0.1:{port}\"\n") } else { String::new() };
    let env = Env::with_config(Tls::DevCa, &config).await;
    let cast = Cast::new(&env).await;
    World { cast, env, gateway: port }
}

/// What a `magicpipes ... --json` that ended printed on stdout: its one document (`add`, `list`,
/// an error), or the last of its lines (`up`). `Null`: nothing that is JSON.
fn last_json(out: &std::process::Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(&stdout).or_else(|_| serde_json::from_str(stdout.lines().last().unwrap_or_default())).unwrap_or(Value::Null)
}

fn said(out: &std::process::Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

impl World {
    /// `magicpipes <args>` on Alice's laptop.
    async fn cli(&self, args: &[&str]) -> std::process::Output {
        self.cast.cli(&self.env, &self.cast.laptop_a, args).await
    }

    /// `magicpipes add <args> --json` on `machine`: its exit code and the JSON it printed.
    async fn add_on(&self, machine: &Machine, args: &[&str]) -> (Option<i32>, Value) {
        let mut a = vec!["add"];
        a.extend_from_slice(args);
        a.push("--json");
        let out = self.cast.cli(&self.env, machine, &a).await;
        (out.status.code(), last_json(&out))
    }

    /// `magicpipes add <args> --json` on Alice's laptop.
    async fn add(&self, args: &[&str]) -> (Option<i32>, Value) {
        self.add_on(&self.cast.laptop_a, args).await
    }

    /// As [`World::add`], which must succeed.
    async fn added(&self, args: &[&str]) -> Value {
        let (code, t) = self.add(args).await;
        assert!(code == Some(0) && t["status"] == "ready", "add {args:?}: {code:?} {t}\nserver log:\n{}", self.env.server_log());
        t
    }

    /// The tunnel `name` in `magicpipes list --json` on Alice's laptop.
    async fn listed(&self, name: &str) -> Option<Value> {
        let out = self.cli(&["list", "--json"]).await;
        assert!(out.status.success(), "list: {}", said(&out));
        last_json(&out)["tunnels"].as_array().and_then(|l| l.iter().find(|t| t["name"] == name).cloned())
    }

    /// The tunnel `name` in `GET /api/v1/tunnels`, as `token` reads it.
    async fn api_tunnel(&self, token: &str, name: &str) -> Option<Value> {
        let (s, v) = self.env.api("GET", "/api/v1/tunnels", Some(token)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["tunnels"].as_array().and_then(|l| l.iter().find(|t| t["name"] == name).cloned())
    }

    /// The app `name` in `GET /api/v1/apps`, as `who` reads it.
    async fn api_app(&self, who: &Person, name: &str) -> Option<Value> {
        let (s, v) = self.env.api("GET", "/api/v1/apps", Some(&who.api)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["apps"].as_array().and_then(|l| l.iter().find(|t| t["name"] == name).cloned())
    }

    /// Whether the tunnel `name` reads private everywhere a machine says so: `list --json`, and the
    /// API, which also says `up_only`.
    async fn reads_private(&self, name: &str) -> Result<(), String> {
        let listed = self.listed(name).await.ok_or(format!("{name} isn't in list --json"))?;
        let api = self.api_tunnel(&self.cast.alice.api, name).await.ok_or(format!("{name} isn't in the API's list"))?;
        if listed["visibility"] != "private" {
            return Err(format!("list --json: {listed}"));
        }
        if api["visibility"] != "private" || api["up_only"] != true {
            return Err(format!("the API: {api}"));
        }
        Ok(())
    }

    /// B1 and B3 for an SSH machine `name`, as its owner: the gateway doesn't list it and refuses
    /// a jump to it as to a name nobody has, and so does the browser terminal, page and socket.
    async fn no_gateway_and_no_terminal(&self, gateway: &Gateway, name: &str) -> Result<(), String> {
        let list = gateway.list().await;
        if machines(&list).iter().any(|m| m == name) {
            return Err(format!("the gateway lists {name}: {list}"));
        }
        let (to_it, to_nobody) = (gateway.jump(name).await.err(), gateway.jump("no-such-name").await.err());
        if to_it.is_none() || to_it != to_nobody {
            return Err(format!("a jump to {name}: {to_it:?}; to a name nobody has: {to_nobody:?}"));
        }
        let alice = &self.cast.alice;
        let (page, nobody) = (page(&self.env, alice, "/terminal/", name).await, page(&self.env, alice, "/terminal/", "no-such-name").await);
        if page != nobody || page.0 != StatusCode::NOT_FOUND {
            return Err(format!("/terminal/{name} is {}, and differs from /terminal/no-such-name ({}) {}", page.0, nobody.0, difference(&page.1, &nobody.1)));
        }
        let (ws, nobody) = (socket(&self.env, alice, "/terminal/", name).await, socket(&self.env, alice, "/terminal/", "no-such-name").await);
        if ws.is_ok() || ws.as_ref().err() != nobody.as_ref().err() {
            return Err(format!("/terminal/{name}/ws: {:?}; for a name nobody has: {:?}", ws.err(), nobody.err()));
        }
        Ok(())
    }

    /// B4 for a desktop `name`, as its owner: page and socket answer as for a name nobody has.
    async fn no_desktop(&self, name: &str) -> Result<(), String> {
        let alice = &self.cast.alice;
        let (page, nobody) = (page(&self.env, alice, "/desktop/", name).await, page(&self.env, alice, "/desktop/", "no-such-name").await);
        if page != nobody || page.0 != StatusCode::NOT_FOUND {
            return Err(format!("/desktop/{name} is {}, and differs from /desktop/no-such-name ({}) {}", page.0, nobody.0, difference(&page.1, &nobody.1)));
        }
        let (ws, nobody) = (socket(&self.env, alice, "/desktop/", name).await, socket(&self.env, alice, "/desktop/", "no-such-name").await);
        if ws.is_ok() || ws.as_ref().err() != nobody.as_ref().err() {
            return Err(format!("/desktop/{name}/ws: {:?}; for a name nobody has: {:?}", ws.err(), nobody.err()));
        }
        Ok(())
    }
}

/// What A1 expects of `add --json` for a private machine: private, `up_only`, its kind, and the
/// address `magicpipes up` gives it, which is neither an `ssh -J` command nor a page.
#[track_caller]
fn assert_private_machine(t: &Value, kind: &str, name: &str, port: u16) {
    assert_eq!((t["visibility"].as_str(), t["up_only"].as_bool(), t["kind"].as_str()), (Some("private"), Some(true), Some(kind)), "{t}");
    assert_eq!(t["public_url"].as_str(), Some(format!("{name}.{BASE}:{port}").as_str()), "{t}");
    assert!(!t.to_string().contains("ssh -J") && !t.to_string().contains("/desktop/") && !t.to_string().contains("/terminal/"), "{t}");
}

/// A page of the management host about `name`, as `who` sees it: its status and its body, so that
/// the pages of two names can be compared whole.
async fn page(env: &Env, who: &Person, under: &str, name: &str) -> (StatusCode, String) {
    let r = env.ui(&format!("{under}{name}"), Some(&who.cookie), None).await;
    (r.status, r.html)
}

/// Where two pages first differ, for a failure to say: some of each from there on.
fn difference(a: &str, b: &str) -> String {
    let at = a.char_indices().zip(b.chars()).find(|((_, x), y)| x != y).map_or(a.len().min(b.len()), |((i, _), _)| i);
    let from = |s: &str| s.get(at.saturating_sub(40)..).unwrap_or(s).chars().take(240).collect::<String>();
    format!("at byte {at}:\n{:?}\n{:?}", from(a), from(b))
}

/// The WebSocket a page of `who`'s browser opens for `name`'s terminal or desktop.
async fn socket(env: &Env, who: &Person, under: &str, name: &str) -> Result<entry::Ws, StatusCode> {
    entry::ws_as(env, &format!("{under}{name}/ws"), &who.cookie).await
}

/// The part of a page's table that is the row holding `needle`.
fn row<'a>(html: &'a str, needle: &str) -> &'a str {
    let at = html.find(needle).unwrap_or_else(|| panic!("no {needle} in {html}"));
    let start = html[..at].rfind("<tr").unwrap_or(0);
    let end = html[at..].find("</tr>").map_or(html.len(), |e| at + e);
    &html[start..end]
}

// ---- a person's own computer, where `magicpipes up` runs -----------------------------------------

/// A computer of someone's, with no machine enrolled on it: `magicpipes up` runs here, in an agent
/// of its own, which is stopped when the test ends.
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

    async fn cli(&self, env: &Env, args: &[&str]) -> std::process::Output {
        let home = self.home.to_string_lossy().into_owned();
        env.cli_with(&[("MAGICPIPES_HOME", home.as_str()), ("MAGICPIPES_SOCKET", self.socket.as_str())], args).await
    }

    /// `magicpipes up <names> --no-admin --detach --json` as `who`, with an API token of theirs:
    /// the line saying where the apps are, or the error.
    async fn up(&self, env: &Env, who: &Person, names: &[&str]) -> Result<Value, Value> {
        let (url, ca) = (env.server_url(), env.ca_path.to_string_lossy().into_owned());
        let mut args = vec!["up"];
        args.extend_from_slice(names);
        args.extend_from_slice(&["--no-admin", "--detach", "--server", &url, "--ca-cert", &ca, "--api-token", &who.api, "--json"]);
        let out = self.cli(env, &args).await;
        let v = last_json(&out);
        if out.status.success() && v["apps"].is_array() {
            Ok(v)
        } else {
            Err(json!({ "exit": out.status.code(), "error": v["error"], "stderr": String::from_utf8_lossy(&out.stderr) }))
        }
    }

    async fn down(&self, env: &Env) {
        let out = self.cli(env, &["down"]).await;
        assert!(out.status.success(), "down: {}", said(&out));
    }
}

/// The names `up --json` says it reaches.
fn reached(line: &Value) -> Vec<String> {
    let mut names: Vec<String> = line["apps"].as_array().unwrap().iter().filter_map(|a| a["name"].as_str().map(str::to_string)).collect();
    names.sort();
    names
}

/// Where `up --json` says the app `name` is.
fn app_at(line: &Value, name: &str) -> std::net::SocketAddr {
    let app = line["apps"].as_array().unwrap().iter().find(|a| a["name"] == name).unwrap_or_else(|| panic!("no {name} in {line}"));
    format!("{}:{}", app["address"].as_str().unwrap(), app["port"]).parse().unwrap()
}

/// What comes back of `msg` from the TCP service at `at`: nothing if it can't be reached.
async fn tcp_roundtrip_at(at: std::net::SocketAddr, msg: &[u8]) -> Vec<u8> {
    let Ok(Ok(mut s)) = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(at)).await else { return Vec::new() };
    if s.write_all(msg).await.is_err() {
        return Vec::new();
    }
    let mut got = vec![0u8; msg.len()];
    match tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got)).await {
        Ok(Ok(_)) => got,
        _ => Vec::new(),
    }
}

/// Whether the far end closes `s` within `within` (what it sends meanwhile is read and dropped).
async fn closes_within<S: AsyncRead + Unpin>(s: &mut S, within: Duration) -> bool {
    let until = tokio::time::Instant::now() + within;
    let mut buf = [0u8; 1024];
    loop {
        match tokio::time::timeout_at(until, s.read(&mut buf)).await {
            Err(_) => return false,
            Ok(Ok(0)) | Ok(Err(_)) => return true,
            Ok(Ok(_)) => {}
        }
    }
}

/// How the server ends a terminal's or desktop's WebSocket within `within`: `closed`, or what it
/// said first (`ended`, `exit`, `error`); `None` if it is still open then.
async fn ws_ends_within(ws: &mut entry::Ws, within: Duration) -> Option<String> {
    let until = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(until, ws.next()).await {
            Err(_) => return None,
            Ok(None) | Ok(Some(Err(_))) | Ok(Some(Ok(Message::Close(_)))) => return Some("closed".into()),
            Ok(Some(Ok(Message::Text(t)))) => {
                let m: Value = serde_json::from_str(&t).unwrap_or(Value::Null);
                if ["ended", "exit", "error"].contains(&m["type"].as_str().unwrap_or_default()) {
                    return Some(format!("{}: {}", m["type"].as_str().unwrap_or_default(), m["message"].as_str().unwrap_or_default()));
                }
            }
            Ok(Some(Ok(_))) => {}
        }
    }
}

// ---- a stand-in for `ssh` at the gateway ---------------------------------------------------------

/// A new Ed25519 key.
fn new_key() -> russh::keys::PrivateKey {
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
    let mut seed = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed).unwrap();
    russh::keys::PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed)), "private-machines-test").unwrap()
}

/// A new key whose public half is on `who`'s account.
async fn key_of(env: &Env, who: &Person) -> russh::keys::PrivateKey {
    let key = new_key();
    let public = key.public_key().to_openssh().unwrap();
    let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&who.api), json!({ "name": "test", "public_key": public })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    key
}

/// The client's side of a connection to the gateway: any host key will do, and why a channel was
/// refused is kept, in the gateway's own words.
struct Asked {
    refusals: Arc<Mutex<Vec<String>>>,
}

impl russh::client::Handler for Asked {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _key: &russh::keys::PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn channel_open_failure(
        &mut self,
        _channel: russh::ChannelId,
        reason: russh::ChannelOpenFailure,
        description: &str,
        _language: &str,
        _session: &mut russh::client::Session,
    ) -> Result<(), Self::Error> {
        self.refusals.lock().unwrap().push(format!("{reason:?}: {description}"));
        Ok(())
    }
}

/// Someone's `ssh`, signed in to the gateway with a key of theirs.
struct Gateway {
    handle: russh::client::Handle<Asked>,
    refusals: Arc<Mutex<Vec<String>>>,
}

impl Gateway {
    /// Signs in to the gateway on `port` with `key`; `None` if the gateway doesn't take the key.
    async fn sign_in(port: u16, key: &russh::keys::PrivateKey) -> Option<Gateway> {
        let refusals: Arc<Mutex<Vec<String>>> = Arc::default();
        let config = Arc::new(russh::client::Config::default());
        let connect = russh::client::connect(config, ("127.0.0.1", port), Asked { refusals: refusals.clone() });
        let mut handle = tokio::time::timeout(Duration::from_secs(30), connect).await.expect("the gateway answers").expect("an SSH handshake with the gateway");
        let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key.clone()), None);
        let auth = tokio::time::timeout(Duration::from_secs(30), handle.authenticate_publickey("anyone", key)).await.expect("an answer to the key").unwrap();
        auth.success().then_some(Gateway { handle, refusals })
    }

    /// What a session channel gets, as `ssh -p <gateway> <host>` shows it: the list of machines.
    async fn list(&self) -> String {
        let mut channel = self.handle.channel_open_session().await.expect("a session channel");
        channel.request_shell(true).await.expect("asking for the list");
        let mut out = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(15), channel.wait()).await.expect("the list ends") {
                Some(russh::ChannelMsg::Data { data }) => out.extend_from_slice(&data),
                Some(russh::ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// The channel `ssh -J <gateway> <name>` opens (`direct-tcpip`): the bytes of the machine's
    /// port, or the gateway's refusal, as its reason and words.
    async fn jump(&self, name: &str) -> Result<russh::ChannelStream<russh::client::Msg>, String> {
        let before = self.refusals.lock().unwrap().len();
        let open = self.handle.channel_open_direct_tcpip(name, 22, "127.0.0.1", 0);
        match tokio::time::timeout(Duration::from_secs(30), open).await.expect("an answer to the channel") {
            Ok(channel) => Ok(channel.into_stream()),
            Err(e) => {
                // The handler is told the words a moment after the channel is refused.
                for _ in 0..100 {
                    if self.refusals.lock().unwrap().len() > before {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(self.refusals.lock().unwrap().get(before).cloned().unwrap_or_else(|| e.to_string()))
            }
        }
    }
}

/// The machines a gateway's list names (`  ssh -J <gateway> <name>`).
fn machines(list: &str) -> Vec<String> {
    list.lines().filter(|l| l.trim_start().starts_with("ssh -J ")).filter_map(|l| l.split_whitespace().last().map(str::to_string)).collect()
}

/// Whether bytes sent through `s` come back: it reaches an echoing port.
async fn echoes<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) -> bool {
    entry::echoes(s).await
}

// ---- stand-ins for the machines ------------------------------------------------------------------

/// A machine's sshd, as far as a browser terminal goes: it takes the server's certificate for
/// anyone, gives a pty, and its "shell" sends back what is typed.
struct EchoSshd {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for EchoSshd {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct EchoShell {
    /// Kept for as long as the connection: a channel let go of is closed.
    channels: Vec<russh::Channel<russh::server::Msg>>,
}

impl russh::server::Handler for EchoShell {
    type Error = russh::Error;

    async fn auth_openssh_certificate(&mut self, _user: &str, _certificate: &russh::keys::Certificate) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.push(channel);
        reply.accept().await;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: russh::ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn shell_request(&mut self, channel: russh::ChannelId, session: &mut russh::server::Session) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn data(&mut self, channel: russh::ChannelId, data: &[u8], session: &mut russh::server::Session) -> Result<(), Self::Error> {
        session.data(channel, data.to_vec())
    }
}

impl EchoSshd {
    async fn start() -> EchoSshd {
        let config = Arc::new(russh::server::Config {
            keys: vec![new_key()],
            inactivity_timeout: None,
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..russh::server::Config::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let config = config.clone();
                tokio::spawn(async move {
                    if let Ok(running) = russh::server::run_stream(config, tcp, EchoShell::default()).await {
                        let _ = running.await;
                    }
                });
            }
        });
        EchoSshd { port, task }
    }
}

/// A stand-in machine on a loopback port, gone with the test.
struct Stand {
    port: u16,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Stand {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The first message of an RDP client, the X.224 connection request, asking for TLS and NLA.
const RDP_REQUEST: [u8; 19] = [3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0];
/// What Windows answers it with: NLA chosen.
const RDP_CONFIRM: [u8; 19] = [3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0x1f, 8, 0, 2, 0, 0, 0];

/// A stand-in Remote Desktop server (as `rdp_stand_in` in e2e.rs): it answers the X.224 connection
/// request as Windows does, then TLS with a self-signed certificate, then echoes.
async fn rdp_stand_in() -> Stand {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["pc".into()]).unwrap().self_signed(&key).unwrap();
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                // The agent's checks connect and close without a word.
                let mut request = [0u8; RDP_REQUEST.len()];
                if tcp.read_exact(&mut request).await.is_err() || request != RDP_REQUEST || tcp.write_all(&RDP_CONFIRM).await.is_err() {
                    return;
                }
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = tls.read(&mut buf).await {
                    if tls.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    Stand { port, task }
}

/// Opens an RDP desktop as IronRDP's browser client does (the RDCleanPath request), and says
/// whether the machine's answer came back.
async fn rdp_opens(ws: &mut entry::Ws) -> bool {
    use ironrdp_rdcleanpath::{RDCleanPath, RDCleanPathPdu};
    let request = RDCleanPathPdu::new_request(RDP_REQUEST.to_vec(), "anywhere.example:3389".into(), "token".into(), None).unwrap();
    if ws.send(Message::binary(request.to_der().unwrap())).await.is_err() {
        return false;
    }
    loop {
        match tokio::time::timeout(Duration::from_secs(30), ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) => {
                return matches!(
                    RDCleanPathPdu::from_der(&b).ok().and_then(|p| p.into_enum().ok()),
                    Some(RDCleanPath::Response { x224_connection_response, .. }) if x224_connection_response.as_bytes() == RDP_CONFIRM
                );
            }
            Ok(Some(Ok(_))) => {}
            _ => return false,
        }
    }
}

/// A directory of a test's own for a stand-in server and its agent, removed when the test ends,
/// whichever way: declared before them, so it goes after they have stopped.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("mp-private-machines-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---- A. Making one -------------------------------------------------------------------------------

/// A1 to A5, A7 as the command answers it, and F2: `add --ssh|--rdp|--vnc --private` with no
/// `--hostname` makes a tunnel that reads private everywhere, at its name and usual port; a tag
/// its owner holds goes on it, and one she doesn't is refused as for any tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_machine_is_made_and_reads_private() {
    let w = world().await;
    let app = common::tcp_echo_app().await;
    let port = app.port.to_string();

    // A7, as the command answers it: never public, a usage error before anything is asked.
    for kind in ["--ssh", "--rdp", "--vnc"] {
        let out = w.cli(&["add", &port, kind, "--public", "--name", "open", "--json"]).await;
        assert!(out.status.code() == Some(2) && out.stdout.is_empty(), "{kind} --public: {out:?}");
    }

    // A1: an SSH machine.
    let (code, t) = w.add(&[&port, "--ssh", "--private", "--name", "box"]).await;
    assert_eq!(code, Some(0), "A1: {t}\nserver log:\n{}", w.env.server_log());
    assert_private_machine(&t, "ssh", "box", 22);
    // A2: desktops.
    for (kind, word, name, usual) in [("--rdp", "rdp", "pc", 3389), ("--vnc", "vnc", "pi", 5900)] {
        let (code, t) = w.add(&[&port, kind, "--private", "--name", name]).await;
        assert_eq!(code, Some(0), "A2 {kind}: {t}");
        assert_private_machine(&t, word, name, usual);
    }
    // A3: with a tag its owner holds.
    let (code, t) = w.add(&[&port, "--ssh", "--private", "--tag", TEAM_A, "--name", "box2"]).await;
    assert_eq!(code, Some(0), "A3: {t}");
    assert_private_machine(&t, "ssh", "box2", 22);
    let has = |field: &str| t[field].as_array().is_some_and(|l| l.iter().any(|x| x == TEAM_A));
    assert!(has("tags") && has("access"), "A3: the tag is listed: {t}");

    // A5: said in words. (Removed first, so that this is the first `add` of the name too.)
    assert!(w.cli(&["remove", "box"]).await.status.success());
    let out = w.cli(&["add", &port, "--ssh", "--private", "--name", "box"]).await;
    let text = said(&out);
    assert!(out.status.success(), "A5: {text}");
    let line = String::from_utf8_lossy(&out.stdout).lines().find(|l| l.contains("Tunnel active")).unwrap_or_default().to_string();
    assert!(line.contains("Private") && line.contains("magicpipes up runs") && line.contains(&format!("box.{BASE}:22")), "A5: {text}");
    assert!(!text.contains("ssh -J") && !text.contains("/terminal/"), "A5: {text}");

    // A4: `list --json` and the API.
    for name in ["box", "pc", "pi", "box2"] {
        w.reads_private(name).await.unwrap_or_else(|e| panic!("A4: {e}"));
        let as_admin = w.api_tunnel(&w.cast.admin, name).await.expect("the administrator's list has it");
        assert_eq!((as_admin["visibility"].as_str(), as_admin["up_only"].as_bool()), (Some("private"), Some(true)), "A4: {as_admin}");
    }
    let text = String::from_utf8_lossy(&w.cli(&["list"]).await.stdout).into_owned();
    assert!(!text.contains("ssh -J") && !text.contains("/desktop/") && text.contains(&format!("box.{BASE}:22")), "A4, in words: {text}");

    // F2: a tag the owner doesn't hold is refused, as for any tunnel, and nothing is made.
    let (code, e) = w.add(&[&port, "--ssh", "--private", "--tag", TEAM_B, "--name", "nope"]).await;
    let (other_code, other) = w.add(&[&port, "--tcp", "--private", "--tag", TEAM_B, "--name", "nope2"]).await;
    assert!(code.is_some_and(|c| c != 0) && e["error"]["code"] == "forbidden", "F2: {code:?} {e}");
    assert_eq!((code, &e["error"]["code"]), (other_code, &other["error"]["code"]), "F2, as for any tunnel: {e} {other}");
    assert!(e["error"]["message"].as_str().unwrap_or_default().contains(TEAM_B), "F2: {e}");
    assert!(w.listed("nope").await.is_none() && w.api_tunnel(&w.cast.admin, "nope").await.is_none(), "F2: nothing was registered");
    assert!(w.cli(&["agent", "stop"]).await.status.success());
}

/// A8: a line `<port> --ssh --name box --private` among an agent's declared tunnels
/// (`MAGICPIPES_TUNNELS`): the agent starts, keeps running and makes the tunnel private; the same
/// for desktops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declared_line_makes_a_private_machine() {
    let w = world().await;
    let (env, alice) = (&w.env, &w.cast.alice);
    let app = common::tcp_echo_app().await;
    let health = common::free_port();
    let (s, v) = env.api_json("POST", "/api/v1/enrollments", Some(&w.cast.admin), json!({ "owner_user_id": alice.id })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let declared = format!("{p} --ssh --name box --private\n{p} --rdp --name pc --private\n{p} --vnc --name pi --private\n", p = app.port);
    let home = env.root.join("pod");
    let mut cmd = tokio::process::Command::new(common::bin("magicpipes"));
    cmd.args(["agent", "run"])
        .env("MAGICPIPES_HOME", &home)
        .env("MAGICPIPES_SOCKET", common::os::socket(&env.root.join("pod.sock")))
        .env("MAGICPIPES_PROBE_ADDR", "127.0.0.1")
        .env("MAGICPIPES_LOG", "info,magicpipes=debug")
        .env("MAGICPIPES_HEALTH_LISTEN", format!("127.0.0.1:{health}"))
        .env("MAGICPIPES_SERVER", env.server_url())
        .env("MAGICPIPES_TOKEN", v["enrollment_token"].as_str().unwrap())
        .env("MAGICPIPES_CA_CERT", &env.ca_path)
        .env("MAGICPIPES_AGENT_NAME", "pod-1")
        .env("MAGICPIPES_TUNNELS", &declared)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(env.root.join("pod.log")).unwrap())
        .kill_on_drop(true);
    common::os::interruptible(cmd.as_std_mut());
    let mut agent = cmd.spawn().expect("start the agent");
    let log = || std::fs::read_to_string(env.root.join("pod.log")).unwrap_or_default();
    let ready = async || {
        use tokio::io::AsyncReadExt;
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", health)).await.ok()?;
        s.write_all(b"GET /readyz HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n").await.ok()?;
        let mut text = String::new();
        s.read_to_string(&mut text).await.ok()?;
        text.split(' ').nth(1)?.parse::<u16>().ok()
    };
    let start = std::time::Instant::now();
    while ready().await != Some(200) {
        let exited = agent.try_wait().unwrap();
        assert!(exited.is_none(), "A8: the agent stopped over its declared tunnels ({exited:?}):\n{}", log());
        assert!(start.elapsed() < Duration::from_secs(60), "A8: the agent never got ready:\n{}\nserver log:\n{}", log(), env.server_log());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for (name, kind, usual) in [("box", "ssh", 22), ("pc", "rdp", 3389), ("pi", "vnc", 5900)] {
        let t = w.api_tunnel(&alice.api, name).await.unwrap_or_else(|| panic!("A8: no {name}:\n{}", log()));
        assert_eq!((t["visibility"].as_str(), t["up_only"].as_bool(), t["kind"].as_str()), (Some("private"), Some(true), Some(kind)), "A8: {t}");
        assert_eq!(t["public_url"].as_str(), Some(format!("{name}.{BASE}:{usual}").as_str()), "A8: {t}");
    }
    // And it is what it reads: nothing for the gateway, something for `up`.
    let gateway = Gateway::sign_in(w.gateway, &key_of(env, alice).await).await.expect("Alice's key signs in");
    assert!(machines(&gateway.list().await).is_empty(), "A8: {}", gateway.list().await);
    let laptop = Computer::new(env, "alices-computer");
    let line = laptop.up(env, alice, &["box"]).await.unwrap_or_else(|e| panic!("A8: up: {e}"));
    assert_eq!(tcp_roundtrip_at(app_at(&line, "box"), b"declared").await, b"declared");
    laptop.down(env).await;
    assert!(agent.try_wait().unwrap().is_none(), "A8: the agent is still running");
    common::os::stop_gently(agent.id().unwrap() as i32);
    let _ = tokio::time::timeout(Duration::from_secs(15), agent.wait()).await;
}

/// A9: a server with no `[ssh]` gateway refuses a protected SSH tunnel (`ssh_disabled`, naming
/// `--private`), and takes a private one, which `magicpipes up` reaches: it never passes through
/// a gateway.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_ssh_machine_needs_no_gateway() {
    let w = world_with(false).await;
    let app = common::tcp_echo_app().await;
    let port = app.port.to_string();
    let (code, e) = w.add(&[&port, "--ssh"]).await;
    assert_eq!((code, e["error"]["code"].as_str()), (Some(6), Some("ssh_disabled")), "A9: {e}");
    assert!(e["error"]["message"].as_str().unwrap_or_default().contains("--private"), "A9: {e}");
    assert!(w.listed("box").await.is_none() && w.api_tunnel(&w.cast.admin, "box").await.is_none());
    let (code, t) = w.add(&[&port, "--ssh", "--private", "--name", "box"]).await;
    assert_eq!(code, Some(0), "A9: {t}");
    assert_private_machine(&t, "ssh", "box", 22);
    w.reads_private("box").await.unwrap_or_else(|e| panic!("A9: {e}"));
    let laptop = Computer::new(&w.env, "alices-computer");
    let line = laptop.up(&w.env, &w.cast.alice, &[]).await.unwrap_or_else(|e| panic!("A9: up: {e}"));
    assert_eq!(tcp_roundtrip_at(app_at(&line, "box"), b"no gateway").await, b"no gateway", "A9: {line}");
    laptop.down(&w.env).await;
    assert!(w.cli(&["agent", "stop"]).await.status.success());
}

// ---- B. Nothing but `up` reaches it ----------------------------------------------------------------

/// B1 to B8. Alice's laptop serves a private SSH machine `box` and private desktops `pc` and `pi`,
/// and, as controls, a protected SSH machine `jump` and a protected desktop `desk`. The gateway,
/// the browser terminal and the browser desktop answer for the private ones as for a name nobody
/// has, the pages link nothing for them, `up` reaches them for their owner, and for nobody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_but_up_reaches_a_private_machine() {
    let w = world().await;
    let (env, alice, mallory) = (&w.env, &w.cast.alice, &w.cast.mallory);
    let (app, vnc) = (common::tcp_echo_app().await, entry::vnc_app().await);
    let port = app.port.to_string();
    let boxed = w.added(&[&port, "--ssh", "--private", "--name", "box"]).await;
    let pc = w.added(&[&port, "--rdp", "--private", "--name", "pc"]).await;
    let pi = w.added(&[&port, "--vnc", "--private", "--name", "pi"]).await;
    let jump = w.added(&[&port, "--ssh", "--name", "jump"]).await;
    let desk = w.added(&[&vnc.port.to_string(), "--vnc", "--name", "desk"]).await;
    assert_eq!((jump["visibility"].as_str(), desk["visibility"].as_str()), (Some("protected"), Some("protected")), "the controls: {jump} {desk}");
    // Mallory has an app of her own, so that her `up` has something to say.
    let (code, mine) = w.add_on(&w.cast.laptop_m, &[&port, "--tcp", "--private", "--name", "mine"]).await;
    assert_eq!(code, Some(0), "{mine}");

    // B1: the gateway's list, for a key on the owner's account.
    let gateway = Gateway::sign_in(w.gateway, &key_of(env, alice).await).await.expect("Alice's key signs in");
    let list = gateway.list().await;
    assert_eq!(machines(&list), ["jump"], "B1: {list}");
    // B2: a jump to it is refused in the words a name nobody has gets, by name and by hostname.
    let nobody = gateway.jump("no-such-name").await.err().expect("a name nobody has is refused");
    assert!(nobody.contains("no such machine"), "what the gateway says of a name nobody has: {nobody}");
    for name in ["box".to_string(), format!("box.{BASE}"), "pc".to_string(), "pi".to_string()] {
        assert_eq!(gateway.jump(&name).await.err().as_ref(), Some(&nobody), "B2: {name}");
    }
    let mut through = gateway.jump("jump").await.expect("the control: a jump to the protected machine");
    assert!(echoes(&mut through).await, "the control: the protected machine's port answers through the gateway");
    // B1 to B3 together, as later cases ask them again.
    w.no_gateway_and_no_terminal(&gateway, "box").await.unwrap_or_else(|e| panic!("B1-B3: {e}"));

    // B3: the browser terminal, page and socket. The control opens.
    let (status, _) = page(env, alice, "/terminal/", "jump").await;
    assert_eq!(status, StatusCode::OK, "the control: the protected machine has a terminal page");
    assert!(socket(env, alice, "/terminal/", "jump").await.is_ok(), "the control: and its socket opens");
    // B4: the browser desktop. The control opens, and shows the machine's greeting.
    for name in ["pc", "pi"] {
        w.no_desktop(name).await.unwrap_or_else(|e| panic!("B4: {e}"));
    }
    assert_eq!(page(env, alice, "/desktop/", "desk").await.0, StatusCode::OK, "the control: the protected desktop has a page");
    let mut ws = socket(env, alice, "/desktop/", "desk").await.expect("the control: and its socket opens");
    assert!(entry::desktop_echo(&mut ws, b"", b"RFB 003.008\n").await.is_some(), "the control: the protected desktop answers");
    // A machine's name isn't a desktop's, nor the other way round, private or not.
    assert!(socket(env, alice, "/desktop/", "box").await.is_err() && socket(env, alice, "/terminal/", "pc").await.is_err());

    // B5: its page, and the Tunnels and Apps lists.
    for (t, name, usual) in [(&boxed, "box", 22), (&pc, "pc", 3389), (&pi, "pi", 5900)] {
        let address = format!("{name}.{BASE}:{usual}");
        let detail = env.ui(&format!("/tunnels/{}", t["id"].as_str().unwrap()), Some(&alice.cookie), None).await;
        assert_eq!(detail.status, StatusCode::OK);
        assert!(!detail.html.contains("Open terminal") && !detail.html.contains("Open desktop"), "B5: {name}'s page: {}", detail.html);
        assert!(!detail.html.contains(&format!("/terminal/{name}")) && !detail.html.contains(&format!("/desktop/{name}")), "B5: {name}'s page: {}", detail.html);
        assert!(detail.html.contains(&format!("<code>{address}</code>")), "B5: {name}'s page shows its address: {}", detail.html);
        assert!(detail.html.contains("private</span>") && !detail.html.contains("protected</span>"), "B5: {name}'s page says private: {}", detail.html);
        let tunnels = env.ui("/tunnels", Some(&alice.cookie), None).await.html;
        let line = row(&tunnels, &address);
        assert!(!line.contains("Open terminal") && !line.contains("Open desktop") && !line.contains("href=\"/terminal/") && !line.contains("href=\"/desktop/"), "B5: Tunnels: {line}");
        assert!(line.contains("private</span>") && !line.contains("protected</span>"), "B5: Tunnels says private: {line}");
        let apps = env.ui("/", Some(&alice.cookie), None).await.html;
        assert!(apps.contains(&format!(r#"data-copy="{address}""#)), "B5: Apps gives {name}'s address to copy: {apps}");
        for page in [&tunnels, &apps] {
            assert!(!page.contains(&format!("/terminal/{name}\"")) && !page.contains(&format!("/desktop/{name}\"")), "B5: a link for {name}: {page}");
        }
    }
    let tunnels = env.ui("/tunnels", Some(&alice.cookie), None).await.html;
    assert!(tunnels.contains(r#"href="/terminal/jump""#) && tunnels.contains(r#"href="/desktop/desk""#), "the controls have their links: {tunnels}");
    let detail = env.ui(&format!("/tunnels/{}", jump["id"].as_str().unwrap()), Some(&alice.cookie), None).await.html;
    assert!(detail.contains("Open terminal") && detail.contains("protected</span>"), "the control's page: {detail}");

    // B8: Apps, as the API gives it: an address to copy, nothing to open in a browser.
    for (name, usual) in [("box", 22), ("pc", 3389), ("pi", 5900)] {
        let a = w.api_app(alice, name).await.unwrap_or_else(|| panic!("B8: no {name} in Alice's apps"));
        assert_eq!((a.get("url"), a["command"].as_str()), (None, Some(format!("{name}.{BASE}:{usual}").as_str())), "B8: {a}");
        assert_eq!((a["visibility"].as_str(), a["reach"].as_bool()), (Some("private"), Some(true)), "B8: {a}");
    }
    let control = w.api_app(alice, "desk").await.expect("the control");
    assert!(control["url"].as_str().is_some_and(|u| u.ends_with("/desktop/desk")), "the control has a page to open: {control}");

    // B6: `magicpipes up`, as the owner with an API token: the bytes reach the machine's port.
    let laptop = Computer::new(env, "alices-computer");
    let line = laptop.up(env, alice, &[]).await.unwrap_or_else(|e| panic!("B6: up: {e}"));
    assert_eq!(reached(&line), ["box", "desk", "jump", "pc", "pi"], "B6: {line}");
    for name in ["box", "pc", "pi"] {
        let host = line["apps"].as_array().unwrap().iter().find(|a| a["name"] == name).and_then(|a| a["host"].as_str());
        assert_eq!(host, Some(format!("{name}.{BASE}").as_str()), "B6: {line}");
        let msg = format!("to {name} over up");
        assert_eq!(tcp_roundtrip_at(app_at(&line, name), msg.as_bytes()).await, msg.as_bytes(), "B6: {name}: {line}");
    }
    laptop.down(env).await;
    // And by the handshake `up` makes, with her pass: the control for B7.
    let pass = entry::pass(env, &alice.api).await.expect("a pass for Alice");
    let mut direct = entry::connect_with(env, &pass, "box").await.expect("Alice's pass reaches box");
    assert!(entry::echoes(&mut direct).await);

    // B7: someone it isn't shared with. Not in her list, not by name, not by `up`'s handshake.
    let hers = Computer::new(env, "mallorys-computer");
    let line = hers.up(env, mallory, &[]).await.unwrap_or_else(|e| panic!("B7: Mallory's up: {e}"));
    assert_eq!(reached(&line), ["mine"], "B7: {line}");
    hers.down(env).await;
    let nobody = hers.up(env, mallory, &["no-such-name"]).await.expect_err("a name nobody has");
    for name in ["box", "pc", "pi"] {
        let refused = hers.up(env, mallory, &[name]).await.expect_err("B7: not hers to reach");
        assert_eq!((&refused["exit"], &refused["error"]["code"]), (&nobody["exit"], &nobody["error"]["code"]), "B7: {name}: {refused}");
        assert_eq!(refused["error"]["code"], "not_found", "B7: {name}: {refused}");
        assert!(w.api_app(mallory, name).await.is_none(), "B7: {name} is in Mallory's apps");
    }
    let pass = entry::pass(env, &mallory.api).await.expect("a pass for Mallory");
    let nobody = entry::connect_with(env, &pass, "no-such-name").await.err().map(|(status, _)| status);
    for name in ["box", "pc", "pi"] {
        assert_eq!(entry::connect_with(env, &pass, name).await.err().map(|(status, _)| status), nobody, "B7: {name}");
    }
    assert!(nobody.is_some());
    assert!(w.cli(&["agent", "stop"]).await.status.success());
}

/// B1, B2 and C5 with OpenSSH's own client and server, where this machine has them
/// (`common::Sshd`): `ssh <gateway>` doesn't list a private machine, `ssh -J` to it says what it
/// says for a name nobody has, and a session open through the gateway ends when its machine is
/// made private. Left out where there is no `sshd` to run (Windows): the stand-in client covers
/// the same cases there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_finds_no_private_machine_at_the_gateway() {
    let w = world().await;
    let Some(sshd) = common::Sshd::start(&w.env.root, "").await else {
        // CI must really run this: a skipped test looks the same as a passing one there.
        assert!(common::os::may_lack_sshd(), "CI needs OpenSSH's server and client for this test");
        return eprintln!("no OpenSSH here: skipping (the stand-in client asks the gateway in the other tests)");
    };
    let (env, alice) = (&w.env, &w.cast.alice);
    let person = sshd.person("alice", w.gateway, true).await;
    let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&alice.api), json!({ "name": "laptop", "public_key": person.public })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let port = sshd.port.to_string();
    w.added(&[&port, "--ssh", "--private", "--name", "box"]).await;
    w.added(&[&port, "--ssh", "--name", "jump"]).await;

    // B1: the list.
    let (out, err, ok) = person.ssh(&["gw"]).await;
    assert!(ok && machines(&out) == ["jump"], "B1: {out} {err}");
    // B2: `ssh -J`, by name and by hostname, against a name nobody has.
    // What the gateway says is the line of ssh's own that quotes it.
    let said_of = |stderr: &str, name: &str| stderr.lines().find(|l| l.contains("no such machine")).map(|l| l.replace(name, "<the name>"));
    let (_, nobody, _) = person.ssh(&["no-such-name", "true"]).await;
    let nobody = said_of(&nobody, "no-such-name").unwrap_or_else(|| panic!("what the gateway says of a name nobody has: {nobody}"));
    for name in ["box".to_string(), format!("box.{BASE}")] {
        let (_, refused, ok) = person.ssh(&[&name, "true"]).await;
        assert!(!ok, "B2: ssh -J to {name} got through");
        assert_eq!(said_of(&refused, &name).as_ref(), Some(&nobody), "B2: {name}: {refused}");
    }
    let (out, err, ok) = person.ssh(&["jump", "echo reached-$((20+22))"]).await;
    assert!(ok && out.contains("reached-42"), "the control: {out} {err}");

    // C5: a session open through the gateway ends when the machine is made private.
    use tokio::io::AsyncBufReadExt;
    let mut held = person.command("ssh").args(["jump", "echo up; exec sleep 600"]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    let mut stdout = tokio::io::BufReader::new(held.stdout.take().unwrap());
    let read = tokio::time::timeout(Duration::from_secs(30), stdout.read_line(&mut line)).await;
    assert!(matches!(read, Ok(Ok(_))) && line == "up\n", "the control: a session through the gateway: {line:?}");
    let (code, t) = w.add(&[&port, "--ssh", "--private", "--name", "jump"]).await;
    assert_eq!(code, Some(0), "C5: {t}");
    assert_private_machine(&t, "ssh", "jump", 22);
    assert!(tokio::time::timeout(SOON, held.wait()).await.is_ok(), "C5: the session through the gateway stayed open");
    let (_, refused, ok) = person.ssh(&["jump", "true"]).await;
    assert!(!ok && refused.contains("no such machine"), "C5: {refused}");
    let (out, _, ok) = person.ssh(&["gw"]).await;
    assert!(ok && machines(&out).is_empty(), "C5: {out}");
    assert!(w.cli(&["agent", "stop"]).await.status.success());
}

// ---- C. Levels never widen in place --------------------------------------------------------------

/// C1 to C4: over a private machine, `--protected` is refused with what to do; a `--tag` alone and
/// nothing at all keep it private; removed and added again protected, the gateway has it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_machine_is_never_opened_wider_in_place() {
    let w = world().await;
    let (env, alice, carol) = (&w.env, &w.cast.alice, &w.cast.carol);
    let app = common::tcp_echo_app().await;
    let port = app.port.to_string();
    let first = w.added(&[&port, "--ssh", "--private", "--name", "box"]).await;
    assert_private_machine(&first, "ssh", "box", 22);
    w.added(&[&port, "--vnc", "--private", "--name", "pi"]).await;
    let gateway = Gateway::sign_in(w.gateway, &key_of(env, alice).await).await.expect("Alice's key signs in");
    let carols = entry::pass(env, &carol.api).await.expect("a pass for Carol");
    assert!(entry::connect_with(env, &carols, "box").await.is_err(), "the control: not shared with Carol yet");

    // C1: `--protected` over it.
    let (code, e) = w.add(&[&port, "--ssh", "--protected", "--name", "box"]).await;
    assert!(code.is_some_and(|c| c != 0), "C1: {code:?} {e}");
    assert!(e["error"]["message"].as_str().unwrap_or_default().contains("remove it first"), "C1: {e}");
    w.reads_private("box").await.unwrap_or_else(|e| panic!("C1: {e}"));
    w.no_gateway_and_no_terminal(&gateway, "box").await.unwrap_or_else(|e| panic!("C1: {e}"));
    // The same for a desktop.
    let (code, e) = w.add(&[&port, "--vnc", "--protected", "--name", "pi"]).await;
    assert!(code.is_some_and(|c| c != 0) && e["error"]["message"].as_str().unwrap_or_default().contains("remove it first"), "C1, a desktop: {code:?} {e}");
    w.reads_private("pi").await.unwrap_or_else(|e| panic!("C1: {e}"));
    w.no_desktop("pi").await.unwrap_or_else(|e| panic!("C1: {e}"));

    // C2: a `--tag` alone: still private, and the tag is added.
    let (code, t) = w.add(&[&port, "--ssh", "--name", "box", "--tag", TEAM_A]).await;
    assert_eq!(code, Some(0), "C2: {t}");
    assert_private_machine(&t, "ssh", "box", 22);
    assert_eq!(t["id"], first["id"], "C2: the same tunnel: {t}");
    let has = |v: &Value, field: &str| v[field].as_array().is_some_and(|l| l.iter().any(|x| x == TEAM_A));
    assert!(has(&t, "tags") && has(&t, "access"), "C2: {t}");
    let api = w.api_tunnel(&alice.api, "box").await.unwrap();
    assert!(has(&api, "tags") && has(&api, "access"), "C2: {api}");
    w.reads_private("box").await.unwrap_or_else(|e| panic!("C2: {e}"));
    w.no_gateway_and_no_terminal(&gateway, "box").await.unwrap_or_else(|e| panic!("C2: {e}"));
    // The tag counts: Carol, who holds it, reaches the machine as `up` does, and only so.
    let mut hers = entry::connect_with(env, &carols, "box").await.expect("C2: Carol reaches it with her pass");
    assert!(entry::echoes(&mut hers).await, "C2");
    let carols_ssh = Gateway::sign_in(w.gateway, &key_of(env, carol).await).await.expect("Carol's key signs in");
    assert!(machines(&carols_ssh.list().await).is_empty() && carols_ssh.jump("box").await.is_err(), "C2: the tag opened the gateway to Carol");

    // C3: nothing about the level.
    let (code, t) = w.add(&[&port, "--ssh", "--name", "box"]).await;
    assert_eq!(code, Some(0), "C3: {t}");
    assert_private_machine(&t, "ssh", "box", 22);
    w.reads_private("box").await.unwrap_or_else(|e| panic!("C3: {e}"));
    w.no_gateway_and_no_terminal(&gateway, "box").await.unwrap_or_else(|e| panic!("C3: {e}"));

    // C4: removed, then added again protected.
    let out = w.cli(&["remove", "box"]).await;
    assert!(out.status.success(), "C4: remove: {}", said(&out));
    let (code, t) = w.add(&[&port, "--ssh", "--protected", "--name", "box"]).await;
    assert_eq!(code, Some(0), "C4: {t}");
    assert_eq!((t["visibility"].as_str(), t.get("up_only"), t["kind"].as_str()), (Some("protected"), None, Some("ssh")), "C4: {t}");
    assert_eq!(t["public_url"].as_str(), Some(format!("ssh -J localhost:{} box", w.gateway).as_str()), "C4: {t}");
    assert_eq!(machines(&gateway.list().await), ["box"], "C4: the gateway lists it again");
    let mut through = gateway.jump("box").await.expect("C4: a jump to it");
    assert!(echoes(&mut through).await, "C4");
    let api = w.api_tunnel(&alice.api, "box").await.unwrap();
    assert_eq!((api["visibility"].as_str(), api.get("up_only")), (Some("protected"), None), "C4: {api}");
    assert!(w.cli(&["agent", "stop"]).await.status.success());
}

/// C5 and C6: a protected SSH machine with a session open through the gateway and one in a browser
/// terminal, and protected desktops (VNC and RDP) with their browser sockets open, are made
/// private in place. The command succeeds, what was open ends within a few seconds, and a new
/// one is refused as for a name nobody has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn making_a_machine_private_ends_what_was_open() {
    let w = world().await;
    let (env, alice) = (&w.env, &w.cast.alice);
    let (sshd, vnc, rdp) = (EchoSshd::start().await, entry::vnc_app().await, rdp_stand_in().await);
    let (ssh_port, vnc_port, rdp_port) = (sshd.port.to_string(), vnc.port.to_string(), rdp.port.to_string());
    let jump = w.added(&[&ssh_port, "--ssh", "--name", "jump"]).await;
    let desk = w.added(&[&vnc_port, "--vnc", "--name", "desk"]).await;
    let win = w.added(&[&rdp_port, "--rdp", "--name", "win"]).await;
    for t in [&jump, &desk, &win] {
        assert_eq!(t["visibility"], "protected", "{t}");
    }
    let gateway = Gateway::sign_in(w.gateway, &key_of(env, alice).await).await.expect("Alice's key signs in");

    // C5. Open: a session through the gateway (the machine's sshd greets it), and a browser
    // terminal with a shell.
    let mut through = gateway.jump("jump").await.expect("the control: a jump to the protected machine");
    let mut greeting = [0u8; 8];
    tokio::time::timeout(SOON, through.read_exact(&mut greeting)).await.expect("the machine's sshd greets").unwrap();
    assert_eq!(&greeting, b"SSH-2.0-", "the control: the machine's sshd, through the gateway");
    let mut terminal = socket(env, alice, "/terminal/", "jump").await.expect("the control: the terminal's socket");
    entry::log_in(&mut terminal, entry::hello("alice")).await.expect("the control: a shell in the browser terminal");
    entry::type_and_see(&mut terminal, "typed-in-the-browser", "typed-in-the-browser").await.expect("the control: the shell answers");
    // Left alone, both stay open: what ends them below is the change.
    assert!(!closes_within(&mut through, Duration::from_secs(2)).await, "the control: the session through the gateway stays open");
    entry::type_and_see(&mut terminal, "still-here", "still-here").await.expect("the control: the terminal stays open");
    // Made private over them.
    let (code, t) = w.add(&[&ssh_port, "--ssh", "--private", "--name", "jump"]).await;
    assert_eq!(code, Some(0), "C5: {t}");
    assert_private_machine(&t, "ssh", "jump", 22);
    assert_eq!(t["id"], jump["id"], "C5: the same tunnel, in place: {t}");
    w.reads_private("jump").await.unwrap_or_else(|e| panic!("C5: {e}"));
    assert!(closes_within(&mut through, SOON).await, "C5: the session through the gateway stayed open");
    assert_eq!(ws_ends_within(&mut terminal, SOON).await.as_deref(), Some("ended: You can no longer reach this machine."), "C5: the browser terminal");
    w.no_gateway_and_no_terminal(&gateway, "jump").await.unwrap_or_else(|e| panic!("C5: {e}"));
    // The connection to the gateway itself is still good: only the machine went.
    assert!(machines(&gateway.list().await).is_empty());

    // C6. Open: each desktop's socket, with the machine answering through it.
    let mut vnc_ws = socket(env, alice, "/desktop/", "desk").await.expect("the control: the VNC desktop's socket");
    assert!(entry::desktop_echo(&mut vnc_ws, b"", b"RFB 003.008\n").await.is_some(), "the control: the VNC desktop answers");
    let mut rdp_ws = socket(env, alice, "/desktop/", "win").await.expect("the control: the RDP desktop's socket");
    assert!(rdp_opens(&mut rdp_ws).await, "the control: the RDP desktop answers");
    assert!(entry::desktop_echo(&mut rdp_ws, b"over rdp", b"over rdp").await.is_some(), "the control: bytes both ways");
    // One that has asked for nothing yet.
    let mut idle = socket(env, alice, "/desktop/", "win").await.expect("the control: a second socket");
    // Left alone, they stay open.
    assert_eq!(ws_ends_within(&mut vnc_ws, Duration::from_secs(2)).await, None, "the control: the VNC desktop's socket stays open");
    assert!(entry::desktop_echo(&mut rdp_ws, b"still here", b"still here").await.is_some(), "the control: the RDP desktop's socket stays open");
    for (port, kind, word, name, usual) in [(&vnc_port, "--vnc", "vnc", "desk", 5900), (&rdp_port, "--rdp", "rdp", "win", 3389)] {
        let (code, t) = w.add(&[port, kind, "--private", "--name", name]).await;
        assert_eq!(code, Some(0), "C6: {t}");
        assert_private_machine(&t, word, name, usual);
        w.reads_private(name).await.unwrap_or_else(|e| panic!("C6: {e}"));
    }
    assert_eq!(ws_ends_within(&mut vnc_ws, SOON).await.as_deref(), Some("closed"), "C6: the VNC desktop's socket");
    assert_eq!(ws_ends_within(&mut rdp_ws, SOON).await.as_deref(), Some("closed"), "C6: the RDP desktop's socket");
    for name in ["desk", "win"] {
        w.no_desktop(name).await.unwrap_or_else(|e| panic!("C6: {e}"));
    }
    // The socket that was open and had asked for nothing gets no desktop either.
    assert!(!rdp_opens(&mut idle).await, "C6: a socket opened before reached the desktop after");

    // What it is for is still there: `up` reaches all three.
    let laptop = Computer::new(env, "alices-computer");
    let line = laptop.up(env, alice, &[]).await.unwrap_or_else(|e| panic!("up: {e}"));
    assert_eq!(reached(&line), ["desk", "jump", "win"], "{line}");
    let mut c = tokio::net::TcpStream::connect(app_at(&line, "jump")).await.unwrap();
    tokio::time::timeout(SOON, c.read_exact(&mut greeting)).await.expect("the machine's sshd greets through up").unwrap();
    assert_eq!(&greeting, b"SSH-2.0-");
    laptop.down(env).await;
    assert!(w.cli(&["agent", "stop"]).await.status.success());
}

// ---- D. It stays so --------------------------------------------------------------------------------

/// D1 and D2: the agent stopped and started again, and the server restarted on the same data
/// directory: `box` is back and private each time, the gateway and the terminal still don't know
/// it, and `up` still reaches it. The control, a protected machine, stays protected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_machine_stays_private_over_restarts() {
    let mut w = world().await;
    let app = common::tcp_echo_app().await;
    let port = app.port.to_string();
    let first = w.added(&[&port, "--ssh", "--private", "--name", "box"]).await;
    w.added(&[&port, "--vnc", "--private", "--name", "pi"]).await;
    w.added(&[&port, "--ssh", "--name", "jump"]).await;
    let key = key_of(&w.env, &w.cast.alice).await;
    let status = async |w: &World, name: &str| w.api_tunnel(&w.cast.admin, name).await.map(|t| t["status"].as_str().unwrap_or_default().to_string());
    // As its machine keeps it: `private`, which every release reads, and the mark beside it.
    let kept = |w: &World| -> Value { serde_json::from_slice(&std::fs::read(w.cast.laptop_a.home.join("tunnels.json")).unwrap()).unwrap() };
    let of = |list: &Value, name: &str| list.as_array().unwrap().iter().find(|t| t["name"] == name).cloned().unwrap();
    let before = kept(&w);
    assert_eq!((of(&before, "box")["visibility"].as_str(), of(&before, "box")["up_only"].as_bool()), (Some("private"), Some(true)), "{before}");
    assert_eq!((of(&before, "jump")["visibility"].as_str(), of(&before, "jump").get("up_only")), (Some("private"), None), "{before}");

    // D1: the agent.
    assert!(w.cli(&["agent", "stop"]).await.status.success());
    w.env.eventually("box to be offline", Duration::from_secs(20), || async { status(&w, "box").await.as_deref() == Some("disconnected") }).await;
    let out = w.cli(&["agent", "start"]).await;
    assert!(out.status.success(), "D1: agent start: {}", said(&out));
    w.env.eventually("box to be back", Duration::from_secs(30), || async { status(&w, "box").await.as_deref() == Some("connected") }).await;
    let gateway = Gateway::sign_in(w.gateway, &key).await.expect("Alice's key signs in");
    for name in ["box", "pi"] {
        w.reads_private(name).await.unwrap_or_else(|e| panic!("D1: {e}"));
    }
    assert_eq!(w.listed("box").await.unwrap()["id"], first["id"], "D1: the same tunnel");
    assert_eq!(w.listed("jump").await.unwrap()["visibility"], "protected", "D1, the control");
    assert_eq!(machines(&gateway.list().await), ["jump"], "D1");
    w.no_gateway_and_no_terminal(&gateway, "box").await.unwrap_or_else(|e| panic!("D1: {e}"));
    w.no_desktop("pi").await.unwrap_or_else(|e| panic!("D1: {e}"));
    assert_eq!(kept(&w), before, "D1: what the machine keeps is as it was");

    // D2: the server.
    w.env.stop_server().await;
    w.env.start_server().await;
    w.env.eventually("the agent to be back after the server restarted", Duration::from_secs(45), || async { status(&w, "box").await.as_deref() == Some("connected") }).await;
    w.cast.alice.cookie = cast::sign_in_again(&w.env, &w.cast.alice.email).await;
    let gateway = Gateway::sign_in(w.gateway, &key).await.expect("Alice's key signs in after the restart");
    for name in ["box", "pi"] {
        w.reads_private(name).await.unwrap_or_else(|e| panic!("D2: {e}"));
    }
    assert_eq!(w.listed("box").await.unwrap()["id"], first["id"], "D2: the same tunnel");
    assert_eq!(w.listed("jump").await.unwrap()["visibility"], "protected", "D2, the control");
    assert_eq!(machines(&gateway.list().await), ["jump"], "D2");
    w.no_gateway_and_no_terminal(&gateway, "box").await.unwrap_or_else(|e| panic!("D2: {e}"));
    w.no_desktop("pi").await.unwrap_or_else(|e| panic!("D2: {e}"));
    assert_eq!(page(&w.env, &w.cast.alice, "/terminal/", "jump").await.0, StatusCode::OK, "D2, the control: the protected machine's terminal page");
    let laptop = Computer::new(&w.env, "alices-computer");
    let line = laptop.up(&w.env, &w.cast.alice, &["box"]).await.unwrap_or_else(|e| panic!("D2: up: {e}"));
    assert_eq!(tcp_roundtrip_at(app_at(&line, "box"), b"after restarts").await, b"after restarts", "D2");
    laptop.down(&w.env).await;
    assert!(w.cli(&["agent", "stop"]).await.status.success());
}

// ---- E. Old peers ----------------------------------------------------------------------------------

/// E1: a server at protocol 17 is never asked for a private SSH machine or desktop: `add` says
/// `server_outdated` (exit 6) with `--protected` and `--hostname` as the ways out, and no
/// registration reaches the server. The controls: the same server takes a protected SSH machine,
/// and a server at this build's protocol takes the private one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_from_before_is_not_asked_for_a_private_machine() {
    use magicpipes_core::error::ErrorCode;
    use magicpipes_core::proto::{self, Request as Rpc, Visibility};
    let scratch = Scratch::new("old");
    let dir = &scratch.0;
    let app = common::tcp_echo_app().await;
    let port = app.port.to_string();
    let add = async |s: &common::older::OlderServer, args: &[&str]| {
        let mut a = vec!["add", port.as_str()];
        a.extend_from_slice(args);
        a.push("--json");
        let out = s.cli(&a).await;
        (out.status.code(), last_json(&out))
    };

    let old = common::older::OlderServer::start(&dir.join("17"), 17).await;
    // What 17 answers the word with for these kinds, if it is asked after all.
    old.answer_with(Arc::new(|req, plain| match req {
        Rpc::Register(r) if r.visibility == Some(Visibility::ClientOnly) && !r.kind.is_http() => {
            let e = proto::ErrorBody::new(ErrorCode::InvalidRequest, format!("only a website can be reached only through `magicpipes up`; a private {} tunnel already is", r.kind));
            proto::Response::Error(e)
        }
        _ => plain,
    }));
    let mut wrong = Vec::new();
    for (kind, name) in [("--ssh", "box"), ("--rdp", "pc"), ("--vnc", "pi")] {
        let (code, e) = add(&old, &[kind, "--private", "--name", name]).await;
        let message = e["error"]["message"].as_str().unwrap_or_default();
        if (code, e["error"]["code"].as_str()) != (Some(6), Some("server_outdated")) {
            wrong.push(format!("{kind}: exit {code:?}, {e}"));
        }
        if !message.contains("--protected") || !message.contains("--hostname") {
            wrong.push(format!("{kind}: the message doesn't name both ways out: {message}"));
        }
    }
    let registers = old.asked("register");
    if !registers.is_empty() {
        wrong.push(format!("the server was asked to register: {registers:?}"));
    }
    let kept = std::fs::read_to_string(old.home.join("tunnels.json")).unwrap_or_default();
    if kept.contains("\"box\"") || kept.contains("\"pc\"") || kept.contains("\"pi\"") {
        wrong.push(format!("the agent kept a tunnel: {kept}"));
    }
    assert!(wrong.is_empty(), "E1:\n{}\nagent log:\n{}", wrong.join("\n"), old.agent_log());
    // The control, and one of the ways out: the same server takes it protected.
    let (code, t) = add(&old, &["--ssh", "--protected", "--name", "box"]).await;
    assert_eq!((code, t["visibility"].as_str(), t.get("up_only")), (Some(0), Some("protected"), None), "the control: {t}\n{}", old.agent_log());
    assert_eq!(old.asked("register").len(), 1);
    let _ = old.cli(&["agent", "stop"]).await;

    // The control: a server at this build's protocol is asked, in the word for it.
    let new = common::older::OlderServer::start(&dir.join("now"), proto::PROTOCOL_VERSION).await;
    let (code, t) = add(&new, &["--ssh", "--private", "--name", "box"]).await;
    assert_eq!((code, t["visibility"].as_str(), t["up_only"].as_bool()), (Some(0), Some("private"), Some(true)), "the control: {t}\n{}", new.agent_log());
    assert_eq!(new.asked("register").first().map(|r| (r["kind"].clone(), r["visibility"].clone())), Some((json!("ssh"), json!("client_only"))));
    let _ = new.cli(&["agent", "stop"]).await;
}

/// E4: an agent process still running from before (IPC 18) is asked nothing but its status: `add
/// --ssh|--rdp|--vnc --private` says `agent_outdated`, with the advice to restart the agent, and
/// no tunnel is made that would read protected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_from_before_is_not_asked_for_a_private_machine() {
    use tokio::io::AsyncBufReadExt;
    let env = Env::new(Tls::DevCa).await;
    env.login().await;
    assert!(env.agent_pid().is_none(), "no agent of this build runs yet");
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
                // What an agent at 18 would do with it: register it, and say what it keeps.
                "add" => r#"{"event":"ok","data":{"id":"tn_1","name":"box","kind":"ssh","public_url":"ssh -J gw box","status":"ready","visibility":"protected"}}"#,
                _ => r#"{"event":"error","code":"bad_request","message":"unknown variant"}"#,
            };
            seen.lock().unwrap().push(op);
            let _ = w.write_all(format!("{answer}\n").as_bytes()).await;
        }
    });
    for (kind, name) in [("--ssh", "box"), ("--rdp", "pc"), ("--vnc", "pi")] {
        let out = env.cli(&["add", "22", kind, "--private", "--name", name, "--json"]).await;
        let e = last_json(&out);
        assert_eq!((out.status.code(), e["error"]["code"].as_str()), (Some(5), Some("agent_outdated")), "E4: {kind}: {out:?}");
        let message = e["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("Restart it") && message.contains("magicpipes agent stop"), "E4: {kind}: {message}");
        assert!(e.get("visibility").is_none(), "E4: {kind}: {e}");
    }
    assert_eq!(*asked.lock().unwrap(), ["status", "status", "status"], "E4: asked only how old it is");
    fake.abort();
}

// ---- F. Access rules are the same ones -------------------------------------------------------------

/// F1 and F3: someone a private machine is shared with through a tag loses an open connection and
/// the way in when the tag is taken from them; another machine's agent that asks to change or
/// remove the tunnel is told there is no such tunnel, as for any tunnel, and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_machine_follows_the_access_rules_of_any_tunnel() {
    use magicpipes_core::proto::{Kind, RegisterTunnel, Request as Rpc, Visibility};
    let w = world().await;
    let (env, alice, carol) = (&w.env, &w.cast.alice, &w.cast.carol);
    let app = common::tcp_echo_app().await;
    let port = app.port.to_string();
    let boxed = w.added(&[&port, "--ssh", "--private", "--tag", TEAM_A, "--name", "box"]).await;
    assert_private_machine(&boxed, "ssh", "box", 22);
    let db = w.added(&[&port, "--tcp", "--private", "--name", "db"]).await;

    // F1. Carol holds the tag: her `up` reaches it, and a connection is open.
    let hers = Computer::new(env, "carols-computer");
    let line = hers.up(env, carol, &["box"]).await.unwrap_or_else(|e| panic!("F1: Carol's up: {e}"));
    let at = app_at(&line, "box");
    let mut open = tokio::net::TcpStream::connect(at).await.unwrap();
    assert!(echoes(&mut open).await, "the control: Carol's connection through up");
    let (s, v) = env.api_json("PATCH", &format!("/api/v1/users/{}", carol.id), Some(&w.cast.admin), json!({ "tags": [TEAM_B] })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(closes_within(&mut open, SOON).await, "F1: Carol's connection stayed open");
    assert!(tcp_roundtrip_at(at, b"gone?").await.is_empty(), "F1: Carol still reaches it through up");
    let pass = entry::pass(env, &carol.api).await.expect("a pass for Carol");
    let nobody = entry::connect_with(env, &pass, "no-such-name").await.err().map(|(status, _)| status);
    assert_eq!(entry::connect_with(env, &pass, "box").await.err().map(|(status, _)| status), nobody, "F1: by up's handshake");
    assert!(nobody.is_some() && w.api_app(carol, "box").await.is_none(), "F1: it left her apps");
    hers.down(env).await;
    assert!(hers.up(env, carol, &["box"]).await.is_err(), "F1: a new up for it");
    // The owner still does.
    let pass = entry::pass(env, &alice.api).await.expect("a pass for Alice");
    let mut still = entry::connect_with(env, &pass, "box").await.expect("the control: its owner reaches it");
    assert!(entry::echoes(&mut still).await);

    // F3. Mallory's machine, speaking for itself with its own token.
    let (box_id, db_id) = (boxed["id"].as_str().unwrap().to_string(), db["id"].as_str().unwrap().to_string());
    let theirs = hostile::HostileAgent::connect(env, &w.cast.laptop_m.token, hostile::Hello::default()).await.expect("laptop-m connects");
    let ask = |id: &str, name: &str, kind: Kind, level: Option<Visibility>| {
        Rpc::Register(RegisterTunnel { id: Some(id.to_string()), kind, target: "tcp://127.0.0.1:1".into(), visibility: level, ..hostile::http(name) })
    };
    for level in [None, Some(Visibility::ClientOnly), Some(Visibility::Private)] {
        let (its, any, nobodys) = (
            theirs.rpc(&ask(&box_id, "box", Kind::Ssh, level)).await,
            theirs.rpc(&ask(&db_id, "db", Kind::Tcp, level.map(|_| Visibility::Private))).await,
            theirs.rpc(&ask("tn_nobodys", "box", Kind::Ssh, level)).await,
        );
        assert_eq!(hostile::outcome(&its), "not_found", "F3: registering box, asking {level:?}: {its:?}");
        assert_eq!(format!("{its:?}"), format!("{any:?}"), "F3: as for any tunnel");
        assert_eq!(format!("{its:?}"), format!("{nobodys:?}"), "F3: as for a tunnel nobody has");
    }
    let (its, any, nobodys) = (
        theirs.rpc(&Rpc::Unregister { id: box_id.clone() }).await,
        theirs.rpc(&Rpc::Unregister { id: db_id.clone() }).await,
        theirs.rpc(&Rpc::Unregister { id: "tn_nobodys".into() }).await,
    );
    // (In what words is `another_machine_is_told_not_found_in_those_words`.)
    assert_eq!((format!("{its:?}"), format!("{its:?}")), (format!("{any:?}"), format!("{nobodys:?}")), "F3: removing box: as for any tunnel, and one nobody has");
    // By its name alone, as `magicpipes add --name box` on that machine asks: the answer any
    // tunnel's name gets there, and nothing of what kind of tunnel holds it.
    let by_name = |name: &str, kind: Kind, level: Option<Visibility>| Rpc::Register(RegisterTunnel { kind, target: "tcp://127.0.0.1:1".into(), visibility: level, ..hostile::http(name) });
    let (its, any) = (theirs.rpc(&by_name("box", Kind::Ssh, Some(Visibility::ClientOnly))).await, theirs.rpc(&by_name("db", Kind::Tcp, Some(Visibility::Private))).await);
    assert!(hostile::outcome(&its) != "tunnel", "F3: Mallory's machine took the name box: {its:?}");
    assert_eq!(hostile::outcome(&its), hostile::outcome(&any), "F3: by name, as for any tunnel: {its:?} {any:?}");
    assert_eq!(format!("{its:?}").replace("box", "<name>"), format!("{any:?}").replace("db", "<name>"), "F3: by name, in the same words");
    // The same through the command on her machine.
    let out = w.cast.cli(env, &w.cast.laptop_m, &["remove", "box", "--json"]).await;
    assert!(!out.status.success() && last_json(&out)["error"]["code"] == "not_found", "F3: remove on another machine: {out:?}");
    // Nothing changed: the same tunnel, private, Alice's, and still reached.
    w.reads_private("box").await.unwrap_or_else(|e| panic!("F3: {e}"));
    let t = w.api_tunnel(&w.cast.admin, "box").await.unwrap();
    assert_eq!((t["id"].as_str(), t["agent_id"].as_str()), (Some(box_id.as_str()), Some(w.cast.laptop_a.id.as_str())), "F3: {t}");
    assert!(theirs.removed.lock().unwrap().is_empty() && theirs.opened(&box_id) == 0);
    let mut still = entry::connect_with(env, &pass, "box").await.expect("its owner still reaches it");
    assert!(entry::echoes(&mut still).await);
    assert!(w.cli(&["agent", "stop"]).await.status.success());
}

/// F3, in the answers themselves. The test above holds what the two requests below have in common
/// with every other tunnel; this one holds the words. Another machine's agent asks the server to
/// remove `box` by its id (the `unregister` RPC), which answers as for an id nobody has and does
/// nothing, and asks for the name `box` with no id (what `magicpipes add <port> --ssh --private
/// --name box` on that machine sends), which is taken, as any name is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_machine_learns_and_changes_nothing() {
    use magicpipes_core::proto::Request as Rpc;
    let w = world().await;
    let app = common::tcp_echo_app().await;
    let port = app.port.to_string();
    let boxed = w.added(&[&port, "--ssh", "--private", "--name", "box"]).await;
    let theirs = hostile::HostileAgent::connect(&w.env, &w.cast.laptop_m.token, hostile::Hello::default()).await.expect("laptop-m connects");
    let removing = hostile::outcome(&theirs.rpc(&Rpc::Unregister { id: boxed["id"].as_str().unwrap().to_string() }).await);
    drop(theirs);
    let (code, e) = w.add_on(&w.cast.laptop_m, &[&port, "--ssh", "--private", "--name", "box"]).await;
    assert!(code.is_some_and(|c| c != 0), "F3: Mallory's machine took the name: {e}");
    assert!(w.api_tunnel(&w.cast.admin, "box").await.is_some_and(|t| t["id"] == boxed["id"]), "F3: box is still Alice's tunnel");
    let asking = e["error"]["code"].as_str().unwrap_or_default().to_string();
    assert_eq!((removing.as_str(), asking.as_str()), ("ok", "name_taken"), "F3: (removing it by id, asking for its name): {e}");
    assert!(w.cli(&["agent", "stop"]).await.status.success());
}

/// Beyond the plan, which asks of E1's message only what it names: the refusal reads as one
/// sentence, with no run of spaces in the middle of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_refusal_for_a_server_from_before_is_one_sentence() {
    let scratch = Scratch::new("words");
    let dir = &scratch.0;
    let app = common::tcp_echo_app().await;
    let old = common::older::OlderServer::start(dir, 17).await;
    for kind in ["--ssh", "--vnc"] {
        let out = old.cli(&["add", &app.port.to_string(), kind, "--private", "--name", "box", "--json"]).await;
        let e = last_json(&out);
        let message = e["error"]["message"].as_str().unwrap_or_default();
        assert_eq!(e["error"]["code"], "server_outdated", "{out:?}");
        assert!(!message.contains("  "), "{kind}: the message has a run of spaces in it: {message:?}");
    }
    let _ = old.cli(&["agent", "stop"]).await;
}

/// Beyond the plan, whose D cases restart the same server. Here the server that comes back is not
/// the one that kept the machine private: an earlier release on the same data (it says protocol
/// 17), or this one on a backup from when the machine was protected. It answers the agent's
/// registration with `private`, the word for a protected machine, and would let the gateway and the
/// browser reach it. The agent, which asked for no change, stops serving the tunnel and says why; a
/// protected machine beside it is served as before. From the backup it also removes the tunnel
/// there, which that server holds as a protected one. The earlier release it doesn't ask at all
/// (that one refuses a marked machine's registration, and goes on handing it out), and it leaves
/// the tunnel there for the release that can keep it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_machine_is_withdrawn_from_a_server_that_no_longer_keeps_it_private() {
    use magicpipes_core::proto::{self, Request as Rpc, Response, TunnelInfo, Visibility};
    let scratch = Scratch::new("back");
    let dir = &scratch.0;
    let app = common::tcp_echo_app().await;
    let port = app.port.to_string();
    for (comes_back_as, what) in [(17, "an earlier release"), (proto::PROTOCOL_VERSION, "a backup")] {
        let server = common::older::OlderServer::start(&dir.join(comes_back_as.to_string()), proto::PROTOCOL_VERSION).await;
        let list = async || {
            let out = server.cli(&["list", "--json"]).await;
            last_json(&out)["tunnels"].as_array().cloned().unwrap_or_default()
        };
        let boxed = last_json(&server.cli(&["add", &port, "--ssh", "--private", "--name", "box", "--json"]).await);
        let jump = last_json(&server.cli(&["add", &port, "--ssh", "--protected", "--name", "jump", "--json"]).await);
        assert_eq!((boxed["visibility"].as_str(), boxed["up_only"].as_bool(), jump["visibility"].as_str()), (Some("private"), Some(true), Some("protected")), "{what}: {boxed} {jump}\n{}", server.agent_log());
        let (box_id, jump_id) = (boxed["id"].as_str().unwrap().to_string(), jump["id"].as_str().unwrap().to_string());
        assert!(server.cli(&["agent", "stop"]).await.status.success());

        // The server that comes back keeps every machine as a protected one.
        server.set_protocol(comes_back_as);
        server.answer_with(Arc::new(|req, plain| match (req, plain) {
            (Rpc::Register(r), Response::Tunnel(t)) if r.kind.is_machine() && r.visibility.is_none() => Response::Tunnel(TunnelInfo { visibility: Some(Visibility::Private), ..t }),
            (_, plain) => plain,
        }));
        let before = server.rpcs.lock().unwrap().len();
        let out = server.cli(&["agent", "start"]).await;
        assert!(out.status.success(), "{what}: agent start: {}", said(&out));
        let earlier = comes_back_as < proto::PRIVATE_MACHINES_PROTOCOL;
        let removed = |id: &str| server.asked("unregister").iter().any(|r| r["id"] == id);
        let withdrawn = async || list().await.iter().any(|t| t["name"] == "box" && t["status"] == "error");
        let start = std::time::Instant::now();
        while !(if earlier { withdrawn().await } else { removed(&box_id) }) {
            assert!(start.elapsed() < Duration::from_secs(30), "{what}: the agent went on with box:\n{:?}\n{}", &server.rpcs.lock().unwrap()[before..], server.agent_log());
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // Registered again asking for nothing, as always: the change is the server's.
        let again: Vec<Value> = server.rpcs.lock().unwrap()[before..].iter().filter(|r| r["op"] == "register").cloned().collect();
        assert!(again.iter().all(|r| r.get("visibility").is_none_or(Value::is_null)), "{what}: {again:?}");
        assert_eq!(again.iter().any(|r| r["id"] == box_id.as_str()), !earlier, "{what}: {again:?}");
        assert_eq!(removed(&box_id), !earlier, "{what}: an earlier release keeps the tunnel for the one that can keep it private");
        assert!(!removed(&jump_id), "{what}: the protected machine was removed too");
        // The agent registers its machines one after the other, so `box` can have its answer while
        // `jump` is still "connecting" (seen on CI's Linux machine): wait for `jump`'s own.
        let mut tunnels = list().await;
        while tunnels.iter().any(|t| t["name"] == "jump" && t["status"] == "connecting") {
            assert!(start.elapsed() < Duration::from_secs(30), "{what}: jump is still connecting: {tunnels:?}\n{}", server.agent_log());
            tokio::time::sleep(Duration::from_millis(100)).await;
            tunnels = list().await;
        }
        let of = |name: &str| tunnels.iter().find(|t| t["name"] == name).cloned().unwrap_or(Value::Null);
        assert_eq!((of("jump")["visibility"].as_str(), of("jump")["status"].as_str()), (Some("protected"), Some("connected")), "{what}: the control: {tunnels:?}");
        // Not served, not shown as a protected machine, and the reason is there to read.
        let shown = of("box");
        assert_eq!((shown["status"].as_str(), shown["visibility"].as_str()), (Some("error"), Some("private")), "{what}: {shown}");
        let (told, logged) = if earlier {
            ("too old to keep it reached only through magicpipes up", "the server is older than this tunnel's level")
        } else {
            ("no longer keeps it reached only through magicpipes up", "did not keep the tunnel reached only through magicpipes up")
        };
        assert!(shown["error"].as_str().is_some_and(|e| e.contains(told)), "{what}: {shown}");
        assert!(server.agent_log().contains(logged), "{what}:\n{}", server.agent_log());
        let _ = server.cli(&["agent", "stop"]).await;
    }
}
