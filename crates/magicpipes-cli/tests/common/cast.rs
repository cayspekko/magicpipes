//! The cast every trust test uses (docs/security/ISOLATION.md, "The cast"): the same people and
//! machines on a real server, so tests read alike and combine.
//!
//! | Name | Who |
//! |---|---|
//! | Alice, Bob | Members. Alice holds `team:a`, Bob `team:b`. Machines `laptop-a`, `laptop-b` |
//! | Carol | A member holding `team:a` and `team:b`: authorized for tunnels of both |
//! | Mallory | A member with no tags and her own machine `laptop-m` |
//! | Root | An administrator account (the admin token is a separate principal) |
//! | `svc-1` | A service agent holding `team:svc` |
//!
//! Each machine is enrolled with a real `magicpipes login` in a home of its own, so its agent
//! token is the one in its `config.json`, where a thief would find it (S5). No agent runs until a
//! test adds a tunnel on that machine ([`Cast::add`]); [`super::hostile::HostileAgent`] speaks for
//! a machine with its token instead.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};

use super::{Env, UiResponse, bin};

/// Every cast member's password, once changed at first sign-in.
pub const PASSWORD: &str = "correct horse battery staple";

/// The tags the cast holds; all grant access.
pub const TEAM_A: &str = "team:a";
pub const TEAM_B: &str = "team:b";
pub const TEAM_SVC: &str = "team:svc";

/// A person with an account: signed in to the management UI, and with an API token.
#[derive(Debug, Clone)]
pub struct Person {
    pub email: String,
    pub id: String,
    /// `__Host-mp_session=...`
    pub cookie: String,
    /// A bearer API token of their own.
    pub api: String,
    pub personal_tag: String,
}

/// A machine enrolled on the server, with its own `MAGICPIPES_HOME`.
#[derive(Debug, Clone)]
pub struct Machine {
    pub name: &'static str,
    pub home: PathBuf,
    pub id: String,
    /// Its agent token, as `config.json` holds it.
    pub token: String,
}

impl Machine {
    fn vars(&self) -> Vec<(String, String)> {
        vec![
            ("MAGICPIPES_HOME".into(), self.home.to_string_lossy().into_owned()),
            ("MAGICPIPES_SOCKET".into(), self.home.join("a.sock").to_string_lossy().into_owned()),
        ]
    }
}

pub struct Cast {
    pub admin: String,
    pub alice: Person,
    pub bob: Person,
    pub carol: Person,
    pub mallory: Person,
    pub root: Person,
    pub laptop_a: Machine,
    pub laptop_b: Machine,
    pub laptop_m: Machine,
    pub svc_1: Machine,
}

impl Drop for Cast {
    fn drop(&mut self) {
        for m in [&self.laptop_a, &self.laptop_b, &self.laptop_m, &self.svc_1] {
            let pid = std::fs::read_to_string(m.home.join("agent.pid")).ok().and_then(|p| p.trim().parse::<i32>().ok());
            if let Some(pid) = pid {
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
        }
    }
}

impl Cast {
    /// People, tags and machines on `env`'s server. Nothing runs yet.
    pub async fn new(env: &Env) -> Cast {
        let admin = env.admin_token();
        for tag in [TEAM_A, TEAM_B, TEAM_SVC] {
            let (s, v) = env.api_json("POST", "/api/v1/tags", Some(&admin), json!({ "name": tag })).await;
            assert_eq!(s, StatusCode::CREATED, "tag {tag}: {v}");
        }
        let alice = person(env, &admin, "alice@example.com", "member", &[TEAM_A]).await;
        let bob = person(env, &admin, "bob@example.com", "member", &[TEAM_B]).await;
        let carol = person(env, &admin, "carol@example.com", "member", &[TEAM_A, TEAM_B]).await;
        let mallory = person(env, &admin, "mallory@example.com", "member", &[]).await;
        let root = person(env, &admin, "root@example.com", "admin", &[]).await;
        let laptop_a = machine(env, &admin, "laptop-a", json!({ "owner_user_id": alice.id, "allow_public": true })).await;
        let laptop_b = machine(env, &admin, "laptop-b", json!({ "owner_user_id": bob.id, "allow_public": true })).await;
        let laptop_m = machine(env, &admin, "laptop-m", json!({ "owner_user_id": mallory.id, "allow_public": true })).await;
        let svc_1 = machine(env, &admin, "svc-1", json!({ "tags": [TEAM_SVC], "allow_public": true, "default_private": true })).await;
        Cast { admin, alice, bob, carol, mallory, root, laptop_a, laptop_b, laptop_m, svc_1 }
    }

    /// `magicpipes <args>` on `machine`.
    pub async fn cli(&self, env: &Env, machine: &Machine, args: &[&str]) -> std::process::Output {
        let vars = machine.vars();
        let vars: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        env.cli_from(&bin("magicpipes"), &vars, args).await
    }

    /// `magicpipes add <args> --json` on `machine`, which must succeed; starts its agent.
    pub async fn add(&self, env: &Env, machine: &Machine, args: &[&str]) -> Value {
        let mut a = vec!["add"];
        a.extend_from_slice(args);
        a.push("--json");
        let out = self.cli(env, machine, &a).await;
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        assert!(
            out.status.success() && v["status"] == "ready",
            "magicpipes {a:?} on {}: {v}\nstderr: {}\nserver log:\n{}",
            machine.name,
            String::from_utf8_lossy(&out.stderr),
            env.server_log()
        );
        v
    }
}

/// A member or administrator, created by the admin token, signed in with the password changed.
async fn person(env: &Env, admin: &str, email: &str, role: &str, tags: &[&str]) -> Person {
    let first = format!("{PASSWORD} first");
    let (s, v) = env.api_json("POST", "/api/v1/users", Some(admin), json!({ "email": email, "password": first, "role": role })).await;
    assert_eq!(s, StatusCode::CREATED, "{email}: {v}");
    let id = v["user"]["id"].as_str().unwrap().to_string();
    let (s, v) = env.api_json("PATCH", &format!("/api/v1/users/{id}"), Some(admin), json!({ "tags": tags })).await;
    assert_eq!(s, StatusCode::OK, "{email}: {v}");
    let personal_tag = v["personal_tag"].as_str().expect("a personal tag").to_string();
    let cookie = sign_in(env, email, &first).await;
    let api = api_token(env, &cookie, "cast").await;
    Person { email: email.into(), id, cookie, api, personal_tag }
}

/// Signs in with a password an administrator set and replaces it with [`PASSWORD`]; returns the
/// session cookie.
pub async fn sign_in(env: &Env, email: &str, password: &str) -> String {
    let first = env.ui("/login", None, Some(&[("email", email), ("password", password)])).await;
    let cookie = first.cookie.unwrap_or_else(|| panic!("{email} signed in: {} {}", first.status, first.html));
    let form = env.ui("/password", Some(&cookie), None).await;
    let changed = env.ui("/password", Some(&cookie), Some(&[("csrf", &form.csrf()), ("current", password), ("new", PASSWORD), ("repeat", PASSWORD)])).await;
    changed.cookie.expect("a new session after changing the password")
}

/// Signs in with [`PASSWORD`].
pub async fn sign_in_again(env: &Env, email: &str) -> String {
    let r = env.ui("/login", None, Some(&[("email", email), ("password", PASSWORD)])).await;
    r.cookie.unwrap_or_else(|| panic!("{email} signed in: {} {}", r.status, r.html))
}

/// A new API token of the signed-in user, made on their account page.
pub async fn api_token(env: &Env, cookie: &str, name: &str) -> String {
    let account = env.ui("/account", Some(cookie), None).await;
    let made = env.ui("/account/tokens", Some(cookie), Some(&[("csrf", &account.csrf()), ("name", name)])).await;
    shown_secret(&made.html)
}

/// The secret a "shown once" page displays.
pub fn shown_secret(html: &str) -> String {
    let at = html.find(r#"<pre class="term">"#).expect("secret on the page") + r#"<pre class="term">"#.len();
    html[at..].split("</pre>").next().unwrap().to_string()
}

/// An enrolled machine: an enrollment token from the admin token, then `magicpipes login` in a
/// home of its own.
async fn machine(env: &Env, admin: &str, name: &'static str, enrollment: Value) -> Machine {
    let (s, v) = env.api_json("POST", "/api/v1/enrollments", Some(admin), enrollment).await;
    assert_eq!(s, StatusCode::CREATED, "{name}: {v}");
    let home = env.root.join(name);
    std::fs::create_dir_all(&home).unwrap();
    let m = Machine { name, home, id: String::new(), token: String::new() };
    let (url, ca) = (env.server_url(), env.ca_path.to_string_lossy().to_string());
    let token = v["enrollment_token"].as_str().unwrap();
    let vars = m.vars();
    let vars: Vec<(&str, &str)> = vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let out = env.cli_from(&bin("magicpipes"), &vars, &["login", "--server", &url, "--token", token, "--ca-cert", &ca, "--name", name]).await;
    assert!(out.status.success(), "login {name}: {}", String::from_utf8_lossy(&out.stderr));
    let config: Value = serde_json::from_str(&std::fs::read_to_string(m.home.join("config.json")).unwrap()).unwrap();
    Machine { id: config["agent_id"].as_str().unwrap().into(), token: config["agent_token"].as_str().unwrap().into(), ..m }
}

/// The hostname in a tunnel's `public_url`.
pub fn hostname(public_url: &str) -> String {
    public_url.trim_start_matches("https://").split(':').next().unwrap().to_string()
}

/// An HTTP application that counts what reaches it: every request gets `200` with its label, and
/// `/whoami` also the identity headers the server added.
pub struct CountingApp {
    pub port: u16,
    hits: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CountingApp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl CountingApp {
    pub async fn start(label: &'static str) -> CountingApp {
        use hyper::service::service_fn;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let counter = counter.clone();
                connections.spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let counter = counter.clone();
                        async move {
                            // The server's own checks aren't visitors.
                            if !req.headers().contains_key("x-magicpipes-probe") {
                                counter.fetch_add(1, Ordering::SeqCst);
                            }
                            let h = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
                            let body = match req.uri().path() {
                                "/whoami" => format!("{label} user={} cookie={}", h("x-magicpipes-user"), h("cookie")),
                                _ => label.to_string(),
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(body))))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), svc).await;
                });
            }
        });
        CountingApp { port, hits, task }
    }

    /// Requests from anyone but the server's own checks.
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

/// A browser signed in to the management UI with `ui_cookie` opening a private tunnel: the tunnel
/// cookie (`__Host-mp_tunnel=...`), or the management page that refused.
pub async fn tunnel_cookie(env: &Env, host: &str, ui_cookie: &str) -> Result<String, UiResponse> {
    let first = env.tunnel_get(host, "/", "", true).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER, "{host}: {}", first.body);
    let state = first.cookie_prefixed("__Host-mp_state_").expect("state cookie");
    let mgmt = format!("https://{}:{}", env.mgmt_host, env.mgmt_port);
    let at = first.location.unwrap().strip_prefix(&mgmt).expect("sent to the management host").to_string();
    let auth = env.ui(&at, Some(ui_cookie), None).await;
    let Some(callback) = auth.location.clone().filter(|_| auth.status == StatusCode::SEE_OTHER) else { return Err(auth) };
    let (_, fragment) = callback.split_once('#').expect("code in the fragment");
    let done = env.tunnel_post(host, "/.magicpipes/callback", &state, fragment).await;
    assert_eq!(done.status, 200, "{}", done.body);
    Ok(done.cookie("__Host-mp_tunnel").expect("tunnel cookie"))
}

/// A management request with any method, headers and body: status, headers and body as text.
pub async fn mgmt_request(env: &Env, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (StatusCode, http::HeaderMap, String) {
    let mut b = Request::builder().method(method).uri(path).header(header::HOST, format!("{}:{}", env.mgmt_host, env.mgmt_port));
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let resp = env.send(&env.mgmt_host, env.mgmt_port, b.body(Full::new(Bytes::from(body.to_string()))).unwrap()).await;
    let (status, headers) = (resp.status(), resp.headers().clone());
    let body = String::from_utf8_lossy(&super::body(resp, path).await).into_owned();
    (status, headers, body)
}

/// The cast's tunnels that aren't web pages (ISOLATION.md, "The cast": a private TCP and a private
/// UDP tunnel, SSH, RDP, VNC, a public TCP port), and a private web tunnel beside them: all on
/// Alice's `laptop-a`, served by a stand-in agent with its real token so that what reaches each
/// tunnel is counted per tunnel ([`HostileAgent::opened`]). The private ones are shared with
/// `team:a`, which Carol holds; `pub` is a public port anyone may reach.
pub struct EveryKind {
    pub agent: super::hostile::HostileAgent,
    /// The local port each name's streams go to.
    pub targets: std::collections::BTreeMap<&'static str, u16>,
    /// Each name's tunnel id, as last registered.
    pub ids: std::sync::Mutex<std::collections::BTreeMap<&'static str, String>>,
    /// The public port of each public name, as its registration answered.
    pub ports: std::sync::Mutex<std::collections::BTreeMap<&'static str, u16>>,
}

/// Every name [`EveryKind`] registers, with its kind.
pub const EVERY_KIND: [(&str, magicpipes_core::proto::Kind); 7] = {
    use magicpipes_core::proto::Kind;
    [("web", Kind::Http), ("db", Kind::Tcp), ("dns", Kind::Udp), ("box", Kind::Ssh), ("pc", Kind::Rdp), ("pi", Kind::Vnc), ("pub", Kind::Tcp)]
};

impl EveryKind {
    /// Connects a stand-in for laptop-a and registers every name, each served by `targets[name]`.
    pub async fn start(env: &Env, cast: &Cast, targets: std::collections::BTreeMap<&'static str, u16>) -> EveryKind {
        let agent = super::hostile::HostileAgent::connect(env, &cast.laptop_a.token, super::hostile::Hello::default()).await.expect("laptop-a connects");
        let every = EveryKind { agent, targets, ids: Default::default(), ports: Default::default() };
        for (name, _) in EVERY_KIND {
            every.register(name).await;
        }
        every
    }

    /// Registers `name` (again: after a removal it gets a new id), serves it, and returns its id.
    /// A name that isn't one of [`EVERY_KIND`] is a public TCP port like `pub`.
    pub async fn register(&self, name: &'static str) -> String {
        use magicpipes_core::proto::{Kind, RegisterTunnel, Request as Rpc, Response, Visibility};
        let kind = EVERY_KIND.iter().find(|(n, _)| *n == name).map_or(Kind::Tcp, |(_, k)| *k);
        let public = !EVERY_KIND.iter().any(|(n, _)| *n == name) || name == "pub";
        let req = RegisterTunnel {
            kind,
            target: "tcp://127.0.0.1:1".into(),
            visibility: Some(if public { Visibility::Public } else { Visibility::Private }),
            tags: if public { Vec::new() } else { vec![TEAM_A.to_string()] },
            allow: if public { vec!["0.0.0.0/0".into(), "::/0".into()] } else { Vec::new() },
            ..super::hostile::http(name)
        };
        let t = match self.agent.rpc(&Rpc::Register(req)).await {
            Response::Tunnel(t) => t,
            other => panic!("{name}: {other:?}"),
        };
        if let Some(p) = t.public_port {
            self.ports.lock().unwrap().insert(name, p);
        }
        if kind == Kind::Http {
            // Its certificate is issued after the registration answers (LR-16, LR-36).
            self.agent.cert_ready(&t.hostname).await;
        }
        let id = t.id;
        let target = self.targets.get(name).or_else(|| self.targets.get("pub")).copied().unwrap_or_else(|| panic!("no target for {name}"));
        self.agent.serve(&id, target);
        self.ids.lock().unwrap().insert(name, id.clone());
        id
    }

    /// `name`'s tunnel id.
    pub fn id(&self, name: &str) -> String {
        self.ids.lock().unwrap().get(name).cloned().unwrap_or_else(|| panic!("{name} isn't registered"))
    }

    /// Removes `name`, as the machine would.
    pub async fn remove(&self, name: &str) {
        use magicpipes_core::proto::Request as Rpc;
        let r = self.agent.rpc(&Rpc::Unregister { id: self.id(name) }).await;
        assert_eq!(super::hostile::outcome(&r), "ok", "{name}");
    }

    /// The public port a public name holds.
    pub fn public_port(&self, name: &str) -> u16 {
        self.ports.lock().unwrap().get(name).copied().unwrap_or_else(|| panic!("{name} has no public port"))
    }

    /// Streams the server opened to `name`'s current tunnel.
    pub fn opened(&self, name: &str) -> usize {
        self.agent.opened(&self.id(name))
    }
}
