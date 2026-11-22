//! Trust tests: who can reach what, and what stays separate (docs/security/ISOLATION.md). Each test
//! names the invariants and scenarios it covers in its doc comment. They run a real `magicpipesd`
//! and real agents on loopback, with the cast in `common/cast.rs` (Unix only, like `e2e.rs`).
#![cfg(unix)]

mod common;

use std::sync::atomic::{AtomicU32, Ordering};

use common::cast::{Cast, CountingApp, PASSWORD, TEAM_A, TEAM_B, TEAM_SVC, api_token, hostname, mgmt_request, sign_in, tunnel_cookie};
use common::hostile::{self, Hello, HostileAgent, outcome};
use common::routes::{ROUTES, Side};
use common::{BASE, Env, Tls};
use http::StatusCode;
use magicpipes_core::proto::{Request as Rpc, RegisterTunnel, Visibility};
use serde_json::{Value, json};

/// A server that believes `X-Forwarded-For` from loopback, so each request can come from an
/// address of its own and the failed-credential limiter (10 per address) never stands in for the
/// answer a test is looking at.
async fn server() -> Env {
    Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "").await
}

static NEXT_CLIENT: AtomicU32 = AtomicU32::new(1);

/// A client address no earlier request used.
fn fresh_client() -> String {
    let n = NEXT_CLIENT.fetch_add(1, Ordering::Relaxed);
    format!("10.{}.{}.{}", (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff)
}

/// A credential as a request carries it.
#[derive(Clone)]
enum Cred {
    None,
    Cookie(String),
    Bearer(String),
}

/// A management request from a fresh client address with `cred`: status, `Location`, body.
async fn call(env: &Env, method: &str, path: &str, cred: &Cred, body: &str) -> (StatusCode, String, String) {
    let client = fresh_client();
    let mut headers: Vec<(&str, String)> = vec![("x-forwarded-for", client)];
    match cred {
        Cred::None => {}
        Cred::Cookie(c) => headers.push(("cookie", c.clone())),
        Cred::Bearer(t) => headers.push(("authorization", format!("Bearer {t}"))),
    }
    if body.starts_with('{') {
        headers.push(("content-type", "application/json".into()));
    } else if !body.is_empty() {
        headers.push(("content-type", "application/x-www-form-urlencoded".into()));
    }
    let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (status, h, text) = mgmt_request(env, method, path, &headers, body).await;
    let location = h.get(http::header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    (status, location, text)
}

/// The JSON error code of an API answer.
fn code(body: &str) -> String {
    serde_json::from_str::<Value>(body).ok().and_then(|v| v["error"]["code"].as_str().map(str::to_string)).unwrap_or_default()
}

/// A member signed in, with an API token, then disabled by an administrator.
async fn disabled_member(env: &Env, cast: &Cast, email: &str) -> (String, String) {
    let first = format!("{PASSWORD} first");
    let (_, v) = env.api_json("POST", "/api/v1/users", Some(&cast.admin), json!({ "email": email, "password": first })).await;
    let id = v["user"]["id"].as_str().unwrap().to_string();
    let cookie = sign_in(env, email, &first).await;
    let api = api_token(env, &cookie, "dave").await;
    assert_eq!(env.api("GET", "/api/v1/me", Some(&api)).await.0, StatusCode::OK, "the control: it worked while the account was on");
    let (s, v) = env.api_json("PATCH", &format!("/api/v1/users/{id}"), Some(&cast.admin), json!({ "disabled": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    (cookie, api)
}

/// Alice's token `token`, made to have expired a minute ago.
fn expire(env: &Env, token: &str) {
    let id = token.split_once('.').unwrap().0;
    let db = rusqlite::Connection::open(env.root.join("server/magicpipes.db")).unwrap();
    let past = magicpipes_core::unix_now() - 60;
    assert_eq!(db.execute("UPDATE api_tokens SET expires_at = ?1 WHERE id = ?2", rusqlite::params![past, id]).unwrap(), 1);
}

/// ISO-C4, ISO-I7. Every route the management router declares (`common/routes.rs`, which a unit
/// test beside the router keeps complete) answers each principal of the cast as the matrix says:
/// Eve, Alice, Mallory, Root, the admin token, Alice's and Mallory's API tokens, Alice's,
/// Mallory's and `svc-1`'s agent tokens, a connect pass, a tunnel cookie, a disabled member's
/// session and API token, and an expired API token. Credentials for another entry point count as
/// none at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_route_answers_each_principal_as_the_matrix_says() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice-wiki").await;
    let wiki = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    let host = hostname(wiki["public_url"].as_str().unwrap());
    let tunnel = wiki["id"].as_str().unwrap().to_string();
    let tunnel_cookie = tunnel_cookie(&env, &host, &cast.alice.cookie).await.expect("Alice opens her tunnel");
    let value = tunnel_cookie.split_once('=').unwrap().1;
    let (s, v) = env.api_json("POST", "/api/v1/passes", Some(&cast.alice.api), json!({})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let pass = v["pass"].as_str().unwrap().to_string();
    let (dave_cookie, dave_api) = disabled_member(&env, &cast, "dave@example.com").await;
    let old = api_token(&env, &cast.alice.cookie, "old").await;
    assert_eq!(env.api("GET", "/api/v1/me", Some(&old)).await.0, StatusCode::OK, "the control: it worked before it expired");
    expire(&env, &old);

    // (name, credential, who it is on a page, who it is on the API): 0 nobody, 1 Alice, 2 Mallory,
    // 3 an administrator.
    let principals: Vec<(&str, Cred, usize, usize)> = vec![
        ("Eve", Cred::None, 0, 0),
        ("Alice's session", Cred::Cookie(cast.alice.cookie.clone()), 1, 0),
        ("Mallory's session", Cred::Cookie(cast.mallory.cookie.clone()), 2, 0),
        ("Root's session", Cred::Cookie(cast.root.cookie.clone()), 3, 0),
        ("the admin token", Cred::Bearer(cast.admin.clone()), 0, 3),
        ("Alice's API token", Cred::Bearer(cast.alice.api.clone()), 0, 1),
        ("Mallory's API token", Cred::Bearer(cast.mallory.api.clone()), 0, 2),
        ("Alice's agent token", Cred::Bearer(cast.laptop_a.token.clone()), 0, 0),
        ("Mallory's agent token", Cred::Bearer(cast.laptop_m.token.clone()), 0, 0),
        ("svc-1's agent token", Cred::Bearer(cast.svc_1.token.clone()), 0, 0),
        ("Alice's connect pass", Cred::Bearer(pass.clone()), 0, 0),
        ("Alice's tunnel cookie", Cred::Cookie(format!("{tunnel_cookie}; __Host-mp_session={value}")), 0, 0),
        ("a disabled member's session", Cred::Cookie(dave_cookie), 0, 0),
        ("a disabled member's API token", Cred::Bearer(dave_api), 0, 0),
        ("an expired API token", Cred::Bearer(old), 0, 0),
    ];
    let fill = |s: &str| {
        s.replace("{tunnel}", &tunnel)
            .replace("{name}", "wiki")
            .replace("{agent}", &cast.laptop_a.id)
            .replace("{user}", &cast.alice.id)
            .replace("{host}", &host)
            .replace("{nobody}", "zz-nobody-0")
    };

    let mut wrong = Vec::new();
    let mut sent = 0;
    for row in ROUTES {
        let path = fill(row.path);
        // A form, so that its missing token is what refuses it.
        let body = match row.body {
            "" if row.method == "POST" && row.side == Side::Ui => "nothing=1".to_string(),
            b => fill(b),
        };
        for (who, cred, ui, api) in &principals {
            let identity = match (row.side, cred) {
                (Side::Open, _) => 0,
                (Side::Ui, _) => *ui,
                (Side::Api, _) => *api,
                (Side::Both, Cred::Cookie(_)) => *ui,
                (Side::Both, _) => *api,
            };
            let mut want = row.expect[identity];
            // A connect pass is the one credential the connect route takes.
            // Here it's read, and finds no tunnel of a kind it reaches by that name.
            if row.pattern == "/api/v1/connect/{name}" && *who == "Alice's connect pass" {
                want = 404;
            }
            if want == 0 {
                continue;
            }
            sent += 1;
            let (status, location, text) = call(&env, row.method, &path, cred, &body).await;
            let mut why = String::new();
            if status.as_u16() != want {
                why = format!("{status}, not {want}");
            } else if want == 303 && identity == 0 && row.side == Side::Ui && !location.starts_with("/login") {
                why = format!("sent to {location}, not to sign in");
            } else if want == 303 && matches!(identity, 1 | 2) && row.expect[3] == 200 && location != "/account" {
                why = format!("sent to {location}, not to their account");
            } else if row.pattern == "/auth/tunnel" && identity == 1 && !location.starts_with(&format!("https://{host}:{}/.magicpipes/callback#code=", env.https_port)) {
                why = format!("sent to {location}, not to the tunnel's callback");
            } else if want == 401 && row.side != Side::Open && !matches!(code(&text).as_str(), "unauthorized" | "unauthenticated") {
                why = format!("401 without an error code: {text}");
            }
            if !why.is_empty() {
                let text: String = text.chars().take(160).collect();
                wrong.push(format!("{} {} as {who}: {why} ({location} {text})", row.method, row.path));
            }
        }
    }
    assert!(sent > 1500, "only {sent} requests sent");
    assert!(wrong.is_empty(), "{} answers differ from the matrix:\n{}", wrong.len(), wrong.join("\n"));

    // Nothing in the matrix reached Alice's application; her own cookie still does.
    assert_eq!(app.hits(), 0);
    assert_eq!(env.tunnel_get(&host, "/", &tunnel_cookie, false).await.status, StatusCode::OK, "the control: her cookie still opens it");
    assert_eq!(app.hits(), 1);
}

/// An Ed25519 public key in OpenSSH's format, new each call.
fn ssh_public_key() -> String {
    use base64::Engine;
    use ring::signature::KeyPair;
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let mut blob = Vec::new();
    for part in [b"ssh-ed25519".as_slice(), pair.public_key().as_ref()] {
        blob.extend_from_slice(&(part.len() as u32).to_be_bytes());
        blob.extend_from_slice(part);
    }
    format!("ssh-ed25519 {}", base64::engine::general_purpose::STANDARD.encode(blob))
}

/// A registration of a private HTTP tunnel shared with `tags`.
fn private(name: &str, tags: &[&str]) -> RegisterTunnel {
    RegisterTunnel { visibility: Some(Visibility::Private), tags: tags.iter().map(|t| t.to_string()).collect(), ..hostile::http(name) }
}

/// The tunnel a registration answered with.
fn info(r: magicpipes_core::proto::Response) -> magicpipes_core::proto::TunnelInfo {
    match r {
        magicpipes_core::proto::Response::Tunnel(t) => t,
        other => panic!("not a tunnel: {other:?}"),
    }
}

/// The CSRF token of a signed-in person's pages.
async fn csrf(env: &Env, cookie: &str) -> String {
    env.ui("/account", Some(cookie), None).await.csrf()
}

/// A page's or API answer with `ids` written as `{ID}`, to compare two answers that differ only in
/// the id asked about.
fn without(text: &str, ids: &[&str]) -> String {
    ids.iter().fold(text.to_string(), |t, id| t.replace(id, "{ID}"))
}

/// ISO-C4, P3, P4. Whatever Mallory asks about Alice's tunnel, machine, account, API token, SSH key
/// or hostname, or about `svc-1` and its tunnel, she gets exactly the answer she gets for an id
/// that doesn't exist (status, `Location` and body, the id aside), and nothing changes. The
/// controls: Alice and an administrator get their answers about the same objects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_about_another_members_object_reads_as_not_found() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let laptop_a = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("aaaaaaaaaaaaaaaaaaaaaaaa")).await.unwrap();
    let wiki = info(laptop_a.rpc(&Rpc::Register(private("wiki", &[TEAM_A]))).await);
    let svc_1 = HostileAgent::connect(&env, &cast.svc_1.token, Hello::default()).await.unwrap();
    let svc_app = info(svc_1.rpc(&Rpc::Register(private("svc-app", &[TEAM_SVC]))).await);
    let shop = format!("shop.app.{BASE}");
    let (s, v) = env.api_json("POST", "/api/v1/hostnames", Some(&cast.admin), json!({ "hostname": shop, "owner_user_id": cast.alice.id })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&cast.alice.api), json!({ "name": "alice", "public_key": ssh_public_key() })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let key = v["ssh_key"]["id"].as_str().unwrap().to_string();
    let (_, v) = env.api("GET", "/api/v1/tokens", Some(&cast.alice.api)).await;
    let token = v["tokens"][0]["id"].as_str().unwrap().to_string();
    // Ids of the same shape that nobody has.
    let (no_tunnel, no_agent, no_user, no_token, no_key) = ("tn_0000000000000000", "ag_0000000000000000", "us_0000000000000000", "tok_0000000000000000", "sk_0000000000000000");

    // (method, path about Alice's or svc-1's object, the same about nothing, body)
    let api: Vec<(&str, String, String, &str)> = vec![
        ("GET", format!("/api/v1/tunnels/{}", wiki.id), format!("/api/v1/tunnels/{no_tunnel}"), ""),
        ("GET", "/api/v1/tunnels/wiki".into(), "/api/v1/tunnels/nothing".into(), ""),
        ("DELETE", format!("/api/v1/tunnels/{}", wiki.id), format!("/api/v1/tunnels/{no_tunnel}"), ""),
        ("DELETE", "/api/v1/tunnels/wiki".into(), "/api/v1/tunnels/nothing".into(), ""),
        ("GET", format!("/api/v1/tunnels/{}", svc_app.id), format!("/api/v1/tunnels/{no_tunnel}"), ""),
        ("DELETE", format!("/api/v1/tunnels/{}", svc_app.id), format!("/api/v1/tunnels/{no_tunnel}"), ""),
        ("DELETE", format!("/api/v1/agents/{}", cast.laptop_a.id), format!("/api/v1/agents/{no_agent}"), ""),
        ("DELETE", format!("/api/v1/agents/{}", cast.svc_1.id), format!("/api/v1/agents/{no_agent}"), ""),
        ("PATCH", format!("/api/v1/agents/{}", cast.laptop_a.id), format!("/api/v1/agents/{no_agent}"), r#"{"replicas":true}"#),
        ("PATCH", format!("/api/v1/agents/{}", cast.svc_1.id), format!("/api/v1/agents/{no_agent}"), r#"{"replicas":true}"#),
        ("PATCH", format!("/api/v1/agents/{}", cast.laptop_a.id), format!("/api/v1/agents/{no_agent}"), r#"{"tags":["team:a"]}"#),
        ("PATCH", format!("/api/v1/agents/{}", cast.svc_1.id), format!("/api/v1/agents/{no_agent}"), r#"{"tags":["team:svc"]}"#),
        ("PATCH", format!("/api/v1/agents/{}", cast.laptop_a.id), format!("/api/v1/agents/{no_agent}"), "{}"),
        ("POST", format!("/api/v1/agents/{}/upgrade", cast.laptop_a.id), format!("/api/v1/agents/{no_agent}/upgrade"), ""),
        ("GET", format!("/api/v1/users/{}", cast.alice.id), format!("/api/v1/users/{no_user}"), ""),
        ("PATCH", format!("/api/v1/users/{}", cast.alice.id), format!("/api/v1/users/{no_user}"), "{}"),
        ("PATCH", format!("/api/v1/users/{}", cast.alice.id), format!("/api/v1/users/{no_user}"), r#"{"disabled":true}"#),
        ("PATCH", format!("/api/v1/users/{}", cast.alice.id), format!("/api/v1/users/{no_user}"), r#"{"role":"member"}"#),
        ("PATCH", format!("/api/v1/users/{}", cast.alice.id), format!("/api/v1/users/{no_user}"), r#"{"tags":[]}"#),
        ("POST", format!("/api/v1/users/{}/password", cast.alice.id), format!("/api/v1/users/{no_user}/password"), ""),
        ("DELETE", format!("/api/v1/users/{}/password", cast.alice.id), format!("/api/v1/users/{no_user}/password"), ""),
        ("DELETE", format!("/api/v1/users/{}/tokens", cast.alice.id), format!("/api/v1/users/{no_user}/tokens"), ""),
        ("DELETE", format!("/api/v1/tokens/{token}"), format!("/api/v1/tokens/{no_token}"), ""),
        ("DELETE", format!("/api/v1/ssh-keys/{key}"), format!("/api/v1/ssh-keys/{no_key}"), ""),
        ("DELETE", format!("/api/v1/hostnames/{shop}"), format!("/api/v1/hostnames/none.app.{BASE}"), ""),
    ];
    let ids = [wiki.id.as_str(), svc_app.id.as_str(), &cast.laptop_a.id, &cast.svc_1.id, &cast.alice.id, &token, &key, &shop, "wiki", no_tunnel, no_agent, no_user, no_token, no_key, "nothing"];
    let none_host = format!("none.app.{BASE}");
    let ids: Vec<&str> = ids.into_iter().chain([none_host.as_str()]).collect();
    let mut differ = Vec::new();
    for (method, theirs, nothing, body) in &api {
        let mallory = Cred::Bearer(cast.mallory.api.clone());
        let a = call(&env, method, theirs, &mallory, body).await;
        let b = call(&env, method, nothing, &mallory, body).await;
        let (a_text, b_text) = (without(&a.2, &ids), without(&b.2, &ids));
        if (a.0, &a.1, &a_text) != (b.0, &b.1, &b_text) {
            differ.push(format!("{method} {theirs}: {} {a_text}\n  against {nothing}: {} {b_text}", a.0, b.0));
        }
        assert!(a.0.is_client_error(), "{method} {theirs} as Mallory: {} {}", a.0, a.2);
    }

    // The same through pages, with Mallory's own CSRF token.
    let token_m = csrf(&env, &cast.mallory.cookie).await;
    let ui: Vec<(&str, String, String, String)> = vec![
        ("GET", format!("/tunnels/{}", wiki.id), format!("/tunnels/{no_tunnel}"), String::new()),
        ("GET", "/tunnels/wiki".into(), "/tunnels/nothing".into(), String::new()),
        ("GET", format!("/tunnels/{}", svc_app.id), format!("/tunnels/{no_tunnel}"), String::new()),
        ("GET", format!("/machines/{}", cast.laptop_a.id), format!("/machines/{no_agent}"), String::new()),
        ("GET", format!("/machines/{}", cast.svc_1.id), format!("/machines/{no_agent}"), String::new()),
        ("GET", format!("/agents/{}/tags", cast.laptop_a.id), format!("/agents/{no_agent}/tags"), String::new()),
        ("GET", format!("/agents/{}/tags", cast.svc_1.id), format!("/agents/{no_agent}/tags"), String::new()),
        ("POST", format!("/tunnels/{}/delete", wiki.id), format!("/tunnels/{no_tunnel}/delete"), format!("csrf={token_m}")),
        ("POST", format!("/tunnels/{}/delete", svc_app.id), format!("/tunnels/{no_tunnel}/delete"), format!("csrf={token_m}")),
        ("POST", format!("/tunnels/{}/host-key/forget", wiki.id), format!("/tunnels/{no_tunnel}/host-key/forget"), format!("csrf={token_m}")),
        ("POST", format!("/agents/{}/revoke", cast.laptop_a.id), format!("/agents/{no_agent}/revoke"), format!("csrf={token_m}")),
        ("POST", format!("/agents/{}/revoke", cast.svc_1.id), format!("/agents/{no_agent}/revoke"), format!("csrf={token_m}")),
        ("POST", format!("/agents/{}/replicas", cast.laptop_a.id), format!("/agents/{no_agent}/replicas"), format!("csrf={token_m}&on=true")),
        ("POST", format!("/agents/{}/upgrade", cast.laptop_a.id), format!("/agents/{no_agent}/upgrade"), format!("csrf={token_m}")),
        ("POST", format!("/agents/{}/tags", cast.svc_1.id), format!("/agents/{no_agent}/tags"), format!("csrf={token_m}&tag=team%3Asvc")),
        ("POST", format!("/account/tokens/{token}/delete"), format!("/account/tokens/{no_token}/delete"), format!("csrf={token_m}")),
        ("POST", format!("/account/ssh-keys/{key}/delete"), format!("/account/ssh-keys/{no_key}/delete"), format!("csrf={token_m}")),
    ];
    for (method, theirs, nothing, body) in &ui {
        let mallory = Cred::Cookie(cast.mallory.cookie.clone());
        let a = call(&env, method, theirs, &mallory, body).await;
        let b = call(&env, method, nothing, &mallory, body).await;
        let (a_text, b_text) = (without(&a.2, &ids), without(&b.2, &ids));
        if (a.0, &a.1, &a_text) != (b.0, &b.1, &b_text) {
            differ.push(format!("{method} {theirs}: {} {} {}\n  against {nothing}: {} {} {}", a.0, a.1, a_text.len(), b.0, b.1, b_text.len()));
        }
        assert!(!a.0.is_success() || a.2.contains("Not found") || a.2.contains("no tunnel") || a.2.contains("gone"), "{method} {theirs} as Mallory: {} {}", a.0, a.2);
    }
    assert!(differ.is_empty(), "Mallory can tell another member's objects from ones that don't exist:\n{}", differ.join("\n"));

    // Nothing changed: Alice's and svc-1's things are all there, and theirs to use.
    let (s, v) = env.api("GET", &format!("/api/v1/tunnels/{}", wiki.id), Some(&cast.alice.api)).await;
    assert_eq!((s, v["name"].as_str()), (StatusCode::OK, Some("wiki")), "{v}");
    let (s, v) = env.api("GET", &format!("/api/v1/tunnels/{}", svc_app.id), Some(&cast.admin)).await;
    assert_eq!((s, v["name"].as_str()), (StatusCode::OK, Some("svc-app")), "{v}");
    let (_, v) = env.api("GET", "/api/v1/agents", Some(&cast.admin)).await;
    for m in [&cast.laptop_a, &cast.svc_1] {
        let a = v["agents"].as_array().unwrap().iter().find(|a| a["id"] == m.id.as_str()).unwrap_or_else(|| panic!("{} is gone: {v}", m.name));
        assert_eq!((a["connected"].as_bool(), a["replicas"].as_bool()), (Some(true), Some(false)), "{a}");
    }
    let (_, v) = env.api("GET", &format!("/api/v1/users/{}", cast.alice.id), Some(&cast.admin)).await;
    assert_eq!((v["disabled"].as_bool(), v["role"].as_str(), v["tags"].clone()), (Some(false), Some("member"), json!([TEAM_A])), "{v}");
    assert_eq!(env.api("GET", "/api/v1/me", Some(&cast.alice.api)).await.0, StatusCode::OK, "her API token still works");
    let (_, v) = env.api("GET", "/api/v1/ssh-keys", Some(&cast.alice.api)).await;
    assert_eq!(v["ssh_keys"].as_array().map(Vec::len), Some(1), "{v}");
    let (_, v) = env.api("GET", "/api/v1/hostnames", Some(&cast.admin)).await;
    assert!(v.to_string().contains(&shop), "{v}");
    // The controls: Alice manages her own machine; an administrator any.
    let (s, v) = env.api_json("PATCH", &format!("/api/v1/agents/{}", cast.laptop_a.id), Some(&cast.alice.api), json!({ "replicas": false })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = env.api("GET", &format!("/api/v1/tunnels/{}", svc_app.id), Some(&cast.admin)).await;
    assert_eq!(s, StatusCode::OK);
    drop((laptop_a, svc_1));
}

/// ISO-C1, S5, P3, P4. Mallory's machine, speaking the wire protocol itself, can't register over,
/// check, wait on the certificate of, or remove a tunnel of Alice's machine or of `svc-1`: each
/// answer is the one for an id that doesn't exist, and the tunnels go on as they were. The
/// controls: Alice's machine does each of these to its own tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_reaches_only_its_own_tunnels_through_every_rpc() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice-wiki").await;
    let shop = format!("shop.app.{BASE}");
    let (s, v) = env.api_json("POST", "/api/v1/hostnames", Some(&cast.admin), json!({ "hostname": shop, "owner_user_id": cast.alice.id })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let alice = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("aaaaaaaaaaaaaaaaaaaaaaaa")).await.unwrap();
    let wiki = info(alice.rpc(&Rpc::Register(private("wiki", &[TEAM_A]))).await);
    alice.serve(&wiki.id, app.port);
    let store = info(alice.rpc(&Rpc::Register(RegisterTunnel { name: None, hostname: Some(shop.clone()), ..private("x", &[]) })).await);
    let port = info(alice.rpc(&Rpc::Register(RegisterTunnel {
        kind: magicpipes_core::proto::Kind::Tcp,
        visibility: Some(Visibility::Public),
        allow: vec!["127.0.0.1/32".into()],
        ..hostile::http("alice-port")
    })).await);
    let public_port = port.public_port.expect("a public port");
    let svc = HostileAgent::connect(&env, &cast.svc_1.token, Hello::default()).await.unwrap();
    let svc_app = info(svc.rpc(&Rpc::Register(private("svc-app", &[TEAM_SVC]))).await);
    let mallory = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::default()).await.unwrap();

    let nothing = "tn_0000000000000000";
    for (theirs, host) in [(&wiki, wiki.hostname.as_str()), (&store, shop.as_str()), (&svc_app, svc_app.hostname.as_str())] {
        // Re-registering by id: as if it didn't exist.
        let by_id = |id: &str| Rpc::Register(RegisterTunnel { id: Some(id.into()), ..hostile::http("mine") });
        assert_eq!(mallory.rpc(&by_id(&theirs.id)).await, mallory.rpc(&by_id(nothing)).await, "{}", theirs.name);
        assert_eq!(outcome(&mallory.rpc(&by_id(&theirs.id)).await), "not_found");
        // A check, and the certificate: the same.
        let check = |id: &str| Rpc::Check { id: id.into() };
        assert_eq!(mallory.rpc(&check(&theirs.id)).await, mallory.rpc(&check(nothing)).await, "{}", theirs.name);
        assert_eq!(outcome(&mallory.rpc(&check(&theirs.id)).await), "not_found");
        let cert = |h: &str| Rpc::CertStatus { hostname: h.into(), wait_ms: 0 };
        assert_eq!(mallory.rpc(&cert(host)).await, mallory.rpc(&cert(&format!("nothing.{BASE}"))).await, "{host}");
        // Removing it: answered as if done, and nothing happens.
        assert_eq!(outcome(&mallory.rpc(&Rpc::Unregister { id: theirs.id.clone() }).await), "ok");
    }
    // Her custom hostname isn't Mallory's to serve.
    let on_shop = mallory.rpc(&Rpc::Register(RegisterTunnel { name: None, hostname: Some(shop.clone()), ..hostile::http("x") })).await;
    assert_eq!(outcome(&on_shop), "not_found", "{on_shop:?}");
    // A name is global, so taking Alice's says it's taken (ISO-C6 and L01 say what that tells).
    assert_eq!(outcome(&mallory.rpc(&Rpc::Register(hostile::http("wiki"))).await), "name_taken");

    // Everything is as it was, and Alice's machine still serves it: no stream went to Mallory's.
    let (_, v) = env.api("GET", "/api/v1/tunnels", Some(&cast.admin)).await;
    let names: Vec<&str> = v["tunnels"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
    for n in ["wiki", store.name.as_str(), "alice-port", "svc-app"] {
        assert!(names.contains(&n), "{n} is gone: {names:?}");
    }
    assert!(!names.contains(&"mine"), "{names:?}");
    for t in [&wiki, &store, &port, &svc_app] {
        assert_eq!(mallory.opened(&t.id), 0, "the server sent Mallory's machine a stream for {}", t.name);
    }
    let ann = tunnel_cookie(&env, &wiki.hostname, &cast.alice.cookie).await.expect("Alice opens wiki");
    assert_eq!(env.tunnel_get(&wiki.hostname, "/", &ann, false).await.body, "alice-wiki");
    assert_eq!(app.hits(), 1);

    // The controls: Alice's machine checks, waits on and removes its own.
    assert_eq!(outcome(&alice.rpc(&Rpc::Check { id: wiki.id.clone() }).await), "ok");
    assert_eq!(outcome(&alice.rpc(&Rpc::CertStatus { hostname: wiki.hostname.clone(), wait_ms: 0 }).await), "cert");
    assert_eq!(outcome(&alice.rpc(&Rpc::Register(RegisterTunnel { id: Some(wiki.id.clone()), ..hostile::http("wiki") })).await), "tunnel");
    assert_eq!(outcome(&alice.rpc(&Rpc::Unregister { id: port.id.clone() }).await), "ok");
    let (s, _) = env.api("GET", &format!("/api/v1/tunnels/{}", port.id), Some(&cast.admin)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "her own removal took");
    let _ = public_port;
}

/// ISO-C1, ISO-C6, S2. A public port another member holds is refused to Mallory's machine without
/// naming the tunnel that holds it: a name is something only those who manage the tunnel see.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC candidate T01-1: a taken port's refusal names the other member's tunnel"]
async fn a_taken_port_is_refused_without_naming_whose_it_is() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let alice = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::default()).await.unwrap();
    let tcp = |name: &str, port: Option<u16>| {
        Rpc::Register(RegisterTunnel {
            kind: magicpipes_core::proto::Kind::Tcp,
            visibility: Some(Visibility::Public),
            allow: vec!["127.0.0.1/32".into()],
            remote_port: port,
            ..hostile::http(name)
        })
    };
    let secret = info(alice.rpc(&tcp("alices-secret-db", None)).await);
    let taken = secret.public_port.unwrap();
    let mallory = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::default()).await.unwrap();
    let r = mallory.rpc(&tcp("mine", Some(taken))).await;
    assert_eq!(outcome(&r), "port_unavailable", "{r:?}");
    assert!(!format!("{r:?}").contains("alices-secret-db"), "the refusal names Alice's tunnel: {r:?}");
    // The control: a free port is hers to take.
    assert_eq!(outcome(&mallory.rpc(&tcp("mine", None)).await), "tunnel");
}

/// ISO-C2, S5, P3, P4. A tunnel carries only ordinary tags its publisher holds now, plus personal
/// tags: Mallory's machine can't put Alice's or `svc-1`'s group tag on a tunnel, `svc-1` can't put a
/// member's, and once an administrator takes `team:a` from Alice her machine can't put it on a new
/// tunnel or back on an old one. A reconnect (no visibility) changes nothing it sends. The
/// controls: each publisher's own tags go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnels_tags_come_only_from_what_its_publisher_holds() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let mallory = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::default()).await.unwrap();
    let svc = HostileAgent::connect(&env, &cast.svc_1.token, Hello::default()).await.unwrap();
    let alice = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::default()).await.unwrap();
    let carol_tag = cast.carol.personal_tag.as_str();

    for (who, agent, tags, want) in [
        ("Mallory", &mallory, vec![TEAM_A], "forbidden"),
        ("Mallory", &mallory, vec![TEAM_SVC], "forbidden"),
        ("Mallory", &mallory, vec![TEAM_B, carol_tag], "forbidden"),
        ("Mallory", &mallory, vec!["team:nothing"], "tag_unknown"),
        ("svc-1", &svc, vec![TEAM_A], "forbidden"),
        ("Alice", &alice, vec![TEAM_SVC], "forbidden"),
        // A personal tag shares a tunnel with that one person, whoever publishes it.
        ("Mallory", &mallory, vec![carol_tag], "tunnel"),
        ("svc-1", &svc, vec![TEAM_SVC], "tunnel"),
        ("Alice", &alice, vec![TEAM_A], "tunnel"),
    ] {
        let name = format!("t-{}-{}", who.to_lowercase().replace('-', ""), tags.join("-").replace([':', '_'], "-"));
        let name: String = name.chars().take(40).collect::<String>().trim_end_matches('-').to_string();
        let r = agent.rpc(&Rpc::Register(private(&name, &tags))).await;
        assert_eq!(outcome(&r), want, "{who} publishing with {tags:?}: {r:?}");
        if want == "forbidden" {
            let (s, _) = env.api("GET", &format!("/api/v1/tunnels/{name}"), Some(&cast.admin)).await;
            assert_eq!(s, StatusCode::NOT_FOUND, "{name} was created anyway");
        }
    }
    // What went on: the tags asked for and the publisher's own personal tag, nothing else.
    let shared = info(mallory.rpc(&Rpc::Register(private("shared-with-carol", &[carol_tag]))).await);
    let mut want = vec![carol_tag.to_string(), cast.mallory.personal_tag.clone()];
    want.sort();
    assert_eq!(shared.tags, want);

    // Alice publishes wiki with team:a; then an administrator takes team:a from her.
    let wiki = info(alice.rpc(&Rpc::Register(private("wiki", &[TEAM_A]))).await);
    assert!(wiki.tags.contains(&TEAM_A.to_string()), "{wiki:?}");
    let (s, v) = env.api_json("PATCH", &format!("/api/v1/users/{}", cast.alice.id), Some(&cast.admin), json!({ "tags": [] })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Her machine can't put it on a new tunnel, nor on wiki again, nor swap it in by id.
    assert_eq!(outcome(&alice.rpc(&Rpc::Register(private("wiki2", &[TEAM_A]))).await), "forbidden");
    assert_eq!(outcome(&alice.rpc(&Rpc::Register(private("wiki", &[TEAM_A]))).await), "forbidden");
    let by_id = RegisterTunnel { id: Some(wiki.id.clone()), ..private("wiki", &[TEAM_A, TEAM_B]) };
    assert_eq!(outcome(&alice.rpc(&Rpc::Register(by_id)).await), "forbidden");
    // A reconnect sends no visibility: whatever tags come with it, the stored ones stay. A tunnel's
    // tags are its own, so wiki keeps team:a until someone changes it (docs/USERS.md).
    let reconnect = RegisterTunnel { id: Some(wiki.id.clone()), visibility: None, tags: vec![TEAM_B.into()], ..hostile::http("wiki") };
    let again = info(alice.rpc(&Rpc::Register(reconnect)).await);
    assert_eq!((again.visibility, again.tags.clone()), (Some(Visibility::Private), wiki.tags.clone()), "{again:?}");
    // She can still take it off.
    let fewer = info(alice.rpc(&Rpc::Register(private("wiki", &[]))).await);
    assert_eq!(fewer.tags, vec![cast.alice.personal_tag.clone()]);
    // svc-1's tags are an administrator's to change; its machine can't widen them either.
    let (s, v) = env.api_json("PATCH", &format!("/api/v1/agents/{}", cast.svc_1.id), Some(&cast.mallory.api), json!({ "tags": [TEAM_A] })).await;
    assert_eq!((s, code(&v.to_string()).as_str()), (StatusCode::NOT_FOUND, "not_found"), "{v}");
    assert_eq!(outcome(&svc.rpc(&Rpc::Register(private("svc-two", &[TEAM_SVC, TEAM_A]))).await), "forbidden");
}

/// ISO-C1, S5. What the server holds private, a machine's token can't make public: a stolen copy of
/// Alice's agent token (her laptop's `config.json`) re-registering her private `wiki` as public
/// would open it to everyone (EXC-01) without Alice or an administrator doing anything.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC candidate T01-2: an agent token turns its machine's private tunnel public"]
async fn a_machines_token_cannot_turn_a_private_tunnel_public() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice-wiki").await;
    let wiki = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    let host = hostname(wiki["public_url"].as_str().unwrap());
    assert_eq!(env.tunnel_get(&host, "/", "", false).await.status, StatusCode::UNAUTHORIZED, "the control: Eve is kept out");
    let id = wiki["id"].as_str().unwrap().to_string();

    // The thief connects as another run of the machine and asks for it to be public.
    let thief = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("thiefthiefthiefthiefthie")).await.unwrap();
    let r = thief.rpc(&Rpc::Register(RegisterTunnel { id: Some(id.clone()), visibility: Some(Visibility::Public), ..hostile::http("wiki") })).await;
    let (s, v) = env.api("GET", &format!("/api/v1/tunnels/{id}"), Some(&cast.admin)).await;
    assert_eq!(s, StatusCode::OK);
    let visibility = v["visibility"].clone();
    // Then the thief goes and Alice's real agent comes back and restores its tunnels.
    drop(thief);
    env.eventually("Alice's agent to come back and settle wiki", std::time::Duration::from_secs(60), || async {
        let (s, v) = env.api("GET", &format!("/api/v1/tunnels/{id}"), Some(&cast.admin)).await;
        agent_view(&env, &cast, &cast.laptop_a.id).await["connected"] == true && (s == StatusCode::NOT_FOUND || v["status"] == "connected")
    })
    .await;
    let eve = env.tunnel_get(&host, "/", "", false).await;
    let (still, _) = env.api("GET", &format!("/api/v1/tunnels/{id}"), Some(&cast.admin)).await;
    assert_eq!(
        visibility, "private",
        "the server made Alice's private tunnel public for her token's holder ({r:?}); after her agent came back the tunnel is {still} \
         and Eve gets {} {}; Alice's app saw {} requests",
        eve.status,
        eve.error.unwrap_or_default(),
        app.hits()
    );
    assert_eq!(app.hits(), 0);
    assert_ne!(outcome(&r), "tunnel", "{r:?}");
}

/// The agents' view of one machine, as an administrator sees it.
async fn agent_view(env: &Env, cast: &Cast, id: &str) -> Value {
    let (_, v) = env.api("GET", "/api/v1/agents", Some(&cast.admin)).await;
    v["agents"].as_array().unwrap().iter().find(|a| a["id"] == id).cloned().unwrap_or_else(|| panic!("no agent {id}: {v}"))
}

/// ISO-C5, S5, P2, P7. A connection joins only its own agent's runs. Mallory's machine, and
/// Alice's second machine, naming the instance of Alice's run on `laptop-a` (as a join or as a
/// take-over) neither displace it nor get any of its traffic. Alice's own token from a new run
/// replaces her run visibly (the old connection is closed) unless the machine turned replicas on,
/// which only its owner or an administrator can. The run's instance id is shown nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_joins_only_its_own_agents_runs() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice-run").await;
    let instance = "aliceinstance0000000000a";
    let run = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance(instance)).await.unwrap();
    let site = info(run.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("site") })).await);
    run.serve(&site.id, app.port);
    let fetch = || async { env.get_public(&site.hostname, "/").await };
    assert_eq!(fetch().await.2, "alice-run", "the control: her run serves it");

    // A second machine of Alice's (P2) gets its own token; Mallory has hers.
    let (s, v) = env.api_json("POST", "/api/v1/enrollments", Some(&cast.admin), json!({ "owner_user_id": cast.alice.id, "allow_public": true })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = env.api_json("POST", "/api/v1/enroll", None, json!({ "enrollment_token": v["enrollment_token"], "agent_name": "laptop-a2" })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let second = v["agent_token"].as_str().unwrap().to_string();
    let decoy = CountingApp::start("not-alice").await;
    for (who, token) in [("Mallory's machine", &cast.laptop_m.token), ("Alice's other machine", &second)] {
        for hello in [Hello::instance(instance), Hello { instance: Some("intruderintruderintruder".into()), replaces: Some(instance.into()) }] {
            let other = HostileAgent::connect(&env, token, hello.clone()).await.unwrap_or_else(|s| panic!("{who}: {s}"));
            other.serve(&site.id, decoy.port);
            // It can't claim the tunnel by registering it either.
            let r = other.rpc(&Rpc::Register(RegisterTunnel { id: Some(site.id.clone()), ..hostile::http("site") })).await;
            assert_eq!(outcome(&r), "not_found", "{who} {hello:?}");
            for _ in 0..8 {
                assert_eq!(fetch().await.2, "alice-run", "{who} {hello:?}");
            }
            assert_eq!(other.opened(&site.id), 0, "{who} with {hello:?} got Alice's traffic");
            assert!(!run.is_closed(), "{who} with {hello:?} displaced Alice's run");
            let a = agent_view(&env, &cast, &cast.laptop_a.id).await;
            assert_eq!((a["connections"].as_u64(), a["runs"].as_u64()), (Some(1), Some(1)), "{who} {hello:?}: {a}");
        }
    }
    assert_eq!(decoy.hits(), 0);
    // Mallory can't turn replicas on for Alice's machine, so nobody can serve beside her run.
    let (s, _) = env.api_json("PATCH", &format!("/api/v1/agents/{}", cast.laptop_a.id), Some(&cast.mallory.api), json!({ "replicas": true })).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // The run's instance id appears in nothing the API shows, even to the machine's owner.
    for (token, path) in [(&cast.alice.api, "/api/v1/agents"), (&cast.admin, "/api/v1/agents"), (&cast.admin, "/metrics")] {
        let (_, _, text) = env.mgmt_text(path, Some(token), None).await;
        assert!(!text.contains(instance), "{path} shows the instance");
    }
    let (_, _, page) = env.mgmt_text(&format!("/machines/{}", cast.laptop_a.id), None, Some(&cast.alice.cookie)).await;
    assert!(page.contains("laptop-a") && !page.contains(instance), "the machine page shows the instance");

    // With Alice's own token (a thief's copy), a new run replaces hers, and that shows: her
    // connection is closed and the machine's page says it connected again.
    let before = agent_view(&env, &cast, &cast.laptop_a.id).await;
    let thief = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("thiefthiefthiefthiefthie")).await.unwrap();
    env.eventually("Alice's run to be closed", std::time::Duration::from_secs(10), || async { run.is_closed() }).await;
    let after = agent_view(&env, &cast, &cast.laptop_a.id).await;
    assert_eq!((after["runs"].as_u64(), after["connections"].as_u64()), (Some(1), Some(1)), "{after}");
    assert_ne!(before["remote_addr"], after["remote_addr"], "the take-over shows as a new connection: {before} {after}");
    drop(thief);
}

/// ISO-C3, P4. No field of any form or JSON body lets a member change their own role, status,
/// tags or limits, or anyone's: Mallory tries each writable route an administrator uses, with extra
/// and unexpected fields, through the API and through pages with her own CSRF token. Nothing
/// changes. The control: an administrator's same request takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_cannot_give_themselves_what_only_administrators_give() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let m = &cast.mallory;
    let mallory = Cred::Bearer(m.api.clone());
    let mine = format!("/api/v1/users/{}", m.id);
    let laptop_m = format!("/api/v1/agents/{}", cast.laptop_m.id);
    let svc = format!("/api/v1/agents/{}", cast.svc_1.id);
    let refused: Vec<(&str, &str, String)> = vec![
        ("PATCH", &mine, r#"{"role":"admin"}"#.into()),
        ("PATCH", &mine, r#"{"role":"admin","disabled":false,"tags":["team:a"]}"#.into()),
        ("PATCH", &mine, r#"{"tags":["team:a","team:svc"]}"#.into()),
        ("PATCH", &mine, format!(r#"{{"tags":["{}"]}}"#, cast.alice.personal_tag)),
        ("PATCH", &laptop_m, r#"{"tags":["team:a"]}"#.into()),
        ("PATCH", &svc, r#"{"tags":["team:a"]}"#.into()),
        ("POST", "/api/v1/enrollments", format!(r#"{{"owner_user_id":"{}"}}"#, cast.alice.id)),
        ("POST", "/api/v1/enrollments", r#"{"tags":["team:svc"]}"#.into()),
        ("POST", "/api/v1/tags", r#"{"name":"team:mallory"}"#.into()),
        ("PATCH", "/api/v1/tags/team:a", r#"{"access":false}"#.into()),
        ("DELETE", "/api/v1/tags/team:a", String::new()),
        ("POST", "/api/v1/tag-rules", r#"{"source":"local","claim":"email","value":"mallory@example.com","tag":"team:a"}"#.into()),
        ("POST", "/api/v1/hostnames", format!(r#"{{"hostname":"evil.app.{BASE}","owner_user_id":"{}"}}"#, m.id)),
        ("POST", "/api/v1/users", r#"{"email":"sock@example.com","role":"admin","password":"correct horse battery"}"#.into()),
        ("POST", "/api/v1/users/{alice}/password", String::new()),
        ("POST", "/api/v1/invitations", r#"{"email":"sock@example.com","role":"admin","tags":["team:a"]}"#.into()),
    ];
    for (method, path, body) in &refused {
        let path = path.replace("{alice}", &cast.alice.id);
        let (s, _, text) = call(&env, method, &path, &mallory, body).await;
        assert!(matches!(s, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::BAD_REQUEST), "{method} {path} {body} as Mallory: {s} {text}");
        assert!(matches!(code(&text).as_str(), "forbidden" | "not_found" | "invalid_request"), "{method} {path}: {text}");
    }
    // Fields a token or a pass doesn't have are ignored: what she makes is hers, as a member.
    let (s, _, text) = call(&env, "POST", "/api/v1/tokens", &mallory, &format!(r#"{{"name":"x","user_id":"{}","role":"admin"}}"#, cast.alice.id)).await;
    assert_eq!(s, StatusCode::CREATED, "{text}");
    let token: Value = serde_json::from_str(&text).unwrap();
    let (_, me) = env.api("GET", "/api/v1/me", token["token"].as_str()).await;
    assert_eq!((me["user"]["id"].as_str(), me["user"]["role"].as_str()), (Some(m.id.as_str()), Some("member")), "{me}");
    let (s, _, text) = call(&env, "POST", "/api/v1/enrollments", &mallory, r#"{"allow_public":true,"default_private":false,"owner_user_id":null}"#).await;
    assert_eq!(s, StatusCode::CREATED, "{text}");

    // Through pages, with her own token: each is refused or sends her to her own account.
    let t = csrf(&env, &m.cookie).await;
    let me_path = format!("/users/{}", m.id);
    let pages: Vec<(String, String)> = vec![
        (me_path.clone(), format!("csrf={t}&action=admin")),
        (me_path.clone(), format!("csrf={t}&action=tags&tags=team%3Aa")),
        (format!("/users/{}", cast.alice.id), format!("csrf={t}&action=disable")),
        (format!("{me_path}/tags"), format!("csrf={t}&tag=team%3Aa")),
        (format!("{me_path}/tags"), format!("csrf={t}&tag=team%3Anew&create=team%3Anew")),
        (format!("/agents/{}/tags", cast.laptop_m.id), format!("csrf={t}&tag=team%3Aa")),
        (format!("/agents/{}/tags", cast.svc_1.id), format!("csrf={t}&tag=team%3Aa&base=team%3Asvc")),
        ("/enrollments".into(), format!("csrf={t}&owner={}", cast.alice.id)),
        ("/enrollments".into(), format!("csrf={t}&tag=team%3Asvc")),
        ("/enrollments".into(), format!("csrf={t}&create=team%3Amine&tag=team%3Amine")),
        ("/tags".into(), format!("csrf={t}&name=team%3Amallory")),
        ("/tags/access".into(), format!("csrf={t}&name=team%3Aa")),
        ("/tags/delete".into(), format!("csrf={t}&name=team%3Aa")),
        ("/hostnames".into(), format!("csrf={t}&hostname=evil.app.{BASE}&owner={}", m.id)),
        ("/users".into(), format!("csrf={t}&email=sock%40example.com&role=admin")),
        ("/account/tokens".into(), format!("csrf={t}&name=y&user_id={}&role=admin", cast.alice.id)),
    ];
    for (path, form) in &pages {
        let (s, location, html) = call(&env, "POST", path, &Cred::Cookie(m.cookie.clone()), form).await;
        let refused = s == StatusCode::BAD_REQUEST || s == StatusCode::FORBIDDEN || (s == StatusCode::SEE_OTHER && location == "/account");
        // A new API token is hers to make; its extra fields are ignored (checked below).
        assert!(refused || (path == "/account/tokens" && s == StatusCode::OK), "POST {path} {form} as Mallory: {s} {location} {}", html.chars().take(300).collect::<String>());
    }

    // Nothing changed for her, for Alice, for svc-1 or for the tags.
    let (_, v) = env.api("GET", &mine, Some(&cast.admin)).await;
    assert_eq!((v["role"].as_str(), v["disabled"].as_bool(), v["tags"].clone()), (Some("member"), Some(false), json!([])), "{v}");
    let (_, v) = env.api("GET", &format!("/api/v1/users/{}", cast.alice.id), Some(&cast.admin)).await;
    assert_eq!((v["role"].as_str(), v["disabled"].as_bool(), v["tags"].clone()), (Some("member"), Some(false), json!([TEAM_A])), "{v}");
    assert_eq!(agent_view(&env, &cast, &cast.svc_1.id).await["tags"], json!([TEAM_SVC]));
    let (_, v) = env.api("GET", "/api/v1/tags", Some(&cast.admin)).await;
    let tags: Vec<(String, bool)> = v["tags"].as_array().unwrap().iter().map(|t| (t["name"].as_str().unwrap().to_string(), t["access"].as_bool().unwrap())).collect();
    assert_eq!(tags.len(), 3, "{v}");
    assert!(tags.iter().all(|(_, access)| *access), "{v}");
    let (_, v) = env.api("GET", "/api/v1/hostnames", Some(&cast.admin)).await;
    assert_eq!(v["hostnames"], json!([]), "{v}");
    let (_, v) = env.api("GET", "/api/v1/users", Some(&cast.admin)).await;
    assert!(!v.to_string().contains("sock@example.com"), "{v}");
    let (_, v) = env.api("GET", "/api/v1/tokens", Some(&cast.alice.api)).await;
    assert_eq!(v["tokens"].as_array().map(Vec::len), Some(1), "Alice got no token of Mallory's making: {v}");
    assert_eq!(env.api("GET", "/api/v1/me", Some(&cast.alice.api)).await.0, StatusCode::OK);

    // The control: an administrator's request does what Mallory's didn't.
    let (s, v) = env.api_json("PATCH", &mine, Some(&cast.admin), json!({ "tags": [TEAM_B] })).await;
    assert_eq!((s, v["tags"].clone()), (StatusCode::OK, json!([TEAM_B])), "{v}");
}

/// Every string in `text` from `secrets`, except those the request itself named in `path` (a
/// "not found" that repeats what was asked tells nothing).
fn found<'a>(path: &str, text: &str, secrets: &'a [String]) -> Vec<&'a str> {
    secrets.iter().filter(|s| !path.contains(s.as_str()) && text.contains(s.as_str())).map(String::as_str).collect()
}

/// ISO-C6, S2, L03, L04, EXC-01, EXC-06. Whatever Mallory and Eve can read on the management host
/// (pages, the API, `/metrics`, the audit log, history and checks, error pages) never names
/// Alice's or `svc-1`'s private tunnels, their hostnames, targets or ids, their machines, or the
/// target of any tunnel. Public tunnels are discoverable by members (EXC-01), never by Eve. The
/// controls: Alice's pages and an administrator's `/metrics` name them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_a_member_or_a_stranger_can_see_names_another_members_tunnels() {
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "[monitoring]\ncheck_interval_secs = 10\n").await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice").await;
    let echo = common::tcp_echo_app().await;
    let shop = format!("qshopz.app.{BASE}");
    env.api_json("POST", "/api/v1/hostnames", Some(&cast.admin), json!({ "hostname": shop, "owner_user_id": cast.alice.id })).await;
    let port = app.port.to_string();
    let wiki = cast.add(&env, &cast.laptop_a, &[&port, "--name", "qwikiz", "--tag", TEAM_A, "--probe-path", "/qprobez"]).await;
    let site = cast.add(&env, &cast.laptop_a, &[&port, "--name", "qsitez", "--public"]).await;
    let store = cast.add(&env, &cast.laptop_a, &[&port, "--hostname", &shop]).await;
    let db = cast.add(&env, &cast.laptop_a, &[&echo.port.to_string(), "--tcp", "--name", "qdbz"]).await;
    let svc = HostileAgent::connect(&env, &cast.svc_1.token, Hello::default()).await.unwrap();
    let svc_app = info(svc.rpc(&Rpc::Register(RegisterTunnel { target: "http://10.9.8.7:6543".into(), ..private("qsvcz", &[TEAM_SVC]) })).await);
    let hers = CountingApp::start("mallory").await;
    let mine = cast.add(&env, &cast.laptop_m, &[&hers.port.to_string(), "--name", "mallorys", "--public"]).await;
    // Checks have run, and traffic has been counted.
    env.eventually("the server's checks of Alice's tunnels", std::time::Duration::from_secs(60), || async {
        let (_, _, html) = env.mgmt_text(&format!("/tunnels/{}", wiki["id"].as_str().unwrap()), None, Some(&cast.alice.cookie)).await;
        html.contains("passed")
    })
    .await;
    assert_eq!(env.get_public(&hostname(site["public_url"].as_str().unwrap()), "/").await.0, StatusCode::OK);

    let ids = |v: &Value| [v["id"].as_str().unwrap().to_string(), v["name"].as_str().unwrap().to_string(), hostname(v["public_url"].as_str().unwrap_or_default())];
    let mut private_things: Vec<String> = [&wiki, &store, &db].iter().flat_map(|v| ids(v)).collect();
    private_things.retain(|s| s != "magicpipes connect qdbz" && !s.is_empty());
    private_things.extend([shop.clone(), svc_app.id.clone(), svc_app.name.clone(), svc_app.hostname.clone(), "qprobez".into()]);
    private_things.extend([cast.laptop_a.id.clone(), cast.svc_1.id.clone(), "laptop-a".into(), "svc-1".into(), cast.alice.personal_tag.clone()]);
    // Targets are for those who manage a tunnel, public or not.
    let targets: Vec<String> = vec![format!("127.0.0.1:{port}"), format!("127.0.0.1:{}", echo.port), "10.9.8.7".into()];
    let public_things: Vec<String> = ids(&site).to_vec();
    let mut for_mallory: Vec<String> = private_things.clone();
    for_mallory.extend(targets.clone());
    let mut for_eve = for_mallory.clone();
    for_eve.extend(public_things.clone());
    for_eve.extend(ids(&mine));

    let mallory_pages = ["/", "/machines", "/health", "/health?period=24h", "/account", "/account/codes", "/password", "/hostnames", "/tags", "/audit", "/users",
        "/settings", "/cli?code=AAAA-BBBB", &format!("/machines/{}", cast.laptop_m.id), &format!("/tunnels/{}", mine["id"].as_str().unwrap()),
        &format!("/tunnels/{}", wiki["id"].as_str().unwrap()), &format!("/machines/{}", cast.laptop_a.id), "/tunnels/qwikiz", "/nothing-here"];
    let api_paths = ["/api/v1/tunnels", "/api/v1/shared", "/api/v1/agents", "/api/v1/hostnames", "/api/v1/users", "/api/v1/me", "/api/v1/tokens",
        "/api/v1/ssh-keys", "/api/v1/authorities", "/api/v1/status", "/api/v1/audit", "/api/v1/tags", "/api/v1/tag-rules", "/api/v1/invitations",
        "/metrics", "/api/v1/server/upgrade", &format!("/api/v1/tunnels/{}", wiki["id"].as_str().unwrap()), "/api/v1/tunnels/qwikiz", "/api/v1/connect/qdbz"];
    let mut leaks = Vec::new();
    for path in mallory_pages {
        let (_, _, text) = env.mgmt_text(path, None, Some(&cast.mallory.cookie)).await;
        let f = found(path, &text, &for_mallory);
        if !f.is_empty() {
            leaks.push(format!("Mallory's page {path}: {f:?}"));
        }
        let (_, _, text) = env.mgmt_text(path, None, None).await;
        let f = found(path, &text, &for_eve);
        if !f.is_empty() {
            leaks.push(format!("Eve's page {path}: {f:?}"));
        }
    }
    let (_, v) = env.api_json("POST", "/api/v1/passes", Some(&cast.mallory.api), json!({})).await;
    let pass = v["pass"].as_str().unwrap().to_string();
    for path in api_paths {
        for (who, token, secrets) in [("Mallory", Some(cast.mallory.api.as_str()), &for_mallory), ("Mallory's pass", Some(pass.as_str()), &for_mallory), ("Eve", None, &for_eve)] {
            let (_, _, text) = env.mgmt_text(path, token, None).await;
            let f = found(path, &text, secrets);
            if !f.is_empty() {
                leaks.push(format!("{who}'s {path}: {f:?}"));
            }
        }
    }
    // A tunnel host that isn't there gets no certificate, so no page at all.
    assert!(env.try_connect(&format!("nothing.{BASE}"), env.https_port).await.is_err());
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));

    // EXC-01's edge: members discover public tunnels (with their owner), and only those.
    let (_, v) = env.api("GET", "/api/v1/shared", Some(&cast.mallory.api)).await;
    let shared: Vec<&str> = v["tunnels"].as_array().unwrap().iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(shared, ["qsitez"], "{v}");
    // The checks said only a status: L03.
    let (_, _, html) = env.mgmt_text(&format!("/tunnels/{}", wiki["id"].as_str().unwrap()), None, Some(&cast.alice.cookie)).await;
    assert!(html.contains("HTTP 200 for /qprobez") && !html.contains("alice</"), "the check shows more than a status line");

    // The controls: Alice sees her own, an administrator's /metrics names them.
    let (_, _, home) = env.mgmt_text("/", None, Some(&cast.alice.cookie)).await;
    assert!(["qwikiz", "qsitez", "qdbz", shop.as_str()].iter().all(|n| home.contains(n)), "Alice's tunnels page");
    let (_, _, metrics) = env.mgmt_text("/metrics", Some(&cast.admin), None).await;
    assert!(metrics.contains("qwikiz") && metrics.contains(&cast.laptop_a.id), "the administrator's metrics");
}

/// ISO-I8, S7. Root, an administrator, reaches none of Alice's private tunnels by his role: the
/// sign-in page refuses him, the tunnel asks him to sign in, a connect pass finds nothing, and
/// nothing reaches her app. Each way he could give himself access then works, and the audit log
/// names him and what he did: giving himself a tag, turning a tag's access back on, and taking
/// over Alice's account with a new password.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_reaches_no_private_tunnel_by_his_role() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice-wiki").await;
    let echo = common::tcp_echo_app().await;
    let wiki = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    cast.add(&env, &cast.laptop_a, &[&echo.port.to_string(), "--tcp", "--name", "db", "--tag", TEAM_A]).await;
    let host = hostname(wiki["public_url"].as_str().unwrap());
    let pass = |token: String| {
        let env = &env;
        async move { env.api_json("POST", "/api/v1/passes", Some(&token), json!({})).await.1["pass"].as_str().unwrap().to_string() }
    };
    let root_pass = pass(cast.root.api.clone()).await;

    let refused = tunnel_cookie(&env, &host, &cast.root.cookie).await.expect_err("Root opened wiki by his role");
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.html);
    assert_eq!(env.tunnel_get(&host, "/", "", false).await.status, StatusCode::UNAUTHORIZED);
    let (s, v) = env.api("GET", "/api/v1/connect/db", Some(&root_pass)).await;
    assert_eq!((s, code(&v.to_string()).as_str()), (StatusCode::NOT_FOUND, "not_found"), "{v}");
    let (_, v) = env.api("GET", "/api/v1/shared", Some(&cast.root.api)).await;
    assert_eq!(v["tunnels"], json!([]), "{v}");
    assert_eq!(app.hits(), 0);
    // The control: Alice gets in both ways.
    let cookie = tunnel_cookie(&env, &host, &cast.alice.cookie).await.expect("Alice opens wiki");
    assert_eq!(env.tunnel_get(&host, "/", &cookie, false).await.body, "alice-wiki");
    assert_eq!(env.api("GET", "/api/v1/connect/db", Some(&pass(cast.alice.api.clone()).await)).await.0, StatusCode::OK);

    let audit = || async {
        let (_, v) = env.api("GET", "/api/v1/audit?limit=1000", Some(&cast.admin)).await;
        v["entries"].as_array().unwrap().clone()
    };
    let logged = |entries: &[Value], actor: &str, action: &str, resource: &str, detail: &str| {
        entries.iter().any(|e| e["actor"] == actor && e["action"] == action && e["resource"].as_str().unwrap_or_default().contains(resource) && e["detail"].as_str().unwrap_or_default().contains(detail))
    };
    assert!(logged(&audit().await, &cast.root.id, "tunnel.denied", &host, ""), "the refusal is in the audit log");

    // 1. He gives himself team:a.
    let me = format!("/api/v1/users/{}", cast.root.id);
    let (s, v) = env.api_json("PATCH", &me, Some(&cast.root.api), json!({ "tags": [TEAM_A] })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(tunnel_cookie(&env, &host, &cast.root.cookie).await.is_ok(), "with the tag he gets in");
    let entries = audit().await;
    assert!(logged(&entries, &cast.root.id, "user.tags", &cast.root.id, TEAM_A), "giving himself team:a isn't in the audit log");
    assert!(logged(&entries, &cast.root.id, "tunnel.sign_in", &host, ""), "his sign-in to wiki isn't in the audit log");
    env.api_json("PATCH", &me, Some(&cast.root.api), json!({ "tags": [] })).await;

    // 2. A tag on the tunnel that grants no access, turned back on.
    env.api_json("PATCH", "/api/v1/tags/team:a", Some(&cast.root.api), json!({ "access": false })).await;
    assert!(tunnel_cookie(&env, &host, &cast.alice.cookie).await.is_ok(), "Alice still gets in through her personal tag");
    let (s, v) = env.api_json("PATCH", "/api/v1/tags/team:a", Some(&cast.root.api), json!({ "access": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(logged(&audit().await, &cast.root.id, "tag.access", TEAM_A, "on"), "turning team:a's access on isn't in the audit log");

    // 3. He takes over Alice's account: a new password, which ends her sessions.
    let (s, v) = env.api("POST", &format!("/api/v1/users/{}/password", cast.alice.id), Some(&cast.root.api)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let as_alice = sign_in(&env, &cast.alice.email, v["password"].as_str().unwrap()).await;
    assert!(tunnel_cookie(&env, &host, &as_alice).await.is_ok());
    let entries = audit().await;
    assert!(logged(&entries, &cast.root.id, "user.password_reset", &cast.alice.id, ""), "the reset isn't in the audit log");
    assert!(logged(&entries, &cast.alice.id, "session.login", &cast.alice.id, "password"), "the sign-in that followed isn't");
    assert_eq!(env.ui("/", Some(&cast.alice.cookie), None).await.status, StatusCode::SEE_OTHER, "Alice's own session ended, so she can tell");
}

/// ISO-I8, S7. An invitation is a way an administrator gives access: the tags it carries become the
/// new account's. The audit log names those tags, as it does when he assigns them directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC candidate T01-3: the audit log doesn't say which tags an invitation gave"]
async fn an_invitations_tags_are_in_the_audit_log() {
    let smtp = common::FakeSmtp::start().await;
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", &smtp.config()).await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice-wiki").await;
    let wiki = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    let host = hostname(wiki["public_url"].as_str().unwrap());

    // Root invites a second address of his own with team:a.
    let (s, v) = env.api_json("POST", "/api/v1/invitations", Some(&cast.root.api), json!({ "email": "root+2@example.com", "tags": [TEAM_A] })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let code = smtp.wait_for("root+2@example.com", 1).await.code();
    let password = "another long password";
    let accepted = env.ui("/invite/accept", None, Some(&[("code", code.as_str()), ("display_name", ""), ("password", password), ("repeat", password)])).await;
    let cookie = accepted.cookie.unwrap_or_else(|| panic!("{}", accepted.html));
    assert!(tunnel_cookie(&env, &host, &cookie).await.is_ok(), "the invited account opens wiki");

    let (_, v) = env.api("GET", "/api/v1/audit?limit=1000", Some(&cast.admin)).await;
    let entries = v["entries"].as_array().unwrap();
    let (_, users) = env.api("GET", "/api/v1/users", Some(&cast.admin)).await;
    let new = users["users"].as_array().unwrap().iter().find(|u| u["email"] == "root+2@example.com").unwrap()["id"].as_str().unwrap().to_string();
    assert_eq!(users["users"].as_array().unwrap().iter().find(|u| u["id"] == new.as_str()).unwrap()["tags"], json!([TEAM_A]));
    let invitation: Vec<&Value> = entries.iter().filter(|e| e["action"].as_str().unwrap_or_default().starts_with("invitation.")).collect();
    assert!(!invitation.is_empty(), "{v}");
    // On the invitation itself, or as the new account's tags.
    let says = |e: &&Value| e["detail"].as_str().unwrap_or_default().contains(TEAM_A);
    let about_new = |e: &&Value| e["resource"] == new.as_str() || e["detail"].as_str().unwrap_or_default().contains("root+2@example.com");
    assert!(
        invitation.iter().any(says) || entries.iter().filter(about_new).any(|e| e["action"] == "user.tags" && says(&e)),
        "nothing in the audit log says the invitation gave team:a: {invitation:?}"
    );
}

/// ISO-I7. A credential does only its own job: an enrollment token enrolls once; the agent gateway
/// takes only agent tokens; a user's API token carries the role they have now and ends with the
/// account; a management session sent to a tunnel opens nothing and never reaches the app.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_credential_does_only_its_own_job() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice").await;
    let wiki = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    let site = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await;
    let (wiki_host, site_host) = (hostname(wiki["public_url"].as_str().unwrap()), hostname(site["public_url"].as_str().unwrap()));

    // An enrollment token works once.
    let (_, v) = env.api_json("POST", "/api/v1/enrollments", Some(&cast.mallory.api), json!({})).await;
    let enrollment = json!({ "enrollment_token": v["enrollment_token"], "agent_name": "once" });
    let (s, first) = env.api_json("POST", "/api/v1/enroll", None, enrollment.clone()).await;
    assert_eq!(s, StatusCode::CREATED, "{first}");
    let (s, v) = env.api_json("POST", "/api/v1/enroll", None, enrollment).await;
    assert_eq!((s, code(&v.to_string()).as_str()), (StatusCode::UNAUTHORIZED, "invalid_enrollment_token"), "{v}");

    // The agent gateway takes agent tokens only.
    let (_, v) = env.api_json("POST", "/api/v1/passes", Some(&cast.alice.api), json!({})).await;
    let pass = v["pass"].as_str().unwrap().to_string();
    for (what, token) in [("the admin token", &cast.admin), ("Alice's API token", &cast.alice.api), ("Alice's connect pass", &pass), ("Alice's session", &cast.alice.cookie)] {
        assert_eq!(HostileAgent::connect(&env, token, Hello::default()).await.err(), Some(StatusCode::UNAUTHORIZED), "{what}");
    }
    assert!(HostileAgent::connect(&env, first["agent_token"].as_str().unwrap(), Hello::default()).await.is_ok(), "the control: its own token");

    // An API token carries the role its user has now, and ends with the account.
    assert_eq!(env.api("GET", "/api/v1/audit", Some(&cast.root.api)).await.0, StatusCode::OK);
    let root = format!("/api/v1/users/{}", cast.root.id);
    env.api_json("PATCH", &root, Some(&cast.admin), json!({ "role": "member" })).await;
    assert_eq!(env.api("GET", "/api/v1/audit", Some(&cast.root.api)).await.0, StatusCode::FORBIDDEN, "a demoted administrator's token");
    assert_eq!(env.ui("/audit", Some(&cast.root.cookie), None).await.location.as_deref(), Some("/account"), "and his session");
    env.api_json("PATCH", &root, Some(&cast.admin), json!({ "disabled": true })).await;
    assert_eq!(env.api("GET", "/api/v1/me", Some(&cast.root.api)).await.0, StatusCode::UNAUTHORIZED, "a disabled account's token");

    // Alice's management session, sent to her private tunnel by hand (a browser never would: it's
    // a __Host- cookie), opens nothing. The control: her tunnel cookie does.
    let r = env.tunnel_get(&wiki_host, "/whoami", &cast.alice.cookie, false).await;
    assert_eq!((r.status, r.error.as_deref()), (StatusCode::UNAUTHORIZED, Some("unauthenticated")), "{}", r.body);
    let cookie = tunnel_cookie(&env, &wiki_host, &cast.alice.cookie).await.unwrap();
    assert!(env.tunnel_get(&wiki_host, "/whoami", &cookie, false).await.body.starts_with("alice user=alice@example.com"));
    assert!(env.tunnel_get(&site_host, "/", "", false).await.status.is_success());
}

/// ISO-I7, ISO-I5. A management session cookie that reaches a tunnel host (sent by a script or a
/// client that isn't a browser; browsers keep `__Host-` cookies to the management host) is taken
/// off before the request goes to the application, as the tunnel cookie is: an application never
/// holds a credential for the management host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC candidate T01-5: the management session cookie is passed on to tunnel applications"]
async fn the_management_session_never_reaches_an_application() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice").await;
    let wiki = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    let site = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await;
    let (wiki_host, site_host) = (hostname(wiki["public_url"].as_str().unwrap()), hostname(site["public_url"].as_str().unwrap()));
    let tunnel = tunnel_cookie(&env, &wiki_host, &cast.alice.cookie).await.unwrap();
    // The control: the tunnel cookie is taken off, the application's own cookie kept.
    let r = env.tunnel_get(&wiki_host, "/whoami", &format!("{tunnel}; theirs=1"), false).await;
    assert!(r.body.ends_with("cookie=theirs=1"), "{}", r.body);
    for (host, cookies) in [(&site_host, format!("{}; theirs=1", cast.alice.cookie)), (&wiki_host, format!("{tunnel}; {}; theirs=1", cast.alice.cookie))] {
        let r = env.tunnel_get(host, "/whoami", &cookies, false).await;
        assert_eq!(r.status, StatusCode::OK, "{host}");
        assert!(r.body.ends_with("cookie=theirs=1"), "{host}: the app saw MagicPipes' management session: {}", r.body);
    }
}

/// L01, EXC-06. Signed in, Mallory learns from the sign-in page only that a private web tunnel
/// exists at a hostname (403 against 404): not whose it is, its name or anything about it, for
/// tunnel names and custom hostnames alike. Signed out, Eve learns the same from the tunnel host
/// (a sign-in redirect against 404). The controls: Alice is let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signed_in_member_learns_only_that_a_private_name_exists() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice").await;
    let echo = common::tcp_echo_app().await;
    let shop = format!("qshopz.app.{BASE}");
    env.api_json("POST", "/api/v1/hostnames", Some(&cast.admin), json!({ "hostname": shop, "owner_user_id": cast.alice.id })).await;
    let port = app.port.to_string();
    let wiki = cast.add(&env, &cast.laptop_a, &[&port, "--name", "qwikiz", "--tag", TEAM_A]).await;
    let store = cast.add(&env, &cast.laptop_a, &[&port, "--hostname", &shop]).await;
    let public = CountingApp::start("public").await;
    cast.add(&env, &cast.laptop_a, &[&public.port.to_string(), "--name", "qsitez", "--public"]).await;
    cast.add(&env, &cast.laptop_a, &[&echo.port.to_string(), "--tcp", "--name", "qdbz"]).await;
    let wiki_host = hostname(wiki["public_url"].as_str().unwrap());
    let state = "statestatestatestatestate";
    let ask = |host: String| {
        let (env, cookie) = (&env, cast.mallory.cookie.clone());
        async move { env.ui(&format!("/auth/tunnel?host={host}&state={state}&return=/"), Some(&cookie), None).await }
    };
    let secrets = [cast.alice.email.as_str(), "qwikiz", store["name"].as_str().unwrap(), cast.alice.personal_tag.as_str(), "laptop-a", &port, TEAM_A];
    let mut seen = Vec::new();
    for host in [wiki_host.clone(), shop.clone()] {
        let r = ask(host.clone()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{host}: {}", r.html);
        // The page says the host she typed and who she is, nothing else about the tunnel.
        let page = r.html.replace(&host, "{HOST}");
        let told: Vec<&str> = secrets.iter().copied().filter(|s| page.contains(s)).collect();
        assert!(told.is_empty(), "{host}: the refusal tells {told:?}");
        seen.push(page);
    }
    assert_eq!(seen[0], seen[1], "a custom hostname's refusal differs from a tunnel name's");
    for host in [format!("nothing.{BASE}"), format!("qsitez.{BASE}"), format!("qdbz.{BASE}"), format!("nothing.app.{BASE}")] {
        assert_eq!(ask(host.clone()).await.status, StatusCode::NOT_FOUND, "{host}");
    }
    // Signed out, at the tunnel host itself.
    assert_eq!(env.tunnel_get(&wiki_host, "/", "", true).await.status, StatusCode::SEE_OTHER);
    assert_eq!(env.tunnel_get(&shop, "/", "", true).await.status, StatusCode::SEE_OTHER);
    // A name nobody has gets no certificate, so no answer at all (nor does any other unknown name).
    assert!(env.try_connect(&format!("nothing.{BASE}"), env.https_port).await.is_err());
    assert_eq!(app.hits(), 0);
    // The control.
    assert!(tunnel_cookie(&env, &shop, &cast.alice.cookie).await.is_ok());
}

/// S2, ISO-C1. Mallory can't publish a tunnel under a name that passes for the product's own
/// sign-in: `login`, `auth`, `signin`, `sso`, `account`. Names the product reserves today
/// (`admin`, `manage`, `magicpipes`, ...) are the control.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC candidate T01-4: members can publish login., auth., sso. and similar names"]
async fn a_member_cannot_publish_names_that_pass_for_the_product() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let mallory = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::default()).await.unwrap();
    let public = |name: &str| Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http(name) });
    for name in ["admin", "manage", "magicpipes", "localhost"] {
        assert_eq!(outcome(&mallory.rpc(&public(name)).await), "invalid_name", "the control: {name}");
    }
    let mut taken = Vec::new();
    for name in ["login", "auth", "signin", "sign-in", "sso", "account", "accounts", "id", "oauth"] {
        let r = mallory.rpc(&public(name)).await;
        if outcome(&r) != "invalid_name" {
            taken.push(format!("{name}: {}", outcome(&r)));
        }
    }
    assert!(taken.is_empty(), "Mallory published {taken:?}");
}

/// Bytes back from `127.0.0.1:port` after sending `msg`, until it closes or goes quiet.
async fn tcp_round_trip(port: u16, msg: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await else { return Vec::new() };
    if s.write_all(msg).await.is_err() {
        return Vec::new();
    }
    let mut got = vec![0u8; msg.len()];
    match tokio::time::timeout(std::time::Duration::from_secs(10), s.read_exact(&mut got)).await {
        Ok(Ok(_)) => got,
        _ => Vec::new(),
    }
}

/// EXC-01's edges. A public tunnel admits anyone who has its address, Eve included, but tells her
/// nothing else: the API lists nothing to her. A public port's allow-list still applies: a client
/// outside it is cut off before anything reaches the application. The control: one inside it gets
/// through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_public_tunnel_admits_anyone_and_an_allow_list_still_applies() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice-site").await;
    let echo = common::tcp_echo_app().await;
    let site = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await;
    let (s, _, body) = env.get_public(&hostname(site["public_url"].as_str().unwrap()), "/").await;
    assert_eq!((s, body.as_str()), (StatusCode::OK, "alice-site"), "Eve reaches a public tunnel");
    for path in ["/api/v1/tunnels", "/api/v1/shared", "/api/v1/agents"] {
        assert_eq!(env.api("GET", path, None).await.0, StatusCode::UNAUTHORIZED, "{path}");
    }
    let echo_port = echo.port.to_string();
    let outside = cast.add(&env, &cast.laptop_a, &[&echo_port, "--tcp", "--name", "outside", "--allow-cidr", "10.0.0.0/8"]).await;
    let inside = cast.add(&env, &cast.laptop_a, &[&echo_port, "--tcp", "--name", "inside", "--allow-cidr", "127.0.0.1/32"]).await;
    let port = |v: &Value| v["public_port"].as_u64().unwrap_or_else(|| panic!("no public port: {v}")) as u16;
    assert_eq!(tcp_round_trip(port(&outside), b"hello").await, b"", "a client outside the allow-list got through");
    assert_eq!(tcp_round_trip(port(&inside), b"hello").await, b"hello", "the control: inside the allow-list");
}

/// ISO-C5, S5, P7 (the edge of the opt-in). Once a machine's owner turns replicas on, a second run
/// with the machine's token serves beside the first instead of replacing it: a thief's copy of the
/// token then takes a share of the traffic without closing anything. What still shows is the run
/// count on the machine, which says 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_replicas_on_another_run_serves_beside_and_shows_in_the_run_count() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (first_app, thief_app) = (CountingApp::start("alice-run").await, CountingApp::start("thief-run").await);
    let first = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("aliceinstance0000000000a")).await.unwrap();
    let site = info(first.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("site") })).await);
    first.serve(&site.id, first_app.port);
    let (s, v) = env.api_json("PATCH", &format!("/api/v1/agents/{}", cast.laptop_a.id), Some(&cast.alice.api), json!({ "replicas": true })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let thief = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("thiefthiefthiefthiefthie")).await.unwrap();
    thief.serve(&site.id, thief_app.port);
    // A replica takes its share once it registers the tunnel itself.
    assert_eq!(outcome(&thief.rpc(&Rpc::Register(RegisterTunnel { id: Some(site.id.clone()), ..hostile::http("site") })).await), "tunnel");
    env.eventually("the thief's run to get a request", std::time::Duration::from_secs(30), || async {
        env.get_public(&site.hostname, "/").await;
        thief_app.hits() > 0
    })
    .await;
    assert!(!first.is_closed(), "the first run stays");
    let a = agent_view(&env, &cast, &cast.laptop_a.id).await;
    assert_eq!((a["runs"].as_u64(), a["replicas"].as_bool()), (Some(2), Some(true)), "{a}");
}
