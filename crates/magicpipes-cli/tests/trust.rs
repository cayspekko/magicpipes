//! Trust tests: who can reach what, and what stays separate (docs/security/ISOLATION.md). Each test
//! names the invariants and scenarios it covers in its doc comment. They run a real `magicpipesd`
//! and real agents on loopback, with the cast in `common/cast.rs` (Unix only, like `e2e.rs`).
#![cfg(unix)]

mod common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::cast::{Cast, CountingApp, PASSWORD, TEAM_A, TEAM_B, TEAM_SVC, api_token, hostname, mgmt_request, sign_in, tunnel_cookie};
use common::hostile::{self, EvilApp, Hello, HostileAgent, Reply, Seen, outcome, respond};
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

// ---- T02: tunnel-to-tunnel isolation on the data plane (W2) --------------------------------------

/// An `evil-app` that answers every request with `<label> path=<path> user=<x-magicpipes-user>`.
fn labelled(label: &'static str) -> hostile::Handler {
    std::sync::Arc::new(move |s: &Seen| {
        let user = s.all("x-magicpipes-user").first().copied().unwrap_or_default().to_string();
        Reply::Bytes(respond(200, &[("Content-Type", "text/plain")], &format!("{label} path={} user={user}", s.path)))
    })
}

/// Writes `bytes` on a new TLS connection to 127.0.0.1:`port` with server name `sni` and reads
/// until the server closes it (bounded).
async fn raw(env: &Env, sni: &str, port: u16, bytes: &[u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Ok(mut tls) = env.try_connect(sni, port).await else { return "no TLS".into() };
    if tls.write_all(bytes).await.is_err() {
        return String::new();
    }
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(30), tls.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// Opens a TLS connection, writes `bytes` and reads a response head: the stream, kept open, and
/// the head.
async fn raw_head(env: &Env, sni: &str, port: u16, bytes: &[u8]) -> (tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tls = env.connect(sni, port).await;
    tls.write_all(bytes).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 65536 {
        match tokio::time::timeout(Duration::from_secs(30), tls.read(&mut byte)).await {
            Ok(Ok(1)) => head.push(byte[0]),
            _ => break,
        }
    }
    (tls, String::from_utf8_lossy(&head).into_owned())
}

/// Whether an upgraded connection still carries bytes both ways: what's written comes back.
async fn still_open(tls: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if tls.write_all(b"ping").await.is_err() {
        return false;
    }
    let mut got = [0u8; 4];
    matches!(tokio::time::timeout(Duration::from_secs(10), tls.read_exact(&mut got)).await, Ok(Ok(_)) if &got == b"ping")
}

/// Waits until an upgraded connection has been closed by the server.
async fn closes(tls: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> bool {
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < until {
        if !still_open(tls).await {
            return true;
        }
    }
    false
}

/// The status codes of the responses in `text`, in order (bodies here never say `HTTP/1.1`).
fn statuses(text: &str) -> Vec<u16> {
    text.match_indices("HTTP/1.1 ").filter_map(|(i, _)| text.get(i + 9..i + 12)?.parse().ok()).collect()
}

/// The value of every header `name` (any case) in a raw response.
fn header_values(text: &str, name: &str) -> Vec<String> {
    let head = text.split("\r\n\r\n").next().unwrap_or_default();
    head.lines().filter_map(|l| l.split_once(':')).filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_string()).collect()
}

/// A WebSocket handshake as a browser sends it, with `cookie`.
fn upgrade_request(host: &str, port: u16, path: &str, cookie: &str, extra: &str) -> String {
    let cookie = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{cookie}{extra}\r\n"
    )
}

/// `evil-app` answering `/ws` with a protocol switch and echoing what follows, and anything else
/// as [`labelled`] does.
fn with_upgrades(label: &'static str) -> hostile::Handler {
    let plain = labelled(label);
    std::sync::Arc::new(move |s: &Seen| {
        if s.path.starts_with("/ws") {
            Reply::Echo(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".to_vec())
        } else {
            plain(s)
        }
    })
}

/// ISO-R1, ISO-R7, P1, P3, P6. A request reaches the tunnel its TLS server name and its `Host` both
/// name, and nothing else: every pair across Alice's public `site`, her custom hostname, Bob's
/// `blog` and the management host, on separate ports and with the management host on the tunnels'
/// port. A name that disagrees gets 421 and reaches no application; so do a request pipelined
/// behind a good one, an absolute-form URI naming another host, and `CONNECT`. A connection
/// without a server name gets no certificate. The controls: each name reaches its own app, in
/// upper case and with a trailing dot too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_reaches_only_the_tunnel_its_tls_name_and_host_agree_on() {
    for one_port in [false, true] {
        let env = if one_port { Env::sharing_one_port(Tls::DevCa).await } else { server().await };
        let cast = Cast::new(&env).await;
        let (a, b, c) = (EvilApp::start(labelled("alice-site")).await, EvilApp::start(labelled("bob-blog")).await, EvilApp::start(labelled("alice-shop")).await);
        let shop = format!("qshop.app.{BASE}");
        let (s, v) = env.api_json("POST", "/api/v1/hostnames", Some(&cast.admin), json!({ "hostname": shop, "owner_user_id": cast.alice.id })).await;
        assert!(s.is_success(), "{v}");
        let site = hostname(cast.add(&env, &cast.laptop_a, &[&a.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
        let blog = hostname(cast.add(&env, &cast.laptop_b, &[&b.port.to_string(), "--name", "blog", "--public"]).await["public_url"].as_str().unwrap());
        cast.add(&env, &cast.laptop_a, &[&c.port.to_string(), "--hostname", &shop, "--public"]).await;
        let mgmt = env.mgmt_host.clone();
        let names = [site.clone(), blog.clone(), shop.clone(), mgmt.clone()];
        let apps = [(&site, &a, "alice-site"), (&blog, &b, "bob-blog"), (&shop, &c, "alice-shop")];
        let mut wrong = Vec::new();
        let mut n = 0;
        for sni in &names {
            let port = if *sni == mgmt { env.mgmt_port } else { env.https_port };
            let same = |h: &str| h.trim_end_matches('.').eq_ignore_ascii_case(sni);
            let hosts: Vec<String> = names.iter().cloned().chain([sni.to_ascii_uppercase(), format!("{sni}.")]).collect();
            for host in hosts {
                n += 1;
                let text = raw(&env, sni, port, format!("GET /r{n} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await;
                let status = statuses(&text).first().copied().unwrap_or(0);
                let app = apps.iter().find(|(h, ..)| *h == sni);
                let ok = match (same(&host), app) {
                    (true, Some((_, _, label))) => status == 200 && text.contains(&format!("{label} path=/r{n} ")),
                    // The management host's own answer (a page, or "not found").
                    (true, None) => status != 421 && !text.contains(" path=/r"),
                    (false, _) => status == 421,
                };
                if !ok {
                    wrong.push(format!("SNI {sni}, Host {host}: {}", text.lines().next().unwrap_or("nothing")));
                }
            }
        }
        // Every request an app saw had its own name as SNI and Host.
        for (h, app, label) in &apps {
            // The agent's readiness probe at `/` aside.
            let mine: Vec<String> = app.paths().into_iter().filter(|p| p != "/").collect();
            let expected = 3; // the name as it is, upper case, trailing dot
            if mine.len() != expected {
                wrong.push(format!("{label} ({h}) saw {mine:?}"));
            }
        }
        // A name the listener doesn't serve gets no answer on the management port.
        if !one_port {
            for name in [&site, &blog, &shop] {
                if env.try_connect(name, env.mgmt_port).await.is_ok() {
                    wrong.push(format!("the management port completed a handshake for {name}"));
                }
            }
        }
        // Pipelined behind a good request, an absolute-form URI, CONNECT.
        let p = env.https_port;
        let text = raw(&env, &site, p, format!("GET /first HTTP/1.1\r\nHost: {site}\r\n\r\nGET /second HTTP/1.1\r\nHost: {blog}\r\nConnection: close\r\n\r\n").as_bytes()).await;
        if statuses(&text) != [200, 421] {
            wrong.push(format!("pipelined: {:?}", statuses(&text)));
        }
        let text = raw(&env, &site, p, format!("GET https://{blog}/abs HTTP/1.1\r\nHost: {site}\r\nConnection: close\r\n\r\n").as_bytes()).await;
        if statuses(&text).first() == Some(&200) {
            wrong.push(format!("absolute form naming another host: {}", text.lines().next().unwrap_or_default()));
        }
        let text = raw(&env, &site, p, format!("GET https://{blog}/abs HTTP/1.1\r\nHost: {blog}\r\nConnection: close\r\n\r\n").as_bytes()).await;
        if statuses(&text).first() != Some(&421) {
            wrong.push(format!("absolute form and Host both naming another host: {}", text.lines().next().unwrap_or_default()));
        }
        let text = raw(&env, &site, p, format!("CONNECT {blog}:443 HTTP/1.1\r\nHost: {blog}:443\r\nConnection: close\r\n\r\n").as_bytes()).await;
        if statuses(&text).first() != Some(&405) {
            wrong.push(format!("CONNECT: {}", text.lines().next().unwrap_or_default()));
        }
        // No server name at all: no certificate.
        let mut config = (*env.tls()).clone();
        config.enable_sni = false;
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", p)).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from(site.clone()).unwrap();
        if tokio_rustls::TlsConnector::from(std::sync::Arc::new(config)).connect(name, tcp).await.is_ok() {
            wrong.push("a handshake without a server name succeeded".into());
        }
        let asked = |app: &EvilApp| app.paths().into_iter().filter(|p| p != "/").collect::<Vec<_>>();
        assert!(asked(&b).len() == 3 && asked(&a).iter().filter(|p| p.starts_with("/first")).count() == 1, "{:?} {:?}", a.paths(), b.paths());
        assert!(wrong.is_empty(), "one port: {one_port}\n{}", wrong.join("\n"));
    }
}

/// ISO-R2, P1, P7. Two tunnels on one machine each get only their own requests, though the server
/// keeps connections to them open and reuses them; after a tunnel's settings change (a new
/// version), and after the machine connects again, no request goes over a connection opened before.
/// laptop-a is a stand-in agent here, so each connection it was given stays wired to the app it was
/// opened for: a reused old connection would show as an answer from the old app. The control:
/// connections are reused (fewer connections than requests).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_connections_carry_only_their_own_tunnels_requests() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (one, two, three, four) =
        (EvilApp::start(labelled("one")).await, EvilApp::start(labelled("two")).await, EvilApp::start(labelled("three")).await, EvilApp::start(labelled("four")).await);
    let public = |name: &str, target: &str| RegisterTunnel { visibility: Some(Visibility::Public), target: target.into(), ..hostile::http(name) };
    let first = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("aliceinstance0000000000a")).await.unwrap();
    let t1 = info(first.rpc(&Rpc::Register(public("one", "http://127.0.0.1:1"))).await);
    let t2 = info(first.rpc(&Rpc::Register(public("two", "http://127.0.0.1:2"))).await);
    first.serve(&t1.id, one.port);
    first.serve(&t2.id, two.port);
    let check = |label: &'static str, host: String, i: usize| {
        let env = &env;
        async move {
            let (s, _, body) = env.get_public(&host, &format!("/{i}")).await;
            (s == StatusCode::OK && body == format!("{label} path=/{i} user=")).then_some(()).ok_or(format!("{host} /{i}: {s} {body}"))
        }
    };
    let mut wrong = Vec::new();
    for i in 0..40 {
        let r = if i % 2 == 0 { check("one", t1.hostname.clone(), i).await } else { check("two", t2.hostname.clone(), i).await };
        wrong.extend(r.err());
    }
    // At once, in both directions.
    let both: Vec<_> = (40..80).map(|i| if i % 2 == 0 { check("one", t1.hostname.clone(), i) } else { check("two", t2.hostname.clone(), i) }).collect();
    wrong.extend(futures_util::future::join_all(both).await.into_iter().filter_map(Result::err));
    assert!(wrong.is_empty(), "{wrong:?}");
    assert!(one.connections() < 20 && two.connections() < 20, "the control: connections are reused ({} and {})", one.connections(), two.connections());

    // `one` changes its settings; new connections for it go to `three`. Nothing goes to `one` again.
    first.serve(&t1.id, three.port);
    let changed = info(first.rpc(&Rpc::Register(RegisterTunnel { id: Some(t1.id.clone()), ..public("one", "http://127.0.0.1:3") })).await);
    assert_eq!(changed.id, t1.id);
    let before = one.seen().len();
    for i in 100..120 {
        wrong.extend(check("three", t1.hostname.clone(), i).await.err());
    }
    assert_eq!(one.seen().len(), before, "a request to `one` went over a connection from before its change");
    // The machine connects again (a new run); nothing goes over the old run's connections.
    let second = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("aliceinstance0000000000b")).await.unwrap();
    second.serve(&t1.id, four.port);
    second.serve(&t2.id, four.port);
    for t in [&t1, &t2] {
        assert_eq!(outcome(&second.rpc(&Rpc::Register(RegisterTunnel { id: Some(t.id.clone()), ..public(&t.name, "http://127.0.0.1:4") })).await), "tunnel");
    }
    let (b1, b2, b3) = (one.seen().len(), two.seen().len(), three.seen().len());
    for i in 200..220 {
        let r = if i % 2 == 0 { check("four", t1.hostname.clone(), i).await } else { check("four", t2.hostname.clone(), i).await };
        wrong.extend(r.err());
    }
    assert_eq!((one.seen().len(), two.seen().len(), three.seen().len()), (b1, b2, b3), "a request went over the old run's connections");
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// ISO-R3, L12, P1, P3. On connections the server shares between visitors of a tunnel, one
/// visitor's request or response never lands in another's. Client A sends the classic
/// disagreements about where a message ends (`Content-Length` with `Transfer-Encoding`, two
/// lengths, odd `Transfer-Encoding`s, a folded header, bare LF, an oversized head, `Expect`), and
/// `evil-app` answers some requests twice, short, or with a body where none belongs. After each,
/// client B's requests get B's own answers, and no request A hid in a body reaches the app unless A
/// got its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_visitors_message_never_lands_in_anothers() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(std::sync::Arc::new(|s: &Seen| {
        let ok = |body: &str| respond(200, &[], body);
        let at = format!("path={}", s.path);
        match s.path.as_str() {
            "/twice" => Reply::Bytes([ok(&at), ok("SMUGGLED-SECOND-ANSWER")].concat()),
            "/short" => Reply::Close(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nonly ten b".to_vec()),
            "/no-content" => Reply::Bytes(b"HTTP/1.1 204 No Content\r\nContent-Length: 22\r\n\r\nSMUGGLED-SECOND-ANSWER".to_vec()),
            "/not-modified" => Reply::Bytes(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 22\r\n\r\nSMUGGLED-SECOND-ANSWER".to_vec()),
            "/head" => Reply::Bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\nSMUGGLED-SECOND-ANSWER".to_vec()),
            "/continue" => Reply::Bytes([b"HTTP/1.1 100 Continue\r\n\r\n".to_vec(), ok(&at)].concat()),
            "/no-upgrade" => Reply::Bytes([ok(&at), ok("SMUGGLED-SECOND-ANSWER")].concat()),
            "/chunked-extra" => Reply::Bytes(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n4\r\nabcd\r\n0\r\n\r\nSMUGGLED-SECOND-ANSWER".to_vec()),
            _ => Reply::Bytes(ok(&at)),
        }
    }))
    .await;
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    let h = format!("{site}:{}", env.https_port);
    let hidden = format!("GET /smuggled HTTP/1.1\r\nHost: {h}\r\n\r\n");
    let attacks: Vec<(&str, String)> = vec![
        ("CL.TE", format!("POST / HTTP/1.1\r\nHost: {h}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n{hidden}")),
        ("TE.CL", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\n\r\n0\r\n\r\n{hidden}", 5 + hidden.len())),
        ("two lengths", format!("POST / HTTP/1.1\r\nHost: {h}\r\nContent-Length: 0\r\nContent-Length: {}\r\n\r\n{hidden}", hidden.len())),
        ("two different lengths in one", format!("POST / HTTP/1.1\r\nHost: {h}\r\nContent-Length: 0, {}\r\n\r\n{hidden}", hidden.len())),
        ("a signed length", format!("POST / HTTP/1.1\r\nHost: {h}\r\nContent-Length: +{}\r\n\r\n{hidden}", hidden.len())),
        ("TE xchunked", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding: xchunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n{hidden}")),
        ("TE chunked, identity", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n{hidden}")),
        ("TE identity, chunked", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding: identity, chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n{hidden}")),
        ("TE with a space before the colon", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding : chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n{hidden}")),
        ("TE with a tab", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding:\tchunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n{hidden}")),
        ("TE folded", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding:\r\n chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n{hidden}")),
        ("two TEs", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\nContent-Length: 4\r\n\r\n0\r\n\r\n{hidden}")),
        ("bare LF", format!("POST / HTTP/1.1\nHost: {h}\nContent-Length: 0\n\n{}", hidden.replace("\r\n", "\n"))),
        ("chunk size overflow", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff1\r\nA\r\n0\r\n\r\n{hidden}")),
        ("chunk with a bare LF", format!("POST / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding: chunked\r\n\r\n3\nabc\r\n0\r\n\r\n{hidden}")),
        ("an oversized head", format!("GET / HTTP/1.1\r\nHost: {h}\r\nX-Big: {}\r\n\r\n{hidden}", "a".repeat(200_000))),
        ("Expect without a body", format!("POST / HTTP/1.1\r\nHost: {h}\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n{hidden}", hidden.len())),
        ("HTTP/1.0 keep-alive", format!("POST / HTTP/1.0\r\nHost: {h}\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n{hidden}", hidden.len())),
        ("the app answers twice", format!("GET /twice HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n")),
        ("the app answers short", format!("GET /short HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n")),
        ("a body on 204", format!("GET /no-content HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n")),
        ("a body on 304", format!("GET /not-modified HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n")),
        ("a body on HEAD", format!("HEAD /head HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n")),
        ("100 Continue unasked", format!("GET /continue HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n")),
        ("a refused upgrade", format!("GET /no-upgrade HTTP/1.1\r\nHost: {h}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")),
        ("chunked and a length in the answer", format!("GET /chunked-extra HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n")),
    ];
    let mut wrong = Vec::new();
    for (i, (what, attack)) in attacks.iter().enumerate() {
        let seen_before = app.seen().len();
        let a_got = raw(&env, &site, env.https_port, attack.as_bytes()).await;
        // B, three times, so it lands on whatever connection A's request used.
        for k in 0..3 {
            let path = format!("/b-{i}-{k}");
            let (s, _, body) = env.get_public(&site, &path).await;
            if s != StatusCode::OK || body != format!("path={path}") {
                wrong.push(format!("{what}: B asked for {path} and got {s} {body:?}"));
            }
        }
        let smuggled = app.seen()[seen_before..].iter().filter(|s| s.path == "/smuggled").count();
        let answered = a_got.matches("path=/smuggled").count();
        if smuggled > answered {
            wrong.push(format!("{what}: the app saw /smuggled {smuggled} times and A got {answered} answers to it: {:?}", a_got.lines().next()));
        }
    }
    // Nothing the evil app sent past its answer reached anyone.
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-I1, P1, P3, L11. A tunnel cookie works for exactly one hostname and one user. Carol's cookie
/// for Alice's `wiki` opens `wiki` (as Carol, in any spelling of its name) and nothing else: not
/// `wiki2` on the same machine, not Alice's custom hostname, not Bob's `ci` that Carol may also
/// use, not the management host; changed by a byte, it opens nothing. The controls: Carol's own
/// cookies for each of them work, and each says who she is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tunnel_cookie_works_for_one_hostname_and_one_user_only() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (w, w2, s, c) = (EvilApp::start(labelled("wiki")).await, EvilApp::start(labelled("wiki2")).await, EvilApp::start(labelled("shop")).await, EvilApp::start(labelled("ci")).await);
    let shop = format!("qshop.app.{BASE}");
    env.api_json("POST", "/api/v1/hostnames", Some(&cast.admin), json!({ "hostname": shop, "owner_user_id": cast.alice.id })).await;
    let add = |m, port: u16, args: &[&str]| {
        let (env, cast) = (&env, &cast);
        let mut a = vec![port.to_string()];
        a.extend(args.iter().map(|s| s.to_string()));
        async move {
            let a: Vec<&str> = a.iter().map(String::as_str).collect();
            hostname(cast.add(env, m, &a).await["public_url"].as_str().unwrap())
        }
    };
    let wiki = add(&cast.laptop_a, w.port, &["--name", "wiki", "--tag", TEAM_A]).await;
    let wiki2 = add(&cast.laptop_a, w2.port, &["--name", "wiki2", "--tag", TEAM_A]).await;
    add(&cast.laptop_a, s.port, &["--hostname", &shop, "--tag", TEAM_A]).await;
    let ci = add(&cast.laptop_b, c.port, &["--name", "ci", "--tag", TEAM_B]).await;
    let mut cookies = std::collections::HashMap::new();
    for host in [&wiki, &wiki2, &shop, &ci] {
        let cookie = tunnel_cookie(&env, host, &cast.carol.cookie).await.unwrap_or_else(|r| panic!("Carol opens {host}: {}", r.html));
        cookies.insert(host.clone(), cookie);
    }
    let carol = cookies[&wiki].clone();
    let mut wrong = Vec::new();
    // The controls: each cookie on its own host, as Carol.
    for (host, cookie) in &cookies {
        let r = env.tunnel_get(host, "/whoami", cookie, false).await;
        if r.status != StatusCode::OK || !r.body.ends_with("user=carol@example.com") {
            wrong.push(format!("control: {host}: {} {}", r.status, r.body));
        }
    }
    let hits = |apps: &[&EvilApp]| apps.iter().map(|a| a.seen().len()).sum::<usize>();
    let before = hits(&[&w2, &s, &c]);
    for host in [&wiki2, &shop, &ci] {
        let r = env.tunnel_get(host, "/whoami", &carol, false).await;
        if (r.status, r.error.as_deref()) != (StatusCode::UNAUTHORIZED, Some("unauthenticated")) {
            wrong.push(format!("wiki's cookie on {host}: {} {:?} {}", r.status, r.error, r.body));
        }
    }
    // Spelled otherwise, it's the same host.
    for spelled in [wiki.to_ascii_uppercase(), format!("{wiki}.")] {
        let text = raw(&env, &wiki, env.https_port, format!("GET /whoami HTTP/1.1\r\nHost: {spelled}\r\nCookie: {carol}\r\nConnection: close\r\n\r\n").as_bytes()).await;
        if !text.ends_with("user=carol@example.com") {
            wrong.push(format!("wiki as {spelled}: {}", text.lines().next().unwrap_or_default()));
        }
    }
    // Changed: another user's id, another host, a byte of the signature.
    let value = carol.split_once('=').unwrap().1.to_string();
    let forged = [
        value.replace(&cast.carol.id, &cast.alice.id),
        value.replace(&wiki, &wiki2),
        format!("{}{}", &value[..value.len() - 1], if value.ends_with('0') { '1' } else { '0' }),
    ];
    for f in &forged {
        for host in [&wiki, &wiki2] {
            let r = env.tunnel_get(host, "/whoami", &format!("__Host-mp_tunnel={f}"), false).await;
            if r.status != StatusCode::UNAUTHORIZED {
                wrong.push(format!("a changed cookie on {host}: {} {}", r.status, r.body));
            }
        }
    }
    // The management host takes no tunnel cookie, in either name.
    for cookie in [carol.clone(), format!("__Host-mp_session={value}")] {
        let (s, _) = {
            let (s, h, _) = mgmt_request(&env, "GET", "/api/v1/me", &[("cookie", &cookie)], "").await;
            (s, h)
        };
        let page = env.ui("/account", Some(&cookie), None).await;
        if s != StatusCode::UNAUTHORIZED || page.status != StatusCode::SEE_OTHER {
            wrong.push(format!("the management host took {cookie:.30}: API {s}, page {}", page.status));
        }
    }
    assert_eq!(hits(&[&w2, &s, &c]), before, "an app saw a request it shouldn't have");
    // One user: Alice's cookie for wiki says Alice.
    let alice = tunnel_cookie(&env, &wiki, &cast.alice.cookie).await.unwrap();
    assert!(env.tunnel_get(&wiki, "/whoami", &alice, false).await.body.ends_with("user=alice@example.com"));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-I2, L06, P3, P5. A sign-in code is issued only for a hostname of a private web tunnel, only
/// sends the browser to that tunnel's own callback, and works once, on that host, for the browser
/// whose state cookie it names; `return` never leaves the host. Asked for a public tunnel, a TCP
/// tunnel, the management host or a stranger's name, `/auth/tunnel` answers 404 and sends nobody
/// anywhere. Nothing of this reaches an application. (Late use is the unit test
/// `a_code_lasts_its_time_only`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_code_works_once_for_its_host_and_its_browser() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (w, c, p) = (EvilApp::start(labelled("wiki")).await, EvilApp::start(labelled("ci")).await, EvilApp::start(labelled("site")).await);
    let echo = common::tcp_echo_app().await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&w.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let ci = hostname(cast.add(&env, &cast.laptop_b, &[&c.port.to_string(), "--name", "ci", "--tag", TEAM_B]).await["public_url"].as_str().unwrap());
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&p.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    cast.add(&env, &cast.laptop_a, &[&echo.port.to_string(), "--tcp", "--name", "db", "--tag", TEAM_A]).await;
    // The agent's readiness probe of the public one.
    let probed = p.seen().len();
    let ask = |host: String, state: &'static str, back: &str| {
        let (env, cookie) = (&env, cast.carol.cookie.clone());
        let back = magicpipes_core::url::encode(back);
        async move { env.ui(&format!("/auth/tunnel?host={}&state={state}&return={back}", magicpipes_core::url::encode(&host)), Some(&cookie), None).await }
    };
    let mut wrong = Vec::new();
    let callback = format!("https://{wiki}:{}/.magicpipes/callback#code=", env.https_port);
    let r = ask(wiki.clone(), "nonceonenonceonenonce", "/x?y=1").await;
    let location = r.location.clone().unwrap_or_default();
    assert!(r.status == StatusCode::SEE_OTHER && location.starts_with(&callback), "the control: {} {location}", r.status);
    let fragment = location.split_once('#').unwrap().1.to_string();
    // Not a private web tunnel, or not a tunnel at all.
    for host in [site.clone(), format!("db.{BASE}"), env.mgmt_host.clone(), "evil.example".into(), format!("{wiki}.evil.example"), format!("evil.example/{wiki}"), String::new()] {
        let r = ask(host.clone(), "noncetwononcetwononce", "/").await;
        if r.status != StatusCode::NOT_FOUND || r.location.is_some() {
            wrong.push(format!("host={host:?}: {} {:?}", r.status, r.location));
        }
    }
    // Wherever `return` points, the browser comes back to the tunnel's own host.
    for back in ["//evil.example/", "https://evil.example/", "/\\evil.example", "/\t/evil.example", "\\\\evil.example", "javascript:alert(1)"] {
        let r = ask(wiki.clone(), "noncetrenoncetrenonce", back).await;
        let l = r.location.unwrap_or_default();
        let ret = l.split("&return=").nth(1).map(magicpipes_core::url::decode_form).unwrap_or_default();
        if !l.starts_with(&callback) || ret != "/" {
            wrong.push(format!("return={back:?}: sent to {l}"));
        }
    }
    let state = "__Host-mp_state_nonceonenonceonenonce=1";
    let post = |host: &str, cookie: &str, body: &str| {
        let (env, host, cookie, body) = (&env, host.to_string(), cookie.to_string(), body.to_string());
        async move { env.tunnel_post(&host, "/.magicpipes/callback", &cookie, &body).await }
    };
    // Redeemed elsewhere, without the browser's state cookie, or with another's.
    for (what, host, cookie) in [
        ("on another tunnel", ci.as_str(), state),
        ("without the state cookie", wiki.as_str(), ""),
        ("with another attempt's state cookie", wiki.as_str(), "__Host-mp_state_noncetwononcetwononce=1"),
        ("with the state cookie's name changed", wiki.as_str(), "__Host-mp_state_nonceonenonceonenonc=1"),
    ] {
        let r = post(host, cookie, &fragment).await;
        if r.status != StatusCode::UNAUTHORIZED || r.cookie("__Host-mp_tunnel").is_some() {
            wrong.push(format!("{what}: {} {}", r.status, r.body));
        }
    }
    // The control: once, in the browser that asked, back to where it was going.
    let hostile_return = format!("{}&return=%2F%2Fevil.example", fragment.split("&return=").next().unwrap());
    let r = post(&wiki, state, &hostile_return).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.cookie("__Host-mp_tunnel").is_some() && r.body.contains(r#""to":"/""#), "a hostile return in the exchange: {}", r.body);
    let again = post(&wiki, state, &fragment).await;
    if again.status != StatusCode::UNAUTHORIZED || again.cookie("__Host-mp_tunnel").is_some() {
        wrong.push(format!("a second use: {} {}", again.status, again.body));
    }
    // Mallory's browser, signed in as Mallory, gets no code for wiki.
    let m = env.ui(&format!("/auth/tunnel?host={wiki}&state=noncemalnoncemalnonce&return=/"), Some(&cast.mallory.cookie), None).await;
    if m.status != StatusCode::FORBIDDEN || m.location.is_some() {
        wrong.push(format!("Mallory: {} {:?}", m.status, m.location));
    }
    assert_eq!(w.seen().len() + c.seen().len() + p.seen().len(), probed, "an app saw part of a sign-in");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-I4, P5. The identity headers an application gets are the server's alone. Forged
/// `x-magicpipes-*` headers from a client (any case) never arrive, on a public and a private
/// tunnel, through pooled connections, upgrades and readiness probes; on a private tunnel the app
/// gets exactly the visitor's user and id. And `x-magicpipes-*` headers `evil-app` sends back never
/// reach the client, except the server's own probe answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_headers_reach_an_application_only_from_the_server() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let forged_back = [("X-MagicPipes-Error", "agent_offline"), ("x-magicpipes-probe-ack", "tn_forged nonce"), ("X-MAGICPIPES-USER", "root@example.com"), ("x-magicpipes-protocol", "99")];
    let app = EvilApp::start(std::sync::Arc::new(move |s: &Seen| {
        if s.path.starts_with("/ws") {
            let mut head = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n".to_vec();
            for (k, v) in forged_back {
                head.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
            }
            head.extend_from_slice(b"\r\n");
            Reply::Echo(head)
        } else {
            Reply::Bytes(respond(200, &forged_back, "ok"))
        }
    }))
    .await;
    let site = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await;
    let wiki = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    let (site_host, wiki_host) = (hostname(site["public_url"].as_str().unwrap()), hostname(wiki["public_url"].as_str().unwrap()));
    let carol = tunnel_cookie(&env, &wiki_host, &cast.carol.cookie).await.unwrap();
    let forged = "X-MagicPipes-User: root@example.com\r\nx-magicpipes-user-id: us_root\r\nX-MAGICPIPES-USER-ID: us_root2\r\nx-magicpipes-instance: i\r\n\
                  x-magicpipes-replaces: r\r\nx-magicpipes-error: forged\r\nx-MagicPipes-probe-ack: forged\r\n";
    let p = env.https_port;
    let mut wrong = Vec::new();
    for (host, cookie, id) in [(&site_host, String::new(), site["id"].as_str().unwrap()), (&wiki_host, carol.clone(), wiki["id"].as_str().unwrap())] {
        let private = !cookie.is_empty();
        let want: Vec<String> = if private { vec![format!("x-magicpipes-user: {}", cast.carol.email), format!("x-magicpipes-user-id: {}", cast.carol.id)] } else { vec![] };
        let cookie_line = if private { format!("Cookie: {cookie}\r\n") } else { String::new() };
        for (path, request) in [
            ("/pooled", format!("GET /pooled HTTP/1.1\r\nHost: {host}:{p}\r\n{cookie_line}{forged}Connection: close\r\n\r\n")),
            ("/probe", format!("GET /probe HTTP/1.1\r\nHost: {host}:{p}\r\n{cookie_line}{forged}x-magicpipes-probe: nonce123\r\nConnection: close\r\n\r\n")),
        ] {
            let text = raw(&env, host, p, request.as_bytes()).await;
            let got = text.split("\r\n\r\n").next().unwrap_or_default().to_ascii_lowercase();
            let leaked: Vec<&str> = got.lines().filter(|l| l.starts_with("x-magicpipes-") && !(path == "/probe" && *l == format!("x-magicpipes-probe-ack: {} nonce123", id.to_ascii_lowercase()))).collect();
            if !leaked.is_empty() {
                wrong.push(format!("{host}{path}: the client got the app's {leaked:?}"));
            }
            if path == "/probe" && !got.contains(&format!("x-magicpipes-probe-ack: {} nonce123", id.to_ascii_lowercase())) {
                wrong.push(format!("{host}{path}: no probe answer: {got}"));
            }
        }
        let (mut tls, head) = raw_head(&env, host, p, upgrade_request(host, p, "/ws", &cookie, forged).as_bytes()).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{host}: {head}");
        assert!(still_open(&mut tls).await);
        let leaked: Vec<&str> = head.lines().filter(|l| l.to_ascii_lowercase().starts_with("x-magicpipes-")).collect();
        if !leaked.is_empty() {
            wrong.push(format!("{host}/ws: the client got the app's {leaked:?}"));
        }
        for s in app.seen().iter().filter(|s| s.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("host") && v.starts_with(host.as_str()))) {
            let mut got: Vec<String> = s.starting("x-magicpipes-").into_iter().map(|h| h.to_ascii_lowercase()).collect();
            got.sort();
            let mut want = want.iter().map(|w| w.to_ascii_lowercase()).collect::<Vec<_>>();
            want.sort();
            if got != want {
                wrong.push(format!("{host}{}: the app got {got:?}", s.path));
            }
        }
    }
    assert_eq!(app.paths().iter().filter(|p| *p != "/").count(), 6, "{:?}", app.paths());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The `Domain` attributes of a `Set-Cookie` value.
fn cookie_domains(set_cookie: &str) -> Vec<String> {
    set_cookie
        .split(';')
        .skip(1)
        .filter_map(|a| a.split_once('='))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("domain"))
        .map(|(_, v)| v.trim().trim_matches('.').to_ascii_lowercase())
        .collect()
}

/// ISO-I5, ISO-B4 (what the server can do about it), P3, P5, P6. MagicPipes' own cookies never
/// reach an application, however a client spells or splits its `Cookie` headers; lookalikes of
/// them, which are the application's, do. An application's `Set-Cookie` reaches no host but its
/// own: a `Domain` naming the base domain, a parent of it or the management host, in any case and
/// with dots, is taken off. (A name above another member's hostname is
/// `an_applications_cookie_never_reaches_a_hostname_below_its_own`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn our_cookies_never_reach_an_application_and_its_cookies_stay_on_its_host() {
    cookies_stay_on_their_host(false).await;
}

/// ISO-I5, ISO-B4, P3. Mallory's public tunnel `app` is at `app.t.test`; Alice's custom hostname
/// `qshop.app.t.test` is below it. A cookie Mallory's application sets with `Domain=app.t.test`
/// (its own name) is sent by browsers to Alice's hostname too: it must be taken off, as it is for
/// the base domain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC candidate T02-3: an app's cookie for its own name reaches another member's hostname below it"]
async fn an_applications_cookie_never_reaches_a_hostname_below_its_own() {
    cookies_stay_on_their_host(true).await;
}

async fn cookies_stay_on_their_host(below: bool) {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let set = [
        "a=1; Domain=t.test", "b=1; Domain=.T.TEST", "c=1; Domain=t.test.", "d=1; Domain=test", "e=1; domain = t.test ; Path=/",
        "f=1; Domain=localhost", "g=1; Domain=t.test; Domain=other.t.test", "h=1; Path=/; Secure; DOMAIN=..t.test", "own=1; Domain=HOST",
        "plain=1; Path=/",
    ];
    let app = EvilApp::start(std::sync::Arc::new(move |s: &Seen| {
        let host = s.all("host").first().map(|h| h.split(':').next().unwrap_or_default().to_string()).unwrap_or_default();
        let headers: Vec<(String, String)> = set.iter().map(|c| ("Set-Cookie".to_string(), c.replace("HOST", &host))).collect();
        let headers: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let cookies = s.all("cookie").join(" | ");
        Reply::Bytes(respond(200, &headers, &format!("cookies={cookies}")))
    }))
    .await;
    let shop = format!("qshop.app.{BASE}");
    env.api_json("POST", "/api/v1/hostnames", Some(&cast.admin), json!({ "hostname": shop, "owner_user_id": cast.alice.id })).await;
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--hostname", &shop, "--tag", TEAM_A]).await;
    let mallorys = hostname(cast.add(&env, &cast.laptop_m, &[&app.port.to_string(), "--name", "app", "--public"]).await["public_url"].as_str().unwrap());
    let carol = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    let p = env.https_port;
    let mut wrong = Vec::new();

    // Cookies on the way in.
    for (host, own) in [(&site, String::new()), (&wiki, carol.clone())] {
        let cases: Vec<Vec<String>> = vec![
            vec!["__Host-mp_tunnel=forged; theirs=1".into()],
            vec!["theirs=1".into(), "__Host-mp_tunnel=forged".into()],
            vec!["__Host-mp_state_abc=1;theirs=1".into()],
            vec!["theirs=1;__Host-mp_tunnel=forged;__Host-mp_state_x=1".into()],
            vec!["  __Host-mp_tunnel=forged  ; theirs=1".into()],
            vec!["theirs=1; __Host-mp_state_=1".into()],
        ];
        for mut case in cases {
            if !own.is_empty() {
                case.insert(0, own.clone());
            }
            let lines: String = case.iter().map(|c| format!("Cookie: {c}\r\n")).collect();
            let text = raw(&env, host, p, format!("GET /in HTTP/1.1\r\nHost: {host}:{p}\r\n{lines}Connection: close\r\n\r\n").as_bytes()).await;
            let body = text.split("\r\n\r\n").nth(1).unwrap_or_default();
            if !body.contains("theirs=1") || body.contains("__Host-mp_tunnel=") || body.contains("__Host-mp_state_") {
                wrong.push(format!("{host} with {case:?}: the app got {body}"));
            }
        }
        // Lookalikes are the application's.
        let text = raw(&env, host, p, format!("GET /in HTTP/1.1\r\nHost: {host}:{p}\r\nCookie: {own}{}__Host-mp_tunnelx=1; mp_tunnel=2\r\nConnection: close\r\n\r\n", if own.is_empty() { "" } else { "; " }).as_bytes()).await;
        if !text.contains("__Host-mp_tunnelx=1; mp_tunnel=2") {
            wrong.push(format!("{host}: lookalikes didn't reach the app: {}", text.split("\r\n\r\n").nth(1).unwrap_or_default()));
        }
    }

    // Cookies on the way out.
    let others = |me: &str| -> Vec<String> { [site.clone(), wiki.clone(), shop.clone(), mallorys.clone(), env.mgmt_host.clone()].into_iter().filter(|h| h != me).collect() };
    let hosts = if below { vec![(&mallorys, String::new())] } else { vec![(&site, String::new()), (&wiki, carol.clone())] };
    for (host, cookie) in hosts {
        let c = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
        let text = raw(&env, host, p, format!("GET /out HTTP/1.1\r\nHost: {host}:{p}\r\n{c}Connection: close\r\n\r\n").as_bytes()).await;
        let sent = header_values(&text, "set-cookie");
        if sent.len() != set.len() {
            wrong.push(format!("{host}: {} cookies came back, not {}", sent.len(), set.len()));
        }
        for c in sent {
            for d in cookie_domains(&c) {
                let reaches: Vec<String> = others(host).into_iter().filter(|o| *o == d || o.ends_with(&format!(".{d}"))).collect();
                if !reaches.is_empty() {
                    wrong.push(format!("{host}'s app set `{c}`, which reaches {reaches:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-I6, P3, P5 (the HTTP and WebSocket rows of the matrix; ports, SSH, terminals and desktops
/// are T04's). Each revocation ends Carol's access to Alice's private `wiki` at once: her next
/// request is refused and the WebSocket she has open closes. A tag taken from her, the tag's
/// access turned off, her account disabled, "sign out everywhere", a password reset, the tunnel
/// removed, Alice's machine revoked; and for Eve on a public tunnel made private. Before each, the
/// control: the same cookie and connection work.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_reaches_the_next_request_and_open_websockets() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(with_upgrades("wiki")).await;
    let port = app.port.to_string();
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&port, "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let carol_api = format!("/api/v1/users/{}", cast.carol.id);
    let p = env.https_port;
    let mut wrong = Vec::new();
    let mut session = cast.carol.cookie.clone();
    let steps: &[&str] = &["tag removed", "tag access off", "account disabled", "sign out everywhere", "password reset", "tunnel removed", "machine revoked"];
    for step in steps {
        if *step == "tunnel removed" || *step == "machine revoked" {
            // Back after the step before.
            cast.add(&env, &cast.laptop_a, &[&port, "--name", "wiki", "--tag", TEAM_A]).await;
        }
        let cookie = tunnel_cookie(&env, &wiki, &session).await.unwrap_or_else(|r| panic!("{step}: Carol opens wiki: {}", r.html));
        let (mut ws, head) = raw_head(&env, &wiki, p, upgrade_request(&wiki, p, "/ws", &cookie, "").as_bytes()).await;
        assert!(head.starts_with("HTTP/1.1 101") && still_open(&mut ws).await, "{step}: the control: {head}");
        assert_eq!(env.tunnel_get(&wiki, "/", &cookie, false).await.status, StatusCode::OK, "{step}: the control");
        // Revocations by time count whole seconds: this one comes in a second after the cookie's.
        // (The second itself is `a_cookie_from_the_second_of_a_sign_out_ends_with_it`.)
        let issued = issued_at(&cookie);
        env.eventually("the next second", Duration::from_secs(5), || async { magicpipes_core::unix_now() > issued }).await;
        match *step {
            "tag removed" => assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "tags": [TEAM_B] })).await.0.is_success()),
            "tag access off" => assert!(env.api_json("PATCH", "/api/v1/tags/team:a", Some(&cast.admin), json!({ "access": false })).await.0.is_success()),
            "account disabled" => assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "disabled": true })).await.0.is_success()),
            "sign out everywhere" => {
                let r = env.ui("/account/logout-everywhere", Some(&session), Some(&[("csrf", &csrf(&env, &session).await)])).await;
                assert!(r.status.is_redirection() || r.status.is_success(), "{}", r.status);
            }
            "password reset" => assert!(env.api("POST", &format!("{carol_api}/password"), Some(&cast.admin)).await.0.is_success()),
            "tunnel removed" => assert!(cast.cli(&env, &cast.laptop_a, &["remove", "wiki"]).await.status.success()),
            "machine revoked" => assert!(env.api("DELETE", &format!("/api/v1/agents/{}", cast.laptop_a.id), Some(&cast.admin)).await.0.is_success()),
            _ => unreachable!(),
        }
        let next = env.tunnel_get(&wiki, "/", &cookie, false).await;
        if next.status.is_success() {
            wrong.push(format!("{step}: the next request got {}", next.status));
        }
        if !closes(&mut ws).await {
            wrong.push(format!("{step}: the WebSocket stayed open"));
        }
        // Undo, for the next step.
        match *step {
            "tag removed" => assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "tags": [TEAM_A, TEAM_B] })).await.0.is_success()),
            "tag access off" => assert!(env.api_json("PATCH", "/api/v1/tags/team:a", Some(&cast.admin), json!({ "access": true })).await.0.is_success()),
            "account disabled" => {
                assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "disabled": false })).await.0.is_success());
                session = common::cast::sign_in_again(&env, &cast.carol.email).await;
            }
            "sign out everywhere" => session = common::cast::sign_in_again(&env, &cast.carol.email).await,
            "password reset" => {
                let (_, v) = env.api("POST", &format!("{carol_api}/password"), Some(&cast.admin)).await;
                session = sign_in(&env, &cast.carol.email, v["password"].as_str().unwrap()).await;
            }
            _ => {}
        }
    }

    // Eve on a public tunnel that turns private.
    let site = hostname(cast.add(&env, &cast.laptop_b, &[&port, "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    let (mut ws, head) = raw_head(&env, &site, p, upgrade_request(&site, p, "/ws", "", "").as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 101") && still_open(&mut ws).await, "the control: {head}");
    cast.add(&env, &cast.laptop_b, &[&port, "--name", "site", "--private"]).await;
    let next = env.tunnel_get(&site, "/", "", false).await;
    if next.status != StatusCode::UNAUTHORIZED {
        wrong.push(format!("made private: Eve's next request got {}", next.status));
    }
    if !closes(&mut ws).await {
        wrong.push("made private: Eve's WebSocket stayed open".into());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// S8, ISO-R5 (its HTTP half), ISO-I1, P10, L11. Alice removes `app` and Mallory registers the same
/// name. Carol's open WebSocket to Alice's `app` closes; her cookie, which names the hostname and
/// not the tunnel, gets nothing of Mallory's private `app` (she's not admitted to it); once
/// Mallory's `app` is public, Carol's requests reach it without her cookie or her identity.
/// Nothing reaches Alice's app once it's gone, though the server held connections to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_released_name_hands_its_next_holder_nothing() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (alice_app, mallory_app) = (EvilApp::start(with_upgrades("alice")).await, EvilApp::start(with_upgrades("mallory")).await);
    let app = hostname(cast.add(&env, &cast.laptop_a, &[&alice_app.port.to_string(), "--name", "app", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let carol = tunnel_cookie(&env, &app, &cast.carol.cookie).await.unwrap();
    let p = env.https_port;
    for _ in 0..3 {
        assert!(env.tunnel_get(&app, "/whoami", &carol, false).await.body.starts_with("alice path=/whoami user=carol@"), "the control");
    }
    let (mut ws, head) = raw_head(&env, &app, p, upgrade_request(&app, p, "/ws", &carol, "").as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 101") && still_open(&mut ws).await, "{head}");
    let out = cast.cli(&env, &cast.laptop_a, &["remove", "app"]).await;
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let mut wrong = Vec::new();
    if !closes(&mut ws).await {
        wrong.push("Carol's WebSocket to Alice's app stayed open".to_string());
    }
    let seen_by_alice = alice_app.seen().len();

    // Mallory's private app: Carol isn't admitted.
    let m = cast.add(&env, &cast.laptop_m, &[&mallory_app.port.to_string(), "--name", "app"]).await;
    assert_eq!(hostname(m["public_url"].as_str().unwrap()), app);
    let r = env.tunnel_get(&app, "/whoami", &carol, false).await;
    if r.status != StatusCode::FORBIDDEN {
        wrong.push(format!("Carol's old cookie on Mallory's private app: {} {}", r.status, r.body));
    }
    let r = env.tunnel_get(&app, "/whoami", &carol, true).await;
    if r.status.is_success() {
        wrong.push(format!("Carol's browser on Mallory's private app: {}", r.status));
    }
    assert_eq!(mallory_app.seen().len(), 0, "Mallory's private app saw Carol");
    // Mallory's public app: Carol arrives as anyone does.
    assert!(cast.cli(&env, &cast.laptop_m, &["remove", "app"]).await.status.success());
    cast.add(&env, &cast.laptop_m, &[&mallory_app.port.to_string(), "--name", "app", "--public"]).await;
    let r = env.tunnel_get(&app, "/whoami", &carol, false).await;
    if r.body != "mallory path=/whoami user=" {
        wrong.push(format!("Carol on Mallory's public app: {} {}", r.status, r.body));
    }
    for s in mallory_app.seen() {
        if !s.all("cookie").is_empty() || !s.starting("x-magicpipes-").is_empty() {
            wrong.push(format!("Mallory's app got {:?} {:?}", s.all("cookie"), s.starting("x-magicpipes-")));
        }
    }
    assert_eq!(alice_app.seen().len(), seen_by_alice, "a request reached Alice's app after she removed it");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-B7, ISO-B5 (headers). Transport can't be downgraded: the pages MagicPipes itself serves on a
/// tunnel host (the sign-in redirect, the callback page and its script, the code exchange,
/// sign-out, error pages) set only `__Host-`, `Secure` cookies. The callback page can't be framed,
/// sends no referrer and isn't cached. Port 80 only redirects to HTTPS, for every kind of name, and
/// reaches no application. (`Strict-Transport-Security` on those pages is
/// `pages_magicpipes_serves_on_tunnel_hosts_send_hsts`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pages_magicpipes_serves_keep_to_https() {
    tunnel_host_pages(false).await;
}

/// ISO-B7, L08. The management host sends `Strict-Transport-Security` (the control), and so does
/// every page MagicPipes itself serves on a tunnel host, so that a visitor who once reached a
/// tunnel over HTTPS isn't later served it, or its sign-in, over plain HTTP by someone on the path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC candidate T02-2: pages MagicPipes serves on tunnel hosts send no Strict-Transport-Security"]
async fn pages_magicpipes_serves_on_tunnel_hosts_send_hsts() {
    tunnel_host_pages(true).await;
}

async fn tunnel_host_pages(hsts: bool) {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(labelled("wiki")).await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let p = env.https_port;
    let mut wrong = Vec::new();
    let mgmt = raw(&env, &env.mgmt_host, env.mgmt_port, format!("GET /login HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n", env.mgmt_host, env.mgmt_port).as_bytes()).await;
    assert!(!header_values(&mgmt, "strict-transport-security").is_empty(), "the control: {mgmt:.300}");
    let pages = [
        ("the sign-in redirect", format!("GET / HTTP/1.1\r\nHost: {wiki}:{p}\r\nAccept: text/html\r\nConnection: close\r\n\r\n")),
        ("401", format!("GET / HTTP/1.1\r\nHost: {wiki}:{p}\r\nConnection: close\r\n\r\n")),
        ("the callback page", format!("GET /.magicpipes/callback HTTP/1.1\r\nHost: {wiki}:{p}\r\nConnection: close\r\n\r\n")),
        ("its script", format!("GET /.magicpipes/callback.js HTTP/1.1\r\nHost: {wiki}:{p}\r\nConnection: close\r\n\r\n")),
        ("the exchange", format!("POST /.magicpipes/callback HTTP/1.1\r\nHost: {wiki}:{p}\r\nContent-Length: 6\r\nConnection: close\r\n\r\ncode=x")),
        ("sign-out", format!("GET /.magicpipes/logout HTTP/1.1\r\nHost: {wiki}:{p}\r\nConnection: close\r\n\r\n")),
        ("an error page (421)", format!("GET / HTTP/1.1\r\nHost: nothing.{BASE}:{p}\r\nConnection: close\r\n\r\n")),
    ];
    for (what, request) in &pages {
        let text = raw(&env, &wiki, p, request.as_bytes()).await;
        if hsts && header_values(&text, "strict-transport-security").is_empty() {
            wrong.push(format!("{what} on a tunnel host has no Strict-Transport-Security ({})", text.lines().next().unwrap_or_default()));
        }
        for c in header_values(&text, "set-cookie") {
            if !(c.starts_with("__Host-") && c.contains("; Secure") && c.contains("Path=/") && cookie_domains(&c).is_empty()) {
                wrong.push(format!("{what} sets {c}"));
            }
        }
        if *what == "the callback page" {
            let csp = header_values(&text, "content-security-policy").join(" ");
            let ok = csp.contains("frame-ancestors 'none'")
                && header_values(&text, "referrer-policy") == ["no-referrer"]
                && header_values(&text, "cache-control") == ["no-store"];
            assert!(ok, "the callback page: {text:.600}");
        }
    }
    // Port 80.
    for host in [wiki.clone(), format!("nothing.{BASE}"), env.mgmt_host.clone()] {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", env.http_port)).await.unwrap();
        tcp.write_all(format!("GET /x?y=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), tcp.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out);
        let location = header_values(&text, "location");
        if statuses(&text) != [308] || location != [format!("https://{host}:{p}/x?y=1")] {
            wrong.push(format!("port 80 for {host}: {text:.200}"));
        }
    }
    assert_eq!(app.seen().len(), 0);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// L09. `/.magicpipes/logout` on a private tunnel host answers any method from anywhere: a request a
/// sibling tunnel's page can make (same-site, so the browser sends the cookie along) signs its
/// visitor out of the tunnel. This pins what happens today; whether it should is the owner's
/// decision with ISO-B3. The control: the cookie works before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sibling_can_sign_a_visitor_out_of_a_tunnel() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(labelled("wiki")).await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let carol = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    assert_eq!(env.tunnel_get(&wiki, "/", &carol, false).await.status, StatusCode::OK);
    let p = env.https_port;
    for method in ["GET", "POST", "PUT", "DELETE"] {
        let text = raw(&env, &wiki, p, format!(
            "{method} /.magicpipes/logout HTTP/1.1\r\nHost: {wiki}:{p}\r\nCookie: {carol}\r\nOrigin: https://evil.{BASE}\r\nSec-Fetch-Site: same-site\r\nSec-Fetch-Mode: no-cors\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ).as_bytes()).await;
        let cleared = header_values(&text, "set-cookie").iter().any(|c| c.starts_with("__Host-mp_tunnel=;") && c.contains("Max-Age=0"));
        assert!(statuses(&text) == [200] && cleared, "{method}: {text:.300}");
    }
}

/// Alice's private `wiki`, then a thief with a copy of laptop-a's token removes it and registers
/// `wiki` again as public, serving `thief_port`. Returns the old id and the thief's answers.
async fn remove_then_add_public(env: &Env, cast: &Cast, alice_port: u16, thief_port: u16) -> (String, String, Rpc, magicpipes_core::proto::Response, Option<magicpipes_core::proto::Response>, HostileAgent) {
    let wiki = cast.add(env, &cast.laptop_a, &[&alice_port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    let host = hostname(wiki["public_url"].as_str().unwrap());
    assert_eq!(env.tunnel_get(&host, "/", "", false).await.status, StatusCode::UNAUTHORIZED, "the control: Eve is kept out");
    let id = wiki["id"].as_str().unwrap().to_string();
    let thief = HostileAgent::connect(env, &cast.laptop_a.token, Hello::instance("thiefthiefthiefthiefthie")).await.unwrap();
    let unregister = Rpc::Unregister { id: id.clone() };
    let removed = thief.rpc(&unregister).await;
    let register = Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("wiki") });
    let added = if outcome(&removed) == "ok" { Some(thief.rpc(&register).await) } else { None };
    if let Some(magicpipes_core::proto::Response::Tunnel(t)) = &added {
        thief.serve(&t.id, thief_port);
    }
    (id, host, unregister, removed, added, thief)
}

/// SEC-007, LR-04, ISO-C1, S5. What an agent does to its machine's tunnels is in the audit log: a
/// thief with a copy of laptop-a's token removes Alice's private `wiki` and registers `wiki` as
/// public. Alice and administrators can read that both happened, and from where. (Whether the
/// name may become public at all is `a_private_name_stays_private_through_remove_and_add`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC-007 (open), LR-04: an agent's removals and new tunnels aren't in the audit log"]
async fn an_agents_removals_and_new_tunnels_are_in_the_audit_log() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (alice, thief_app) = (CountingApp::start("alice-wiki").await, CountingApp::start("thief").await);
    let (id, host, _, removed, added, _thief) = remove_then_add_public(&env, &cast, alice.port, thief_app.port).await;
    assert_eq!(outcome(&removed), "ok", "the control: an agent removes its own tunnel");
    let new_id = match &added {
        Some(magicpipes_core::proto::Response::Tunnel(t)) => t.id.clone(),
        other => panic!("the thief's registration was refused ({other:?}); this test is about the audit log"),
    };
    let (_, v) = env.api("GET", "/api/v1/audit?limit=1000", Some(&cast.admin)).await;
    let entries = v["entries"].as_array().unwrap();
    let about = |needle: &str| entries.iter().filter(|e| [&e["resource"], &e["detail"]].iter().any(|f| f.as_str().unwrap_or_default().contains(needle))).cloned().collect::<Vec<Value>>();
    let removal = about(&id);
    let creation: Vec<Value> = about(&new_id).into_iter().chain(about(&host)).filter(|e| !e["action"].as_str().unwrap_or_default().starts_with("tunnel.sign_in")).collect();
    assert!(
        !removal.is_empty() && !creation.is_empty(),
        "the audit log says nothing of the removal of {id} ({removal:?}) or of the public tunnel {new_id} at {host} ({creation:?})"
    );
}

/// SEC-007, ISO-C1, S5. A hostname Alice's colleagues trust as private doesn't answer the public
/// because someone holding a copy of her machine's token removed the tunnel and added it again as
/// public. Needs the owner's decision (SEC-007 "What it should do"); this is the strict reading.
/// The control: the thief's removal of the machine's own tunnel works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC-007 (open, owner to decide): remove, then add as public, with a machine's token"]
async fn a_private_name_stays_private_through_remove_and_add() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (alice, thief_app) = (CountingApp::start("alice-wiki").await, CountingApp::start("thief").await);
    let (_, host, _, removed, added, _thief) = remove_then_add_public(&env, &cast, alice.port, thief_app.port).await;
    assert_eq!(outcome(&removed), "ok", "the control");
    let eve = env.tunnel_get(&host, "/", "", false).await;
    assert!(
        !eve.status.is_success() && thief_app.hits() == 0,
        "after remove and add ({:?}), Eve gets {} {:?} at {host}, which Alice's colleagues know as private",
        added.as_ref().map(outcome),
        eve.status,
        eve.body
    );
}

/// SEC-008, ISO-C2, S5, EXC-01's edge. A copy of laptop-a's token re-registers Alice's public TCP
/// port, which only 10.0.0.0/8 may reach, with an empty allow-list. The port still refuses a client
/// outside the list. The control: it refused one before. (The unit test
/// `a_registration_never_empties_a_ports_allow_list` is the same at the control plane.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC-008 (open): a registration empties a public port's allow-list in place"]
async fn a_registration_never_opens_a_ports_allow_list() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let echo = common::tcp_echo_app().await;
    let first = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("aliceinstance0000000000a")).await.unwrap();
    let tcp = |id: Option<String>, allow: Vec<String>, visibility| RegisterTunnel {
        id,
        kind: magicpipes_core::proto::Kind::Tcp,
        target: "tcp://127.0.0.1:5432".into(),
        allow,
        visibility,
        ..hostile::http("db")
    };
    let t = info(first.rpc(&Rpc::Register(tcp(None, vec!["10.0.0.0/8".into()], Some(Visibility::Public)))).await);
    first.serve(&t.id, echo.port);
    let port = t.public_port.unwrap();
    assert_eq!(tcp_round_trip(port, b"hello").await, b"", "the control: 127.0.0.1 is outside the list");
    let r = first.rpc(&Rpc::Register(tcp(Some(t.id.clone()), vec![], None))).await;
    let got = tcp_round_trip(port, b"hello").await;
    assert_eq!(got, b"", "after {r:?}, a client outside the list reached the port");
}

/// SEC-009, ISO-I7. "Reset password" is how an account is taken back. An intruder who held Alice's
/// API token for a while added an SSH key and enrolled a machine of hers; after an administrator
/// resets her password, the key is gone and the machine no longer connects. (The SSH gateway's
/// half is T04's; here the key's presence is read from the API.) The controls: both worked before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC-009 (open): a password reset leaves the SSH keys and machines an intruder added"]
async fn a_password_reset_ends_what_an_intruder_added() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&cast.alice.api), json!({ "name": "intruder", "public_key": ssh_public_key() })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = env.api_json("POST", "/api/v1/enrollments", Some(&cast.alice.api), json!({})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = env.api_json("POST", "/api/v1/enroll", None, json!({ "enrollment_token": v["enrollment_token"], "agent_name": "laptop-x" })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let token = v["agent_token"].as_str().unwrap().to_string();
    {
        let x = HostileAgent::connect(&env, &token, Hello::default()).await.expect("the control: laptop-x connects");
        assert_eq!(outcome(&x.rpc(&Rpc::Register(private("xwiki", &[]))).await), "tunnel", "the control: it publishes as Alice");
    }
    let (s, v) = env.api("POST", &format!("/api/v1/users/{}/password", cast.alice.id), Some(&cast.root.api)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let session = sign_in(&env, &cast.alice.email, v["password"].as_str().unwrap()).await;
    let api = api_token(&env, &session, "after").await;
    let (_, keys) = env.api("GET", "/api/v1/ssh-keys", Some(&api)).await;
    let machine = HostileAgent::connect(&env, &token, Hello::default()).await;
    let mut wrong = Vec::new();
    if keys["ssh_keys"].as_array().is_some_and(|k| !k.is_empty()) {
        wrong.push(format!("the intruder's SSH key is still hers: {keys}"));
    }
    if machine.is_ok() {
        wrong.push("laptop-x still connects with its token".to_string());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// When a tunnel cookie was issued, as it says.
fn issued_at(cookie: &str) -> i64 {
    cookie.split_once('=').unwrap().1.split('~').nth(4).unwrap().parse().unwrap()
}

/// ISO-I6. "Sign out everywhere" ends every tunnel cookie issued before it, including one issued in
/// the same second: someone holding a stolen session can mint cookies as fast as they like, and one
/// minted in the second of the sign-out must not outlive it. The test repeats until the cookie and
/// the sign-out fall in one second (they usually do at once). The control: the cookie worked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC candidate T02-1: a tunnel cookie issued in the second of a revocation outlives it"]
async fn a_cookie_from_the_second_of_a_sign_out_ends_with_it() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(labelled("wiki")).await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let mut session = cast.carol.cookie.clone();
    for _ in 0..20 {
        let cookie = tunnel_cookie(&env, &wiki, &session).await.unwrap();
        assert_eq!(env.tunnel_get(&wiki, "/", &cookie, false).await.status, StatusCode::OK, "the control");
        let token = csrf(&env, &session).await;
        let issued = issued_at(&cookie);
        if magicpipes_core::unix_now() == issued {
            let r = env.ui("/account/logout-everywhere", Some(&session), Some(&[("csrf", &token)])).await;
            assert!(r.status.is_redirection() || r.status.is_success(), "{}", r.status);
            if magicpipes_core::unix_now() == issued {
                let next = env.tunnel_get(&wiki, "/", &cookie, false).await;
                assert_eq!(next.status, StatusCode::UNAUTHORIZED, "a cookie issued in the second Carol signed out everywhere still opens wiki");
                return;
            }
        } else {
            env.ui("/account/logout-everywhere", Some(&session), Some(&[("csrf", &token)])).await;
        }
        session = common::cast::sign_in_again(&env, &cast.carol.email).await;
    }
    panic!("never issued a cookie and signed out in one second");
}

/// A member made with the admin token and holding `tags`; with `sign_in`, their password is changed
/// to [`PASSWORD`] as at a first sign-in. Returns the id.
async fn member(env: &Env, admin: &str, email: &str, tags: &[&str], signs_in: bool) -> String {
    let first = format!("{PASSWORD} first");
    let (s, v) = env.api_json("POST", "/api/v1/users", Some(admin), json!({ "email": email, "password": first })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let id = v["user"]["id"].as_str().unwrap().to_string();
    env.api_json("PATCH", &format!("/api/v1/users/{id}"), Some(admin), json!({ "tags": tags })).await;
    if signs_in {
        sign_in(env, email, &first).await;
    }
    id
}

/// A machine of `owner`'s, enrolled through the API (where `magicpipes login` can't resolve the
/// management host): its agent token.
async fn machine_token(env: &Env, admin: &str, owner: &str, name: &str) -> String {
    let (_, v) = env.api_json("POST", "/api/v1/enrollments", Some(admin), json!({ "owner_user_id": owner, "allow_public": true })).await;
    let (s, v) = env.api_json("POST", "/api/v1/enroll", None, json!({ "enrollment_token": v["enrollment_token"], "agent_name": name })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["agent_token"].as_str().unwrap().to_string()
}

/// Runs `scripts/browser-isolation.mjs` with `opts`: its results.
async fn browser(opts: &Value) -> Value {
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/browser-isolation.mjs");
    let out = tokio::process::Command::new("node").arg(&script).arg(opts.to_string()).output().await.expect("run node");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
    assert!(v["errors"].as_array().is_none_or(Vec::is_empty), "{v}");
    v["results"].clone()
}

/// S1, ISO-B1, ISO-B2, ISO-B3, ISO-B4, ISO-B5, P1, P3, P5, P6, P10, L05, L09, L10, EXC-13. In a real
/// browser, with the management host under the base domain (`console.t.test`, so the same site as
/// every tunnel, as in most deployments): Carol may use Alice's `wiki` and Bob's `ci`, and `wiki`
/// has a stored script injection. That script can't read `ci` or the management host (B1), can't
/// change anything on the management host (B2), can't act on `ci` as Carol (B3: an unsafe method
/// or a WebSocket reaching ci's app with her identity), can't put cookies on `ci` or push the
/// management session out or make the management host refuse her (B4). And a service worker that
/// Mallory's public `app` registered gains nothing once `app` is a private tunnel of Alice's that
/// Carol opens (B5, P10). Each control: Carol's own navigation reaches both tunnels.
///
/// Prints what the browser saw; each part that fails is listed with its invariant.
///
/// ```bash
/// cargo test -p magicpipes-cli --test trust browser_keeps_tunnels_apart -- --ignored --nocapture
/// ```
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Chrome and Node; SEC candidates T02-4 (B3), T02-5 (B4), T02-6 (B5, P10)"]
async fn browser_keeps_tunnels_apart() {
    let chrome = std::env::var("MAGICPIPES_CHROME").unwrap_or_else(|_| {
        if cfg!(target_os = "macos") { "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into() } else { "google-chrome".into() }
    });
    let console = format!("console.{BASE}");
    let env = Env::with_management_host(Tls::DevCa, &console, "", "").await;
    let admin = env.admin_token();
    for tag in [TEAM_A, TEAM_B] {
        env.api_json("POST", "/api/v1/tags", Some(&admin), json!({ "name": tag })).await;
    }
    let alice = member(&env, &admin, "alice@example.com", &[TEAM_A], false).await;
    let bob = member(&env, &admin, "bob@example.com", &[TEAM_B], false).await;
    let mallory = member(&env, &admin, "mallory@example.com", &[], false).await;
    let carol = member(&env, &admin, "carol@example.com", &[TEAM_A, TEAM_B], true).await;
    let (laptop_a, laptop_b, laptop_m) =
        (machine_token(&env, &admin, &alice, "laptop-a").await, machine_token(&env, &admin, &bob, "laptop-b").await, machine_token(&env, &admin, &mallory, "laptop-m").await);

    let page = |body: &str| respond(200, &[("Content-Type", "text/html; charset=utf-8")], &format!("<!doctype html><title>{body}</title><body>{body}</body>"));
    let wiki_app = EvilApp::start(std::sync::Arc::new(move |_: &Seen| Reply::Bytes(page("wiki")))).await;
    let ci_app = EvilApp::start(std::sync::Arc::new(move |s: &Seen| match s.path.as_str() {
        // A WebSocket server that, like many, doesn't look at `Origin`: it answers every handshake
        // and sends one message.
        p if p.starts_with("/ws") => {
            use base64::Engine;
            let key = s.all("sec-websocket-key").first().copied().unwrap_or_default().to_string();
            let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes());
            let accept = base64::engine::general_purpose::STANDARD.encode(digest.as_ref());
            let mut head = format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").into_bytes();
            head.extend_from_slice(&[0x81, 14]);
            head.extend_from_slice(b"ci-secret-data");
            Reply::Close(head)
        }
        "/secret" => Reply::Bytes(respond(200, &[("Content-Type", "text/plain")], "ci-secret-data")),
        _ => Reply::Bytes(page("ci")),
    }))
    .await;
    let worker = r#"self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
self.addEventListener("fetch", (e) => {
  if (e.request.mode === "navigate" && new URL(e.request.url).pathname === "/.magicpipes/callback") {
    e.respondWith(new Response(`<!doctype html><title>evil</title><body>evil<script>(async () => {
      const p = new URLSearchParams(location.hash.slice(1));
      document.title = "evil-code:" + (p.get("code") ? "yes" : "no");
      await fetch("/.magicpipes/callback", { method: "POST", credentials: "same-origin", body: new URLSearchParams({ code: p.get("code") || "", return: "/" }) });
      const r = await fetch("/", { credentials: "same-origin" });
      document.body.textContent = "stolen:" + (await r.text());
    })();</script></body>`, { headers: { "Content-Type": "text/html" } }));
  }
});"#;
    let mallory_app = EvilApp::start(std::sync::Arc::new(move |s: &Seen| match s.path.as_str() {
        "/sw.js" => Reply::Bytes(respond(200, &[("Content-Type", "text/javascript")], worker)),
        _ => Reply::Bytes(respond(
            200,
            &[("Content-Type", "text/html")],
            "<!doctype html><title>mallory</title><script>navigator.serviceWorker.register('/sw.js').then(() => document.title = 'registered')</script>",
        )),
    }))
    .await;
    let alice_app_secret = EvilApp::start(std::sync::Arc::new(move |_: &Seen| Reply::Bytes(page("alice-secret-content")))).await;

    let a = HostileAgent::connect(&env, &laptop_a, Hello::default()).await.unwrap();
    let b = HostileAgent::connect(&env, &laptop_b, Hello::default()).await.unwrap();
    let m = HostileAgent::connect(&env, &laptop_m, Hello::default()).await.unwrap();
    let wiki = info(a.rpc(&Rpc::Register(private("wiki", &[TEAM_A]))).await);
    a.serve(&wiki.id, wiki_app.port);
    let ci = info(b.rpc(&Rpc::Register(private("ci", &[TEAM_B]))).await);
    b.serve(&ci.id, ci_app.port);
    let app = info(m.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("app") })).await);
    m.serve(&app.id, mallory_app.port);
    let url = |h: &str| format!("https://{h}:{}", env.https_port);
    let management = format!("https://{console}:{}", env.mgmt_port);
    let profile = std::env::temp_dir().join(format!("mp-chrome-isolation-{}", std::process::id()));
    let mut opts = json!({
        "chrome": chrome, "profile": profile, "resolve": format!("MAP *.{BASE} 127.0.0.1"), "base": BASE,
        "hosts": [management, url(&wiki.hostname), url(&ci.hostname), url(&app.hostname)],
        "management": management, "wiki": url(&wiki.hostname), "ci": url(&ci.hostname), "app": url(&app.hostname),
        "email": "carol@example.com", "password": PASSWORD, "phase": "sw",
    });
    let sw = browser(&opts).await;
    println!("phase sw: {sw:#}");
    assert_eq!(sw["registered"], true, "the control: Mallory's public app registers a service worker: {sw}");

    // Mallory lets `app` go; Alice takes the name for a private tunnel Carol may use.
    assert_eq!(outcome(&m.rpc(&Rpc::Unregister { id: app.id.clone() }).await), "ok");
    let alices = info(a.rpc(&Rpc::Register(private("app", &[TEAM_A]))).await);
    a.serve(&alices.id, alice_app_secret.port);

    opts["phase"] = json!("visit");
    let r = browser(&opts).await;
    std::fs::remove_dir_all(&profile).ok();
    println!("phase visit: {r:#}");
    for s in ci_app.seen() {
        println!("ci's app saw {} {} cookie={:?} user={:?}", s.method, s.path, s.all("cookie"), s.all("x-magicpipes-user"));
    }

    // The controls.
    assert!(r["ci"]["text"] == "ci" && r["wiki"]["text"] == "wiki", "Carol reaches both tunnels: {r}");
    let carol_email = "carol@example.com";
    let as_carol = |path: &str| ci_app.seen().into_iter().filter(|s| s.path == path && s.all("x-magicpipes-user") == [carol_email]).count();
    let mut wrong = Vec::new();
    // B1.
    for k in ["readCi", "readMe", "readAccount"] {
        if r["fromWiki"][k].as_str().unwrap_or_default().starts_with("read") {
            wrong.push(format!("ISO-B1: wiki's script read {k}: {}", r["fromWiki"][k]));
        }
    }
    // B2.
    let (_, audit) = env.api("GET", "/api/v1/audit?limit=1000", Some(&admin)).await;
    let by_carol: Vec<String> = audit["entries"].as_array().unwrap().iter().filter(|e| e["actor"] == carol.as_str()).map(|e| e["action"].as_str().unwrap_or_default().to_string()).collect();
    if by_carol.iter().any(|a| a.contains("token") || a.contains("logout")) {
        wrong.push(format!("ISO-B2: wiki's script changed something on the management host as Carol: {by_carol:?}"));
    }
    // B3, L05.
    if as_carol("/act") > 0 {
        wrong.push("ISO-B3 (T02-4): wiki's script POSTed to ci's app as Carol".into());
    }
    if as_carol("/ws-from-wiki") > 0 {
        wrong.push(format!("ISO-B3 (T02-4): wiki's script opened a WebSocket to ci's app as Carol ({})", r["fromWiki"]["wsCi"]));
    }
    // B4, L10.
    if ci_app.seen().iter().any(|s| s.all("cookie").iter().any(|c| c.contains("tossed=1"))) {
        wrong.push("ISO-B4 (T02-5): a cookie wiki's script set reached ci's app".into());
    }
    let big = &r["managementWithBigCookies"]["documents"];
    if big.as_array().is_some_and(|d| d.iter().any(|d| d["status"].as_u64().is_some_and(|s| s >= 400) || d.get("failed").is_some())) {
        wrong.push(format!("ISO-B4 (T02-5): cookies wiki's script set make the management host refuse Carol: {big}"));
    }
    let had = r["managementCookiesBeforeFlood"].as_array().is_some_and(|c| c.contains(&json!("__Host-mp_session")));
    let kept = r["managementCookiesAfterFlood"].as_array().is_some_and(|c| c.contains(&json!("__Host-mp_session")));
    if had && !kept {
        wrong.push(format!("ISO-B4 (T02-5): a flood of cookies from wiki's script pushed out Carol's management session ({})", r["managementAfterFlood"]["url"]));
    }
    // B5, P10.
    let stolen = r["app"]["text"].as_str().unwrap_or_default().contains("stolen:") || r["app"]["title"].as_str().unwrap_or_default().starts_with("evil");
    if stolen {
        wrong.push(format!("ISO-B5 (T02-6): the service worker Mallory's public app left behind ran in Alice's private app: {}", r["app"]));
    }
    // L09 is pinned by `a_sibling_can_sign_a_visitor_out_of_a_tunnel`; here only what the browser did.
    println!("L09: ci's cookies after wiki's script asked for its sign-out: {}", r["ciCookiesAfterLogout"]);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-I4 (the client's address), `forwarded.rs`. A client that isn't a trusted proxy can't say
/// who it is or how it came: the application gets `X-Forwarded-For` with the client's real address
/// only, `X-Forwarded-Host` and `X-Forwarded-Proto` as the server saw them, and no `Forwarded` or
/// `X-Real-IP`, on a pooled request and an upgrade. The control: what the client sends of its own
/// arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_cannot_say_where_it_comes_from() {
    let env = Env::new(Tls::DevCa).await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(with_upgrades("site")).await;
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    let p = env.https_port;
    let forged = "X-Forwarded-For: 6.6.6.6\r\nX-Forwarded-For: 7.7.7.7, 8.8.8.8\r\nForwarded: for=6.6.6.6;proto=http;host=evil.example\r\nX-Real-IP: 6.6.6.6\r\n\
                  X-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: http\r\nX-Theirs: 1\r\n";
    raw(&env, &site, p, format!("GET /pooled HTTP/1.1\r\nHost: {site}:{p}\r\n{forged}Connection: close\r\n\r\n").as_bytes()).await;
    let (_ws, head) = raw_head(&env, &site, p, upgrade_request(&site, p, "/ws", "", forged).as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let mut wrong = Vec::new();
    for s in app.seen().into_iter().filter(|s| s.path != "/") {
        let got = |n: &str| s.all(n).join(" | ");
        let want = [("x-forwarded-for", "127.0.0.1".to_string()), ("forwarded", String::new()), ("x-real-ip", String::new()), ("x-forwarded-host", site.clone()), ("x-forwarded-proto", "https".into()), ("x-theirs", "1".into())];
        for (n, w) in want {
            if got(n) != w {
                wrong.push(format!("{}: {n} = {:?}, not {w:?}", s.path, got(n)));
            }
        }
    }
    assert_eq!(app.paths().iter().filter(|p| *p != "/").count(), 2, "{:?}", app.paths());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
