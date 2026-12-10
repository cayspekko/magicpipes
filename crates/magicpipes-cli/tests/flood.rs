//! Tests that use up this machine's network buffers on purpose. Each floods loopback until the
//! kernel runs short (macOS: ENOBUFS), and anything else on the machine that sends at that moment
//! may fail: an unrelated download beside the flood was cut 12 times in one run (T10, lead LR-61).
//! So they live in a test binary of their own, which `cargo test` runs after the others have
//! finished and before the next starts: nothing of this suite runs beside them. Keep this file
//! to one test, or run it with `--test-threads 1`. Unix only, like `trust.rs`.
#![cfg(unix)]

mod common;

use std::time::Duration;

use common::cast::CountingApp;
use common::flood::{deaf_app, resident_kib};
use common::{BASE, Env, Tls};
use http::StatusCode;

/// As `trust.rs`'s `server`: a server that believes `X-Forwarded-For` from loopback.
async fn server() -> Env {
    Env::with_settings(Tls::DevCa, "trusted_proxies = [\"127.0.0.1/32\"]", "").await
}

/// T09-2 with the real agent (`magicpipes login` and `add`), ISO-Q5, ISO-Q3, `CLAUDE.md` "Public
/// traffic can't starve control traffic". The machine serves a public tunnel `sink` whose
/// application answers each head at once, sends without end and never reads ([`deaf_app`]), and a
/// public tunnel `next` beside it. Eve opens 224 `POST`s that upload without end and read nothing.
/// The machine's session must carry them: more than three quarters of them (168) reach the
/// application, `next` still answers while they are held, and the server never logs `agent
/// disconnected`. The controls: both tunnels answer before. Prints the server's growth and both
/// logs' lines from the flood on.
///
/// Not all 224 need to arrive: the flood runs the kernel short of buffers (on macOS), a connection
/// that meets the shortage outside the session ends (Eve's, the application's, or the agent's to
/// it), a request that ends before it reaches the application is not tried again, and no wait
/// brings it in (on a macOS CI machine, 190 had arrived when 60 s were up). More than 168 (3 × 56)
/// still means that requests from each of Eve's four addresses, three quarters of what she sent,
/// reached the application and were pushing both ways: the flood was in place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_directions_full_on_one_tunnel_do_not_end_its_machines_session() {
    use tokio::io::AsyncWriteExt;
    let mut env = server().await;
    // The core mux's own word on why a connection ended, on the server's side as on the agent's.
    env.stop_server().await;
    env.server_env.push(("MAGICPIPESD_LOG".into(), "info,magicpipesd=debug,magicpipes_core=debug".into()));
    env.start_server().await;
    env.login().await;
    let (port, written, accepted) = deaf_app(true).await;
    let next = CountingApp::start("next").await;
    let sink = env.cli_json(&["add", &port.to_string(), "--public", "--name", "sink", "--json"]).await;
    env.cli_json(&["add", &next.port.to_string(), "--public", "--name", "next", "--json"]).await;
    let (sink_host, next_host) = (format!("sink.{BASE}"), format!("next.{BASE}"));
    assert!(sink["public_url"].as_str().is_some_and(|u| u.contains(&sink_host)), "{sink}");
    env.eventually("both tunnels answer (the control)", Duration::from_secs(30), || async {
        env.public_status(&next_host).await == Some(StatusCode::OK)
    })
    .await;
    let control = env.get_public(&next_host, "/").await;
    assert_eq!(control.0, StatusCode::OK, "the control: next answers before");
    // The agent's own check of the application's port when it was added is a connection too.
    let probes = accepted.load(std::sync::atomic::Ordering::Relaxed);
    let p = env.https_port;
    let (server_from, agent_from) = (env.server_log().len(), env.agent_log().len());
    // Of Eve's 224 requests, how many must reach the application (see above).
    const ENOUGH: u64 = 169;
    let pid = env.server_pid().expect("the server's pid");
    let before = resident_kib(pid);
    let started = std::time::Instant::now();
    let uploaded = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut held = Vec::new();
    for c in 1..=4 {
        for _ in 0..56 {
            let mut tls = env.connect(&sink_host, p).await;
            let head = format!("POST / HTTP/1.1\r\nHost: {sink_host}:{p}\r\nX-Forwarded-For: 203.0.113.{c}\r\nContent-Length: 1000000000000\r\n\r\n");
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
    let disconnected = |env: &Env| env.server_log().get(server_from..).is_some_and(|l| l.contains("agent disconnected"));
    while accepted.load(std::sync::atomic::Ordering::Relaxed) - probes < ENOUGH && !disconnected(&env) && std::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reached = accepted.load(std::sync::atomic::Ordering::Relaxed) - probes;
    let after_flood = started.elapsed();
    let ended = held.iter().filter(|h| h.is_finished()).count();
    let during = tokio::time::timeout(Duration::from_secs(10), env.public_status_or_why(&next_host)).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let after = resident_kib(pid);
    let server_lines: Vec<String> = env.server_log().get(server_from..).unwrap_or_default().lines().filter(|l| l.contains("agent") || l.contains("session") || l.contains("WARN") || l.contains("ERROR")).map(str::to_string).collect();
    let agent_lines: Vec<String> = env.agent_log().get(agent_from..).unwrap_or_default().lines().map(str::to_string).collect();
    println!(
        "T09-2, real agent: {reached} of Eve's 224 requests reached the application after {after_flood:?} ({ended} of hers had ended by then); next while they are held: {during:?}; server RSS {} MiB before, {} MiB after; Eve uploaded {} MiB, the application wrote {} MiB\nserver log from the flood on (agent, session, WARN, ERROR):\n{}\nagent log from the flood on (first 60 lines of {}):\n{}",
        before >> 10,
        after >> 10,
        uploaded.load(std::sync::atomic::Ordering::Relaxed) >> 20,
        written.load(std::sync::atomic::Ordering::Relaxed) >> 20,
        server_lines.join("\n"),
        agent_lines.len(),
        agent_lines.iter().take(60).cloned().collect::<Vec<_>>().join("\n")
    );
    if let Ok(to) = std::env::var("MP_KEEP_SERVER_LOG") {
        let _ = std::fs::write(&to, env.server_log());
        let _ = std::fs::write(format!("{to}.agent"), env.agent_log());
    }
    for h in held {
        h.abort();
    }
    let _ = env.cli(&["agent", "stop"]).await;
    let mut wrong = Vec::new();
    if server_lines.iter().any(|l| l.contains("agent disconnected")) {
        wrong.push("the server logged `agent disconnected` while Eve's requests were held".to_string());
    }
    if reached < ENOUGH {
        wrong.push(format!("only {reached} of Eve's 224 requests reached the application, not {ENOUGH}"));
    }
    if !matches!(during, Ok(Ok(StatusCode::OK))) {
        wrong.push(format!("next, the machine's other tunnel, while they were held: {during:?}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
