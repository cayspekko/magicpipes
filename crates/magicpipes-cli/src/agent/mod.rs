//! The local agent: one long-running process per user and machine, serving every tunnel.
//!
//! * `session` — control path: server connection, reconnects, registration RPCs.
//! * `forward` — data path: server-opened streams piped to local targets.
//! * `serve` — built-in static file server for `add --serve`, run on data streams directly.
//! * `shell` — web terminal for `add --shell` (xterm.js page + pty per browser session).
//! * `udp` — relays a UDP tunnel's datagram streams to the local UDP service.
//! * `ops` — operations exposed over IPC, including the readiness-gated `add`.
//! * `declared` — tunnels declared in the environment for `agent run` in a container.
//! * `health` — `/livez` and `/readyz` for a container's probes.
//! * `ingress`, `kube` — Ingress objects of a Kubernetes cluster served as tunnels.
//!
//! Single instance: the agent holds an exclusive `flock` on `agent.lock` for its lifetime.
//! A second agent (e.g. from two concurrent `magicpipes add` invocations) fails to take the lock
//! and exits, and both CLIs then talk to the winner over the IPC endpoint (`agent.sock`, or a
//! named pipe on Windows; see `platform`). Because the lock dies with the process, a stale socket
//! file can always be removed safely by the lock holder. An agent the CLI started (`--detached`)
//! that gets the lock when no CLI is waiting for one any more exits too.
//!
//! Its second role is reaching apps from this computer (`magicpipes up`, `crate::up::Reach`). For
//! that alone, `magicpipes up` starts one on a machine not enrolled: it publishes nothing, answers
//! `add` and `remove` with `not_logged_in`, and exits once nothing asks anything of it
//! ([`UNENROLLED_IDLE`]).

mod declared;
mod forward;
mod health;
mod ingress;
mod kube;
mod local_tls;
mod ops;
mod probe;
mod serve;
mod session;
mod shell;
#[cfg(unix)]
mod takeover;
mod tunnels;
mod udp;
mod unix;
mod upgrades;
mod web;

pub(crate) use ops::a_domain_name;

use std::fs::File;
use std::sync::Arc;

use anyhow::{Context, bail};
use magicpipes_core::error::ErrorCode;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::ipc::{self, ErrorInfo, IpcEvent, IpcRequest};
use crate::platform::{self, IpcListener};
use crate::state::{self, AgentConfig};
use ops::Agent;

/// How long an agent of a machine not enrolled stays with nothing to do: no `up`, and no command
/// connected.
const UNENROLLED_IDLE: std::time::Duration = std::time::Duration::from_secs(3);

/// Where `--upgrade` reads releases from (`MAGICPIPES_RELEASE_SOURCE`, else the project's).
pub fn upgrade_source() -> String {
    upgrades::source()
}

/// Outcome of trying to become the agent.
pub enum Start {
    Ran,
    AlreadyRunning,
    /// Started detached, and no command is waiting for an agent any more.
    Unwanted,
}

pub fn run(detached: bool) -> anyhow::Result<Start> {
    // Only `agent run` itself reads what a container declares: an agent a command starts in the
    // background could have them in its environment by chance, and would remove other tunnels.
    let (declared, health, ingress) = if detached {
        (None, None, None)
    } else {
        let declared = crate::declared::from_env().map_err(anyhow::Error::msg)?;
        let health = match std::env::var(health::HEALTH_ENV) {
            Ok(text) if !text.trim().is_empty() => Some(health::address(&text).map_err(anyhow::Error::msg)?),
            _ => None,
        };
        let ingress = match ingress::Settings::from_env().map_err(anyhow::Error::msg)? {
            Some(settings) => Some((settings, kube::Kube::in_cluster()?)),
            None => None,
        };
        (declared, health, ingress)
    };
    state::ensure_home()?;
    // A background agent may be taking over from another, which handed it the lock it holds.
    #[cfg(unix)]
    let joining = if detached { takeover::joining() } else { None };
    #[cfg(not(unix))]
    let joining: Option<std::convert::Infallible> = None;
    let lock = match &joining {
        #[cfg(unix)]
        Some(j) => j.lock.try_clone()?,
        _ => {
            let lock = crate::platform::open_lock(&state::lock_path())?;
            match lock.try_lock() {
                Ok(()) => {}
                Err(std::fs::TryLockError::WouldBlock) => return Ok(Start::AlreadyRunning),
                Err(std::fs::TryLockError::Error(e)) => return Err(e).context("locking agent.lock"),
            }
            // A command started us and waits, but we may have got here too late: when several
            // start an agent at once, the losers exit because the winner holds the lock, and a
            // slow one can reach it only after the winner has been stopped and every command has
            // stopped waiting.
            if detached && !awaited() {
                return Ok(Start::Unwanted);
            }
            lock
        }
    };
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let res = rt.block_on(async {
        let cfg = match AgentConfig::load()? {
            Some(cfg) => Some(cfg),
            // The system agent before anyone enrolled it: nothing to do, and nothing failed.
            None if state::system() => {
                tracing::info!("the system agent isn't enrolled yet: `magicpipes --system login` enrolls it and starts it");
                return Ok(false);
            }
            // In a container, the first start enrolls it.
            None if !detached => match crate::enroll_from_env().await.map_err(|e| anyhow::anyhow!("enrolling: {}", e.message))? {
                Some(cfg) => Some(cfg),
                None => bail!("not logged in; run `magicpipes login --server <url> --token <token>` first, or set MAGICPIPES_SERVER and MAGICPIPES_TOKEN"),
            },
            // Started by `magicpipes up` on a machine not enrolled, only to reach apps.
            None => None,
        };
        serve(cfg, detached, declared, health, ingress, &lock, joining).await
    });
    // Handed over: the socket and the pid file are the new agent's.
    if !matches!(res, Ok(true)) {
        platform::cleanup_ipc();
        let _ = std::fs::remove_file(state::pid_path());
    }
    drop(lock);
    res.map(|_| Start::Ran)
}

/// Whether a command is waiting for an agent: each holds a shared lock on `agent-start.lock` while
/// it does (`client::ensure_agent`). If that can't be told, start anyway.
fn awaited() -> bool {
    match crate::platform::open_lock(&state::start_lock_path()) {
        // Taken only when nobody holds it, and let go at once.
        Ok(file) => !matches!(file.try_lock(), Ok(())),
        Err(_) => true,
    }
}

/// Serves until stopped; `true` if it handed over to a new agent.
#[allow(clippy::too_many_arguments)]
async fn serve(
    cfg: Option<AgentConfig>,
    detached: bool,
    declared: Option<Vec<crate::declared::Declared>>,
    health: Option<std::net::SocketAddr>,
    ingress: Option<(ingress::Settings, kube::Kube)>,
    lock: &File,
    #[cfg(unix)] joining: Option<takeover::Joining>,
    #[cfg(not(unix))] joining: Option<std::convert::Infallible>,
) -> anyhow::Result<bool> {
    let _ = lock;
    // Before the socket is there to connect to: a command that starts an agent waits for the
    // socket and then reads this file (`login`, `agent install`), and the file is synced to disk
    // as it is written, which on a busy disk takes long enough for the command to get there
    // first. We hold the lock, so no other agent's pid is in it; if starting fails from here,
    // `run` removes it.
    if joining.is_none() {
        state::write_private(&state::pid_path(), std::process::id().to_string().as_bytes())?;
    }
    // We hold the lock, so any existing socket is stale; or the agent we take over from handed
    // us its listener.
    #[cfg(unix)]
    let (mut listener, replaces) = match &joining {
        Some(j) => (IpcListener::from_handed(j.ipc.try_clone()?)?, j.replaces.clone()),
        None => (IpcListener::bind()?, None),
    };
    #[cfg(not(unix))]
    let (mut listener, replaces): (IpcListener, Option<String>) = (IpcListener::bind()?, None);
    // Before anything starts, so a port in use stops the agent with an error.
    let health = match health {
        Some(addr) => Some(tokio::net::TcpListener::bind(addr).await.with_context(|| format!("listening on {addr} ({})", health::HEALTH_ENV))?),
        None => None,
    };

    let shutdown = CancellationToken::new();
    let tunnels = tunnels::Tunnels::load()?;
    let tls = crate::https::tls_config(cfg.as_ref().and_then(|c| c.ca_cert_pem.as_deref()))?;
    let base_domain = cfg.as_ref().map(|c| c.base_domain.clone()).unwrap_or_default();
    let remote_upgrades = cfg.as_ref().is_some_and(|c| c.allow_remote_upgrade);
    let session = match cfg {
        Some(cfg) => Some(session::Session::new(cfg, tunnels.clone(), replaces)?),
        None => None,
    };
    let agent = Agent::new(session.clone(), tunnels.clone(), tls, shutdown.clone());
    agent.detached.store(detached, std::sync::atomic::Ordering::Relaxed);
    #[cfg(unix)]
    if detached {
        let handing = takeover::Handing::new(std::os::fd::AsFd::as_fd(lock).try_clone_to_owned()?, listener.handed()?);
        let _ = agent.handing.set(handing);
    }
    tracing::info!(pid = std::process::id(), tunnels = tunnels.len(), declared = declared.as_ref().map(Vec::len), detached, enrolled = session.is_some(), "agent started");
    if remote_upgrades {
        upgrades::listen(&agent);
    }

    let session_task = session.clone().map(|s| tokio::spawn(s.run(shutdown.clone())));
    let declarations = (declared.is_some() || ingress.is_some()).then(|| declared::Declarations::new(agent.clone(), shutdown.clone(), ingress.is_none()));
    if let Some(d) = &declarations {
        declared::start(d, declared.unwrap_or_default(), ingress.is_some());
    }
    if let (Some((settings, kube)), Some(d)) = (ingress, &declarations) {
        tracing::info!(class = %settings.class, namespace = settings.namespace.as_deref().unwrap_or("every namespace"), "serving Ingress objects");
        ingress::spawn(settings, kube, agent.clone(), d.clone(), base_domain, shutdown.clone());
    }
    if let Some(listener) = health {
        health::spawn(listener, agent.clone(), declarations, shutdown.clone());
    }
    #[cfg(unix)]
    if let Some(j) = joining {
        let carried = match j.ready(&agent).await {
            Ok(carried) => carried,
            Err(e) => {
                shutdown.cancel();
                tunnels.end_all();
                return Err(e);
            }
        };
        state::write_private(&state::pid_path(), std::process::id().to_string().as_bytes())?;
        tracing::info!("took over from the agent before");
        // Before the first command is taken: one may be `up` attaching again.
        if let Some((carried, handed)) = carried
            && let Err(e) = agent.reach.restore(&carried, handed, shutdown.clone()).await
        {
            tracing::warn!(error = %e, "couldn't take over magicpipes up; it's down");
        }
    }
    #[cfg(not(unix))]
    let _ = joining;
    #[cfg(unix)]
    let handed_over = agent.handing.get().map(|h| h.stop_commands.clone()).unwrap_or_default();
    #[cfg(not(unix))]
    let handed_over = CancellationToken::new();
    let terminate = platform::terminate();
    tokio::pin!(terminate);
    let mut handed = false;
    // Not enrolled: it exits once nothing has asked anything of it for a while.
    let mut idle = tokio::time::interval(std::time::Duration::from_millis(500));
    let mut idle_since = tokio::time::Instant::now();
    let enrolled = agent.enrolled();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = platform::interrupt() => break,
            _ = &mut terminate => break,
            _ = handed_over.cancelled() => {
                handed = true;
                break;
            }
            _ = idle.tick(), if !enrolled => {
                if agent.reaching() || agent.commands.load(std::sync::atomic::Ordering::SeqCst) > 0 {
                    idle_since = tokio::time::Instant::now();
                } else if idle_since.elapsed() >= UNENROLLED_IDLE {
                    tracing::info!("not enrolled, and nothing to do: stopping");
                    break;
                }
            }
            conn = listener.accept() => {
                let stream = match conn {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "IPC accept failed");
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    }
                };
                // Counted here, before the next turn of the loop could find it idle.
                agent.commands.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let agent = agent.clone();
                tokio::spawn(async move {
                    handle_ipc(agent.clone(), stream).await;
                    agent.commands.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                });
            }
        }
    }
    let active = || session.as_ref().map_or(0, |s| s.active_streams()) + reach_draining(&agent);
    if handed {
        // The new agent gets every new stream and connection; these finish first.
        let deadline = tokio::time::Instant::now() + takeover_drain();
        while active() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        tracing::info!(left = active(), "handed over to the new agent; stopping");
    } else {
        tracing::info!("agent stopping");
        // Down first: the helper undoes what it did, and the attached command hears why.
        agent.reach.stop().await;
    }
    shutdown.cancel();
    // Web terminal programs get SIGHUP now and SIGKILL after shell::KILL_GRACE; those timers
    // run on this runtime, so it must outlive them.
    tunnels.end_all();
    if let Some(task) = session_task {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), task).await;
    }
    if tunnels.list().iter().any(|t| matches!(t.target, state::Target::Shell { .. })) {
        tokio::time::sleep(shell::KILL_GRACE + std::time::Duration::from_millis(200)).await;
    }
    Ok(handed)
}

/// Connections still open through a `magicpipes up` handed to a new agent.
fn reach_draining(agent: &Agent) -> usize {
    #[cfg(unix)]
    return agent.reach.draining();
    #[cfg(not(unix))]
    {
        let _ = agent;
        0
    }
}

fn takeover_drain() -> std::time::Duration {
    #[cfg(unix)]
    return takeover::DRAIN;
    #[cfg(not(unix))]
    std::time::Duration::ZERO
}

async fn handle_ipc(agent: Arc<Agent>, mut stream: platform::IpcConn) {
    let mut line = String::new();
    // The CLI sends its request at once; a connection that sends nothing would otherwise hold
    // a task (and on Windows a pipe instance) forever. Read through a buffer that's dropped
    // after: `up` may send a descriptor next, which only a read of its own takes.
    let read = {
        let mut reader = BufReader::new(&mut stream).take(ipc::MAX_LINE as u64);
        let read = tokio::time::timeout(std::time::Duration::from_secs(5), reader.read_line(&mut line)).await;
        // Nothing may follow the request before the agent asks for it.
        let extra = !reader.get_ref().buffer().is_empty();
        matches!(read, Ok(Ok(_))) && !extra
    };
    if !read {
        return;
    }
    let req: IpcRequest = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(e) => {
            let _ = ipc::write_line(&mut stream, &IpcEvent::Error(ErrorInfo::new(ErrorCode::BadRequest, e.to_string()))).await;
            return;
        }
    };
    let req = match req {
        IpcRequest::Up(up) => return agent.reach.up(*up, stream, agent.shutdown.clone()).await,
        IpcRequest::Down { hold } => return agent.reach.down(hold, stream).await,
        other => other,
    };
    let (_r, mut w) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<IpcEvent>(16);
    let work = async {
        let res = match req {
            IpcRequest::Add(a) => agent.add(*a, &tx).await,
            IpcRequest::Remove { selector, force } => agent.remove(&selector, force).await,
            IpcRequest::List => Ok(agent.list()),
            IpcRequest::Status => Ok(agent.status()),
            IpcRequest::Shutdown { if_idle } => agent.shutdown(if_idle),
            #[cfg(unix)]
            IpcRequest::HandOver => agent.hand_over().await,
            #[cfg(not(unix))]
            IpcRequest::HandOver => Err(ErrorInfo::new(ErrorCode::Unsupported, "a take-over without a gap needs Linux or macOS")),
            IpcRequest::Up(_) | IpcRequest::Down { .. } => Err(ErrorInfo::new(ErrorCode::Internal, "answered above")),
        };
        let _ = tx.send(match res {
            Ok(data) => IpcEvent::Ok { data },
            Err(e) => IpcEvent::Error(e),
        })
        .await;
        drop(tx);
    };
    let forward = async {
        while let Some(ev) = rx.recv().await {
            if ipc::write_line(&mut w, &ev).await.is_err() {
                // The CLI went away (e.g. Ctrl+C); the operation still runs to completion so
                // that cleanup on failure happens.
                continue;
            }
        }
    };
    tokio::join!(work, forward);
}
