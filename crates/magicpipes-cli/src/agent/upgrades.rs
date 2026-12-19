//! Upgrading this agent: to the latest release from its own release source, which it checks the
//! signature of itself, then handing over to it (`takeover`). `magicpipes --upgrade` does the same
//! from the CLI; this is for when the server asks, which it may only where the machine's user
//! allowed it (`magicpipes --upgrade --allow-remote`). The server only asks: it never says what
//! to install or where from.

use std::sync::Arc;

use magicpipes_core::error::ErrorCode;
use magicpipes_core::upgrade::{self, Offer};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::ops::Agent;
use crate::ipc::ErrorInfo;

/// Where releases are read from, instead of the project's latest GitHub release.
pub const SOURCE_ENV: &str = "MAGICPIPES_RELEASE_SOURCE";

pub fn source() -> String {
    upgrade::source_url(std::env::var(SOURCE_ENV).ok().as_deref())
}

/// The least time between two upgrades the server asks for: a server asking over and over makes
/// the agent read the release source once a minute at most.
const ASK_COOLDOWN: std::time::Duration = std::time::Duration::from_secs(60);

/// In a debug build only (tests), seconds to take instead of [`ASK_COOLDOWN`], so a test can show a
/// failed upgrade's [`BACK_OFF`] holding past it without waiting a minute: never in a release build.
const TEST_COOLDOWN_ENV: &str = "MAGICPIPES_TEST_ASK_COOLDOWN_SECS";

fn ask_cooldown() -> std::time::Duration {
    if cfg!(debug_assertions)
        && let Some(secs) = std::env::var(TEST_COOLDOWN_ENV).ok().and_then(|s| s.parse().ok())
    {
        return std::time::Duration::from_secs(secs);
    }
    ASK_COOLDOWN
}

/// After an upgrade the server asked for failed (and was rolled back), the next one it asks for
/// waits this long, then twice as long after each further failure, up to [`MAX_BACK_OFF`]: a
/// server can't keep the agent downloading, installing and rolling back (SEC-054). Kept only in
/// this run: an agent that took over, whether the server asked or its user ran `--upgrade`, starts
/// afresh.
const BACK_OFF: std::time::Duration = std::time::Duration::from_secs(10 * 60);
const MAX_BACK_OFF: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// How long after an ask the next one is taken, after `failed` upgrades in a row.
fn wait_after(failed: u32) -> std::time::Duration {
    match failed {
        0 => ask_cooldown(),
        n => BACK_OFF.saturating_mul(1 << (n - 1).min(16)).min(MAX_BACK_OFF),
    }
}

/// Takes the server's requests to upgrade, one at a time.
pub fn listen(agent: &Arc<Agent>) {
    let Ok(session) = agent.session() else { return };
    let (tx, mut rx) = mpsc::channel::<()>(1);
    session.take_upgrade_requests(tx);
    let agent = agent.clone();
    tokio::spawn(async move {
        let mut last: Option<tokio::time::Instant> = None;
        let mut failed = 0u32;
        loop {
            tokio::select! {
                _ = agent.shutdown.cancelled() => return,
                asked = rx.recv() => if asked.is_none() { return },
            }
            let wait = wait_after(failed);
            if last.is_some_and(|t| t.elapsed() < wait) {
                tracing::info!(failed, wait_secs = wait.as_secs(), "the server asked again to upgrade too soon; not this time");
                continue;
            }
            last = Some(tokio::time::Instant::now());
            tracing::info!("the server asked this agent to upgrade itself");
            match upgrade_itself(&agent).await {
                Ok(done) => {
                    failed = 0;
                    tracing::info!(result = %done, "upgrade");
                }
                Err(e) => {
                    failed = failed.saturating_add(1);
                    let next = wait_after(failed).as_secs() / 60;
                    tracing::warn!(code = %e.code, error = %e.message, next_in_minutes = next, "couldn't upgrade");
                }
            }
        }
    });
}

/// Installs the latest release in place of this agent's binary and hands over to it; the binary
/// goes back if the hand-over fails.
pub async fn upgrade_itself(agent: &Agent) -> Result<Value, ErrorInfo> {
    let error = |e: upgrade::UpgradeError| ErrorInfo::new(e.code, e.message);
    let exe = upgrade::exe().ok_or_else(|| ErrorInfo::new(ErrorCode::UpgradeNotPossible, "the agent doesn't know where its binary is"))?.to_path_buf();
    let latest = upgrade::latest(&source()).await.map_err(error)?;
    let manifest = match Offer::of(latest, "magicpipes") {
        Offer::Newer(m) => m,
        Offer::UpToDate(m) => return Ok(json!({ "upgraded": false, "latest": m.version })),
        Offer::NotForThisPlatform(m) => {
            return Err(ErrorInfo::new(ErrorCode::UpgradeNotPossible, format!("release {} has no magicpipes for this platform", m.version)));
        }
    };
    upgrade::install(&manifest, "magicpipes", &exe).await.map_err(error)?;
    #[cfg(unix)]
    let handed = agent.hand_over().await;
    #[cfg(not(unix))]
    let handed: Result<Value, ErrorInfo> = {
        let _ = agent;
        Err(ErrorInfo::new(ErrorCode::Unsupported, "a take-over without a gap needs Linux or macOS"))
    };
    match handed {
        Ok(v) => Ok(json!({ "upgraded": true, "from": magicpipes_core::VERSION, "to": manifest.version, "pid": v["pid"] })),
        Err(e) => {
            let _ = upgrade::roll_back(&exe);
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_failed_upgrade_doubles_the_wait_for_the_next() {
        // The trust test that asks again after a rollback shortens the cooldown in its agent, so
        // its value is pinned here.
        assert_eq!(ASK_COOLDOWN, std::time::Duration::from_secs(60));
        assert_eq!(BACK_OFF, std::time::Duration::from_secs(600));
        assert_eq!(wait_after(0), ASK_COOLDOWN);
        assert_eq!(wait_after(1), BACK_OFF);
        assert_eq!(wait_after(2), BACK_OFF * 2);
        assert_eq!(wait_after(9), MAX_BACK_OFF);
        assert_eq!(wait_after(u32::MAX), MAX_BACK_OFF);
    }
}
