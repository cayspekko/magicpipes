//! `magicpipes agent install` and `uninstall`: this account's agent, started at every sign-in.
//!
//! Without it the agent starts when a command first needs it, so after a restart the tunnels of a
//! machine stay down until someone runs one. Installed, it starts when its account signs in and
//! takes up the tunnels it had, with no password and no administrator rights. It is the same agent
//! either way: the same home, log, upgrades and `agent stop`.
//!
//! Built for Windows ([`task`]). A systemd user unit on Linux and a LaunchAgent on macOS are still
//! to come (ROADMAP 16a); until then the command says so there.

#[cfg(windows)]
mod task;
#[cfg(windows)]
pub use task::{install, uninstall};

#[cfg(not(windows))]
pub async fn install(_dry_run: bool, _json: bool) -> Result<(), crate::ipc::ErrorInfo> {
    Err(not_here())
}

#[cfg(not(windows))]
pub async fn uninstall(_dry_run: bool, _json: bool) -> Result<(), crate::ipc::ErrorInfo> {
    Err(not_here())
}

#[cfg(not(windows))]
fn not_here() -> crate::ipc::ErrorInfo {
    crate::ipc::ErrorInfo::new(
        magicpipes_core::error::ErrorCode::Unsupported,
        "starting the agent at sign-in is built for Windows only so far. Here, have systemd or launchd run `magicpipes agent run`",
    )
}
