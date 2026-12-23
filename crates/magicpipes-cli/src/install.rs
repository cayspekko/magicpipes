//! `magicpipes agent install` and `uninstall`: this account's agent, started at every sign-in.
//!
//! Without it the agent starts when a command first needs it, so after a restart the tunnels of a
//! machine stay down until someone runs one. Installed, it starts when its account signs in and
//! takes up the tunnels it had, with no password and no administrator rights. It is the same agent
//! either way: the same home, log, upgrades and `agent stop`.
//!
//! With `--system` it is the system agent instead, which belongs to no account and starts when
//! the computer does ([`system`]).
//!
//! Built for Windows ([`task`], [`system`]). A systemd unit on Linux and launchd on macOS are still
//! to come (ROADMAP 16a to 16c); until then the commands say so there.

#[cfg(windows)]
mod system;
#[cfg(windows)]
mod task;
#[cfg(windows)]
pub use system::{account as system_account, home as system_home, installed as system_installed, log_to_file as system_log, ready as system_ready, start as start_system_agent};

#[cfg(windows)]
pub async fn install(dry_run: bool, allow_shell: bool, json: bool) -> Result<(), crate::ipc::ErrorInfo> {
    if crate::state::system() {
        return system::install(dry_run, allow_shell, json).await;
    }
    if allow_shell {
        return Err(crate::ipc::ErrorInfo::new(magicpipes_core::error::ErrorCode::InvalidRequest, "--allow-shell is for the system agent: `magicpipes agent install --system --allow-shell`"));
    }
    task::install(dry_run, json).await
}

#[cfg(windows)]
pub async fn uninstall(dry_run: bool, purge: bool, json: bool) -> Result<(), crate::ipc::ErrorInfo> {
    if crate::state::system() {
        return system::uninstall(dry_run, purge, json).await;
    }
    if purge {
        return Err(crate::ipc::ErrorInfo::new(magicpipes_core::error::ErrorCode::InvalidRequest, "--purge is for the system agent: `magicpipes agent uninstall --system --purge`"));
    }
    task::uninstall(dry_run, json).await
}

#[cfg(not(windows))]
pub async fn install(_dry_run: bool, _allow_shell: bool, _json: bool) -> Result<(), crate::ipc::ErrorInfo> {
    Err(not_here())
}

#[cfg(not(windows))]
pub async fn uninstall(_dry_run: bool, _purge: bool, _json: bool) -> Result<(), crate::ipc::ErrorInfo> {
    Err(not_here())
}

/// Whether a system agent was installed on this computer.
#[cfg(not(windows))]
pub fn system_installed() -> bool {
    false
}

#[cfg(not(windows))]
fn not_here() -> crate::ipc::ErrorInfo {
    crate::ipc::ErrorInfo::new(
        magicpipes_core::error::ErrorCode::Unsupported,
        "starting the agent at sign-in is built for Windows only so far. Here, have systemd or launchd run `magicpipes agent run`",
    )
}
