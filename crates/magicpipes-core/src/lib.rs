//! Code shared by `magicpipesd` (server) and `magicpipes` (CLI + local agent).
//!
//! * [`cidr`] — client network allow-lists for port tunnels.
//! * [`error`] — the error codes shared by the API, RPCs, the CLI and server-generated pages.
//! * [`fds`] — handing sockets and files to a new process (Unix), for upgrades without downtime.
//! * [`level`] — the words people are told a tunnel's level in: public, protected, private.
//! * [`proto`] — the agent <-> server wire protocol (RPC frames and data-stream headers).
//! * [`release`] — release manifests, their signatures, and versions.
//! * [`mux`] — a small driver that runs a yamux session on a Tokio task.
//! * [`names`] — tunnel name validation and random name generation.
//! * [`secret`] — token generation, hashing and constant-time comparison.
//! * [`tags`] — tag syntax.
//! * [`theme`] — the shared stylesheet and logo used by every HTML page.
//! * [`upgrade`] — downloading a release and putting it in place of this binary.
//! * [`url`] — percent-encoding.

pub mod cidr;
pub mod error;
#[cfg(unix)]
pub mod fds;
pub mod level;
pub mod mux;
pub mod names;
pub mod proto;
pub mod release;
pub mod secret;
pub mod sshcert;
pub mod tags;
pub mod terminal;
pub mod theme;
pub mod upgrade;
pub mod url;
pub mod vnc;

/// Seconds since the Unix epoch.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Formats a Unix timestamp as RFC 3339 (UTC).
pub fn rfc3339(ts: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|t| t.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
