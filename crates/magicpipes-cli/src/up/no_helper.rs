//! Where `up` has no helper (a build for neither Unix nor Windows, which build.rs makes for checking
//! on Unix what Windows shares with it): there are no administrator rights to start, so no names,
//! usual ports or redirects, and nothing a killed agent could leave behind. `up` refuses to go
//! without `--no-admin` before it gets here; these are what the rest of `up` asks of a helper, on
//! one that can't exist.

use std::process::{Child, ExitCode};

use magicpipes_core::error::ErrorCode;

use super::{Listener, no_admin};
use super::rules::{Mode, Protocol, Request};
use crate::ipc::ErrorInfo;

/// A helper that can't exist.
pub enum Helper {}

impl Helper {
    pub fn mode(&self) -> Mode {
        match *self {}
    }

    pub async fn ask(&self, _: Request) -> Result<(), String> {
        match *self {}
    }

    pub async fn listen(&self, _: std::net::Ipv4Addr, _: u16, _: Protocol) -> Result<std::io::Result<Listener>, String> {
        match *self {}
    }

    pub async fn gone(&self) {
        match *self {}
    }

    pub async fn release(&self) -> bool {
        match *self {}
    }

    pub async fn receive(_: &mut crate::platform::IpcConn, _: Vec<String>) -> Result<Helper, ErrorInfo> {
        Err(no_admin())
    }
}

pub async fn hand_to_agent(_: &mut crate::platform::IpcClientWrite, _: &[String], _: Option<&str>) -> Result<Option<Child>, ErrorInfo> {
    Err(no_admin())
}

/// Nothing is ever left to clear.
pub async fn clear_what_was_left() -> Result<bool, ErrorInfo> {
    Ok(false)
}

pub async fn wait_for(_: Option<Child>) {}

pub fn main(_: Vec<String>, _: Option<String>) -> ExitCode {
    eprintln!("magicpipes: {}", no_admin().message);
    ExitCode::from(ErrorCode::Unsupported.exit_code())
}
