//! Where there's no take-over (Windows), an `up` is never carried: an agent that stops takes it
//! down, and the command attached to it says so (ARCHITECTURE.md, "Platform notes").

/// Nothing is kept to hand on.
pub type Handed = std::convert::Infallible;

impl crate::up::Listener {
    pub(in crate::up) fn handed(&self) -> Option<Handed> {
        None
    }
}

// The build that checks the Windows shape on Unix (build.rs) still compiles the take-over, which asks
// for these; Windows doesn't.
#[cfg(unix)]
pub const MAX_CARRIED: usize = 0;
#[cfg(unix)]
pub const FD_PREFIX: &str = "up-";

#[cfg(unix)]
type Carry = (Vec<u8>, Vec<(String, std::os::fd::OwnedFd)>);

#[cfg(unix)]
impl super::Reach {
    pub fn draining(&self) -> usize {
        0
    }

    pub fn carry(&self) -> Result<Option<Carry>, crate::ipc::ErrorInfo> {
        Ok(None)
    }

    pub fn moved(&self) {}

    pub async fn restore(
        self: &std::sync::Arc<Self>,
        _: &[u8],
        _: Vec<(String, std::os::fd::OwnedFd)>,
        _: tokio_util::sync::CancellationToken,
    ) -> Result<(), crate::ipc::ErrorInfo> {
        Err(crate::ipc::ErrorInfo::new(magicpipes_core::error::ErrorCode::Unsupported, "this build can't take magicpipes up over"))
    }
}
