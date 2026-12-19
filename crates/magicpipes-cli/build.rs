//! `cfg(up_unix)`: the parts of `magicpipes up` that need Unix (administrator rights through the
//! helper, the hosts file, redirects, sockets passed between processes, and carrying `up` to a new
//! agent taking over). Set on Unix. Without it, `up` is what it is on Windows: `--no-admin` only.
//!
//! `MAGICPIPES_CHECK_UP_WITHOUT_UNIX=1` leaves it unset on Unix too, so the shape `up` has on Windows
//! can be compiled, linted and tested where no Windows target is installed (ARCHITECTURE.md,
//! "Platform notes"). Nothing ships built that way.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(up_unix)");
    println!("cargo::rerun-if-env-changed=MAGICPIPES_CHECK_UP_WITHOUT_UNIX");
    let unix = std::env::var_os("CARGO_CFG_UNIX").is_some();
    if unix && std::env::var_os("MAGICPIPES_CHECK_UP_WITHOUT_UNIX").is_none() {
        println!("cargo::rustc-cfg=up_unix");
    }
}
