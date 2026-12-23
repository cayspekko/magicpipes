//! Operating-system specifics: local IPC transport, detaching the agent, private files,
//! termination signals and the hostname.
//!
//! * Unix: IPC over a Unix domain socket (mode 0600 inside a 0700 directory, peer uid checked);
//!   the agent is detached with `setsid()`.
//! * Windows: IPC over a named pipe derived from `MAGICPIPES_HOME` (local clients only, default
//!   pipe ACL: the creating user, SYSTEM and Administrators); the agent is started as a
//!   detached process without a console.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The agent's own secrets that can be in its environment: an enrollment token and a person's API
/// token (a container's `agent run`, `up` and `probe` in scripts). A program the agent or the
/// CLI starts for someone else (a web terminal's, the browser) gets the environment without them
/// (SEC-042); the agent's own binary, started again, keeps them.
pub const SECRET_VARS: [&str; 2] = ["MAGICPIPES_TOKEN", "MAGICPIPES_API_TOKEN"];

/// Open options for files that only the current user may read (mode 0600 on Unix; files under
/// the user profile are private by default on Windows).
pub fn private_options() -> OpenOptions {
    #[allow(unused_mut)]
    let mut o = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o
}

/// Opens (creating it) a lock file under the home, for writing and locking: 0600 whatever the
/// umask, and made so if an older version left it open to others (SEC-043).
pub fn open_lock(path: &Path) -> io::Result<File> {
    let file = private_options().create(true).truncate(false).write(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

/// Creates `dir` (and parents) accessible only by the current user.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        // Tighten permissions if the directory already existed.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

/// Opens `relative` beneath `root`, one component at a time and following no symlink, so a path
/// checked a moment ago can't be swapped for one that leads somewhere else: the open fails
/// instead. A FIFO doesn't block the open.
///
/// On Windows only the last component is checked this way (symlinks there need privileges, and
/// std has no `NtCreateFile`-relative open).
#[cfg(unix)]
pub fn open_beneath(root: &Path, relative: &Path) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;

    let mut at = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(root)?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain relative path"));
        };
        let name = CString::new(name.as_bytes())?;
        // SAFETY: `at` is an open descriptor and `name` is NUL-terminated.
        let fd = unsafe { libc::openat(at.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat just returned this descriptor, and nothing else owns it.
        at = unsafe { File::from_raw_fd(fd) };
    }
    Ok(at)
}

#[cfg(windows)]
pub fn open_beneath(root: &Path, relative: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    // Directories can only be opened with BACKUP_SEMANTICS; OPEN_REPARSE_POINT doesn't follow a
    // link in the last component, which is then refused below.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let file = OpenOptions::new().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(root.join(relative))?;
    if !relative.as_os_str().is_empty() && file.metadata()?.file_type().is_symlink() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "a link"));
    }
    Ok(file)
}

/// A path that reaches the file `file` has open, whatever has happened to its name since, for
/// libraries that only take paths. `None` where there is no such path.
pub fn handle_path(file: &File) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    return Some(PathBuf::from(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(file))));
    #[cfg(all(unix, not(target_os = "linux")))]
    return Some(PathBuf::from(format!("/dev/fd/{}", std::os::fd::AsRawFd::as_raw_fd(file))));
    #[cfg(not(unix))]
    {
        let _ = file;
        None
    }
}

/// Makes `cmd` start detached from the caller's terminal/console, so it survives the CLI, and
/// keeps it from holding on to the CLI's own stdio (see `disinherit_std_handles`).
pub fn detach(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid() is async-signal-safe and is the only call between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        disinherit_std_handles();
    }
}

/// Windows creates child processes with handle inheritance enabled, so a long-lived agent would
/// otherwise inherit this CLI's stdin/stdout/stderr and keep them open after the CLI exits: in
/// `magicpipes add 8080 --json | jq`, `jq` would never see end-of-file. The child still gets the
/// stdio handles set on its `Command`; only the CLI's own handles stop being inheritable.
#[cfg(windows)]
fn disinherit_std_handles() {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(which: u32) -> *mut c_void;
        fn SetHandleInformation(handle: *mut c_void, mask: u32, flags: u32) -> i32;
    }
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const HANDLE_FLAG_INHERIT: u32 = 0x1;
    for which in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: plain Win32 calls on the process's own standard handles; failures (no handle,
        // invalid handle) are harmless and ignored.
        unsafe {
            let h = GetStdHandle(which);
            if !h.is_null() && h as isize != -1 {
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

/// Starts watching for Ctrl+C, SIGTERM and SIGHUP now, before the future is first polled, and
/// resolves on the first of them: a command that says "Press Ctrl+C" calls this first, so a Ctrl+C
/// right after the words ends it cleanly instead of by the signal's default action. A handler that
/// can't be installed is left out (never resolving for it), as [`interrupt`] does. It resolves to
/// the status a shell reports for a command that signal ended (128 and its number: 130 for Ctrl+C,
/// 143 for SIGTERM, 129 for SIGHUP; 130 for Ctrl+C on Windows), for a command stopped before it
/// could do what it was asked.
pub fn stop_signals() -> impl std::future::Future<Output = u8> + Send + 'static {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        // `signal` installs the handler when called, not when first awaited.
        let kinds = [(SignalKind::interrupt(), libc::SIGINT), (SignalKind::terminate(), libc::SIGTERM), (SignalKind::hangup(), libc::SIGHUP)];
        let mut watched: Vec<(tokio::signal::unix::Signal, u8)> =
            kinds.into_iter().filter_map(|(k, n)| Some((signal(k).ok()?, u8::try_from(128 + n).ok()?))).collect();
        async move {
            if watched.is_empty() {
                return std::future::pending().await;
            }
            let any = futures_util::future::select_all(watched.iter_mut().map(|(s, status)| {
                let status = *status;
                Box::pin(async move {
                    s.recv().await;
                    status
                })
            }));
            any.await.0
        }
    }
    #[cfg(not(unix))]
    {
        // Installed when called, as on Unix.
        let ctrl_c = tokio::signal::windows::ctrl_c().ok();
        async move {
            match ctrl_c {
                Some(mut c) => {
                    c.recv().await;
                    130
                }
                None => std::future::pending().await,
            }
        }
    }
}

/// Resolves on Ctrl+C. If the handler cannot be installed (e.g. a detached process without a
/// console), never resolves instead of reporting an interrupt that did not happen.
pub async fn interrupt() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await
    }
}

/// Resolves on a termination request other than Ctrl+C (SIGTERM on Unix; never on Windows,
/// where a detached agent is stopped over IPC).
pub async fn terminate() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending().await,
        }
    }
    #[cfg(not(unix))]
    std::future::pending::<()>().await
}

/// Raises this process's limit on open files to `want` where there is one to raise (Unix: a
/// terminal on macOS starts programs with 256, and `up` has a listener per app plus its
/// connections). Windows has no such limit for sockets.
pub fn raise_open_files(want: u64) {
    #[cfg(unix)]
    let _ = access::raise_open_files(want);
    #[cfg(not(unix))]
    let _ = want;
}

/// Whether a program needs administrator rights before it may listen on an address in
/// `127.0.0.0/8` other than `127.0.0.1`. Linux answers for the whole range; macOS only for
/// addresses added to `lo0`. On Windows `up` takes `127.0.0.1` too: the rest of the range isn't
/// tried there yet.
pub const APP_ADDRESSES_NEED_ADMIN: bool = !cfg!(target_os = "linux");

/// Opens `url` in the user's browser, best effort: errors are ignored, because the URL is also
/// printed. `url` is built by the CLI itself (never taken from the server as is).
pub fn open_url(url: &str) {
    if std::env::var_os("MAGICPIPES_NO_BROWSER").is_some() {
        return;
    }
    #[cfg(target_os = "macos")]
    let mut cmd = Command::new("open");
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = Command::new("xdg-open");
    cmd.arg(url).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    for var in SECRET_VARS {
        cmd.env_remove(var);
    }
    if let Ok(mut child) = cmd.spawn() {
        // Reap it in the background so it doesn't linger as a zombie.
        std::thread::spawn(move || child.wait());
    }
}

pub fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: buf is valid for buf.len() bytes; gethostname NUL-terminates on success.
        let ok = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) } == 0;
        let len = buf.iter().position(|&b| b == 0).unwrap_or(0);
        if ok && len > 0 {
            return String::from_utf8_lossy(&buf[..len]).into_owned();
        }
    }
    #[cfg(windows)]
    if let Ok(name) = std::env::var("COMPUTERNAME")
        && !name.is_empty()
    {
        return name;
    }
    "agent".into()
}

#[cfg(unix)]
pub use unix_ipc::*;
#[cfg(windows)]
pub use windows_ipc::*;

#[cfg(unix)]
mod unix_ipc {
    use std::io;
    use std::os::unix::fs::PermissionsExt;

    use anyhow::{Context, bail};
    use tokio::net::{UnixListener, UnixStream};

    use crate::state;

    pub type IpcClient = UnixStream;
    pub type IpcConn = UnixStream;
    /// A connection to the agent split in two, read and written at once (an attached `up`).
    pub type IpcClientRead = tokio::net::unix::OwnedReadHalf;
    pub type IpcClientWrite = tokio::net::unix::OwnedWriteHalf;
    pub type IpcConnRead = IpcClientRead;
    pub type IpcConnWrite = IpcClientWrite;

    pub fn split_client(stream: IpcClient) -> (IpcClientRead, IpcClientWrite) {
        stream.into_split()
    }

    pub fn split_conn(stream: IpcConn) -> (IpcConnRead, IpcConnWrite) {
        stream.into_split()
    }

    /// A connection to a local socket is made at once or not at all, but on macOS one made just
    /// as the agent closes its socket can wait forever: connected to a peer that's gone, it never
    /// becomes writable and never ends. `agent stop`, polling for the agent to go, was seen
    /// waiting on one until it was killed.
    const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

    /// A connection to the agent's socket, only if this user's own process serves it (SEC-051):
    /// where `MAGICPIPES_SOCKET` names a directory others can write to, another user's socket
    /// there is ignored, so this CLI sends it nothing and believes nothing from it.
    pub async fn ipc_connect() -> Option<IpcClient> {
        use std::os::unix::fs::MetadataExt;
        let sock = state::socket_path();
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let owner = std::fs::metadata(&sock).ok()?.uid();
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&sock)).await.ok()?.ok()?;
        match stream.peer_cred() {
            Ok(c) if c.uid() == uid && owner == uid => Some(stream),
            Ok(c) => {
                eprintln!("Ignoring {}: it belongs to another user (uid {}, served by uid {}).", sock.display(), owner, c.uid());
                None
            }
            Err(_) => None,
        }
    }

    pub struct IpcListener {
        inner: UnixListener,
        uid: u32,
    }

    impl IpcListener {
        /// Binds the agent socket. The caller must hold the agent lock, which proves any
        /// existing socket file is stale.
        pub fn bind() -> anyhow::Result<Self> {
            let sock = state::socket_path();
            if sock.as_os_str().len() > 100 {
                bail!("socket path {} is too long; set MAGICPIPES_SOCKET (or MAGICPIPES_HOME) to a shorter path", sock.display());
            }
            let _ = std::fs::remove_file(&sock);
            let inner = UnixListener::bind(&sock).with_context(|| format!("binding {}", sock.display()))?;
            std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600))?;
            // SAFETY: getuid has no preconditions.
            Ok(Self { inner, uid: unsafe { libc::getuid() } })
        }

        /// Next connection from the same user. Connections from other users are dropped
        /// (defense in depth on top of the 0700 directory and 0600 socket).
        pub async fn accept(&mut self) -> io::Result<IpcConn> {
            loop {
                let (stream, _) = self.inner.accept().await?;
                match stream.peer_cred() {
                    Ok(c) if c.uid() == self.uid => return Ok(stream),
                    Ok(c) => tracing::warn!(uid = c.uid(), "rejected IPC connection from another user"),
                    // The peer already hung up (e.g. a CLI liveness check).
                    Err(_) => {}
                }
            }
        }
    }

    pub fn cleanup_ipc() {
        let _ = std::fs::remove_file(state::socket_path());
    }

    impl IpcListener {
        /// The listener an older agent handed over when this one took over from it.
        pub fn from_handed(fd: std::os::fd::OwnedFd) -> anyhow::Result<Self> {
            let std = std::os::unix::net::UnixListener::from(fd);
            std.set_nonblocking(true)?;
            // SAFETY: getuid has no preconditions.
            Ok(Self { inner: UnixListener::from_std(std)?, uid: unsafe { libc::getuid() } })
        }

        /// Another descriptor for its socket, to hand to a new agent taking over.
        pub fn handed(&self) -> io::Result<std::os::fd::OwnedFd> {
            std::os::fd::AsFd::as_fd(&self.inner).try_clone_to_owned()
        }
    }
}

#[cfg(windows)]
mod windows_ipc {
    use std::io;
    use std::time::Duration;

    use anyhow::Context;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};

    use crate::state;

    pub type IpcClient = NamedPipeClient;
    pub type IpcConn = NamedPipeServer;
    // A pipe keeps a read and a write of its own in flight (mio's `named_pipe::Io`), so its halves
    // work at once; a broken pipe reads as end of file, as a closed Unix socket does.
    pub type IpcClientRead = tokio::io::ReadHalf<NamedPipeClient>;
    pub type IpcClientWrite = tokio::io::WriteHalf<NamedPipeClient>;
    pub type IpcConnRead = tokio::io::ReadHalf<NamedPipeServer>;
    pub type IpcConnWrite = tokio::io::WriteHalf<NamedPipeServer>;

    pub fn split_client(stream: IpcClient) -> (IpcClientRead, IpcClientWrite) {
        tokio::io::split(stream)
    }

    pub fn split_conn(stream: IpcConn) -> (IpcConnRead, IpcConnWrite) {
        tokio::io::split(stream)
    }

    const ERROR_PIPE_BUSY: i32 = 231;

    /// `\\.\pipe\magicpipes-<hash of MAGICPIPES_HOME>`, or `MAGICPIPES_SOCKET` if set.
    pub fn ipc_name() -> String {
        if let Ok(name) = std::env::var("MAGICPIPES_SOCKET") {
            return name;
        }
        let home = state::home().display().to_string().to_lowercase();
        format!(r"\\.\pipe\magicpipes-{}", &magicpipes_core::secret::sha256_hex(&home)[..16])
    }

    pub async fn ipc_connect() -> Option<IpcClient> {
        let name = ipc_name();
        for _ in 0..20 {
            match ClientOptions::new().open(&name) {
                Ok(c) => return Some(c),
                // All instances are momentarily in use: the agent creates a new one right away.
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => tokio::time::sleep(Duration::from_millis(50)).await,
                Err(_) => return None,
            }
        }
        None
    }

    pub struct IpcListener {
        name: String,
        next: NamedPipeServer,
    }

    impl IpcListener {
        pub fn bind() -> anyhow::Result<Self> {
            let name = ipc_name();
            // first_pipe_instance fails if another process already owns this pipe name.
            let next = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&name)
                .with_context(|| format!("creating named pipe {name}"))?;
            Ok(Self { name, next })
        }

        pub async fn accept(&mut self) -> io::Result<IpcConn> {
            self.next.connect().await?;
            let fresh = ServerOptions::new().reject_remote_clients(true).create(&self.name)?;
            Ok(std::mem::replace(&mut self.next, fresh))
        }
    }

    pub fn cleanup_ipc() {}
}

/// Can tunnels connect to Unix sockets here? Not on Windows, where tokio has no such stream.
pub const UNIX_SOCKETS: bool = cfg!(unix);

/// A connection to a Unix socket. Never made on Windows, where this only gives the rest of the agent
/// one type to compile against.
#[cfg(unix)]
pub type UnixConnection = tokio::net::UnixStream;
#[cfg(windows)]
pub type UnixConnection = tokio::io::DuplexStream;

/// Room for what's on its way to an application on a Unix socket. macOS starts a socket at 8 KiB, and
/// there the sender's buffer is the one that counts (see "Unix socket targets" in ARCHITECTURE.md).
#[cfg(unix)]
const UNIX_SEND_BUFFER: libc::c_int = 256 * 1024;

#[cfg(unix)]
pub async fn unix_connect(path: &Path) -> io::Result<UnixConnection> {
    use std::os::fd::AsRawFd;
    let stream = tokio::net::UnixStream::connect(path).await?;
    let (wanted, size) = (UNIX_SEND_BUFFER, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
    let (fd, value) = (stream.as_raw_fd(), (&raw const wanted).cast());
    // An optimization: where it can't be set, data just moves in smaller pieces.
    if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, value, size) } != 0 {
        tracing::debug!(error = %io::Error::last_os_error(), "could not size a Unix socket's send buffer");
    }
    Ok(stream)
}

#[cfg(windows)]
pub async fn unix_connect(_path: &Path) -> io::Result<UnixConnection> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Unix sockets aren't supported on this system"))
}

/// Connects to a local application at `host:port`, trying each address the name has.
#[cfg(unix)]
pub async fn connect_app(host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
    tokio::net::TcpStream::connect((host, port)).await
}

/// Connects to a local application at `host:port`, trying each address the name has.
///
/// Windows takes 2 seconds to report a refused connection, even on loopback: it asks again a few
/// times first. `localhost` is `::1` and then `127.0.0.1`, so an app listening only on the second
/// would cost that on every connection. So each address of such a name is first asked once, which
/// is answered at once. If none accepts, they're tried as usual: an app whose queue is full for a
/// moment refuses too, and asking again is what gets those connections through.
#[cfg(windows)]
pub async fn connect_app(host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
    /// Loopback answers at once; this is for a listener that something keeps from answering.
    const ONCE: std::time::Duration = std::time::Duration::from_millis(250);
    if host.parse::<std::net::IpAddr>().is_ok() {
        return tokio::net::TcpStream::connect((host, port)).await;
    }
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    if addrs.len() > 1 && addrs.iter().all(|a| a.ip().is_loopback()) {
        for addr in &addrs {
            if let Ok(Ok(tcp)) = tokio::time::timeout(ONCE, connect_once(*addr)).await {
                return Ok(tcp);
            }
        }
    }
    tokio::net::TcpStream::connect(&addrs[..]).await
}

/// Connects without asking again when refused (`SIO_TCP_INITIAL_RTO`, <mstcpip.h>).
#[cfg(windows)]
async fn connect_once(addr: std::net::SocketAddr) -> io::Result<tokio::net::TcpStream> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawSocket;
    /// `TCP_INITIAL_RTO_PARAMETERS`.
    #[repr(C)]
    struct InitialRto {
        rtt: u16,
        max_syn_retransmissions: u8,
    }
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn WSAIoctl(
            socket: usize,
            code: u32,
            input: *const c_void,
            input_len: u32,
            output: *mut c_void,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
            completion: *const c_void,
        ) -> i32;
    }
    const SIO_TCP_INITIAL_RTO: u32 = 0x9800_0011;
    const UNSPECIFIED_RTT: u16 = u16::MAX;
    const NO_SYN_RETRANSMISSIONS: u8 = u8::MAX - 1;

    let socket = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    let once = InitialRto { rtt: UNSPECIFIED_RTT, max_syn_retransmissions: NO_SYN_RETRANSMISSIONS };
    let (size, mut returned) = (std::mem::size_of::<InitialRto>() as u32, 0u32);
    // SAFETY: the socket is open, `once` and `returned` outlive the call, which isn't overlapped and
    // is given no output buffer.
    let failed = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_TCP_INITIAL_RTO,
            (&raw const once).cast(),
            size,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    } != 0;
    if failed {
        // Then a refusal takes as long as it always does, and the caller's limit ends the attempt.
        tracing::debug!(error = %io::Error::last_os_error(), "could not turn off connection retries");
    }
    socket.connect(addr).await
}

#[cfg(unix)]
pub fn is_socket(meta: &std::fs::Metadata) -> bool {
    std::os::unix::fs::FileTypeExt::is_socket(&meta.file_type())
}

#[cfg(windows)]
pub fn is_socket(_meta: &std::fs::Metadata) -> bool {
    false
}

#[cfg(target_os = "linux")]
const TCP_NOTSENT_LOWAT: libc::c_int = libc::TCP_NOTSENT_LOWAT;
// <netinet/tcp.h>; the libc crate doesn't have it for macOS.
#[cfg(target_os = "macos")]
const TCP_NOTSENT_LOWAT: libc::c_int = 0x201;

/// Asks the kernel to keep at most `bytes` of this connection's data waiting to be sent, beyond
/// what is on its way. An optimization: where it isn't available, the connection just queues more.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn limit_send_queue(tcp: &tokio::net::TcpStream, bytes: u32) {
    use std::os::fd::AsRawFd;
    let value = bytes as libc::c_int;
    let size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let (fd, ptr) = (tcp.as_raw_fd(), (&raw const value).cast());
    if unsafe { libc::setsockopt(fd, libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT, ptr, size) } != 0 {
        tracing::debug!(error = %std::io::Error::last_os_error(), "could not limit a connection's send queue");
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn limit_send_queue(_tcp: &tokio::net::TcpStream, _bytes: u32) {}

/// What `magicpipes up` and its helper ask of the system (`crate::up`), on macOS and Linux: the
/// socket pair to the helper and the descriptors passed over it, starting the helper through
/// `sudo`, loopback addresses (macOS), the redirect table (Linux, `nft`), the hosts file, the
/// open-file limit and signals; and the helper's socket, handed from the command to the agent and
/// watched there. Programs run only by absolute path, with an empty environment.
#[cfg(unix)]
// Only the open-file limit is used where `up` has no helper: the check of that shape (build.rs).
#[cfg_attr(not(up_unix), allow(dead_code))]
pub mod access {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    /// The system's hosts file.
    pub const HOSTS: &str = "/etc/hosts";

    /// Raises this process's soft limit on open files to `want`, or the hard limit if that is lower.
    /// A terminal on macOS starts programs with 256, and a listener per app plus its connections
    /// needs more. Returns the limit now in force, or `None` where it can't be read.
    // rlim_t is u64 on macOS and Linux, but not on every Unix.
    #[allow(clippy::unnecessary_cast)]
    pub fn raise_open_files(want: u64) -> Option<u64> {
        let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: getrlimit writes one rlimit, which `limit` is.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
            return None;
        }
        let target = (want as libc::rlim_t).min(limit.rlim_max);
        if limit.rlim_cur >= target {
            return Some(limit.rlim_cur as u64);
        }
        let raised = libc::rlimit { rlim_cur: target, rlim_max: limit.rlim_max };
        // SAFETY: setrlimit reads one rlimit; a refusal leaves the limit as it was.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } == 0 { Some(target as u64) } else { Some(limit.rlim_cur as u64) }
    }

    /// Whether this process runs as root.
    pub fn is_root() -> bool {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    /// Whether standard input is a socket: what the helper is given its requests on.
    pub fn stdin_is_socket() -> bool {
        // SAFETY: fstat writes one stat into `st`, which is zeroed plain data.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        (unsafe { libc::fstat(0, &mut st) } == 0) && (st.st_mode & libc::S_IFMT) == libc::S_IFSOCK
    }

    /// Standard input as a socket. Call once, after [`stdin_is_socket`].
    pub fn stdin_socket() -> UnixStream {
        // SAFETY: descriptor 0 is open (it is a socket) and nothing else in the helper uses it.
        unsafe { UnixStream::from_raw_fd(0) }
    }

    /// A connected pair of local sockets, each closed in programs this one starts unless handed
    /// over on purpose.
    pub fn socket_pair() -> io::Result<(UnixStream, UnixStream)> {
        UnixStream::pair()
    }

    /// Starts `exe` with `args` as root, with `stdin` as its standard input: through `sudo` (which
    /// asks for a password with `prompt`, on the terminal), or directly when this process is root
    /// already. Its environment is empty either way, and its output goes nowhere but stderr.
    pub fn spawn_as_root(exe: &Path, args: &[&str], prompt: &str, stdin: OwnedFd) -> io::Result<Child> {
        let mut cmd = if is_root() {
            Command::new(exe)
        } else {
            let sudo = ["/usr/bin/sudo", "/bin/sudo"].into_iter().map(Path::new).find(|p| p.is_file());
            let sudo = sudo.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "sudo isn't installed at /usr/bin/sudo"))?;
            let mut c = Command::new(sudo);
            c.arg("-p").arg(prompt).arg("--").arg(exe);
            c
        };
        cmd.args(args).env_clear().env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin").stdin(Stdio::from(stdin)).stdout(Stdio::null());
        cmd.spawn()
    }

    /// Writes all of `data`, with `fd` passed alongside its first byte (`SCM_RIGHTS`) if given.
    pub fn send_with_fd(stream: &UnixStream, data: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
        let Some(fd) = fd else { return (&*stream).write_all(data) };
        let sent = send_fd_on(stream.as_fd(), data, fd)?;
        (&*stream).write_all(data.get(sent..).unwrap_or_default())
    }

    /// One `sendmsg` on the socket `on`: as much of `data` as it takes, with `fd` passed alongside
    /// its first byte (`SCM_RIGHTS`). Returns how many bytes went; on a socket that doesn't wait,
    /// `WouldBlock` when none could.
    pub fn send_fd_on(on: BorrowedFd<'_>, data: &[u8], fd: BorrowedFd<'_>) -> io::Result<usize> {
        let raw = fd.as_raw_fd();
        let size = std::mem::size_of::<libc::c_int>() as libc::c_uint;
        // SAFETY: CMSG_SPACE is a size computation.
        let space = unsafe { libc::CMSG_SPACE(size) } as usize;
        // u64 words, so the buffer is aligned as a cmsghdr needs.
        let mut control = vec![0u64; space.div_ceil(8)];
        let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
        // SAFETY: msghdr is plain data; the fields set below point at buffers that outlive the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: the control buffer has room for one header and one descriptor (CMSG_SPACE).
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(size) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), raw);
        }
        loop {
            // SAFETY: `msg` describes valid buffers, as above.
            let sent = unsafe { libc::sendmsg(on.as_raw_fd(), &msg, 0) };
            if let Ok(sent) = usize::try_from(sent) {
                return Ok(sent);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }

    /// Reads what has arrived, up to `buf.len()` bytes, and keeps any descriptors passed with it in
    /// `fds` (at most 4 at a time; more are closed). `Ok(0)` at end of file.
    pub fn recv_with_fds(stream: &UnixStream, buf: &mut [u8], fds: &mut Vec<OwnedFd>) -> io::Result<usize> {
        recv_fds_on(stream.as_fd(), buf, fds)
    }

    /// [`recv_with_fds`] on the socket `on`; on a socket that doesn't wait, `WouldBlock` when
    /// nothing has arrived.
    pub fn recv_fds_on(on: BorrowedFd<'_>, buf: &mut [u8], fds: &mut Vec<OwnedFd>) -> io::Result<usize> {
        const MAX_FDS: usize = 4;
        let size = (MAX_FDS * std::mem::size_of::<libc::c_int>()) as libc::c_uint;
        // SAFETY: CMSG_SPACE is a size computation.
        let space = unsafe { libc::CMSG_SPACE(size) } as usize;
        let mut control = vec![0u64; space.div_ceil(8)];
        let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
        // SAFETY: msghdr is plain data; the fields set below point at buffers that outlive the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_CMSG_CLOEXEC;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;
        let n = loop {
            // SAFETY: `msg` describes valid buffers, as above.
            let n = unsafe { libc::recvmsg(on.as_raw_fd(), &mut msg, flags) };
            if n >= 0 {
                break n as usize;
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        };
        // SAFETY: walking the control messages the kernel just wrote, within msg_controllen.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                    let header = libc::CMSG_LEN(0) as usize;
                    let count = ((*cmsg).cmsg_len as usize).saturating_sub(header) / std::mem::size_of::<libc::c_int>();
                    let data = libc::CMSG_DATA(cmsg).cast::<libc::c_int>();
                    for i in 0..count {
                        let fd = OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i)));
                        libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
                        fds.push(fd);
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        if fds.len() > MAX_FDS {
            fds.truncate(MAX_FDS);
        }
        Ok(n)
    }

    /// Whether `fd` is a connected local stream socket (`AF_UNIX`, `SOCK_STREAM`): what a helper's
    /// end of its socket pair is.
    pub fn is_local_stream(fd: BorrowedFd<'_>) -> bool {
        // SAFETY: fstat writes one stat into `st`, which is zeroed plain data.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 || (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            return false;
        }
        let (mut kind, mut len) = (0 as libc::c_int, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        // SAFETY: getsockopt writes one int into `kind`, its size in `len`.
        if unsafe { libc::getsockopt(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_TYPE, (&raw mut kind).cast(), &mut len) } != 0 || kind != libc::SOCK_STREAM {
            return false;
        }
        // SAFETY: sockaddr_storage is plain data with room for any address; getsockname writes at most `len` bytes.
        let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut addr).cast(), &mut len) == 0 && i32::from(addr.ss_family) == libc::AF_UNIX }
    }

    /// Resolves once the other end of `stream` has closed, or sent something nobody asked for:
    /// either way it isn't answering any more. `quiet` is asked each time there is something to
    /// read: it gives a guard while nobody else reads `stream`, held while this looks, and `None`
    /// while someone does (a call reading its answer). Never resolves if `stream` can't be watched.
    pub async fn until_closed<G>(stream: &UnixStream, quiet: impl Fn() -> Option<G>) {
        let Ok(own) = stream.try_clone() else { return std::future::pending().await };
        // SAFETY: `own` is a descriptor of its own, owned by the AsyncFd until it's dropped.
        let watch = unsafe { tokio::io::unix::AsyncFd::register_with_interest(own, tokio::io::Interest::READABLE) };
        let Ok(watch) = watch else { return std::future::pending().await };
        loop {
            let Ok(mut ready) = watch.readable().await else { return };
            let Some(_held) = quiet() else {
                drop(ready);
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            };
            let mut byte = 0u8;
            // SAFETY: peeks at one byte at most, into `byte`, without waiting.
            let n = unsafe { libc::recv(watch.get_ref().as_raw_fd(), (&raw mut byte).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
            if n < 0 && matches!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
                ready.clear_ready();
                continue;
            }
            return;
        }
    }

    /// A socket listening on `addr`: TCP (with `SO_REUSEADDR`, as std sets it) or UDP.
    pub fn listen_socket(addr: SocketAddrV4, udp: bool) -> io::Result<OwnedFd> {
        if udp { Ok(std::net::UdpSocket::bind(addr)?.into()) } else { Ok(std::net::TcpListener::bind(addr)?.into()) }
    }

    /// A listening TCP socket handed over by the helper, for tokio.
    pub fn tcp_listener_from(fd: OwnedFd) -> io::Result<tokio::net::TcpListener> {
        let std = std::net::TcpListener::from(fd);
        std.set_nonblocking(true)?;
        tokio::net::TcpListener::from_std(std)
    }

    /// A bound UDP socket handed over by the helper, for tokio.
    pub fn udp_socket_from(fd: OwnedFd) -> io::Result<tokio::net::UdpSocket> {
        let std = std::net::UdpSocket::from(fd);
        std.set_nonblocking(true)?;
        tokio::net::UdpSocket::from_std(std)
    }

    /// Runs `program` (an absolute path) with `args`, an empty environment and `input` on its
    /// standard input, and returns what it printed; an error carries its own complaint.
    fn run(program: &Path, args: &[&str], input: Option<&str>) -> io::Result<String> {
        let mut child = Command::new(program)
            .args(args.iter().map(OsStr::new))
            .env_clear()
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
            stdin.write_all(text.as_bytes())?;
        }
        let out = child.wait_with_output()?;
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let said = String::from_utf8_lossy(&out.stderr);
        let said: String = said.trim().chars().take(300).collect();
        Err(io::Error::other(format!("{} failed ({}): {said}", program.display(), out.status)))
    }

    /// Adds `addr` to the loopback interface (macOS; nothing to do on Linux).
    pub fn add_loopback(addr: Ipv4Addr) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        return run(Path::new("/sbin/ifconfig"), &["lo0", "alias", &addr.to_string(), "netmask", "255.255.255.255"], None).map(drop);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = addr;
            Ok(())
        }
    }

    /// Removes `addr` from the loopback interface (macOS; nothing to do on Linux).
    pub fn remove_loopback(addr: Ipv4Addr) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        return run(Path::new("/sbin/ifconfig"), &["lo0", "-alias", &addr.to_string()], None).map(drop);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = addr;
            Ok(())
        }
    }

    /// The IPv4 addresses on the loopback interface now (macOS; none to report on Linux, where
    /// none are added). Any user may ask.
    pub fn loopback_addresses() -> io::Result<Vec<Ipv4Addr>> {
        #[cfg(target_os = "macos")]
        return run(Path::new("/sbin/ifconfig"), &["lo0"], None).map(|text| inet_addresses(&text));
        #[cfg(not(target_os = "macos"))]
        Ok(Vec::new())
    }

    /// The addresses on `inet` lines of `ifconfig`'s output.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(super) fn inet_addresses(text: &str) -> Vec<Ipv4Addr> {
        text.lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                (words.next() == Some("inet")).then(|| words.next()).flatten()?.parse().ok()
            })
            .collect()
    }

    /// Where `nft` is, on Linux, if it's installed.
    pub fn nft_path() -> Option<&'static Path> {
        if !cfg!(target_os = "linux") {
            return None;
        }
        ["/usr/sbin/nft", "/sbin/nft"].into_iter().map(Path::new).find(|p| p.is_file())
    }

    /// Runs `nft` with `args`, and `script` on its standard input if given.
    pub fn nft(args: &[&str], script: Option<&str>) -> io::Result<String> {
        let path = nft_path().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "nft isn't installed"))?;
        run(path, args, script)
    }

    /// The file at `path`, if it is a regular file of at most `max` bytes, opened without following
    /// a link in its last component.
    pub fn read_regular(path: &Path, max: u64) -> io::Result<Vec<u8>> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} isn't a regular file", path.display())));
        }
        if meta.len() > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} is larger than {max} bytes", path.display())));
        }
        let mut data = Vec::with_capacity(meta.len() as usize);
        file.take(max + 1).read_to_end(&mut data)?;
        if data.len() as u64 > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} is larger than {max} bytes", path.display())));
        }
        Ok(data)
    }

    /// Replaces the regular file at `path` with `data`, keeping its owner and mode: a new file
    /// beside it (`O_CREAT | O_EXCL | O_NOFOLLOW`), written and flushed to disk, then renamed over
    /// it, so a reader sees the old file or the new one and never half of either.
    pub fn replace_regular(path: &Path, data: &[u8]) -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let before = std::fs::symlink_metadata(path)?;
        if !before.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} isn't a regular file", path.display())));
        }
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(".magicpipes");
        let tmp = dir.join(tmp_name);
        // One left by a run that died midway; removing a name never follows a link.
        let _ = std::fs::remove_file(&tmp);
        let mode = before.mode() & 0o7777;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        let written = (|| {
            // SAFETY: fchown and fchmod on a descriptor this function owns.
            if unsafe { libc::fchown(file.as_raw_fd(), before.uid(), before.gid()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
                return Err(io::Error::last_os_error());
            }
            file.write_all(data)?;
            file.sync_all()?;
            std::fs::rename(&tmp, path)
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written?;
        // The rename itself, on disk.
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    /// Calls `then` on its own thread when this process is told to end: SIGINT (Ctrl+C reaches the
    /// whole foreground process group), SIGTERM or SIGHUP. Call it before starting any other
    /// thread, which then inherit those signals blocked, so only that thread takes them.
    pub fn on_end_signal(then: impl FnOnce(i32) + Send + 'static) -> io::Result<()> {
        // SAFETY: sigset_t is plain data, filled in by sigemptyset and sigaddset.
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut set);
            for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                libc::sigaddset(&mut set, sig);
            }
        }
        // SAFETY: blocks the signals in this thread; `set` is initialized.
        let rc = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        // sigset_t isn't Send everywhere; its bytes are.
        struct Set(libc::sigset_t);
        unsafe impl Send for Set {}
        let set = Set(set);
        std::thread::Builder::new().name("signals".into()).spawn(move || {
            let set = set;
            let mut sig: libc::c_int = 0;
            // SAFETY: waits for one of the blocked signals in `set`.
            while unsafe { libc::sigwait(&set.0, &mut sig) } != 0 {}
            then(sig);
        })?;
        Ok(())
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use std::os::fd::AsRawFd;

    use super::*;

    /// `up` prints "Press Ctrl+C" after this is called and before it is first awaited: a signal in
    /// between is caught, not left to its default action (which would end this test process). With
    /// SIGHUP, so the test runner's own Ctrl+C is left alone.
    #[tokio::test]
    async fn stop_signals_are_watched_from_the_call_on() {
        let stop = stop_signals();
        // SAFETY: raises a signal at this process, whose handler `stop_signals` installed.
        assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        let status = tokio::time::timeout(std::time::Duration::from_secs(30), stop).await.expect("the signal raised before the first poll is seen");
        assert_eq!(status, 129, "the status a shell gives a command SIGHUP ended");
    }

    #[tokio::test]
    async fn a_unix_socket_has_room_for_data_on_its_way() {
        let path = std::env::temp_dir().join(format!("mp-p-{}.sock", magicpipes_core::secret::random_string(6)));
        let _listener = tokio::net::UnixListener::bind(&path).unwrap();
        let stream = unix_connect(&path).await.unwrap();
        let (mut value, mut size) = (0 as libc::c_int, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        let (fd, ptr) = (stream.as_raw_fd(), (&raw mut value).cast());
        assert_eq!(unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, ptr, &mut size) }, 0);
        assert!(value >= UNIX_SEND_BUFFER, "{value}");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn a_descriptor_crosses_a_socket_pair_with_its_line() {
        let (a, b) = access::socket_pair().unwrap();
        let listener = access::listen_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
        access::send_with_fd(&a, b"{\"ok\":true}\n", Some(std::os::fd::AsFd::as_fd(&listener))).unwrap();
        let (mut buf, mut fds) = (vec![0u8; 64], Vec::new());
        let n = access::recv_with_fds(&b, &mut buf, &mut fds).unwrap();
        assert_eq!((&buf[..n], fds.len()), (&b"{\"ok\":true}\n"[..], 1));
        let got = std::net::TcpListener::from(fds.remove(0));
        let want = std::net::TcpListener::from(listener);
        assert_eq!(got.local_addr().unwrap(), want.local_addr().unwrap(), "the same socket");
        access::send_with_fd(&a, b"plain\n", None).unwrap();
        assert_eq!((access::recv_with_fds(&b, &mut buf, &mut fds).unwrap(), fds.len()), (6, 0));
        drop(a);
        assert_eq!(access::recv_with_fds(&b, &mut buf, &mut fds).unwrap(), 0, "end of file");
    }

    #[test]
    fn loopback_addresses_are_read_from_ifconfig() {
        let text = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\toptions=1203<RXCSUM>\n\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n\tinet 127.77.0.12 netmask 0xffffffff\n\tinet nonsense\n";
        assert_eq!(access::inet_addresses(text), ["127.0.0.1".parse::<std::net::Ipv4Addr>().unwrap(), "127.77.0.12".parse().unwrap()]);
    }

    #[test]
    fn a_regular_file_is_replaced_whole_with_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mp-r-{}", magicpipes_core::secret::random_string(6)));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("hosts");
        std::fs::write(&path, b"before\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        access::replace_regular(&path, b"after\n").unwrap();
        assert_eq!(access::read_regular(&path, 100).unwrap(), b"after\n");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(access::read_regular(&path, 3).is_err(), "too large");
        std::os::unix::fs::symlink(&path, dir.join("link")).unwrap();
        assert!(access::read_regular(&dir.join("link"), 100).is_err() && access::replace_regular(&dir.join("link"), b"x").is_err(), "a link isn't followed");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "no temporary file is left");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_connections_send_queue_can_be_limited() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        limit_send_queue(&tcp, 128 * 1024);
        let (mut value, mut size) = (0 as libc::c_int, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        let (fd, ptr) = (tcp.as_raw_fd(), (&raw mut value).cast());
        assert_eq!(unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, TCP_NOTSENT_LOWAT, ptr, &mut size) }, 0);
        assert_eq!(value, 128 * 1024);
    }
}
