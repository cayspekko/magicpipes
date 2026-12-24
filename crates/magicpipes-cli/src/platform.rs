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
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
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
    #[cfg(windows)]
    {
        // The system agent's home has permissions of its own, from `agent install --system`.
        if crate::state::system() { std::fs::create_dir_all(dir) } else { access::private_dir(dir) }
    }
}

/// Opens `relative` beneath `root`, one component at a time and following no symlink, so a path
/// checked a moment ago can't be swapped for one that leads somewhere else: the open fails
/// instead. A FIFO doesn't block the open.
///
/// On Windows it is the same walk with the system's own call for opening a name in an open folder
/// (`access::open_in`), and a junction or symlink at any step is refused (SEC-050).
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
    // Directories can only be opened with BACKUP_SEMANTICS.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let mut at = OpenOptions::new().read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(root)?;
    for component in relative.components() {
        let std::path::Component::Normal(name) = component else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain relative path"));
        };
        // Opening the whole path by name would follow a link at any step but the last: a
        // junction, which any account can make, put where a folder was a moment ago. Each name is
        // opened in the folder that is already open, as itself, and a link is as far as it goes.
        at = access::open_in(&at, name)?;
        if at.metadata()?.file_type().is_symlink() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "a link"));
        }
    }
    Ok(at)
}

/// A path that reaches the file `file` has open, whatever has happened to its name since, for
/// libraries that only take paths. Windows has no such path: what is read there is the open file
/// itself (`agent/serve/checked.rs`).
#[cfg(unix)]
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
/// addresses added to `lo0`, and Windows for the whole range too.
pub const APP_ADDRESSES_NEED_ADMIN: bool = !cfg!(any(target_os = "linux", windows));

/// Whether a program needs administrator rights before it may listen on a port below 1024, and so
/// before `magicpipes up` can give an app the port its clients expect (22, 443). Not on Windows,
/// where the agent opens each app's address and usual port itself and only names need the rights.
pub const USUAL_PORTS_NEED_ADMIN: bool = !cfg!(windows);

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
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer};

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

    /// Why the pipe found at the agent's name wasn't used, the last time one wasn't.
    static REFUSED: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

    /// Why this process won't talk to what answers at the agent's pipe, if it found something
    /// there that the agent didn't make.
    pub fn ipc_refused() -> Option<String> {
        REFUSED.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    const ADMINISTRATORS: &str = "S-1-5-32-544";
    const LOCAL_SYSTEM: &str = "S-1-5-18";

    /// Whether a pipe that `owner` made is the agent's, which `account` runs: the account itself,
    /// or one that can do anything on this computer anyway (an agent started from a terminal run
    /// as administrator is the administrators'). Any account can make a pipe with the agent's name
    /// while no agent runs, so the name alone says nothing (SEC-051).
    fn made_by_the_agent(owner: &str, account: &str) -> bool {
        owner == account || owner == ADMINISTRATORS || owner == LOCAL_SYSTEM
    }

    /// The pipe, if the agent's account made it.
    fn trusted(pipe: NamedPipeClient) -> Option<NamedPipeClient> {
        use std::os::windows::io::AsRawHandle;
        static MINE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
        let account = if state::system() { crate::install::system_account().ok() } else { MINE.get_or_init(|| super::access::user_sid().ok()).clone() };
        let refused = match (super::access::owner_of(pipe.as_raw_handle()), account) {
            (Ok(owner), Some(account)) if made_by_the_agent(&owner, &account) => None,
            (Ok(owner), Some(account)) => Some(format!("something that isn't the agent answers at its pipe: account {owner} made it, and the agent runs as {account}. Nothing was sent to it")),
            (Err(e), _) => Some(format!("can't tell who made the pipe that answers as the agent ({e}), so nothing was sent to it")),
            (_, None) => Some("can't tell which account the agent runs as, so nothing was sent to the pipe that answers as it".to_string()),
        };
        let trusted = refused.is_none();
        *REFUSED.lock().unwrap_or_else(|e| e.into_inner()) = refused;
        trusted.then_some(pipe)
    }

    pub async fn ipc_connect() -> Option<IpcClient> {
        let name = ipc_name();
        for _ in 0..20 {
            match ClientOptions::new().open(&name) {
                Ok(c) => return trusted(c),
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
            // The first of its name, which fails if another process already has a pipe of it; and
            // for this account, the system and administrators only (`private_pipe`).
            let next = super::access::private_pipe(&name, true, false).with_context(|| format!("creating named pipe {name}"))?;
            Ok(Self { name, next })
        }

        pub async fn accept(&mut self) -> io::Result<IpcConn> {
            self.next.connect().await?;
            let fresh = super::access::private_pipe(&self.name, false, false)?;
            Ok(std::mem::replace(&mut self.next, fresh))
        }
    }

    pub fn cleanup_ipc() {}
}

/// Can tunnels connect to Unix sockets here? Not on Windows, where tokio has no such stream.
pub const UNIX_SOCKETS: bool = cfg!(unix);

/// What a new pty asks its terminal before it starts the program, and the agent's answer. ConPTY,
/// as portable-pty opens it, asks where the cursor is and holds everything back until it's told; a
/// read-only viewer's answer would be dropped. The terminal is empty, so the cursor is at the top left.
pub const PTY_ASKS: Option<(&[u8], &[u8])> = if cfg!(windows) { Some((b"\x1b[6n", b"\x1b[1;1R")) } else { None };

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
///
/// The server is dialed this way too, for one on this machine: `list` waits 2 seconds for it.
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

/// What `magicpipes up` asks of Windows for names: the hosts file, which only an administrator may
/// write, and a program started with administrator rights through the system's own prompt.
/// Addresses in `127.0.0.0/8` and ports below 1024 need no rights there.
#[cfg(windows)]
pub mod access {
    use std::ffi::{OsStr, OsString, c_void};
    use std::io::{self, Read, Write};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    type Handle = *mut c_void;

    /// `SHELLEXECUTEINFOW`.
    #[repr(C)]
    struct ShellExecuteInfo {
        size: u32,
        mask: u32,
        window: Handle,
        verb: *const u16,
        file: *const u16,
        parameters: *const u16,
        directory: *const u16,
        show: i32,
        instance: Handle,
        id_list: *mut c_void,
        class: *const u16,
        class_key: Handle,
        hot_key: u32,
        icon_or_monitor: Handle,
        process: Handle,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
        fn GetCurrentProcess() -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
        fn GetExitCodeProcess(handle: Handle, code: *mut u32) -> i32;
        fn ReplaceFileW(replaced: *const u16, replacement: *const u16, backup: *const u16, flags: u32, exclude: *mut c_void, reserved: *mut c_void) -> i32;
        fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> i32;
        fn SetStdHandle(which: u32, handle: Handle) -> i32;
    }
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtCreateFile(
            handle: *mut Handle,
            access: u32,
            object: *const ObjectAttributes,
            status: *mut IoStatusBlock,
            allocation_size: *const i64,
            file_attributes: u32,
            share: u32,
            disposition: u32,
            options: u32,
            extended_attributes: *mut c_void,
            extended_attributes_size: u32,
        ) -> i32;
        fn RtlNtStatusToDosError(status: i32) -> u32;
    }

    /// `UNICODE_STRING`: sizes in bytes.
    #[repr(C)]
    struct UnicodeString {
        size: u16,
        capacity: u16,
        text: *const u16,
    }

    /// `OBJECT_ATTRIBUTES`.
    #[repr(C)]
    struct ObjectAttributes {
        size: u32,
        root_directory: Handle,
        name: *const UnicodeString,
        attributes: u32,
        security_descriptor: *mut c_void,
        security_quality_of_service: *mut c_void,
    }

    /// `IO_STATUS_BLOCK`.
    #[repr(C)]
    struct IoStatusBlock {
        status: usize,
        information: usize,
    }

    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const FILE_SHARE_ALL: u32 = 7;
    const FILE_OPEN: u32 = 1;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(token: Handle, class: u32, information: *mut c_void, size: u32, needed: *mut u32) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, text: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(text: *const u16, revision: u32, descriptor: *mut *mut c_void, size: *mut u32) -> i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor: *mut c_void, revision: u32, information: u32, text: *mut *mut u16, len: *mut u32) -> i32;
        fn GetNamedSecurityInfoW(
            name: *const u16,
            kind: u32,
            information: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn SetNamedSecurityInfoW(name: *const u16, kind: u32, information: u32, owner: *mut c_void, group: *mut c_void, dacl: *mut c_void, sacl: *mut c_void) -> u32;
        fn GetSecurityInfo(
            handle: Handle,
            kind: u32,
            information: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
        fn GetSecurityDescriptorOwner(descriptor: *mut c_void, owner: *mut *mut c_void, defaulted: *mut i32) -> i32;
        fn GetSecurityDescriptorDacl(descriptor: *mut c_void, present: *mut i32, dacl: *mut *mut c_void, defaulted: *mut i32) -> i32;
    }
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(info: *mut ShellExecuteInfo) -> i32;
        fn SHGetKnownFolderPath(folder: *const Guid, flags: u32, token: Handle, path: *mut *mut u16) -> i32;
    }
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved: *mut c_void, model: u32) -> i32;
        fn CoUninitialize();
        fn CoTaskMemFree(memory: *mut c_void);
    }

    /// `SECURITY_ATTRIBUTES`.
    #[repr(C)]
    struct SecurityAttributes {
        size: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    /// `GUID`.
    #[repr(C)]
    struct Guid(u32, u16, u16, [u8; 8]);

    /// `FOLDERID_ProgramData`: where programs keep what belongs to no account.
    const PROGRAM_DATA: Guid = Guid(0x62AB_5D82, 0xFDC1, 0x4DC3, [0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97]);
    /// `FOLDERID_ProgramFiles`: where programs are, which only administrators may write.
    const PROGRAM_FILES: Guid = Guid(0x905E_63B6, 0xC1BF, 0x494E, [0xB2, 0x9C, 0x65, 0xB7, 0x32, 0xD3, 0xD2, 0x1A]);
    const SE_FILE_OBJECT: u32 = 1;
    const SE_KERNEL_OBJECT: u32 = 6;
    const OWNER_SECURITY_INFORMATION: u32 = 0x1;
    const DACL_SECURITY_INFORMATION: u32 = 0x4;
    /// The list is all of it: nothing is inherited from the folder above.
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    /// The list is the file's own entries, and the system adds those of the folder above.
    const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
    const SDDL_REVISION: u32 = 1;
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    /// The longest text read from the system: a path, an identifier, a folder's permissions.
    const MAX_TEXT: usize = 32 * 1024;

    /// Memory the system allocated and `LocalFree` gives back.
    struct Local(*mut c_void);

    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: allocated by the system for this caller, freed once.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    /// The system's NUL-terminated text at `text`, up to [`MAX_TEXT`] units.
    ///
    /// # Safety
    /// `text` points to text the system ended with a NUL.
    unsafe fn text_at(text: *const u16) -> String {
        let mut len = 0;
        // SAFETY: as the caller says; reading stops at the NUL or the bound.
        unsafe {
            while len < MAX_TEXT && *text.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
        }
    }

    fn failed(code: u32) -> io::Error {
        io::Error::from_raw_os_error(code as i32)
    }

    const TOKEN_QUERY: u32 = 0x0008;
    /// `TokenElevation`, answered with one `DWORD`.
    const TOKEN_ELEVATION: u32 = 20;
    /// `TokenUser`, answered with a pointer to the account's identifier, then the identifier.
    const TOKEN_USER: u32 = 1;
    /// The most a tool's output is read: each of its two outputs.
    const TOOL_OUTPUT: u64 = 64 * 1024;
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const SEE_MASK_FLAG_NO_UI: u32 = 0x0000_0400;
    const SW_HIDE: i32 = 0;
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
    const ERROR_CANCELLED: i32 = 1223;
    const WAIT_OBJECT_0: u32 = 0;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
    const REPLACEFILE_IGNORE_MERGE_ERRORS: u32 = 0x2;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    /// How often a file in use is tried again before replacing it is given up.
    const REPLACE_TRIES: u32 = 20;

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// The system's folder (`C:\Windows\System32`), as Windows says, not the environment.
    fn system_directory() -> io::Result<PathBuf> {
        let mut buffer = [0u16; 512];
        // SAFETY: writes at most `buffer.len()` units into `buffer`.
        let n = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
        match buffer.get(..n) {
            Some(text) if n > 0 => Ok(PathBuf::from(OsString::from_wide(text))),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// The system's hosts file.
    pub fn hosts_path() -> io::Result<PathBuf> {
        Ok(system_directory()?.join(r"drivers\etc\hosts"))
    }

    /// A program of the system's own folder (`schtasks.exe`) by its whole path, so that nothing
    /// earlier on `PATH` runs in its place; with no name, the folder.
    pub fn system_program(name: &str) -> io::Result<PathBuf> {
        Ok(system_directory()?.join(name))
    }

    /// A folder of the system's, as the system says and not the environment, which an account
    /// sets for itself.
    fn known_folder(folder: &Guid) -> io::Result<PathBuf> {
        let mut path: *mut u16 = std::ptr::null_mut();
        // SAFETY: `path` is the system's text, read up to a bound and freed once, whatever the result.
        unsafe {
            let result = SHGetKnownFolderPath(folder, 0, std::ptr::null_mut(), &mut path);
            let text = (result == 0 && !path.is_null()).then(|| text_at(path));
            CoTaskMemFree(path.cast());
            text.map(PathBuf::from).ok_or_else(|| io::Error::other(format!("the system didn't say where the folder is ({result:#x})")))
        }
    }

    /// Where programs keep what belongs to no account (`C:\ProgramData`). Any account may make a
    /// folder in it, so one found there isn't trusted for being there.
    pub fn program_data() -> io::Result<PathBuf> {
        known_folder(&PROGRAM_DATA)
    }

    /// Where programs are (`C:\Program Files`), which only administrators may write.
    pub fn program_files() -> io::Result<PathBuf> {
        known_folder(&PROGRAM_FILES)
    }

    /// `sddl`, an owner and a list of who may do what, as a descriptor of the system's.
    fn descriptor(sddl: &str) -> io::Result<Local> {
        let mut made: *mut c_void = std::ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated; `made` is the system's, freed by `Local`.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(OsStr::new(sddl)).as_ptr(), SDDL_REVISION, &mut made, std::ptr::null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Local(made))
    }

    /// A descriptor's owner and list, as text in the system's own spelling.
    fn spelling(descriptor: &Local) -> io::Result<String> {
        let mut text: *mut u16 = std::ptr::null_mut();
        let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: a descriptor the system made; `text` is the system's, read up to a bound and freed once.
        unsafe {
            if ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor.0, SDDL_REVISION, what, &mut text, std::ptr::null_mut()) == 0 {
                return Err(io::Error::last_os_error());
            }
            let text = Local(text.cast());
            // Without the mark that says entries were once worked out from the folder above
            // (`AI`): the system sets it when permissions are changed and not when a folder is
            // made with them, and it changes nothing about who may do what.
            let text = text_at(text.0.cast());
            Ok(match text.split_once("D:") {
                Some((owner, list)) => match list.split_once('(') {
                    Some((flags, entries)) => format!("{owner}D:{}({entries}", flags.replace("AI", "")),
                    None => text,
                },
                None => text,
            })
        }
    }

    /// `sddl` in the system's own spelling, to compare with [`permissions_of`].
    pub fn spelled(sddl: &str) -> io::Result<String> {
        spelling(&descriptor(sddl)?)
    }

    /// Who owns `path` and who may do what with it, in the system's own spelling.
    pub fn permissions_of(path: &Path) -> io::Result<String> {
        let mut found: *mut c_void = std::ptr::null_mut();
        let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let null = std::ptr::null_mut;
        // SAFETY: `path` is NUL-terminated; only the descriptor is asked for, freed by `Local`.
        let result = unsafe { GetNamedSecurityInfoW(wide(path.as_os_str()).as_ptr(), SE_FILE_OBJECT, what, null(), null(), null(), null(), &mut found) };
        if result != 0 {
            return Err(failed(result));
        }
        spelling(&Local(found))
    }

    /// The entries of `permissions` (as [`permissions_of`] gives them) that are the file's own,
    /// as a list to set, and whether those of the folder above are kept out. `None` where there
    /// is no list to keep (a file that anyone may do anything with).
    fn own_entries(permissions: &str) -> Option<(String, bool)> {
        let (_, list) = permissions.split_once("D:")?;
        let (flags, entries) = list.split_at(list.find('(').unwrap_or(list.len()));
        if flags.contains("NO_ACCESS_CONTROL") {
            return None;
        }
        // One entry is `(type;flags;rights;;;account)`, and a condition in one has brackets too.
        let (mut own, mut depth, mut start) = (String::from("D:"), 0usize, 0usize);
        for (i, c) in entries.char_indices() {
            match c {
                '(' => {
                    if depth == 0 {
                        start = i;
                    }
                    depth += 1;
                }
                ')' => {
                    depth = depth.checked_sub(1)?;
                    let entry = &entries[start..=i];
                    // `ID`: it came from the folder above, and comes again by itself.
                    if depth == 0 && !entry.split(';').nth(1)?.contains("ID") {
                        own.push_str(entry);
                    }
                }
                _ => {}
            }
        }
        (depth == 0).then_some((own, flags.contains('P')))
    }

    /// Gives `path` the entries of `own` as its own, beside those of the folder above unless
    /// `closed`; its owner stays.
    fn set_own_entries(path: &Path, own: &str, closed: bool) -> io::Result<()> {
        let descriptor = descriptor(own)?;
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let (mut present, mut defaulted) = (0i32, 0i32);
        // SAFETY: the list points into `descriptor`, which outlives its use; `path` is NUL-terminated.
        unsafe {
            if GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) == 0 {
                return Err(io::Error::last_os_error());
            }
            // No list at all would let anyone do anything: never set.
            if present == 0 || dacl.is_null() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "permissions without a list"));
            }
            let what = DACL_SECURITY_INFORMATION | if closed { PROTECTED_DACL_SECURITY_INFORMATION } else { UNPROTECTED_DACL_SECURITY_INFORMATION };
            match SetNamedSecurityInfoW(wide(path.as_os_str()).as_ptr(), SE_FILE_OBJECT, what, std::ptr::null_mut(), std::ptr::null_mut(), dacl, std::ptr::null_mut()) {
                0 => Ok(()),
                code => Err(failed(code)),
            }
        }
    }

    /// Makes the folder `path` with `sddl` as its owner and permissions from the start, so that
    /// there is no moment at which it has others. Fails if anything is there already.
    pub fn create_dir_with(path: &Path, sddl: &str) -> io::Result<()> {
        let descriptor = descriptor(sddl)?;
        let attributes = SecurityAttributes { size: std::mem::size_of::<SecurityAttributes>() as u32, descriptor: descriptor.0, inherit: 0 };
        // SAFETY: `path` is NUL-terminated, and the attributes and their descriptor outlive the call.
        if unsafe { CreateDirectoryW(wide(path.as_os_str()).as_ptr(), &attributes) } == 0 {
            let error = io::Error::last_os_error();
            return Err(if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS) { io::Error::new(io::ErrorKind::AlreadyExists, error) } else { error });
        }
        Ok(())
    }

    /// Gives `path` the owner and permissions of `sddl`, and nothing from the folder above it.
    pub fn set_permissions(path: &Path, sddl: &str) -> io::Result<()> {
        let descriptor = descriptor(sddl)?;
        let (mut owner, mut dacl): (*mut c_void, *mut c_void) = (std::ptr::null_mut(), std::ptr::null_mut());
        let (mut present, mut defaulted) = (0i32, 0i32);
        // SAFETY: the owner and the list point into `descriptor`, which outlives their use; `path`
        // is NUL-terminated.
        unsafe {
            if GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted) == 0 || GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted) == 0 {
                return Err(io::Error::last_os_error());
            }
            if owner.is_null() || present == 0 || dacl.is_null() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "permissions without an owner or a list"));
            }
            let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
            match SetNamedSecurityInfoW(wide(path.as_os_str()).as_ptr(), SE_FILE_OBJECT, what, owner, std::ptr::null_mut(), dacl, std::ptr::null_mut()) {
                0 => Ok(()),
                code => Err(failed(code)),
            }
        }
    }

    /// Opens `name`, one name and no path, in the open folder `folder`, for reading: the file or
    /// folder of that name itself, and where that is a link, the link and not what it leads to.
    /// Nothing but the name is looked up, so nothing that happens to the folder's own path
    /// meanwhile changes what is opened (Unix's `openat` with `O_NOFOLLOW`).
    pub fn open_in(folder: &std::fs::File, name: &OsStr) -> io::Result<std::fs::File> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle};
        let text: Vec<u16> = name.encode_wide().collect();
        // To this call a separator would make it a path, and it has no "." or "..".
        if text.is_empty() || text.len() > 255 || text.iter().any(|&c| c == u16::from(b'\\') || c == u16::from(b'/') || c == 0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not one name"));
        }
        let size = (text.len() * 2) as u16;
        let name = UnicodeString { size, capacity: size, text: text.as_ptr() };
        let object = ObjectAttributes {
            size: size_of::<ObjectAttributes>() as u32,
            root_directory: folder.as_raw_handle().cast(),
            name: &name,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor: std::ptr::null_mut(),
            security_quality_of_service: std::ptr::null_mut(),
        };
        let mut opened: Handle = std::ptr::null_mut();
        let mut status = IoStatusBlock { status: 0, information: 0 };
        // SAFETY: `object` and what it points to (the name, and its text) live through the call;
        // `folder` is an open handle; the handle that comes back is nobody else's.
        unsafe {
            let result = NtCreateFile(
                &mut opened,
                FILE_GENERIC_READ,
                &object,
                &mut status,
                std::ptr::null(),
                0,
                FILE_SHARE_ALL,
                FILE_OPEN,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
                0,
            );
            if result < 0 {
                return Err(failed(RtlNtStatusToDosError(result)));
            }
            Ok(std::fs::File::from_raw_handle(opened.cast()))
        }
    }

    /// Whether `path` is a link or a junction to somewhere else, which a folder of ours never is.
    pub fn is_link(metadata: &std::fs::Metadata) -> bool {
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    /// Makes the folder `dir`, and those above it, for this account's secrets: this account, the
    /// system and administrators may open it and what is in it, and nobody else, whatever the folder
    /// above lets through (Unix's 0700). One that is there already is given the same, with all it
    /// holds. Where that can't be done (a drive without permissions, a folder that is another
    /// account's) it is refused, as on Unix: the folder holds this machine's identity.
    pub fn private_dir(dir: &Path) -> io::Result<()> {
        static DONE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
        let mut done = DONE.lock().unwrap_or_else(|e| e.into_inner());
        if done.as_deref() == Some(dir) {
            return Ok(());
        }
        let me = user_sid()?;
        let wanted = format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        if let Some(above) = dir.parent() {
            std::fs::create_dir_all(above)?;
        }
        let refused = |why: String| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("can't keep {} to this account ({why}), and it holds this machine's identity. Set MAGICPIPES_HOME to a folder of your own on a drive that has permissions", dir.display()),
            )
        };
        let spelled = spelled(&wanted)?;
        let made = match create_dir_with(dir, &wanted) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => false,
            Err(e) => return Err(e),
        };
        let has = |what: &str| permissions_of(dir).map_err(|e| refused(format!("{what}: {e}")));
        if !made && has("its permissions can't be read")? != spelled {
            set_permissions(dir, &wanted).map_err(|e| refused(format!("its permissions can't be set: {e}")))?;
        }
        // A drive without permissions takes them and keeps none.
        let kept = has("its permissions can't be read")?;
        if kept != spelled {
            return Err(refused(format!("its permissions stay {kept}")));
        }
        *done = Some(dir.to_path_buf());
        Ok(())
    }

    /// The server's end of the named pipe `name`, for programs on this computer that run as this
    /// account, as the system or as an administrator, and for nobody else. The system's own choice
    /// for a pipe also lets every account open it for reading, which is enough to take up one of
    /// its connections. `first`: fail if a pipe of this name exists; `only`: no second connection.
    pub fn private_pipe(name: &str, first: bool, only: bool) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
        let me = user_sid()?;
        // No owner: it stays the account that makes the pipe, which is what a client checks.
        let descriptor = descriptor(&format!("D:P(A;;FA;;;{me})(A;;FA;;;SY)(A;;FA;;;BA)"))?;
        let mut attributes = SecurityAttributes { size: size_of::<SecurityAttributes>() as u32, descriptor: descriptor.0, inherit: 0 };
        let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
        options.first_pipe_instance(first).reject_remote_clients(true);
        if only {
            options.max_instances(1);
        }
        // SAFETY: the attributes and their descriptor outlive the call, which copies what it keeps.
        unsafe { options.create_with_security_attributes_raw(name, (&raw mut attributes).cast()) }
    }

    /// Who owns what `handle` is open on (a pipe) and who may open it, in the system's own spelling.
    #[cfg(test)]
    fn permissions_of_open(handle: std::os::windows::io::RawHandle) -> io::Result<String> {
        let mut found: *mut c_void = std::ptr::null_mut();
        let null = std::ptr::null_mut;
        // SAFETY: an open handle of the caller's; only the descriptor is asked for, freed by `Local`.
        let result = unsafe { GetSecurityInfo(handle.cast(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, null(), null(), null(), null(), &mut found) };
        if result != 0 {
            return Err(failed(result));
        }
        spelling(&Local(found))
    }

    /// The account that owns what `handle` is open on (a pipe), as text: whoever made it.
    pub fn owner_of(handle: std::os::windows::io::RawHandle) -> io::Result<String> {
        let (mut owner, mut found): (*mut c_void, *mut c_void) = (std::ptr::null_mut(), std::ptr::null_mut());
        let mut text: *mut u16 = std::ptr::null_mut();
        let null = std::ptr::null_mut;
        // SAFETY: an open handle of the caller's; the owner points into the descriptor, which
        // `Local` frees after it is read; `text` is the system's, freed once.
        unsafe {
            let result = GetSecurityInfo(handle.cast(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null(), null(), null(), &mut found);
            if result != 0 {
                return Err(failed(result));
            }
            let _found = Local(found);
            if owner.is_null() || ConvertSidToStringSidW(owner, &mut text) == 0 || text.is_null() {
                return Err(io::Error::last_os_error());
            }
            let text = Local(text.cast());
            Ok(text_at(text.0.cast()))
        }
    }

    /// From now on what this process writes as errors goes to `file`: its log, where nothing reads
    /// its output (a task of the scheduler).
    pub fn errors_to(file: std::fs::File) -> io::Result<()> {
        use std::os::windows::io::IntoRawHandle;
        // SAFETY: the handle is this process's from here on, and stays open for its life.
        if unsafe { SetStdHandle(STD_ERROR_HANDLE, file.into_raw_handle().cast()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// This account's security identifier as text (`S-1-5-21-…`): what the task scheduler knows an
    /// account by, whatever it is called (`agent install`).
    pub fn user_sid() -> io::Result<String> {
        let mut token: Handle = std::ptr::null_mut();
        // Room for the pointer, its attributes and the longest identifier (68 bytes), aligned for
        // the pointer it starts with.
        let mut user = [0u64; 16];
        let mut text: *mut u16 = std::ptr::null_mut();
        // SAFETY: this process's own token, closed below; `user` is as large as said, and starts
        // with the pointer read from it, into itself; `text` is the system's, NUL-terminated, read
        // up to a bound and freed once.
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut needed = 0u32;
            let ok = GetTokenInformation(token, TOKEN_USER, user.as_mut_ptr().cast(), std::mem::size_of_val(&user) as u32, &mut needed) != 0;
            let error = io::Error::last_os_error();
            CloseHandle(token);
            if !ok {
                return Err(error);
            }
            let sid = user.as_ptr().cast::<*mut c_void>().read();
            if ConvertSidToStringSidW(sid, &mut text) == 0 || text.is_null() {
                return Err(io::Error::last_os_error());
            }
            let text = Local(text.cast());
            Ok(text_at(text.0.cast()))
        }
    }

    /// Runs `exe` without a window and waits up to `within` for it to end: whether it succeeded, and
    /// what it wrote, of which at most [`TOOL_OUTPUT`] bytes of each output are read (its output
    /// closes there). One that takes longer is ended.
    pub fn run_hidden(exe: &Path, args: &[&OsStr], within: std::time::Duration) -> io::Result<(bool, String)> {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        fn drain(pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
            std::thread::spawn(move || {
                let mut text = Vec::new();
                let _ = pipe.take(TOOL_OUTPUT).read_to_end(&mut text);
                text
            })
        }
        let mut child = std::process::Command::new(exe).args(args).creation_flags(CREATE_NO_WINDOW).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
        let outputs = [child.stdout.take().map(drain), child.stderr.take().map(drain)];
        let started = std::time::Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if started.elapsed() < within => std::thread::sleep(std::time::Duration::from_millis(10)),
                Ok(None) => break Err(io::Error::new(io::ErrorKind::TimedOut, format!("{} didn't end within {}s", exe.display(), within.as_secs()))),
                Err(e) => break Err(e),
            }
        };
        let status = match status {
            Ok(status) => status,
            // Its outputs aren't waited for: something it started may hold them open.
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        };
        let mut text = Vec::new();
        for output in outputs.into_iter().flatten() {
            text.extend(output.join().unwrap_or_default());
        }
        Ok((status.success(), String::from_utf8_lossy(&text).trim().to_string()))
    }

    /// Whether this process has administrator rights (an elevated token).
    pub fn is_elevated() -> bool {
        let mut token: Handle = std::ptr::null_mut();
        // SAFETY: opens this process's own token, closed below; `elevated` is the one DWORD asked for.
        unsafe {
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let (mut elevated, mut needed) = (0u32, 0u32);
            let ok = GetTokenInformation(token, TOKEN_ELEVATION, (&raw mut elevated).cast(), std::mem::size_of::<u32>() as u32, &mut needed) != 0;
            CloseHandle(token);
            ok && elevated != 0
        }
    }

    /// A program started with administrator rights.
    pub struct Elevated(Handle);

    // SAFETY: a process handle, which any thread may wait on and close.
    unsafe impl Send for Elevated {}

    impl Elevated {
        /// Its exit status, once it has ended.
        pub fn try_wait(&self) -> Option<u32> {
            let mut code = 0u32;
            // SAFETY: the handle is open until dropped; `code` is the one DWORD written.
            unsafe { (WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 && GetExitCodeProcess(self.0, &mut code) != 0).then_some(code) }
        }
    }

    impl Drop for Elevated {
        fn drop(&mut self) {
            // SAFETY: opened by `ShellExecuteExW`, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Why [`spawn_elevated`] started nothing.
    pub enum NotElevated {
        /// The person answered no at the system's prompt.
        Declined,
        Failed(io::Error),
    }

    /// Starts `exe` with `args` with administrator rights, through the system's own prompt (User
    /// Account Control), which shows the program and waits for the person; without a window, in the
    /// system's folder. Blocks until the prompt is answered. `args` must need no quoting.
    pub fn spawn_elevated(exe: &Path, args: &[&str]) -> Result<Elevated, NotElevated> {
        shell_start("runas", exe, args)
    }

    /// Has the shell start `exe` with `args` as `verb` says: `runas` for administrator rights.
    fn shell_start(verb: &str, exe: &Path, args: &[&str]) -> Result<Elevated, NotElevated> {
        let invalid = |why: &str| NotElevated::Failed(io::Error::new(io::ErrorKind::InvalidInput, why.to_string()));
        if args.iter().any(|a| a.is_empty() || a.chars().any(|c| c.is_whitespace() || c == '"')) {
            return Err(invalid("an argument would need quoting"));
        }
        let directory = system_directory().map_err(NotElevated::Failed)?;
        let (verb, file, parameters, directory) = (wide(OsStr::new(verb)), wide(exe.as_os_str()), wide(OsStr::new(&args.join(" "))), wide(directory.as_os_str()));
        let mut info = ShellExecuteInfo {
            size: std::mem::size_of::<ShellExecuteInfo>() as u32,
            mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
            window: std::ptr::null_mut(),
            verb: verb.as_ptr(),
            file: file.as_ptr(),
            parameters: parameters.as_ptr(),
            directory: directory.as_ptr(),
            show: SW_HIDE,
            instance: std::ptr::null_mut(),
            id_list: std::ptr::null_mut(),
            class: std::ptr::null(),
            class_key: std::ptr::null_mut(),
            hot_key: 0,
            icon_or_monitor: std::ptr::null_mut(),
            process: std::ptr::null_mut(),
        };
        // SAFETY: `info` and the strings it points to outlive the call; COM, which the shell may
        // use, is set up on this thread for the call alone, and left only if this set it up.
        let (started, error) = unsafe {
            let com = CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
            let started = ShellExecuteExW(&mut info) != 0;
            let error = io::Error::last_os_error();
            if com >= 0 {
                CoUninitialize();
            }
            (started, error)
        };
        match (started, info.process.is_null()) {
            (true, false) => Ok(Elevated(info.process)),
            (true, true) => Err(invalid("Windows started it without saying which process it is")),
            (false, _) if error.raw_os_error() == Some(ERROR_CANCELLED) => Err(NotElevated::Declined),
            (false, _) => Err(NotElevated::Failed(error)),
        }
    }

    /// Starts `exe` with `args` as it is, without a window: a console of its own, so Ctrl+C in this
    /// one doesn't reach it, as a program started by [`spawn_elevated`] has.
    pub fn spawn_hidden(exe: &Path, args: &[&str]) -> io::Result<std::process::Child> {
        use std::os::windows::process::CommandExt;
        use std::process::Stdio;
        std::process::Command::new(exe).args(args).creation_flags(CREATE_NO_WINDOW).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
    }

    /// The agent's end of the pipe a helper connects to.
    pub type HelperPipe = tokio::net::windows::named_pipe::NamedPipeServer;

    /// A new named pipe for one program on this computer to connect to, and its name: `prefix` and
    /// random letters and digits. Nothing else has a pipe of that name, or the system refuses.
    pub fn helper_pipe(prefix: &str) -> io::Result<(String, HelperPipe)> {
        let name = format!("{prefix}{}", magicpipes_core::secret::random_string(32));
        let pipe = private_pipe(&name, true, true)?;
        Ok((name, pipe))
    }

    /// The client's end of the local named pipe `name`, for reading and writing one after the
    /// other. Whatever serves the pipe learns who this is and no more: it can't act as this process.
    pub fn open_pipe(name: &str) -> io::Result<std::fs::File> {
        std::fs::OpenOptions::new().read(true).write(true).security_qos_flags(SECURITY_IDENTIFICATION).open(name)
    }

    fn regular(meta: &std::fs::Metadata, path: &Path) -> io::Result<()> {
        if meta.file_attributes() & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} isn't a regular file", path.display())));
        }
        Ok(())
    }

    /// The file at `path`, if it is a regular file of at most `max` bytes, opened without following
    /// a link in its last component.
    pub fn read_regular(path: &Path, max: u64) -> io::Result<Vec<u8>> {
        let file = std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
        let meta = file.metadata()?;
        regular(&meta, path)?;
        let too_large = || io::Error::new(io::ErrorKind::InvalidData, format!("{} is larger than {max} bytes", path.display()));
        if meta.len() > max {
            return Err(too_large());
        }
        let mut data = Vec::with_capacity(meta.len() as usize);
        file.take(max + 1).read_to_end(&mut data)?;
        if data.len() as u64 > max { Err(too_large()) } else { Ok(data) }
    }

    /// Replaces the regular file at `path` with `data`, keeping who may read and write it and its
    /// attributes: a new file beside it, written and flushed to disk, then put in its place
    /// (`ReplaceFileW`), so a reader sees the old file or the new one and never half of either.
    /// With no file there, the new one is it.
    ///
    /// `ReplaceFileW` carries the permissions over, and not alike everywhere: Windows 11 leaves
    /// them as they were, Windows Server 2022 left each entry of the folder above twice (once as
    /// the file's own). So they are read first and compared after, and where they differ the
    /// file's own entries are set again, which leaves the folder's to the system. The owner is
    /// whoever replaces it: for the hosts file an administrator, who may do everything with it
    /// already.
    pub fn replace_regular(path: &Path, data: &[u8]) -> io::Result<()> {
        let exists = match std::fs::symlink_metadata(path) {
            Ok(meta) => regular(&meta, path).map(|()| true)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        let list = |text: String| text.split_once("D:").map(|(_, list)| list.to_string());
        let before = if exists { list(permissions_of(path)?) } else { None };
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(".magicpipes");
        let tmp = PathBuf::from(tmp);
        // One left by a run that died midway; removing a name never follows a link.
        let _ = std::fs::remove_file(&tmp);
        let written = (|| {
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&tmp)?;
            file.write_all(data)?;
            file.sync_all()?;
            drop(file);
            if !exists {
                return std::fs::rename(&tmp, path);
            }
            let (replaced, replacement) = (wide(path.as_os_str()), wide(tmp.as_os_str()));
            // Another program may have the file open for a moment (the system's resolver reads it).
            let mut tries = 0;
            loop {
                // SAFETY: two strings that end in a zero and outlive the call.
                let ok = unsafe { ReplaceFileW(replaced.as_ptr(), replacement.as_ptr(), std::ptr::null(), REPLACEFILE_IGNORE_MERGE_ERRORS, std::ptr::null_mut(), std::ptr::null_mut()) } != 0;
                if ok {
                    if let Some(before) = &before
                        && list(permissions_of(path)?).as_ref() != Some(before)
                        && let Some((own, closed)) = own_entries(&format!("D:{before}"))
                    {
                        set_own_entries(path, &own, closed)?;
                    }
                    return Ok(());
                }
                let e = io::Error::last_os_error();
                tries += 1;
                if tries >= REPLACE_TRIES || !matches!(e.raw_os_error(), Some(ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION)) {
                    return Err(e);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written
    }

    static ON_END: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

    unsafe extern "system" fn ended(_event: u32) -> i32 {
        if let Some(then) = ON_END.get() {
            then();
        }
        std::process::exit(0)
    }

    /// Calls `then`, on a thread of Windows' own, when this process is told to end: its console
    /// closing, the person logging off, or the computer shutting down; the process ends after it.
    pub fn on_end_signal(then: fn()) -> io::Result<()> {
        let _ = ON_END.set(then);
        // SAFETY: registers a function that lives as long as the program.
        if unsafe { SetConsoleCtrlHandler(Some(ended), 1) } != 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Everything about starting the helper but the system's prompt: the shell starts a program
        /// with its arguments, without a window, and its end and exit status are seen.
        #[test]
        fn the_shell_starts_a_program_whose_end_is_seen() {
            let cmd = system_directory().unwrap().join("cmd.exe");
            let Ok(started) = shell_start("open", &cmd, &["/c", "exit", "7"]) else { panic!("cmd.exe wasn't started") };
            let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let status = loop {
                match started.try_wait() {
                    Some(status) => break status,
                    None if std::time::Instant::now() < until => std::thread::sleep(std::time::Duration::from_millis(20)),
                    None => panic!("cmd.exe never ended"),
                }
            };
            assert_eq!(status, 7);
            // Arguments that would need quoting are refused, and so is a program that isn't there.
            assert!(matches!(shell_start("open", &cmd, &["/c", "exit 7"]), Err(NotElevated::Failed(_))));
            assert!(matches!(shell_start("open", &cmd, &["/c", "\"x\""]), Err(NotElevated::Failed(_))));
            assert!(matches!(shell_start("open", Path::new(r"C:\no\such\program.exe"), &[]), Err(NotElevated::Failed(_))));
        }

        /// Only an administrator may write the hosts file, which is where this system keeps it.
        #[test]
        fn the_hosts_file_is_the_systems_and_an_ordinary_user_isnt_elevated() {
            let hosts = hosts_path().unwrap();
            assert!(hosts.is_absolute() && hosts.to_string_lossy().to_lowercase().ends_with(r"\system32\drivers\etc\hosts"), "{}", hosts.display());
            let may_write = std::fs::OpenOptions::new().append(true).open(&hosts).is_ok();
            assert_eq!(is_elevated(), may_write);
        }

        /// The account is named as the system's own tool names it.
        #[test]
        fn this_accounts_identifier_is_the_one_the_system_gives() {
            let sid = user_sid().unwrap();
            assert!(sid.starts_with("S-1-") && sid.len() > 8 && sid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "{sid}");
            let (ok, said) = run_hidden(&system_program("whoami.exe").unwrap(), &[OsStr::new("/user")], std::time::Duration::from_secs(30)).unwrap();
            assert!(ok && said.split_whitespace().any(|word| word == sid), "{sid} isn't in: {said}");
        }

        /// A file put in another's place has the permissions that one had, no more and no fewer:
        /// its own entries, and the folder's once. (`ReplaceFileW` alone left a hosts file with each
        /// of the folder's entries twice, on Windows Server 2022.)
        #[test]
        fn a_replaced_file_has_the_permissions_it_had() {
            let me = user_sid().unwrap();
            let root = std::env::temp_dir().join(format!("mp-replace-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            let icacls = system_program("icacls.exe").unwrap();
            // The folder's entries, and one of its own beside them.
            let mixed = root.join("mixed");
            std::fs::write(&mixed, b"old").unwrap();
            let (ok, said) = run_hidden(&icacls, &[mixed.as_os_str(), OsStr::new("/grant"), OsStr::new("*S-1-1-0:R")], std::time::Duration::from_secs(30)).unwrap();
            assert!(ok, "{said}");
            // Its own entries only, and one that is nothing but the folder's.
            let closed = root.join("closed");
            std::fs::write(&closed, b"old").unwrap();
            set_permissions(&closed, &format!("O:{me}D:P(A;;FA;;;{me})(A;;FR;;;WD)")).unwrap();
            let plain = root.join("plain");
            std::fs::write(&plain, b"old").unwrap();
            // Who may do what, without the owner: that is whoever put the new file there (for an
            // administrator, the administrators).
            let list = |file: &Path| permissions_of(file).unwrap().split_once("D:").unwrap().1.to_string();
            for file in [&mixed, &closed, &plain] {
                let before = list(file);
                replace_regular(file, b"new").unwrap();
                replace_regular(file, b"newer").unwrap();
                assert_eq!(list(file), before, "{}", file.display());
                assert_eq!(std::fs::read(file).unwrap(), b"newer");
            }
            assert!(permissions_of(&mixed).unwrap().contains(";;;WD)") && permissions_of(&mixed).unwrap().contains(";ID;"), "the control: both kinds were there");
            // What `ReplaceFileW` left on Windows Server 2022: the folder's entries as the file's
            // own too. Setting the file's own again undoes it.
            assert_eq!(own_entries(&permissions_of(&closed).unwrap()).map(|(_, shut)| shut), Some(true));
            for file in [&mixed, &plain] {
                let before = permissions_of(file).unwrap();
                let (own, shut) = own_entries(&before).unwrap();
                assert!(!shut && !own.contains("ID") && own.contains(";;;WD)") == (file == &mixed), "{own}");
                let twice = format!("{}{}", before.replace("ID", ""), before.split_once("D:").unwrap().1.split_once('(').map(|(_, e)| format!("({e}")).unwrap_or_default());
                set_permissions(file, &twice).unwrap();
                assert_ne!(permissions_of(file).unwrap(), before, "the control: it was changed");
                set_own_entries(file, &own, shut).unwrap();
                assert_eq!(permissions_of(file).unwrap(), before, "{}", file.display());
            }
            // The entries that aren't the file's own are left out, a condition's brackets and all.
            assert_eq!(own_entries("O:BAD:AI(A;ID;FA;;;SY)(XA;;FR;;;WD;(Member_of {SID(BA)}))(A;OICIID;FA;;;BA)"), Some(("D:(XA;;FR;;;WD;(Member_of {SID(BA)}))".into(), false)));
            assert_eq!(own_entries("O:BAD:PAI(A;;FA;;;SY)"), Some(("D:(A;;FA;;;SY)".into(), true)));
            assert_eq!((own_entries("O:BAD:NO_ACCESS_CONTROL"), own_entries("O:BA"), own_entries("D:(A;;FA;;;SY")), (None, None, None));
            assert_eq!(own_entries("D:"), Some(("D:".into(), false)));
            std::fs::remove_dir_all(&root).unwrap();
        }

        /// An account as the system writes it in permissions: its short name where it has one.
        fn named(sid: &str) -> String {
            let one = spelled(&format!("D:(A;;FA;;;{sid})")).unwrap();
            one.rsplit(";;;").next().unwrap().trim_end_matches(')').to_string()
        }

        /// A folder is made with its owner and permissions, which are read back as written; one
        /// that is there already isn't taken over by making it, and is given them by setting them.
        #[test]
        fn a_folder_has_the_owner_and_permissions_it_is_given() {
            let me = user_sid().unwrap();
            let root = std::env::temp_dir().join(format!("mp-acl-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            // The system has short names for some accounts (a computer's first administrator is
            // `LA`), and writes those where it can.
            let ours = spelled(&format!("O:{me}D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{me})")).unwrap();
            let me = named(&me);
            assert_eq!(spelled(&ours).unwrap(), ours);
            let made = root.join("made");
            create_dir_with(&made, &ours).unwrap();
            assert_eq!(permissions_of(&made).unwrap(), spelled(&ours).unwrap());
            // Nothing of the folder above: none of its entries came along.
            assert_ne!(permissions_of(&root).unwrap(), spelled(&ours).unwrap());
            assert_eq!(create_dir_with(&made, &ours).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            // What is put in it has them too, and this account may still write there.
            std::fs::write(made.join("file"), b"x").unwrap();
            assert!(permissions_of(&made.join("file")).unwrap().contains(&format!(";;;{me})")));
            let plain = root.join("plain");
            std::fs::create_dir(&plain).unwrap();
            assert_ne!(permissions_of(&plain).unwrap(), spelled(&ours).unwrap());
            set_permissions(&plain, &ours).unwrap();
            assert_eq!(permissions_of(&plain).unwrap(), spelled(&ours).unwrap());
            assert!(!is_link(&std::fs::symlink_metadata(&plain).unwrap()));
            assert!(spelled("not permissions").is_err());
            assert!(permissions_of(&root.join("missing")).is_err());
            std::fs::remove_dir_all(&root).unwrap();
        }

        /// A pipe of this program's admits this account, the system and administrators, and the
        /// list ends there; the control: a pipe made the system's way lets everyone read. A folder
        /// for secrets likewise, whatever it and its files let through before.
        #[test]
        fn pipes_and_private_folders_are_for_this_account_alone() {
            use std::os::windows::io::AsRawHandle;
            let me = named(&user_sid().unwrap());
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let name = format!(r"\\.\pipe\magicpipes-test-private-{}", magicpipes_core::secret::random_string(16));
                let server = private_pipe(&name, true, false).unwrap();
                let list = |pipe: &str| permissions_of_open(open_pipe(pipe).unwrap().as_raw_handle()).unwrap().split_once("D:").unwrap().1.to_string();
                assert_eq!(list(&name), format!("P(A;;FA;;;{me})(A;;FA;;;SY)(A;;FA;;;BA)"));
                // The next connection's end has the same, and no second pipe of the name is made.
                let second = private_pipe(&name, false, false).unwrap();
                assert_eq!(list(&name), format!("P(A;;FA;;;{me})(A;;FA;;;SY)(A;;FA;;;BA)"));
                assert!(private_pipe(&name, true, false).is_err());
                drop((server, second));

                let plain = format!("{name}-plain");
                let server = tokio::net::windows::named_pipe::ServerOptions::new().first_pipe_instance(true).create(&plain).unwrap();
                assert!(list(&plain).contains(";;;WD)"), "{}", list(&plain));
                drop(server);
            });

            let root = std::env::temp_dir().join(format!("mp-private-{}", magicpipes_core::secret::random_string(8)));
            let wanted = spelled(&format!("O:{me}D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")).unwrap();
            // A new one, with the folders above it.
            let new = root.join("above").join("home");
            private_dir(&new).unwrap();
            assert_eq!(permissions_of(&new).unwrap(), wanted);
            assert_ne!(permissions_of(&root.join("above")).unwrap(), wanted, "the folders above are as any folder made there");
            // One that everyone could read, with a file in it that everyone could read.
            let open = root.join("open");
            std::fs::create_dir(&open).unwrap();
            set_permissions(&open, &format!("O:{me}D:(A;OICI;FA;;;{me})(A;OICI;FR;;;WD)")).unwrap();
            std::fs::write(open.join("config.json"), b"{}").unwrap();
            assert!(permissions_of(&open.join("config.json")).unwrap().contains(";;;WD)"), "the control: the file is everyone's to read");
            private_dir(&open).unwrap();
            assert_eq!(permissions_of(&open).unwrap(), wanted);
            let file = permissions_of(&open.join("config.json")).unwrap();
            assert!(!file.contains(";;;WD)") && file.contains(&format!(";FA;;;{me})")), "{file}");
            // A file where the folder should be is an error, as it was.
            std::fs::write(root.join("file"), b"x").unwrap();
            assert!(private_dir(&root.join("file")).is_err());
            // A folder whose permissions this account may read and not change is refused, and left
            // as it is: here one whose owner is allowed no more than to read it.
            let fixed = root.join("fixed");
            let read_only = format!("O:{me}D:P(A;;0x1200a9;;;OW)(A;OICI;0x1200a9;;;{me})");
            create_dir_with(&fixed, &read_only).unwrap();
            let e = private_dir(&fixed).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
            assert!(e.to_string().contains("can't keep") && e.to_string().contains("can't be set") && e.to_string().contains("MAGICPIPES_HOME"), "{e}");
            assert_eq!(permissions_of(&fixed).unwrap(), spelled(&read_only).unwrap());
            assert!(private_dir(&fixed).is_err(), "and again, the next time it is asked");
            std::fs::remove_dir(&fixed).unwrap();
            std::fs::remove_dir_all(root).unwrap();
        }

        /// The system's folders are the system's, and a pipe's owner is whoever made it.
        #[test]
        fn the_systems_folders_and_a_pipes_owner_are_told() {
            use std::os::windows::io::AsRawHandle;
            let data = program_data().unwrap();
            let programs = program_files().unwrap();
            assert!(data.is_absolute() && data.is_dir() && programs.is_absolute() && programs.is_dir() && data != programs, "{} {}", data.display(), programs.display());
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async {
                let (name, server) = helper_pipe(r"\\.\pipe\magicpipes-test-owner-").unwrap();
                let client = open_pipe(&name).unwrap();
                // What an administrator's terminal makes is the administrators', as a group.
                let owner = owner_of(client.as_raw_handle()).unwrap();
                assert!(owner == user_sid().unwrap() || (is_elevated() && owner == "S-1-5-32-544"), "{owner}");
                drop(server);
            });
        }

        /// A tool's result and both its outputs are read; one that takes too long is ended, and of
        /// one that writes without end only so much is read.
        #[test]
        fn a_tool_is_run_hidden_within_bounds() {
            let cmd = system_program("cmd.exe").unwrap();
            let run = |line: &str, within: u64| run_hidden(&cmd, &[OsStr::new("/d"), OsStr::new("/c"), OsStr::new(line)], std::time::Duration::from_millis(within));
            assert_eq!(run("echo out& echo err 1>&2", 30_000).unwrap(), (true, "out\r\nerr".to_string()));
            assert_eq!(run("echo no& exit 3", 30_000).unwrap(), (false, "no".to_string()));
            let started = std::time::Instant::now();
            let slow = run("ping -n 8 127.0.0.1 > nul", 300).unwrap_err();
            assert_eq!(slow.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
            let (_, much) = run("for /l %i in (1,1,100000) do @echo 0123456789012345678901234567890123456789", 30_000).unwrap();
            // Its other output too, where it then complains that the first one closed.
            assert!(much.len() > 1000 && much.len() as u64 <= 2 * TOOL_OUTPUT, "{}", much.len());
            assert!(run_hidden(Path::new(r"C:\no such folder\tool.exe"), &[], std::time::Duration::from_secs(1)).is_err());
        }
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
