//! What differs between systems in the tests: ending and interrupting processes, the name the
//! agent answers at, a shell, links, and a process's memory. Everything else in the suites is the
//! same everywhere; a test of something a system doesn't have says so where it is left out.

use std::path::{Path, PathBuf};

/// Windows: the file a debug build's `magicpipes up` writes names to in place of the system's hosts
/// file, by a helper it starts without administrator rights and without the system's prompt.
pub const UP_HOSTS: &str = "MAGICPIPES_TEST_UP_HOSTS";

/// The system's hosts file.
pub fn hosts_file() -> PathBuf {
    match std::env::var_os("SystemRoot") {
        Some(root) if cfg!(windows) => PathBuf::from(root).join(r"System32\drivers\etc\hosts"),
        _ => PathBuf::from("/etc/hosts"),
    }
}

/// Windows: one command of the system's task scheduler, as its own tool runs it: whether it
/// succeeded, and what it wrote.
#[cfg(windows)]
pub fn scheduler(args: &[&str]) -> (bool, String) {
    let tool = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join(r"System32\schtasks.exe");
    let out = std::process::Command::new(tool).args(args).stdin(std::process::Stdio::null()).output().expect("schtasks.exe runs");
    (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// Windows: a task of the system's scheduler that a test made, removed when the test ends, however
/// it ends.
#[cfg(windows)]
pub struct Task(pub String);

#[cfg(windows)]
impl Drop for Task {
    fn drop(&mut self) {
        scheduler(&["/delete", "/tn", &self.0, "/f"]);
    }
}

/// Windows: the account a process runs as, by its security identifier, as the system tells it.
#[cfg(windows)]
pub fn account_of(pid: i32) -> String {
    let ask = format!("(Invoke-CimMethod -InputObject (Get-CimInstance Win32_Process -Filter 'ProcessId={pid}') -MethodName GetOwnerSid).Sid");
    let out = std::process::Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command", &ask]).stdin(std::process::Stdio::null()).output().expect("powershell runs");
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Where the agent of a test answers (`MAGICPIPES_SOCKET`), for a socket file at `path`: that file,
/// or on Windows a named pipe with a name made from it, since pipes aren't files in a folder.
pub fn socket(path: &Path) -> PathBuf {
    if cfg!(windows) {
        let name: String = path.to_string_lossy().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        PathBuf::from(format!(r"\\.\pipe\mp{name}"))
    } else {
        path.to_path_buf()
    }
}

/// A POSIX shell: `/bin/sh`, or on Windows the one that comes with Git.
pub fn sh() -> &'static str {
    find_sh().expect("Git for Windows on PATH: the terminal tests run its shell")
}

/// [`sh`] as a command is shown: in quotes where its path has a space (`C:\Program Files\Git`).
pub fn sh_shown() -> String {
    if sh().contains(' ') { format!("'{}'", sh()) } else { sh().to_string() }
}

/// Whether a test may go without [`super::Sshd`] here. CI must really run those tests, since a
/// skipped test looks the same as a passing one there; but `Sshd` is Unix's `sshd` run by an
/// ordinary user from a folder of the test's, and nothing like it has been made for Windows, where
/// these tests are left out, in CI too.
pub fn may_lack_sshd() -> bool {
    cfg!(windows) || std::env::var_os("CI").is_none()
}

fn find_sh() -> Option<&'static str> {
    static SH: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let found = SH.get_or_init(|| {
        if cfg!(unix) {
            return Some("/bin/sh".into());
        }
        let path = std::env::var_os("PATH").unwrap_or_default();
        // `git.exe` is in Git's `cmd`, `bin` or `mingw64\bin`; the shell and its tools in `usr\bin`.
        let git = std::env::split_paths(&path).filter(|p| p.join("git.exe").exists()).flat_map(|p| p.ancestors().skip(1).take(2).map(Path::to_path_buf).collect::<Vec<_>>());
        git.map(|root| root.join(r"usr\bin\sh.exe")).find(|sh| sh.exists()).map(|sh| sh.to_string_lossy().into_owned())
    });
    found.as_deref()
}

/// `path` as a word of a script for [`sh`], which reads `\` as an escape.
pub fn in_script(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

/// `PATH` for a command whose web terminals run [`sh`]: on Windows, with the folder that has
/// `sleep`, `touch` and `env`, which is on `PATH` only inside Git's own shell.
pub fn shell_path() -> Option<std::ffi::OsString> {
    if cfg!(unix) {
        return None;
    }
    let tools = Path::new(find_sh()?).parent().unwrap().to_path_buf();
    let path = std::env::var_os("PATH").unwrap_or_default();
    Some(std::env::join_paths(std::iter::once(tools).chain(std::env::split_paths(&path))).unwrap())
}

/// Whether the process a script of [`sh`] called `$$` runs.
pub fn script_alive(pid: &str) -> bool {
    std::process::Command::new(sh()).args(["-c", "kill -0 \"$0\"", pid]).stderr(std::process::Stdio::null()).status().unwrap().success()
}

/// The file name of a program.
pub fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

/// Makes a link at `link` to a file or folder at `target`. `false`: this user may not make one
/// (Windows, for a file, without administrator rights or developer mode).
pub fn link(target: impl AsRef<Path>, link: impl AsRef<Path>) -> bool {
    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;
    match try_link(target.as_ref(), link.as_ref()) {
        Ok(()) => true,
        Err(e) if cfg!(windows) && e.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD) => false,
        Err(e) => panic!("a link at {} to {}: {e}", link.as_ref().display(), target.as_ref().display()),
    }
}

/// [`link`], saying why it couldn't. A link to a folder on Windows is a junction, which anyone may
/// make and which leads as far.
pub fn try_link(target: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link)
    }
    #[cfg(windows)]
    {
        // `/` in a link's target isn't a separator.
        let target = PathBuf::from(target.to_string_lossy().replace('/', "\\"));
        let full = link.parent().unwrap().join(&target);
        if !full.is_dir() {
            return std::os::windows::fs::symlink_file(&target, link);
        }
        let out = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(link.to_string_lossy().replace('/', "\\")).arg(std::fs::canonicalize(&full)?.to_string_lossy().trim_start_matches(r"\\?\")).output()?;
        if out.status.success() { Ok(()) } else { Err(std::io::Error::other(format!("{out:?}"))) }
    }
}

/// Writes a program at `path` that prints `version` for `--version` and otherwise fails, as a
/// release that passes its self-test and then can't start.
pub fn write_broken_release(path: &Path, version: &str) {
    #[cfg(unix)]
    {
        std::fs::write(path, format!("#!/bin/sh\ncase \"$1\" in --version) echo '{version}';; *) exit 1;; esac\n")).unwrap();
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    }
    #[cfg(windows)]
    {
        // Only a real program runs there; the compiler is the one beside the cargo that built this.
        let source = path.with_extension("rs");
        let main = format!("fn main() {{ if std::env::args().nth(1).as_deref() == Some(\"--version\") {{ println!({version:?}) }} else {{ std::process::exit(1) }} }}");
        std::fs::write(&source, main).unwrap();
        let out = std::process::Command::new(Path::new(env!("CARGO")).with_file_name("rustc.exe")).arg("-o").arg(path).arg(&source).output().unwrap();
        assert!(out.status.success(), "{out:?}");
    }
}

#[cfg(unix)]
mod system {
    /// Asks a process to end: SIGTERM.
    pub fn stop(pid: i32) {
        // SAFETY: a signal to a process a test started.
        unsafe { libc::kill(pid, libc::SIGTERM) };
    }

    /// Ends a process at once.
    pub fn kill(pid: i32) {
        // SAFETY: as above.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }

    /// Ctrl+C.
    pub fn interrupt(pid: i32) {
        // SAFETY: as above.
        unsafe { libc::kill(pid, libc::SIGINT) };
    }

    /// Stops a process that watches for being stopped, and only then ends by itself.
    pub fn stop_gently(pid: i32) {
        stop(pid);
    }

    pub fn alive(pid: i32) -> bool {
        // SAFETY: signal 0 only asks.
        (unsafe { libc::kill(pid, 0) }) == 0
    }

    /// For a command that will be interrupted. Nothing to do here.
    pub fn interruptible(_cmd: &mut std::process::Command) {}

    /// A process's resident size, in KiB, as `ps` reports it.
    pub fn resident_kib(pid: i32) -> u64 {
        let out = super::super::finished_blocking(std::process::Command::new("ps").args(["-o", "rss=", "-p", &pid.to_string()])).expect("ps");
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or_else(|_| panic!("ps said {:?}", String::from_utf8_lossy(&out.stdout)))
    }
}

#[cfg(windows)]
mod system {
    use std::ffi::c_void;

    type Handle = *mut c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(handle: Handle) -> i32;
        fn TerminateProcess(handle: Handle, code: u32) -> i32;
        fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
        fn K32GetProcessMemoryInfo(handle: Handle, counters: *mut MemoryCounters, size: u32) -> i32;
        fn FreeConsole() -> i32;
        fn AttachConsole(pid: u32) -> i32;
        fn SetConsoleCtrlHandler(handler: *const c_void, add: i32) -> i32;
        fn GenerateConsoleCtrlEvent(event: u32, group: u32) -> i32;
    }

    /// `PROCESS_MEMORY_COUNTERS`.
    #[repr(C)]
    #[derive(Default)]
    struct MemoryCounters {
        size: u32,
        page_faults: u32,
        peak_working_set: usize,
        working_set: usize,
        quotas: [usize; 4],
        pagefile: usize,
        peak_pagefile: usize,
    }

    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_TIMEOUT: u32 = 258;

    struct Process(Handle);

    impl Process {
        fn open(pid: i32, access: u32) -> Option<Process> {
            // SAFETY: a plain call; the handle is closed when dropped.
            let handle = unsafe { OpenProcess(access, 0, pid as u32) };
            (!handle.is_null()).then_some(Process(handle))
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            // SAFETY: opened in `open`, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Ends a process at once and waits until it has gone, as its files can't be removed before.
    /// Windows has no signal that asks a process without a console, such as the agent, to end.
    pub fn kill(pid: i32) {
        if let Some(p) = Process::open(pid, PROCESS_TERMINATE | SYNCHRONIZE) {
            // SAFETY: an open handle with the rights these need.
            unsafe {
                TerminateProcess(p.0, 1);
                WaitForSingleObject(p.0, 5000);
            }
        }
    }

    pub fn stop(pid: i32) {
        kill(pid);
    }

    /// Ctrl+C, the one way to ask a command to end; it must have been started [`interruptible`].
    pub fn stop_gently(pid: i32) {
        interrupt(pid);
    }

    pub fn alive(pid: i32) -> bool {
        // SAFETY: an open handle with the right to wait on it.
        Process::open(pid, SYNCHRONIZE).is_some_and(|p| unsafe { WaitForSingleObject(p.0, 0) } == WAIT_TIMEOUT)
    }

    /// Gives a command a console of its own, without a window. Ctrl+C goes to every process of a
    /// console: on the one this test has, it would end the tests too.
    pub fn interruptible(cmd: &mut std::process::Command) {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // A process started with Ctrl+C turned off (as some shells start one in the background)
        // passes that on to its children.
        // SAFETY: a plain call.
        unsafe { SetConsoleCtrlHandler(std::ptr::null(), 0) };
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    const TARGET: &str = "MAGICPIPES_TEST_CTRL_C";

    /// Presses Ctrl+C in the console of a process started [`interruptible`]. A process has one console
    /// and pressing takes being in it, so a copy of this test binary does it: see `presses_ctrl_c`.
    pub fn interrupt(pid: i32) {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "common::os::system::presses_ctrl_c", "--nocapture"])
            .env(TARGET, pid.to_string())
            .output()
            .unwrap();
        assert!(out.status.success(), "Ctrl+C for {pid}: {out:?}");
    }

    /// Not a test: what [`interrupt`] runs. As a test it does nothing.
    #[test]
    fn presses_ctrl_c() {
        let Some(pid) = std::env::var(TARGET).ok().and_then(|p| p.parse::<u32>().ok()) else { return };
        // SAFETY: plain calls, in a process that does nothing else.
        unsafe {
            FreeConsole();
            assert!(AttachConsole(pid) != 0, "attaching to its console: {}", std::io::Error::last_os_error());
            // This process is in that console now too, and must live to report.
            SetConsoleCtrlHandler(std::ptr::null(), 1);
            assert!(GenerateConsoleCtrlEvent(0, 0) != 0, "{}", std::io::Error::last_os_error());
        }
    }

    /// A process's working set, in KiB.
    pub fn resident_kib(pid: i32) -> u64 {
        let p = Process::open(pid, PROCESS_QUERY_LIMITED_INFORMATION).expect("a running process");
        let size = std::mem::size_of::<MemoryCounters>() as u32;
        let mut counters = MemoryCounters { size, ..Default::default() };
        // SAFETY: an open handle, and a struct of the size given.
        assert!(unsafe { K32GetProcessMemoryInfo(p.0, &mut counters, size) } != 0, "{}", std::io::Error::last_os_error());
        counters.working_set as u64 / 1024
    }
}

pub use system::*;

/// A stand-in for the agent at [`socket`]`(path)`: accepts the connections of commands.
pub struct FakeAgent {
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(windows)]
    name: PathBuf,
    #[cfg(windows)]
    next: tokio::net::windows::named_pipe::NamedPipeServer,
}

#[cfg(unix)]
pub type AgentConn = tokio::net::UnixStream;
#[cfg(windows)]
pub type AgentConn = tokio::net::windows::named_pipe::NamedPipeServer;

impl FakeAgent {
    pub fn bind(path: &Path) -> FakeAgent {
        let name = socket(path);
        #[cfg(unix)]
        {
            FakeAgent { listener: tokio::net::UnixListener::bind(name).unwrap() }
        }
        #[cfg(windows)]
        {
            // One before it at this name goes only once its task has been dropped.
            let create = || tokio::net::windows::named_pipe::ServerOptions::new().first_pipe_instance(true).create(&name);
            let gone = (0..100).find_map(|_| create().inspect_err(|_| std::thread::sleep(std::time::Duration::from_millis(50))).ok());
            FakeAgent { next: gone.unwrap_or_else(|| create().unwrap()), name }
        }
    }

    pub async fn accept(&mut self) -> std::io::Result<AgentConn> {
        #[cfg(unix)]
        {
            self.listener.accept().await.map(|(conn, _)| conn)
        }
        #[cfg(windows)]
        {
            self.next.connect().await?;
            let fresh = tokio::net::windows::named_pipe::ServerOptions::new().create(&self.name)?;
            Ok(std::mem::replace(&mut self.next, fresh))
        }
    }
}
