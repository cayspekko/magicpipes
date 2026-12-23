//! The helper: the only part of `magicpipes up` that runs with administrator rights, and the
//! client's end of the socket pair it is told things on.
//!
//! The command starts it, because `sudo` may ask for a password on the terminal, greets it, and
//! hands its end to the agent over the IPC socket (`SCM_RIGHTS`), closing its own copy: from then
//! on the agent talks to it, and the helper sees the agent's end close however the agent ends.
//!
//! `up` starts this same binary as `magicpipes up-helper [--domain D]...` through `sudo`, with one end
//! of a socket pair as its standard input. The helper takes one request per line ([`super::rules`]
//! lists them and checks each), answers each with one line, and does nothing else: it opens no
//! network connection, reads nothing under the MagicPipes home, no pass and no configuration, and
//! runs programs only by absolute path with an empty environment (`platform::access`).
//!
//! Everything it does it undoes: when told to, when the socket reaches end of file (the client
//! ended, however it ended), and on SIGINT, SIGTERM or SIGHUP. Before anything else it clears what
//! a helper that was killed may have left: the marked block in the hosts file, every loopback
//! address in the range (macOS) and its nftables table (Linux).

use std::collections::BTreeSet;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use magicpipes_core::error::ErrorCode;

use super::book::Book;
use super::hosts;
use super::rules::{self, Answer, Checked, Mode, Protocol, Request};
use super::Listener;
use crate::ipc::ErrorInfo;
use crate::platform::access;

// ---- the helper, as root ------------------------------------------------------------------

/// What the helper has done, to undo.
struct State {
    mode: Mode,
    /// Loopback addresses it added (macOS).
    added: BTreeSet<Ipv4Addr>,
}

impl State {
    fn handle(&mut self, request: Checked) -> (Answer, Option<OwnedFd>) {
        let failed = |e: io::Error| Answer::refused(e.to_string());
        let answer = match request {
            Checked::Hello => Answer { mode: Some(self.mode), ..Answer::ok() },
            Checked::AddAddress(a) => {
                if !self.added.contains(&a) && self.added.len() >= rules::MAX_APPS {
                    Answer::refused(format!("at most {} addresses", rules::MAX_APPS))
                } else {
                    match access::add_loopback(a) {
                        Ok(()) => {
                            self.added.insert(a);
                            Answer::ok()
                        }
                        Err(e) => failed(e),
                    }
                }
            }
            Checked::RemoveAddress(a) => {
                if self.added.remove(&a) {
                    let _ = access::remove_loopback(a);
                }
                Answer::ok()
            }
            Checked::Listen(addr, protocol) => {
                if self.mode == Mode::Redirect {
                    Answer::refused("here the client listens itself, behind the redirect table")
                } else if crate::platform::APP_ADDRESSES_NEED_ADMIN && !self.added.contains(addr.ip()) {
                    Answer::refused(format!("{} hasn't been added", addr.ip()))
                } else {
                    match access::listen_socket(addr, protocol == rules::Protocol::Udp) {
                        Ok(fd) => return (Answer::ok(), Some(fd)),
                        Err(e) => failed(e),
                    }
                }
            }
            Checked::Redirects(list) => {
                if self.mode != Mode::Redirect {
                    Answer::refused("this computer has no redirect table")
                } else {
                    match access::nft(&["-f", "-"], Some(&rules::nft_script(&list))) {
                        Ok(_) => Answer::ok(),
                        Err(e) => failed(e),
                    }
                }
            }
            Checked::Names(entries) => match write_names(&entries) {
                Ok(()) => Answer::ok(),
                Err(e) => failed(e),
            },
            Checked::Undo => {
                self.undo();
                Answer::ok()
            }
        };
        (answer, None)
    }

    /// Takes out everything: idempotent, and quiet about what was already gone.
    fn undo(&mut self) {
        let _ = write_names(&[]);
        if self.mode == Mode::Redirect {
            let _ = access::nft(&["-f", "-"], Some(&rules::nft_script(&[])));
        }
        for a in std::mem::take(&mut self.added) {
            let _ = access::remove_loopback(a);
        }
    }
}

/// Rewrites the hosts file's block to hold `entries` (none: no block), if that changes anything.
/// Refused when the hosts file isn't a regular file, is larger than [`hosts::MAX_HOSTS`], or can't
/// be replaced: the apps still work by address.
fn write_names(entries: &[(Ipv4Addr, String)]) -> io::Result<()> {
    let path = Path::new(access::HOSTS);
    let text = access::read_regular(path, hosts::MAX_HOSTS)?;
    let new = hosts::with_block(&text, entries);
    if new == text {
        return Ok(());
    }
    if new.len() as u64 > hosts::MAX_HOSTS {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the hosts file would be too large"));
    }
    access::replace_regular(path, &new)
}

/// Clears whatever a helper that was killed left: the block, every loopback address in the range
/// (macOS) and the redirect table (Linux).
fn clear_leftovers() {
    let _ = write_names(&[]);
    for a in access::loopback_addresses().unwrap_or_default() {
        if rules::is_app_address(a) {
            let _ = access::remove_loopback(a);
        }
    }
    if access::nft_path().is_some() {
        let _ = access::nft(&["-f", "-"], Some(&rules::nft_script(&[])));
    }
}

/// `magicpipes up-helper`: serves requests on standard input until it ends, then undoes. It writes
/// names only under `domains`, the ones the person approved.
pub fn main(domains: Vec<String>, pipe: Option<String>) -> ExitCode {
    let exit = |code: i32| ExitCode::from(code as u8);
    if pipe.is_some() {
        eprintln!("magicpipes up-helper: --pipe is for Windows; here its standard input is the socket");
        return exit(rules::EXIT_USAGE);
    }
    if !access::stdin_is_socket() {
        eprintln!("magicpipes up-helper: its standard input isn't the socket `magicpipes up` gives it");
        return exit(rules::EXIT_NO_SOCKET);
    }
    if !access::is_root() {
        eprintln!("magicpipes up-helper: it needs administrator rights; `magicpipes up` starts it through sudo");
        return exit(rules::EXIT_NOT_ROOT);
    }
    if !rules::valid_domains(&domains) {
        eprintln!("magicpipes up-helper: each --domain must be a domain names can be made under, at most {}, none twice", rules::MAX_DOMAINS);
        return exit(rules::EXIT_USAGE);
    }
    let mode = if access::nft_path().is_some() && access::nft(&["list", "tables"], None).is_ok() { Mode::Redirect } else { Mode::Listen };
    let state = Arc::new(Mutex::new(State { mode, added: BTreeSet::new() }));
    let on_signal = state.clone();
    // First, so no other thread exists yet to take these signals.
    if access::on_end_signal(move |_| {
        // Held until the process ends, so no request can add anything after the undo.
        let mut held = on_signal.lock().unwrap_or_else(|e| e.into_inner());
        held.undo();
        std::process::exit(0);
    })
    .is_err()
    {
        eprintln!("magicpipes up-helper: can't watch for signals");
        return exit(1);
    }
    {
        let _held = state.lock().unwrap_or_else(|e| e.into_inner());
        clear_leftovers();
    }
    let stream = access::stdin_socket();
    let code = serve(&stream, &state, &domains);
    state.lock().unwrap_or_else(|e| e.into_inner()).undo();
    exit(code)
}

/// Answers requests until end of file (0), or a line longer than allowed ([`rules::EXIT_TOO_LONG`]).
fn serve(stream: &UnixStream, state: &Mutex<State>, domains: &[String]) -> i32 {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        let line = loop {
            if let Some(i) = pending.iter().position(|&b| b == b'\n') {
                let rest = pending.split_off(i + 1);
                let mut line = std::mem::replace(&mut pending, rest);
                line.pop();
                break line;
            }
            if pending.len() > rules::MAX_LINE {
                return rules::EXIT_TOO_LONG;
            }
            let mut fds = Vec::new();
            match access::recv_with_fds(stream, &mut chunk, &mut fds) {
                Ok(0) | Err(_) => return 0,
                // Descriptors from the client are never wanted; dropping them closes them.
                Ok(n) => pending.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            }
        };
        if line.len() > rules::MAX_LINE {
            return rules::EXIT_TOO_LONG;
        }
        let (answer, fd) = match rules::check(&line, domains) {
            Ok(request) => state.lock().unwrap_or_else(|e| e.into_inner()).handle(request),
            Err(why) => (Answer::refused(why), None),
        };
        let mut text = serde_json::to_vec(&answer).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
        text.push(b'\n');
        if access::send_with_fd(stream, &text, fd.as_ref().map(|f| f.as_fd())).is_err() {
            return 0;
        }
    }
}

// ---- the client's end ---------------------------------------------------------------------

/// The prompt `sudo` shows, on the terminal.
const PROMPT: &str = "magicpipes up needs administrator rights for names and addresses. Password for %u: ";
/// How long `sudo` may take to be answered, password included.
const START_TIMEOUT: Duration = Duration::from_secs(300);
/// How long any other request may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a helper handed over has to answer before it is trusted with anything.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// A running helper.
pub struct Helper {
    conn: Arc<Mutex<Conn>>,
    /// Another descriptor for the socket, to hand on and to watch without waiting for a call.
    sock: OwnedFd,
    /// `sudo`, in the command that started it; `None` in the agent, which was handed the socket.
    child: Option<std::process::Child>,
    pub mode: Mode,
}

struct Conn {
    stream: UnixStream,
    pending: Vec<u8>,
    /// A call failed: the answer it waited for may still arrive and would be taken for the next
    /// one's, so no more calls are made.
    dead: bool,
}

impl Conn {
    /// Sends one request and reads its answer, with any descriptor passed alongside it. After an
    /// error (a timeout included), every later call fails at once.
    fn call(&mut self, request: &Request, timeout: Duration) -> io::Result<(Answer, Vec<OwnedFd>)> {
        if self.dead {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "the helper stopped answering earlier"));
        }
        // Refused before anything is sent: the connection is still in step.
        let mut line = serde_json::to_vec(request).map_err(io::Error::other)?;
        if line.len() > rules::MAX_LINE {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the request would be too long"));
        }
        line.push(b'\n');
        let result = self.exchange(&line, timeout);
        self.dead = result.is_err();
        result
    }

    fn exchange(&mut self, line: &[u8], timeout: Duration) -> io::Result<(Answer, Vec<OwnedFd>)> {
        access::send_with_fd(&self.stream, line, None)?;
        self.stream.set_read_timeout(Some(timeout))?;
        let mut fds = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(i) = self.pending.iter().position(|&b| b == b'\n') {
                let rest = self.pending.split_off(i + 1);
                let line = std::mem::replace(&mut self.pending, rest);
                let answer: Answer = serde_json::from_slice(&line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "an answer the helper doesn't give"))?;
                return Ok((answer, fds));
            }
            if self.pending.len() > rules::MAX_LINE {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "the helper's answer is too long"));
            }
            match access::recv_with_fds(&self.stream, &mut chunk, &mut fds)? {
                0 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the helper ended")),
                n => self.pending.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            }
        }
    }
}

fn unavailable(message: impl Into<String>) -> ErrorInfo {
    ErrorInfo::new(ErrorCode::AdminUnavailable, message)
}

impl Helper {
    /// Starts the helper through `sudo` (which may ask for a password on the terminal), allowed to
    /// write names under `domains`, and waits for it to answer.
    pub async fn start(domains: &[String]) -> Result<Helper, ErrorInfo> {
        let exe = magicpipes_core::upgrade::exe().ok_or_else(|| unavailable("can't tell where this program is, to run its helper"))?;
        let (mine, theirs) = access::socket_pair().map_err(|e| unavailable(format!("can't set up the helper: {e}")))?;
        let mut args = vec!["up-helper"];
        for d in domains {
            args.extend(["--domain", d.as_str()]);
        }
        let child = access::spawn_as_root(exe, &args, PROMPT, OwnedFd::from(theirs)).map_err(|e| unavailable(format!("can't start the helper through sudo: {e}")))?;
        let sock = mine.as_fd().try_clone_to_owned().map_err(|e| unavailable(format!("can't set up the helper: {e}")))?;
        let conn = Arc::new(Mutex::new(Conn { stream: mine, pending: Vec::new(), dead: false }));
        let mut helper = Helper { conn, sock, child: Some(child), mode: Mode::Listen };
        match helper.call_with(Request::Hello {}, START_TIMEOUT).await {
            Ok((answer, _)) if answer.ok => {
                helper.mode = answer.mode.unwrap_or(Mode::Listen);
                Ok(helper)
            }
            Ok((answer, _)) => Err(unavailable(format!("the helper refused to start: {}", answer.error.unwrap_or_default()))),
            Err(_) => {
                let mut child = helper.child.take();
                let status = tokio::task::spawn_blocking(move || {
                    let child = child.as_mut()?;
                    let _ = child.kill();
                    child.wait().ok()
                })
                .await;
                let code = status.ok().flatten().and_then(|s| s.code());
                Err(match code {
                    Some(rules::EXIT_NO_SOCKET) => unavailable("administrator rights couldn't be set up: sudo didn't pass the helper its socket. Use --no-admin to connect without names"),
                    _ => unavailable("administrator rights were refused (sudo didn't start the helper). Use --no-admin to connect without names"),
                })
            }
        }
    }

    /// A helper whose socket a command handed over (the agent): it must be a local stream socket,
    /// and a helper must answer on it, before anything else is sent to it.
    pub async fn adopt(fd: OwnedFd) -> Result<Helper, ErrorInfo> {
        if !access::is_local_stream(fd.as_fd()) {
            return Err(unavailable("what came as the helper's socket isn't a local socket"));
        }
        let sock = fd.try_clone().map_err(|e| unavailable(format!("can't take the helper's socket: {e}")))?;
        let conn = Arc::new(Mutex::new(Conn { stream: UnixStream::from(fd), pending: Vec::new(), dead: false }));
        let mut helper = Helper { conn, sock, child: None, mode: Mode::Listen };
        match helper.call_with(Request::Hello {}, HELLO_TIMEOUT).await {
            Ok((answer, fds)) if answer.ok && fds.is_empty() => {
                helper.mode = answer.mode.unwrap_or(Mode::Listen);
                Ok(helper)
            }
            Ok(_) => Err(unavailable("what came as the helper's socket didn't answer as the helper does")),
            Err(e) => Err(unavailable(format!("the helper didn't answer: {e}"))),
        }
    }

    /// Another descriptor for its socket: to hand to the agent (the command), or to a new agent
    /// taking over (the agent).
    pub fn socket(&self) -> io::Result<OwnedFd> {
        self.sock.try_clone()
    }

    /// Resolves once the helper's end has closed (it ended, however), or it sent something nobody
    /// asked for. A call in progress reads its own answer meanwhile.
    pub async fn gone(&self) {
        let Ok(fd) = self.sock.try_clone() else { return std::future::pending().await };
        access::until_closed(&UnixStream::from(fd), || self.conn.try_lock().ok()).await
    }

    async fn call_with(&self, request: Request, timeout: Duration) -> io::Result<(Answer, Vec<OwnedFd>)> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || conn.lock().unwrap_or_else(|e| e.into_inner()).call(&request, timeout)).await.map_err(io::Error::other)?
    }

    /// Sends `request`; an answer that refuses it is an error carrying the helper's reason.
    pub async fn call(&self, request: Request) -> Result<Vec<OwnedFd>, String> {
        match self.call_with(request, CALL_TIMEOUT).await {
            Ok((answer, fds)) if answer.ok => Ok(fds),
            Ok((answer, _)) => Err(answer.error.unwrap_or_else(|| "refused".into())),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Asks the helper to undo everything and closes the socket (which also makes it undo and
    /// end), in the agent, which holds the only other end. Whether the helper answers or has gone
    /// already (Ctrl+C reaches it too) is all the same: either way it undid. Whether it said so.
    pub async fn release(&self) -> bool {
        let undone = matches!(self.call_with(Request::Undo {}, CALL_TIMEOUT).await, Ok((answer, _)) if answer.ok);
        if let Ok(fd) = self.sock.try_clone() {
            let _ = UnixStream::from(fd).shutdown(std::net::Shutdown::Both);
        }
        undone
    }

    /// The command's part once it has handed the socket on: its own copy closed, so the helper
    /// sees the end of the agent's however the agent ends, and `sudo`, to wait for at the end.
    pub fn into_child(self) -> Option<std::process::Child> {
        let Helper { child, .. } = self;
        child
    }

    /// [`release`](Self::release), then, where this process started it, waits a while for it to
    /// finish (`magicpipes down` clearing what a killed agent left).
    pub async fn finish(self) -> bool {
        let undone = self.release().await;
        wait_for(self.child).await;
        undone
    }
}

// What the rest of `up` asks of a helper: the same on every system (`no_helper` is this without one),
// so the code that reaches apps without administrator rights has no `cfg` in it.
impl Helper {
    /// How it gives apps their usual ports.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Sends `request`, whose answer says only whether it was done.
    pub async fn ask(&self, request: Request) -> Result<(), String> {
        self.call(request).await.map(drop)
    }

    /// A listener the helper opens at `address` and `port` (macOS, [`Mode::Listen`]): an error if
    /// the helper couldn't, and inside, whether the socket it passed could be taken.
    pub async fn listen(&self, address: Ipv4Addr, port: u16, protocol: Protocol) -> Result<io::Result<Listener>, String> {
        let fd = self.call(Request::Listen { address: address.to_string(), port, protocol }).await?.pop().ok_or_else(|| "no socket came with the answer".to_string())?;
        Ok(Listener::from_fd(fd, protocol))
    }

    /// In the agent: asks the command attached on `stream` for the helper's socket and takes it, one
    /// byte with one descriptor, which must be a local stream socket a helper answers on before it
    /// is trusted with anything. The command may take [`HELPER_WITHIN`] to start it.
    pub async fn receive(stream: &mut tokio::net::UnixStream, domains: Vec<String>) -> Result<Helper, ErrorInfo> {
        let gone = |e: io::Error| unavailable(format!("the command didn't hand over the helper: {e}"));
        // `domain` too, for a command of IPC 15, which reads only that.
        let event = crate::ipc::IpcEvent::Helper { domain: domains.first().cloned(), domains, pipe: None };
        crate::ipc::write_line(stream, &event).await.map_err(gone)?;
        let received = async {
            loop {
                stream.readable().await?;
                let (mut byte, mut fds) = ([0u8; 1], Vec::new());
                match stream.try_io(tokio::io::Interest::READABLE, || access::recv_fds_on(stream.as_fd(), &mut byte, &mut fds)) {
                    Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "it closed the connection")),
                    // Any other descriptor is dropped, which closes it.
                    Ok(_) if fds.len() == 1 => return fds.pop().ok_or_else(|| io::Error::other("no descriptor")),
                    Ok(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "not exactly one descriptor came")),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Err(e),
                }
            }
        };
        let fd = tokio::time::timeout(HELPER_WITHIN, received).await.map_err(|_| gone(io::ErrorKind::TimedOut.into()))?.map_err(gone)?;
        Helper::adopt(fd).await
    }
}

/// How long the command may take to start the helper once the agent asks: `sudo` may ask for a
/// password.
const HELPER_WITHIN: Duration = Duration::from_secs(330);

/// In the command, when the agent asks: starts the helper, allowed to write names under `domains`,
/// and hands its socket to the agent on `w`, closing this process's copy. Returns `sudo`, to wait
/// for at the end. (`pipe` is how the agent is reached on Windows, where no socket can be handed.)
pub async fn hand_to_agent(w: &mut crate::platform::IpcClientWrite, domains: &[String], _pipe: Option<&str>) -> Result<Option<std::process::Child>, ErrorInfo> {
    let h = Helper::start(domains).await?;
    let fd = h.socket().map_err(super::unavailable)?;
    send_fd(w, fd).await.map_err(super::unavailable)?;
    Ok(h.into_child())
}

/// Sends the helper's socket: one byte, with the descriptor alongside it (`SCM_RIGHTS`).
async fn send_fd(w: &tokio::net::unix::OwnedWriteHalf, fd: OwnedFd) -> io::Result<()> {
    let stream: &tokio::net::UnixStream = w.as_ref();
    loop {
        stream.writable().await?;
        match stream.try_io(tokio::io::Interest::WRITABLE, || access::send_fd_on(stream.as_fd(), b"h", fd.as_fd())) {
            Ok(1) => return Ok(()),
            Ok(_) => return Err(io::Error::new(io::ErrorKind::WriteZero, "the socket took nothing")),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

/// `magicpipes down`, after the agent went down (or with none running): clears what a killed agent
/// or helper left, starting a helper only if something was. Whether anything was cleared.
pub async fn clear_what_was_left() -> Result<bool, ErrorInfo> {
    let table = tokio::task::spawn_blocking(|| Book::load().table).await.unwrap_or(true);
    if !tokio::task::spawn_blocking(move || leftovers(table)).await.unwrap_or(false) {
        return Ok(false);
    }
    Helper::start(&[]).await?.finish().await;
    let _ = tokio::task::spawn_blocking(|| {
        let mut book = Book::load();
        book.table = false;
        book.save()
    })
    .await;
    Ok(true)
}

/// What a killed agent may have left: its helper's block in the hosts file, loopback addresses in
/// the range (macOS), or, on Linux, its redirect table, which only root can list, so it's assumed
/// left when the agent that made one didn't go down (`Book::table`).
fn leftovers(table: bool) -> bool {
    let block = access::read_regular(Path::new(access::HOSTS), hosts::MAX_HOSTS).is_ok_and(|t| hosts::has_block(&t));
    let addresses = access::loopback_addresses().unwrap_or_default().into_iter().any(rules::is_app_address);
    block || addresses || (table && access::nft_path().is_some())
}

/// Waits a while for `sudo` and the helper to end, after the agent let it go.
pub async fn wait_for(child: Option<std::process::Child>) {
    let Some(mut child) = child else { return };
    let _ = tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The helper's loop, on a socket pair, with requests that touch nothing on this computer.
    #[test]
    fn the_helper_answers_each_line_and_ends_with_its_socket() {
        let (client, helper_end) = access::socket_pair().unwrap();
        let state = Mutex::new(State { mode: Mode::Listen, added: BTreeSet::new() });
        let served = std::thread::spawn(move || serve(&helper_end, &state, &["t.example.com".to_string()]));
        let mut conn = Conn { stream: client, pending: Vec::new(), dead: false };
        let (hello, fds) = conn.call(&Request::Hello {}, CALL_TIMEOUT).unwrap();
        assert!(hello.ok && hello.mode == Some(Mode::Listen) && fds.is_empty());
        let (refused, _) = conn.call(&Request::AddAddress { address: "127.0.0.1".into() }, CALL_TIMEOUT).unwrap();
        assert!(!refused.ok && refused.error.unwrap().contains("127.77.0.0/16"));
        let (refused, _) = conn.call(&Request::Redirects { entries: Vec::new() }, CALL_TIMEOUT).unwrap();
        assert!(!refused.ok, "no redirect table in this mode");
        // Two requests in one write get two answers, in order.
        access::send_with_fd(&conn.stream, b"{\"op\":\"nonsense\"}\n{\"op\":\"hello\"}\n", None).unwrap();
        let mut read_answer = || {
            let mut fds = Vec::new();
            let mut chunk = [0u8; 4096];
            while !conn.pending.contains(&b'\n') {
                let n = access::recv_with_fds(&conn.stream, &mut chunk, &mut fds).unwrap();
                conn.pending.extend_from_slice(&chunk[..n]);
            }
            let i = conn.pending.iter().position(|&b| b == b'\n').unwrap();
            let line: Vec<u8> = conn.pending.drain(..=i).collect();
            serde_json::from_slice::<Answer>(&line).unwrap()
        };
        assert!(!read_answer().ok);
        assert!(read_answer().ok);
        drop(conn);
        assert_eq!(served.join().unwrap(), 0, "end of file ends it");
    }

    /// The agent trusts a socket handed to it as the helper's only once it is a local socket and a
    /// helper answers on it; and it hears when the helper's end closes, while no call reads.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_handed_socket_is_checked_greeted_and_watched() {
        let (pipe, _w) = std::io::pipe().unwrap();
        let e = Helper::adopt(OwnedFd::from(pipe)).await.err().unwrap();
        assert!(e.message.contains("isn't a local socket"), "{e}");
        let (datagrams, _other) = std::os::unix::net::UnixDatagram::pair().unwrap();
        assert!(Helper::adopt(OwnedFd::from(datagrams)).await.is_err(), "a datagram socket isn't the helper's");
        // Something that answers, but not as the helper does.
        let (client, other) = access::socket_pair().unwrap();
        let liar = std::thread::spawn(move || access::send_with_fd(&other, b"{\"nonsense\":1}\n", None).map(|_| other));
        assert!(Helper::adopt(OwnedFd::from(client)).await.is_err());
        drop(liar.join());
        // The helper's loop.
        let (client, helper_end) = access::socket_pair().unwrap();
        let served = std::thread::spawn(move || {
            let state = Mutex::new(State { mode: Mode::Listen, added: BTreeSet::new() });
            serve(&helper_end, &state, &[])
        });
        let helper = Helper::adopt(OwnedFd::from(client)).await.unwrap();
        assert_eq!(helper.mode, Mode::Listen);
        assert!(helper.call(Request::Names { entries: Vec::new() }).await.is_ok());
        // Not gone while it answers.
        assert!(tokio::time::timeout(Duration::from_millis(200), helper.gone()).await.is_err());
        // Its socket closing ends `gone`; the undo finds it gone, which is no error.
        let copy = helper.socket().unwrap();
        let _ = close_both_ways(&copy);
        tokio::time::timeout(Duration::from_secs(5), helper.gone()).await.expect("the end of its socket is seen");
        assert!(!helper.release().await);
        assert_eq!(served.join().unwrap(), 0);
    }

    /// Closes both directions of the socket `fd` is one of, as a helper that ends does.
    fn close_both_ways(fd: &OwnedFd) -> io::Result<()> {
        UnixStream::from(fd.try_clone()?).shutdown(std::net::Shutdown::Both)
    }

    /// After a call that timed out, a late answer is never taken for the next call's.
    #[test]
    fn a_call_that_failed_ends_the_conversation() {
        let (client, helper_end) = access::socket_pair().unwrap();
        let mut conn = Conn { stream: client, pending: Vec::new(), dead: false };
        let e = conn.call(&Request::Hello {}, Duration::from_millis(50)).unwrap_err();
        assert!(matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut), "{e:?}");
        // The answer to the first request arrives late.
        access::send_with_fd(&helper_end, b"{\"ok\":true,\"mode\":\"listen\"}\n", None).unwrap();
        let e = conn.call(&Request::Undo {}, CALL_TIMEOUT).unwrap_err();
        assert!(e.to_string().contains("stopped answering"), "{e}");
    }

    #[test]
    fn a_line_too_long_ends_the_helper() {
        let (client, helper_end) = access::socket_pair().unwrap();
        let state = Mutex::new(State { mode: Mode::Listen, added: BTreeSet::new() });
        let served = std::thread::spawn(move || serve(&helper_end, &state, &[]));
        let writer = std::thread::spawn(move || {
            let chunk = vec![b'x'; 16 * 1024];
            for _ in 0..8 {
                if access::send_with_fd(&client, &chunk, None).is_err() {
                    break;
                }
            }
        });
        assert_eq!(served.join().unwrap(), rules::EXIT_TOO_LONG);
        writer.join().unwrap();
    }

    /// Whatever bytes arrive, checking them never panics.
    #[test]
    fn no_request_bytes_panic_the_checks() {
        let seeds: [&[u8]; 4] = [
            br#"{"op":"names","entries":[{"address":"127.77.0.12","name":"db.t.example.com"}]}"#,
            br#"{"op":"redirects","entries":[{"address":"127.77.0.12","protocol":"tcp","port":22,"to":20022}]}"#,
            br#"{"op":"listen","address":"127.77.0.12","port":22,"protocol":"udp"}"#,
            br#"{"op":"add_address","address":"127.77.0.12"}"#,
        ];
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for seed in seeds {
            for _ in 0..2000 {
                let mut line = seed.to_vec();
                for _ in 0..3 {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let i = (x as usize) % line.len();
                    line[i] = (x >> 32) as u8;
                }
                let _ = rules::check(&line, &["t.example.com".to_string(), "home.example".to_string()]);
                let _ = rules::check(&line[..(x as usize) % line.len()], &[]);
            }
        }
    }
}
