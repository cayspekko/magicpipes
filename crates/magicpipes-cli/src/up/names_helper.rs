//! The helper on Windows: the only part of `magicpipes up` that runs with administrator rights
//! there, and the client's end of the pipe it is told things on.
//!
//! On Windows an ordinary user may listen at any address in `127.0.0.0/8` and at any port, so the
//! agent opens each app's address and usual port itself. Only the hosts file needs administrator
//! rights, and writing its marked block ([`super::hosts`]) is all this helper does.
//!
//! No handle passes between processes here, so the agent makes a named pipe and says its name
//! ([`crate::ipc::IpcEvent::Helper`]); the command starts this same binary as
//! `magicpipes up-helper --pipe NAME [--domain D]...` through the system's own prompt (User Account
//! Control), because the prompt is the person's to answer; and the helper connects to the pipe. It
//! takes one request per line ([`super::rules`] lists them and checks each), answers each with one
//! line, and does nothing else: it opens no network connection and reads nothing under the
//! MagicPipes home, no pass and no configuration. Whatever serves the pipe learns who the helper
//! runs as and can't act as it (`platform::access::open_pipe`), and can have it write only names
//! under the domains on its command line, at apps' addresses.
//!
//! It takes its block out again when told to, when the pipe closes (the agent ended, however it
//! ended), and when its session ends. Before anything else it clears a block that a helper that was
//! killed may have left.

use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use magicpipes_core::error::ErrorCode;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::Listener;
use super::hosts;
use super::rules::{self, Answer, Checked, Mode, Protocol, Request};
use crate::ipc::{ErrorInfo, IpcEvent};
use crate::platform::access::{self, HelperPipe};

/// In a debug build only (the tests'): the file names are written to in place of the system's hosts
/// file, by a helper started without administrator rights and without the prompt.
const TEST_HOSTS_ENV: &str = "MAGICPIPES_TEST_UP_HOSTS";

fn test_hosts() -> Option<PathBuf> {
    if cfg!(debug_assertions) { std::env::var_os(TEST_HOSTS_ENV).filter(|p| !p.is_empty()).map(PathBuf::from) } else { None }
}

fn hosts_path() -> io::Result<PathBuf> {
    match test_hosts() {
        Some(path) => Ok(path),
        None => access::hosts_path(),
    }
}

// ---- the helper, with administrator rights ------------------------------------------------------

/// Held while the hosts file is rewritten, and from the moment the session ends until the process
/// does, so no request adds names after they were taken out.
static WRITING: Mutex<()> = Mutex::new(());

fn writing() -> MutexGuard<'static, ()> {
    WRITING.lock().unwrap_or_else(|e| e.into_inner())
}

/// Rewrites the hosts file's block to hold `entries` (none: no block), if that changes anything.
/// Refused when the hosts file isn't a regular file, is larger than [`hosts::MAX_HOSTS`], or can't
/// be replaced: the apps still work by address. A computer without a hosts file gets one.
fn write_names(entries: &[(Ipv4Addr, String)]) -> io::Result<()> {
    let path = hosts_path()?;
    let text = match access::read_regular(&path, hosts::MAX_HOSTS) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let new = hosts::with_block(&text, entries);
    if new == text {
        return Ok(());
    }
    if new.len() as u64 > hosts::MAX_HOSTS {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the hosts file would be too large"));
    }
    access::replace_regular(&path, &new)
}

fn handle(request: Checked) -> Answer {
    let _held = writing();
    match request {
        Checked::Hello => Answer { mode: Some(Mode::Names), ..Answer::ok() },
        Checked::Names(entries) => match write_names(&entries) {
            Ok(()) => Answer::ok(),
            Err(e) => Answer::refused(e.to_string()),
        },
        Checked::Undo => {
            let _ = write_names(&[]);
            Answer::ok()
        }
        Checked::AddAddress(_) | Checked::RemoveAddress(_) | Checked::Listen(..) | Checked::Redirects(_) => Answer::refused("on Windows the helper only writes names"),
    }
}

/// The session is ending (logging off, shutting down, the helper's console closed): the block
/// comes out, and nothing goes in again.
fn ended() {
    let held = writing();
    let _ = write_names(&[]);
    std::mem::forget(held);
}

/// `magicpipes up-helper`: connects to the pipe named `pipe` and serves requests on it until it
/// closes, then takes its block out. It writes names only under `domains`, the ones the person
/// approved. It has no console anyone sees, so its exit status says why it ended.
pub fn main(domains: Vec<String>, pipe: Option<String>) -> ExitCode {
    let exit = |code: i32| ExitCode::from(code as u8);
    let Some(pipe) = pipe.filter(|p| rules::valid_pipe(p)) else {
        eprintln!("magicpipes up-helper: --pipe must name the pipe `magicpipes up` gives it");
        return exit(rules::EXIT_USAGE);
    };
    if !access::is_elevated() && test_hosts().is_none() {
        eprintln!("magicpipes up-helper: it needs administrator rights; `magicpipes up` starts it through the Windows prompt");
        return exit(rules::EXIT_NOT_ROOT);
    }
    if !rules::valid_domains(&domains) {
        eprintln!("magicpipes up-helper: each --domain must be a domain names can be made under, at most {}, none twice", rules::MAX_DOMAINS);
        return exit(rules::EXIT_USAGE);
    }
    let Ok(mut stream) = access::open_pipe(&pipe) else {
        eprintln!("magicpipes up-helper: the pipe `magicpipes up` gave isn't there");
        return exit(rules::EXIT_NO_SOCKET);
    };
    if access::on_end_signal(ended).is_err() {
        eprintln!("magicpipes up-helper: can't watch for the session ending");
        return exit(1);
    }
    {
        let _held = writing();
        let _ = write_names(&[]);
    }
    let code = serve(&mut stream, &domains, handle);
    let _held = writing();
    let _ = write_names(&[]);
    exit(code)
}

/// Answers requests until the pipe closes (0), or a line longer than allowed
/// ([`rules::EXIT_TOO_LONG`]).
fn serve(stream: &mut (impl Read + Write), domains: &[String], mut handle: impl FnMut(Checked) -> Answer) -> i32 {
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
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return 0,
                Ok(n) => pending.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            }
        };
        if line.len() > rules::MAX_LINE {
            return rules::EXIT_TOO_LONG;
        }
        let answer = match rules::check(&line, domains) {
            Ok(request) => handle(request),
            Err(why) => Answer::refused(why),
        };
        let mut text = serde_json::to_vec(&answer).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
        text.push(b'\n');
        if stream.write_all(&text).and_then(|()| stream.flush()).is_err() {
            return 0;
        }
    }
}

// ---- the client's end ---------------------------------------------------------------------------

/// How long the command may take to start the helper once the agent asks: the prompt waits for the
/// person.
const HELPER_WITHIN: Duration = Duration::from_secs(330);
/// How long a helper that was started has to connect to its pipe.
const CONNECT_WITHIN: Duration = Duration::from_secs(30);
/// How long a helper has to answer before it is trusted with anything.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long any other request may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

fn unavailable(message: impl Into<String>) -> ErrorInfo {
    ErrorInfo::new(ErrorCode::AdminUnavailable, message)
}

/// A running helper, at the other end of the pipe this process made.
pub struct Helper {
    pipe: Arc<HelperPipe>,
    calls: tokio::sync::Mutex<Calls>,
    /// A call has sent its request and waits for the answer: a line that comes otherwise is one
    /// nobody asked for.
    waiting: Arc<AtomicBool>,
    /// The helper's end closed, or it sent something nobody asked for.
    gone: CancellationToken,
}

struct Calls {
    answers: mpsc::Receiver<Vec<u8>>,
    /// A call failed: the answer it waited for may still arrive and would be taken for the next
    /// one's, so no more calls are made.
    dead: bool,
}

/// Reads the helper's lines for as long as the pipe is open, handing each to the call that waits
/// for it.
async fn read_answers(pipe: Arc<HelperPipe>, waiting: Arc<AtomicBool>, answers: mpsc::Sender<Vec<u8>>, gone: CancellationToken) {
    let _ended = gone.drop_guard();
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = vec![0u8; 4096];
    loop {
        while let Some(i) = pending.iter().position(|&b| b == b'\n') {
            let rest = pending.split_off(i + 1);
            let line = std::mem::replace(&mut pending, rest);
            if !waiting.swap(false, Ordering::SeqCst) || answers.try_send(line).is_err() {
                return;
            }
        }
        if pending.len() > rules::MAX_LINE || pipe.readable().await.is_err() {
            return;
        }
        match pipe.try_read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => pending.extend_from_slice(chunk.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
    }
}

async fn write_all(pipe: &HelperPipe, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        pipe.writable().await?;
        match pipe.try_write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => data = data.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl Helper {
    /// The helper that connects to `pipe` within [`CONNECT_WITHIN`]: it must answer as the helper
    /// does before anything else is sent to it.
    async fn adopt(pipe: HelperPipe) -> Result<Helper, ErrorInfo> {
        match tokio::time::timeout(CONNECT_WITHIN, pipe.connect()).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(unavailable(format!("the helper didn't connect: {e}"))),
            Err(_) => return Err(unavailable("the helper was started but didn't connect. Use --no-names to connect without names")),
        }
        let pipe = Arc::new(pipe);
        let (waiting, gone) = (Arc::new(AtomicBool::new(false)), CancellationToken::new());
        let (tx, answers) = mpsc::channel(1);
        tokio::spawn(read_answers(pipe.clone(), waiting.clone(), tx, gone.clone()));
        let helper = Helper { pipe, calls: tokio::sync::Mutex::new(Calls { answers, dead: false }), waiting, gone };
        match helper.call_with(&Request::Hello {}, HELLO_TIMEOUT).await {
            Ok(answer) if answer.ok && answer.mode == Some(Mode::Names) => Ok(helper),
            Ok(_) => Err(unavailable("what connected as the helper didn't answer as the helper does")),
            Err(e) => Err(unavailable(format!("the helper didn't answer: {e}"))),
        }
    }

    /// Sends one request and reads its answer. After an error (a timeout included), every later
    /// call fails at once.
    async fn call_with(&self, request: &Request, timeout: Duration) -> io::Result<Answer> {
        let mut calls = self.calls.lock().await;
        if calls.dead {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "the helper stopped answering earlier"));
        }
        // Refused before anything is sent: the conversation is still in step.
        let mut line = serde_json::to_vec(request).map_err(io::Error::other)?;
        if line.len() > rules::MAX_LINE {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "the request would be too long"));
        }
        line.push(b'\n');
        let exchange = async {
            self.waiting.store(true, Ordering::SeqCst);
            write_all(&self.pipe, &line).await?;
            let answer = calls.answers.recv().await.ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the helper ended"))?;
            serde_json::from_slice::<Answer>(&answer).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "an answer the helper doesn't give"))
        };
        let result = tokio::time::timeout(timeout, exchange).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        self.waiting.store(false, Ordering::SeqCst);
        calls.dead = result.is_err();
        result
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        // The helper sees its pipe close, which has it take its block out and end.
        let _ = self.pipe.disconnect();
    }
}

// What the rest of `up` asks of a helper: the same on every system.
impl Helper {
    /// Here the helper only writes names, and the agent listens itself.
    pub fn mode(&self) -> Mode {
        Mode::Names
    }

    /// Sends `request`; an answer that refuses it is an error carrying the helper's reason.
    pub async fn ask(&self, request: Request) -> Result<(), String> {
        match self.call_with(&request, CALL_TIMEOUT).await {
            Ok(answer) if answer.ok => Ok(()),
            Ok(answer) => Err(answer.error.unwrap_or_else(|| "refused".into())),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Never asked here: nothing needs administrator rights to listen.
    pub async fn listen(&self, _: Ipv4Addr, _: u16, _: Protocol) -> Result<io::Result<Listener>, String> {
        Err("on Windows the helper only writes names".into())
    }

    /// Resolves once the helper's end has closed (it ended, however), or it sent something nobody
    /// asked for.
    pub async fn gone(&self) {
        self.gone.cancelled().await
    }

    /// Asks the helper to take its block out and closes the pipe (which also makes it do that, and
    /// end). Whether the helper answers or has gone already is all the same: either way the block
    /// is out. Whether it said so.
    pub async fn release(&self) -> bool {
        let undone = matches!(self.call_with(&Request::Undo {}, CALL_TIMEOUT).await, Ok(answer) if answer.ok);
        let _ = self.pipe.disconnect();
        undone
    }

    /// In the agent: makes the helper's pipe, asks the command attached on `stream` to start the
    /// helper on it, and takes the helper that connects, once it answers as one. The command sends
    /// one byte when the person has let it start, and closes the connection when they haven't; it
    /// may take [`HELPER_WITHIN`].
    pub async fn receive(stream: &mut crate::platform::IpcConn, domains: Vec<String>) -> Result<Helper, ErrorInfo> {
        use tokio::io::AsyncReadExt;
        let gone = |e: io::Error| unavailable(format!("the command didn't start the helper: {e}"));
        let (name, pipe) = access::helper_pipe(rules::PIPE_PREFIX).map_err(|e| unavailable(format!("can't set up the helper: {e}")))?;
        let event = IpcEvent::Helper { domain: domains.first().cloned(), domains, pipe: Some(name) };
        crate::ipc::write_line(stream, &event).await.map_err(gone)?;
        let mut byte = [0u8; 1];
        match tokio::time::timeout(HELPER_WITHIN, stream.read(&mut byte)).await {
            Ok(Ok(1)) => {}
            Ok(Ok(_)) => return Err(gone(io::Error::new(io::ErrorKind::UnexpectedEof, "it closed the connection"))),
            Ok(Err(e)) => return Err(gone(e)),
            Err(_) => return Err(gone(io::ErrorKind::TimedOut.into())),
        }
        Helper::adopt(pipe).await
    }
}

/// A helper this process started, to wait for at the end.
pub enum Started {
    /// With administrator rights, through the prompt.
    Elevated(access::Elevated),
    /// As it is (the tests').
    Plain(std::process::Child),
}

impl Started {
    fn has_ended(&mut self) -> bool {
        match self {
            Started::Elevated(process) => process.try_wait().is_some(),
            Started::Plain(child) => !matches!(child.try_wait(), Ok(None)),
        }
    }
}

/// Starts the helper to connect to `pipe`, allowed to write names under `domains`: through the
/// system's prompt, which waits for the person.
async fn start(domains: &[String], pipe: &str) -> Result<Started, ErrorInfo> {
    let exe = magicpipes_core::upgrade::exe().ok_or_else(|| unavailable("can't tell where this program is, to run its helper"))?;
    let mut args = vec!["up-helper".to_string(), "--pipe".to_string(), pipe.to_string()];
    for d in domains {
        args.extend(["--domain".to_string(), d.clone()]);
    }
    let started = tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        if test_hosts().is_some() {
            return access::spawn_hidden(exe, &args).map(Started::Plain).map_err(access::NotElevated::Failed);
        }
        access::spawn_elevated(exe, &args).map(Started::Elevated)
    })
    .await;
    match started {
        Ok(Ok(started)) => Ok(started),
        Ok(Err(access::NotElevated::Declined)) => Err(unavailable("administrator rights were refused (the Windows prompt was answered No). Use --no-names to connect without names")),
        Ok(Err(access::NotElevated::Failed(e))) => Err(unavailable(format!("can't start the helper with administrator rights: {e}. Use --no-names to connect without names"))),
        Err(e) => Err(unavailable(format!("can't start the helper: {e}"))),
    }
}

/// In the command, when the agent asks: starts the helper, allowed to write names under `domains`,
/// to connect to the agent's `pipe`, and tells the agent on `w` that it is started. Returns the
/// helper, to wait for at the end.
pub async fn hand_to_agent(w: &mut crate::platform::IpcClientWrite, domains: &[String], pipe: Option<&str>) -> Result<Option<Started>, ErrorInfo> {
    use tokio::io::AsyncWriteExt;
    let pipe = pipe.filter(|p| rules::valid_pipe(p)).ok_or_else(|| unavailable("the agent didn't say where its helper connects"))?;
    let started = start(domains, pipe).await?;
    let told = async {
        w.write_all(b"h").await?;
        w.flush().await
    };
    told.await.map_err(super::unavailable)?;
    Ok(Some(started))
}

/// `magicpipes down`, after the agent went down (or with none running): clears a block that a
/// killed agent or helper left, starting a helper (and so asking the person) only if there is one.
/// Whether anything was cleared.
pub async fn clear_what_was_left() -> Result<bool, ErrorInfo> {
    let left = || hosts_path().and_then(|path| access::read_regular(&path, hosts::MAX_HOSTS)).is_ok_and(|text| hosts::has_block(&text));
    if !tokio::task::spawn_blocking(left).await.unwrap_or(false) {
        return Ok(false);
    }
    let (name, pipe) = access::helper_pipe(rules::PIPE_PREFIX).map_err(|e| unavailable(format!("can't set up the helper: {e}")))?;
    let started = start(&[], &name).await?;
    // A helper clears what was left before it answers; its undo says so.
    let helper = Helper::adopt(pipe).await?;
    helper.release().await;
    drop(helper);
    wait_for(Some(started)).await;
    Ok(true)
}

/// Waits a while for the helper to end, after the agent let it go.
pub async fn wait_for(started: Option<Started>) {
    let Some(mut started) = started else { return };
    let _ = tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < deadline && !started.has_ended() {
            std::thread::sleep(Duration::from_millis(20));
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a client writes, then end of file; and what the helper answered.
    struct Script {
        input: io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn run(input: &[u8], domains: &[&str]) -> (i32, Vec<Answer>, Vec<Checked>) {
        let mut script = Script { input: io::Cursor::new(input.to_vec()), output: Vec::new() };
        let domains: Vec<String> = domains.iter().map(|d| d.to_string()).collect();
        let mut asked = Vec::new();
        let code = serve(&mut script, &domains, |request| {
            asked.push(request.clone());
            match request {
                Checked::Hello => Answer { mode: Some(Mode::Names), ..Answer::ok() },
                _ => Answer::ok(),
            }
        });
        let answers = script.output.split(|&b| b == b'\n').filter(|l| !l.is_empty()).map(|l| serde_json::from_slice(l).unwrap()).collect();
        (code, answers, asked)
    }

    /// The helper's loop, with nothing written anywhere: each line is checked and answered, and the
    /// end of its pipe ends it.
    #[test]
    fn the_helper_answers_each_line_and_ends_with_its_pipe() {
        let input = b"{\"op\":\"hello\"}\n{\"op\":\"nonsense\"}\n\
            {\"op\":\"names\",\"entries\":[{\"address\":\"127.77.0.12\",\"name\":\"db.t.example.com\"}]}\n\
            {\"op\":\"names\",\"entries\":[{\"address\":\"127.0.0.1\",\"name\":\"db.t.example.com\"}]}\n\
            {\"op\":\"names\",\"entries\":[{\"address\":\"127.77.0.12\",\"name\":\"login.example.org\"}]}\n\
            {\"op\":\"undo\"}\n{\"op\":\"hello\"}";
        let (code, answers, asked) = run(input, &["t.example.com"]);
        assert_eq!(code, 0, "end of file ends it");
        let ok: Vec<bool> = answers.iter().map(|a| a.ok).collect();
        assert_eq!(ok, [true, false, true, false, false, true], "a line without its end isn't a request");
        assert_eq!(answers[0].mode, Some(Mode::Names));
        assert!(answers[3].error.as_deref().unwrap().contains("127.77.0.0/16") && answers[4].error.as_deref().unwrap().contains("t.example.com"));
        // Only what passed the checks reached the part that writes.
        assert_eq!(asked, [Checked::Hello, Checked::Names(vec![("127.77.0.12".parse().unwrap(), "db.t.example.com".into())]), Checked::Undo]);
        // Without a domain, no names at all.
        let (_, answers, asked) = run(b"{\"op\":\"names\",\"entries\":[{\"address\":\"127.77.0.12\",\"name\":\"db.t.example.com\"}]}\n", &[]);
        assert!(!answers[0].ok && asked.is_empty());
    }

    #[test]
    fn a_line_too_long_ends_the_helper() {
        let (code, answers, asked) = run(&vec![b'x'; 2 * rules::MAX_LINE], &[]);
        assert_eq!((code, answers.len(), asked.len()), (rules::EXIT_TOO_LONG, 0, 0));
    }

    /// What the helper is asked for besides names it refuses, and it writes nothing for them.
    #[test]
    fn the_helper_only_writes_names() {
        for request in [
            Checked::AddAddress("127.77.0.12".parse().unwrap()),
            Checked::RemoveAddress("127.77.0.12".parse().unwrap()),
            Checked::Listen("127.77.0.12:22".parse().unwrap(), Protocol::Tcp),
            Checked::Redirects(Vec::new()),
        ] {
            let answer = handle(request);
            assert!(!answer.ok && answer.error.unwrap().contains("only writes names"));
        }
    }

    /// A real pipe and the helper's loop on its other end: the agent's side greets it, is answered,
    /// hears when it ends, and never takes a late answer for another call's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_helper_on_its_pipe_is_greeted_and_watched() {
        let serve_on = |name: String, answer: fn(Checked) -> Answer| {
            std::thread::spawn(move || {
                let mut stream = access::open_pipe(&name).unwrap();
                serve(&mut stream, &["t.example.com".to_string()], answer)
            })
        };
        let names_mode = |request: Checked| match request {
            Checked::Hello => Answer { mode: Some(Mode::Names), ..Answer::ok() },
            Checked::Names(entries) if entries.len() == 1 => Answer::refused("not this one"),
            _ => Answer::ok(),
        };
        let (name, pipe) = access::helper_pipe(rules::PIPE_PREFIX).unwrap();
        assert!(rules::valid_pipe(&name), "{name}");
        let served = serve_on(name, names_mode);
        let helper = Helper::adopt(pipe).await.unwrap();
        assert_eq!(helper.mode(), Mode::Names);
        assert!(helper.ask(Request::Names { entries: Vec::new() }).await.is_ok());
        let one = Request::Names { entries: vec![rules::NameEntry { address: "127.77.0.12".into(), name: "db.t.example.com".into() }] };
        assert_eq!(helper.ask(one).await.unwrap_err(), "not this one");
        assert_eq!(helper.ask(Request::AddAddress { address: "10.0.0.1".into() }).await.unwrap_err(), "10.0.0.1 isn't an address in 127.77.0.0/16 that an app may have");
        // Not gone while it answers.
        assert!(tokio::time::timeout(Duration::from_millis(200), helper.gone()).await.is_err());
        assert!(helper.release().await, "it said it took everything out");
        tokio::time::timeout(Duration::from_secs(5), helper.gone()).await.expect("the end of its pipe is seen");
        assert_eq!(served.join().unwrap(), 0, "the pipe closing ends the helper");
        assert!(!helper.release().await, "gone already, which is no error");

        // Something that answers, but not as this helper does.
        let (name, pipe) = access::helper_pipe(rules::PIPE_PREFIX).unwrap();
        let served = serve_on(name, |_| Answer { mode: Some(Mode::Listen), ..Answer::ok() });
        let e = Helper::adopt(pipe).await.err().unwrap();
        assert!(e.message.contains("didn't answer as the helper does"), "{e}");
        assert_eq!(served.join().unwrap(), 0);

        // A helper that ends on its own is noticed without a call.
        let (name, pipe) = access::helper_pipe(rules::PIPE_PREFIX).unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = access::open_pipe(&name).unwrap();
            let mut hello = [0u8; 64];
            let n = stream.read(&mut hello).unwrap();
            assert_eq!(&hello[..n], b"{\"op\":\"hello\"}\n");
            stream.write_all(b"{\"ok\":true,\"mode\":\"names\"}\n").unwrap();
            stream
        });
        let helper = Helper::adopt(pipe).await.unwrap();
        let mut stream = client.join().unwrap();
        // A line nobody asked for ends the conversation: it is never the next call's answer.
        stream.write_all(b"{\"ok\":true}\n").unwrap();
        tokio::time::timeout(Duration::from_secs(5), helper.gone()).await.expect("a line nobody asked for");
        drop(stream);
        assert!(helper.ask(Request::Undo {}).await.is_err());
    }

    /// After a call that timed out, a late answer is never taken for the next call's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_call_that_failed_ends_the_conversation() {
        let (name, pipe) = access::helper_pipe(rules::PIPE_PREFIX).unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = access::open_pipe(&name).unwrap();
            let mut line = [0u8; 64];
            let _ = stream.read(&mut line).unwrap();
            stream.write_all(b"{\"ok\":true,\"mode\":\"names\"}\n").unwrap();
            // The next request gets its answer too late.
            let _ = stream.read(&mut line).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let _ = stream.write_all(b"{\"ok\":true}\n");
            stream
        });
        let helper = Helper::adopt(pipe).await.unwrap();
        let e = helper.call_with(&Request::Names { entries: Vec::new() }, Duration::from_millis(50)).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        let _stream = client.join().unwrap();
        let e = helper.ask(Request::Undo {}).await.unwrap_err();
        assert!(e.contains("stopped answering"), "{e}");
    }

    /// The hosts file, rewritten in place of a test file: the block goes in and comes out, and what
    /// was there stays byte for byte.
    #[test]
    fn a_file_is_replaced_keeping_what_was_there() {
        let dir = std::env::temp_dir().join(format!("mp-names-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts");
        let original = b"\xef\xbb\xbf# a comment\r\n127.0.0.1 localhost\r\n";
        std::fs::write(&path, original).unwrap();
        let with = hosts::with_block(original, &[("127.77.0.12".parse().unwrap(), "db.t.example.com".into())]);
        access::replace_regular(&path, &with).unwrap();
        assert_eq!(access::read_regular(&path, hosts::MAX_HOSTS).unwrap(), with);
        assert!(!dir.join("hosts.magicpipes").exists(), "nothing is left beside it");
        access::replace_regular(&path, &hosts::with_block(&with, &[])).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), original);
        // A file too large, a folder, and a file that isn't there.
        assert!(access::read_regular(&path, 4).is_err());
        assert!(access::read_regular(&dir, hosts::MAX_HOSTS).is_err() && access::replace_regular(&dir, b"x").is_err());
        let fresh = dir.join("none");
        assert_eq!(access::read_regular(&fresh, hosts::MAX_HOSTS).unwrap_err().kind(), io::ErrorKind::NotFound);
        access::replace_regular(&fresh, b"new").unwrap();
        assert_eq!(std::fs::read(&fresh).unwrap(), b"new");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
