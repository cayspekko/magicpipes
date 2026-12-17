//! The agent's side of `magicpipes up`: reaching apps from this computer, the agent's second role
//! beside publishing (docs/PRIVATE-CLIENT.md, "One design").
//!
//! Nothing here exists until the first `up`: then the agent reads the server's list of the apps the
//! person may reach ([`list`]), sets up each app's listener, the helper's names and redirects, and
//! serves, until it goes down. It reads the list again every [`REFRESH_EVERY`], and sooner when a
//! connection is refused as not found or a command signed in again, one read at a time and no more
//! often than every [`REFRESH_MIN`]: an app that appears gets its place, listener and name, and one
//! that goes loses them. That work is the role's own, never on a connection's way.
//!
//! It goes down when the command attached to it closes its connection (Ctrl+C, or killed), on
//! `down`, when the agent stops, or when the helper goes away; going down closes the listeners and
//! the connections through them, and has a live helper undo everything. When the sign-in ends it
//! stays: connections are refused, the person is told once, and an attached command signs in again.
//!
//! A new agent taking over (`takeover`) is handed the listeners, the helper's socket and the rest
//! ([`Carried`]): connections open through the old one finish there, new ones are the new one's,
//! and the attached command attaches again to the new one, which goes down if it doesn't.
//!
//! What a command or the server can make the agent hold is bounded: one `up` at a time,
//! [`rules::MAX_APPS`] apps, a list of at most [`list::MAX_LIST_BYTES`], [`connect::MAX_OPEN`]
//! connections of its own (apart from what the agent publishes), [`FATAL`] refusals and [`NOTICES`]
//! lines waiting, beyond which they are dropped rather than waited for.

use std::collections::HashSet;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, OwnedFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::Kind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;
use tokio::io::Interest;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio_util::sync::CancellationToken;

use super::book::{Book, Spot};
use super::helper::Helper;
use super::list::{self, Listed, Typed};
use super::rules::{Mode, NameEntry, Protocol, Redirect, RedirectEntry, Request};
use super::{App, Listener, port_free};
use crate::connect::{self, Link, LinkOptions, Say, Serving};
use crate::ipc::{self, ErrorInfo, IpcEvent, UpRequest};
use crate::platform::access;

/// The open-file limit the agent asks for at its first `up`: a listener per app, plus connections.
const OPEN_FILES: u64 = 4096;
/// How long the command may take to start the helper once asked: `sudo` may ask for a password.
const HELPER_WITHIN: Duration = Duration::from_secs(330);
/// How long one line to the attached command may take before the command is taken as gone.
const WRITE_WITHIN: Duration = Duration::from_secs(10);
/// Lines waiting for the attached command; more are dropped.
const NOTICES: usize = 64;
/// Refusals from connections waiting to be looked at; more are dropped, as they say the same.
const FATAL: usize = 16;
/// How often the list is read again while up.
pub const REFRESH_EVERY: Duration = Duration::from_secs(30);
/// The least time between two reads of the list, however often one is asked for.
pub const REFRESH_MIN: Duration = Duration::from_secs(10);
/// How long a new agent that took over waits for the command to attach to it again.
const REJOIN_WITHIN: Duration = Duration::from_secs(10);
/// How long `down` may hold the agent while it clears what a killed one left, `sudo` included.
const HOLD_WITHIN: Duration = Duration::from_secs(600);
/// How long the agent waits for going down when it stops.
const DOWN_WITHIN: Duration = Duration::from_secs(45);
/// The most a carried state may be, on the take-over channel.
pub const MAX_CARRIED: usize = 1 << 20;
/// How the listeners (`up-0`, `up-1`…) and the helper's socket (`up-helper`) are named when
/// handed to a new agent.
pub const FD_PREFIX: &str = "up-";
const FD_HELPER: &str = "helper";

#[derive(Default)]
enum Slot {
    #[default]
    Down,
    /// Setting up: cancelling the token stops it.
    Starting(CancellationToken),
    /// `down` holds it while it clears what a killed agent left.
    Held,
    Up(Arc<Running>),
}

/// The agent's reaching role: down, or one `up`.
pub struct Reach {
    slot: Mutex<Slot>,
    /// Whether it's down, for whoever waits for that.
    down: watch::Sender<bool>,
    /// Connections still open through an `up` handed to a new agent, which this one lets finish.
    draining: Mutex<Option<(Arc<Semaphore>, CancellationToken)>>,
}

impl Default for Reach {
    fn default() -> Self {
        Self { slot: Mutex::default(), down: watch::Sender::new(true), draining: Mutex::default() }
    }
}

/// A refusal from one app's connection: its name, and the error.
type Refusal = (Arc<str>, ErrorInfo);

/// An `up` that's up.
struct Running {
    server: String,
    /// The domain the person approved for names, when names are made: the server must keep saying
    /// it, or the list isn't followed.
    domain: Option<String>,
    /// The names typed, which narrow the list (as typed, for a new agent taking over).
    names: Vec<String>,
    filter: Vec<Typed>,
    since: i64,
    admin: bool,
    detach: bool,
    link: Arc<Link>,
    helper: Option<Helper>,
    apps: Mutex<Vec<Entry>>,
    /// Connections and UDP flows open through it ([`connect::MAX_OPEN`]).
    open: Arc<Semaphore>,
    /// Ends the connections open through it.
    ended: CancellationToken,
    /// Asks it to go down, for [`why`](Self::why) if set.
    down: CancellationToken,
    why: Mutex<Option<ErrorInfo>>,
    /// Asks it to stop accepting, its connections left to finish: a new agent took over.
    moved: CancellationToken,
    /// Once moved: the attached command was told so (or there was none to tell). The agent before
    /// doesn't exit until then, or the command would read the end of its connection instead.
    told: CancellationToken,
    /// The attached command's lines.
    attached: Arc<Mutex<Option<mpsc::Sender<IpcEvent>>>>,
    /// A new agent that took over waits for the command to attach again, and how serving ends,
    /// for when it does.
    awaiting: AtomicBool,
    finished: Mutex<Option<Finished>>,
    /// Asks for the list to be read again soon.
    refresh: Notify,
    /// The sign-in ended: connections are refused until a new pass is read.
    signed_out: AtomicBool,
    /// A domain or list the server gave that wasn't followed, so it's said once.
    refused: Mutex<Option<String>>,
    /// Whom the server says the list is for (its last answer's `as`).
    as_whom: Mutex<Option<String>>,
    /// Where each app's listener reports a refusal that may end it ([`connect::ends_serving`]).
    fatal: mpsc::Sender<Refusal>,
    fatal_rx: Mutex<Option<mpsc::Receiver<Refusal>>>,
}

struct Entry {
    app: App,
    /// Ends its listener (the connections through it end with the `up`).
    stop: CancellationToken,
    /// Another descriptor for its listener, while it's open, to hand to a new agent taking over.
    handed: Option<OwnedFd>,
}

/// Why it went down, for the attached command: nothing if it was asked to.
type Ending = Option<ErrorInfo>;

fn busy() -> ErrorInfo {
    ErrorInfo::new(ErrorCode::Busy, "magicpipes up is already running; run magicpipes down first")
}

/// What a new `Running` starts with, apart from its apps.
struct Start {
    server: String,
    domain: Option<String>,
    names: Vec<String>,
    since: i64,
    detach: bool,
    link: Arc<Link>,
    helper: Option<Helper>,
    down: CancellationToken,
    awaiting: bool,
}

impl Running {
    fn new(s: Start, entries: Vec<Entry>) -> Arc<Self> {
        let (fatal, fatal_rx) = mpsc::channel(FATAL);
        // Checked when they were typed; anything a new agent can't read again narrows nothing.
        let filter = list::typed(&s.names).unwrap_or_default();
        Arc::new(Running {
            server: s.server,
            domain: s.domain,
            names: s.names,
            filter,
            since: s.since,
            admin: s.helper.is_some(),
            detach: s.detach,
            link: s.link,
            helper: s.helper,
            apps: Mutex::new(entries),
            open: Arc::new(Semaphore::new(connect::MAX_OPEN)),
            ended: CancellationToken::new(),
            down: s.down,
            why: Mutex::default(),
            moved: CancellationToken::new(),
            told: CancellationToken::new(),
            attached: Arc::default(),
            awaiting: AtomicBool::new(s.awaiting),
            finished: Mutex::default(),
            refresh: Notify::new(),
            signed_out: AtomicBool::new(false),
            refused: Mutex::default(),
            as_whom: Mutex::default(),
            fatal,
            fatal_rx: Mutex::new(Some(fatal_rx)),
        })
    }

    fn notice(&self, text: String) {
        notify(&self.attached, text);
    }

    /// Whether names are made: with the helper, under the domain the person approved.
    fn names_wanted(&self) -> bool {
        self.helper.is_some() && self.domain.is_some()
    }

    fn listed(&self) -> Value {
        let apps: Vec<Value> = self.apps.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|e| e.app.json()).collect();
        let mut v = json!({ "server": self.server, "domain": self.domain, "signed_in": !self.signed_out.load(Ordering::SeqCst), "apps": apps });
        if let Some(a) = self.as_whom.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            v["as"] = json!(a);
        }
        v
    }

    /// Serves one app's listener on its own task until `stop`, or the `up` ends.
    fn serve_app(self: &Arc<Self>, label: &str, listener: Listener, stop: CancellationToken) {
        let attached = self.attached.clone();
        let say = Say(Arc::new(move |text| notify(&attached, text)));
        let s = Serving { link: self.link.clone(), name: label.into(), open: self.open.clone(), fatal: self.fatal.clone(), named: true, say, ended: self.ended.clone() };
        tokio::spawn(async move {
            let serve = async move {
                match listener {
                    Listener::Tcp(l) => connect::serve_tcp(s, l).await,
                    Listener::Udp(u) => connect::serve_udp(s, u).await,
                }
            };
            tokio::select! {
                _ = serve => {}
                _ = stop.cancelled() => {}
            }
        });
    }

    /// The sign-in ended: said once, and an attached command offers to sign in again.
    fn signed_out(&self) {
        if !self.signed_out.swap(true, Ordering::SeqCst) {
            tracing::info!("magicpipes up: the sign-in ended; connections are refused until a new one");
            let text = if self.link.token_was_refused() {
                "The server refused the API token, so connections are refused; run magicpipes up again with a valid one.".to_string()
            } else {
                "Your sign-in has ended, so connections are refused until you sign in again with magicpipes up.".to_string()
            };
            if let Some(tx) = self.attached.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                let _ = tx.try_send(IpcEvent::Notice { text, sign_in: self.link.carried().1.is_none() });
            }
        }
    }

    /// Something the server gave that isn't followed, said once until it changes.
    fn refuse(&self, why: String) {
        let mut said = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        if said.as_deref() != Some(why.as_str()) {
            tracing::warn!(%why, "magicpipes up: the server's list wasn't followed");
            *said = Some(why.clone());
            drop(said);
            self.notice(why);
        }
    }
}

/// A line for the attached command, if one is, and if it keeps up; else dropped.
fn notify(attached: &Mutex<Option<mpsc::Sender<IpcEvent>>>, text: String) {
    if let Some(tx) = attached.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = tx.try_send(IpcEvent::Notice { text, sign_in: false });
    }
}

impl Reach {
    fn set(&self, slot: Slot) {
        let down = matches!(slot, Slot::Down);
        *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = slot;
        self.down.send_replace(down);
    }

    fn running(&self) -> Option<Arc<Running>> {
        match &*self.slot.lock().unwrap_or_else(|e| e.into_inner()) {
            Slot::Up(r) => Some(r.clone()),
            _ => None,
        }
    }

    /// Whether it's down: not up, not starting, not held by `down`.
    pub fn is_down(&self) -> bool {
        *self.down.borrow()
    }

    /// The `up` part of `list`: where the apps are, or `null`.
    pub fn listed(&self) -> Value {
        match self.running() {
            Some(r) => {
                let mut v = r.listed();
                v["since"] = json!(magicpipes_core::rfc3339(r.since));
                v
            }
            None => Value::Null,
        }
    }

    /// The `up` part of `status`: whether up, from which server, since when, how many apps, whether
    /// the sign-in still holds, and whether a command is attached; or `null`.
    pub fn status(&self) -> Value {
        match self.running() {
            Some(r) => {
                let apps = r.apps.lock().unwrap_or_else(|e| e.into_inner()).len();
                let attached = r.attached.lock().unwrap_or_else(|e| e.into_inner()).is_some();
                let signed_in = !r.signed_out.load(Ordering::SeqCst);
                // The pass in use, as this agent holds it: an API token's, or the sign-in's.
                let until = r.link.pass_ends().filter(|_| signed_in).map(magicpipes_core::rfc3339);
                let mut v = json!({
                    "server": r.server,
                    "since": magicpipes_core::rfc3339(r.since),
                    "apps": apps,
                    "signed_in": signed_in,
                    "signed_in_until": until,
                    "attached": attached,
                    "detached": r.detach,
                    "admin": r.admin,
                });
                if let Some(a) = r.as_whom.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                    v["as"] = json!(a);
                }
                v
            }
            None => Value::Null,
        }
    }

    /// What the old agent's drain waits for after handing `up` on: the connections still open
    /// through it, and one more until the attached command has been told it moved (within
    /// [`WRITE_WITHIN`], so a command that doesn't read holds nothing up for longer).
    pub fn draining(&self) -> usize {
        self.draining.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(0, |(open, told)| {
            connect::MAX_OPEN.saturating_sub(open.available_permits()) + usize::from(!told.is_cancelled())
        })
    }

    /// Goes down, whatever it's doing, and waits a while for that (the agent stopping).
    pub async fn stop(&self) {
        match &*self.slot.lock().unwrap_or_else(|e| e.into_inner()) {
            Slot::Up(r) => {
                *r.why.lock().unwrap_or_else(|e| e.into_inner()) = Some(stopping());
                r.down.cancel();
            }
            Slot::Starting(t) => t.cancel(),
            Slot::Held | Slot::Down => return,
        }
        let mut rx = self.down.subscribe();
        let _ = tokio::time::timeout(DOWN_WITHIN, rx.wait_for(|d| *d)).await;
    }

    /// `Down`: goes down and answers once it has (names, addresses, redirects and listeners gone).
    /// With `hold`, takes no `up` until `stream` closes. It answers an error, so the command clears
    /// nothing, when it's still up after [`DOWN_WITHIN`], or when it can't hold: a helper clears
    /// for the whole computer, so one started to clear would take a live `up`'s names away.
    pub async fn down(&self, hold: bool, stream: UnixStream) {
        let stopping = match &*self.slot.lock().unwrap_or_else(|e| e.into_inner()) {
            Slot::Up(r) => {
                r.down.cancel();
                true
            }
            Slot::Starting(t) => {
                t.cancel();
                true
            }
            Slot::Held => false,
            Slot::Down => false,
        };
        let mut rx = self.down.subscribe();
        let went = !stopping || tokio::time::timeout(DOWN_WITHIN, rx.wait_for(|d| *d)).await.is_ok();
        let (mut r, mut w) = stream.into_split();
        // Held only if nothing else took it meanwhile.
        let held = hold && {
            let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            match *slot {
                Slot::Down => {
                    *slot = Slot::Held;
                    self.down.send_replace(false);
                    true
                }
                _ => false,
            }
        };
        let answer = if !went {
            IpcEvent::Error(ErrorInfo::new(
                ErrorCode::Busy,
                format!("magicpipes up didn't finish going down within {} s; nothing was cleared. Run magicpipes down again", DOWN_WITHIN.as_secs()),
            ))
        } else if hold && !held {
            IpcEvent::Error(ErrorInfo::new(ErrorCode::Busy, "another magicpipes down or up is under way; nothing was cleared. Try again in a moment"))
        } else {
            IpcEvent::Ok { data: json!({ "stopped": stopping, "pid": std::process::id() }) }
        };
        let _ = tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &answer)).await;
        if held {
            let mut sink = [0u8; 64];
            let _ = tokio::time::timeout(HOLD_WITHIN, async {
                while matches!(r.read(&mut sink).await, Ok(n) if n > 0) {}
            })
            .await;
            self.set(Slot::Down);
        }
    }

    /// `Up`, from a command: goes up and stays attached to it, or attaches again after a take-over.
    /// `stream` is the command's connection, with nothing read from it past the request.
    pub async fn up(self: &Arc<Self>, req: UpRequest, mut stream: UnixStream, shutdown: CancellationToken) {
        if req.rejoin {
            return self.rejoin(stream).await;
        }
        let token = CancellationToken::new();
        let refused = {
            let mut slot = self.slot.lock().unwrap_or_else(|e| e.into_inner());
            match *slot {
                Slot::Down => {
                    *slot = Slot::Starting(token.clone());
                    self.down.send_replace(false);
                    false
                }
                _ => true,
            }
        };
        if refused {
            let (_, mut w) = stream.into_split();
            let _ = tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &IpcEvent::Error(busy()))).await;
            return;
        }
        let detach = req.detach;
        // The helper, once the command has handed it: let go here if setting up doesn't finish,
        // however it ends.
        let mut helper = None;
        let started = tokio::select! {
            r = set_up(req, &mut stream, &mut helper, token.clone()) => r,
            _ = token.cancelled() => Err(stopped_early()),
            _ = shutdown.cancelled() => Err(stopping()),
        };
        let (r, mut w) = stream.into_split();
        let (running, listeners, before, after) = match started {
            Ok(v) => v,
            Err(e) => {
                if let Some(h) = &helper {
                    let_go(h).await;
                }
                drop(helper);
                self.set(Slot::Down);
                let _ = tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &IpcEvent::Error(e))).await;
                return;
            }
        };
        // Until the first line that can't be written: the command is gone then, which asks to go
        // down, as when it closes later. `token` is the `up`'s own: a `down` from now on is seen.
        let mut writing = true;
        for text in before {
            if writing && !token.is_cancelled() {
                writing = matches!(tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &IpcEvent::Notice { text, sign_in: false })).await, Ok(Ok(())));
            }
        }
        if !writing {
            token.cancel();
        }
        let (tx, rx) = mpsc::channel(NOTICES);
        if !detach {
            *running.attached.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        }
        let up = IpcEvent::Up { data: running.listed() };
        self.set(Slot::Up(running.clone()));
        tracing::info!(apps = running.apps.lock().unwrap_or_else(|e| e.into_inner()).len(), admin = running.admin, detach, "reaching apps (up)");
        let finished = spawn_serving(self.clone(), running.clone(), listeners, shutdown.clone());
        if token.is_cancelled() || shutdown.is_cancelled() {
            // Asked to go down while it was setting up: it goes down at once, and says why.
            *running.attached.lock().unwrap_or_else(|e| e.into_inner()) = None;
            let e = match finished.await {
                Ok(Outcome::Down(Some(e))) => e,
                _ => stopped_early(),
            };
            if writing {
                let _ = tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &IpcEvent::Error(e))).await;
            }
            return;
        }
        if detach {
            // Up until `down`: the command has its list, and goes.
            let data = running.listed();
            let _ = tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &up)).await;
            for text in after {
                let _ = tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &IpcEvent::Notice { text, sign_in: false })).await;
            }
            let _ = tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &IpcEvent::Ok { data })).await;
            drop(finished);
            return;
        }
        for text in after {
            running.notice(text);
        }
        attach(running, up, rx, r, w, finished).await;
    }

    /// `Up` with `rejoin`: the command attached to the agent before this one, which took over.
    async fn rejoin(&self, stream: UnixStream) {
        let (r, mut w) = stream.into_split();
        let running = self.running().filter(|r| r.awaiting.swap(false, Ordering::SeqCst));
        let finished = running.as_ref().and_then(|r| r.finished.lock().unwrap_or_else(|e| e.into_inner()).take());
        let (Some(running), Some(finished)) = (running, finished) else {
            let e = ErrorInfo::new(ErrorCode::NotFound, "no magicpipes up waits for its command here");
            let _ = tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &IpcEvent::Error(e))).await;
            return;
        };
        let (tx, rx) = mpsc::channel(NOTICES);
        *running.attached.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        let up = IpcEvent::Up { data: running.listed() };
        tracing::info!("the command attached to magicpipes up again");
        attach(running, up, rx, r, w, finished).await;
    }

    /// Takes over the `up` the agent before this one carried (`takeover`): its listeners and
    /// helper, from descriptors handed over, and the rest from `carried`. Waits for the command to
    /// attach again if one was attached, and goes down if it doesn't.
    pub async fn restore(self: &Arc<Self>, carried: &[u8], handed: Vec<(String, OwnedFd)>, shutdown: CancellationToken) -> Result<(), ErrorInfo> {
        // Whatever isn't used is closed, so a helper is never left held open.
        let mut handed: std::collections::HashMap<String, OwnedFd> = handed.into_iter().collect();
        let c: Carried = serde_json::from_slice(carried).map_err(|e| ErrorInfo::new(ErrorCode::AgentProtocol, format!("what the agent before carried: {e}")))?;
        let fds: Vec<Option<OwnedFd>> = (0..c.apps.len()).map(|i| handed.remove(&i.to_string())).collect();
        let helper_fd = handed.remove(FD_HELPER);
        drop(handed);
        let link = link_for(Some(c.server.clone()), c.ca_pem.clone(), c.api_token.clone()).await?;
        link.adopt_pass(c.pass.clone(), c.token_refused);
        let helper = match (c.admin, helper_fd) {
            (true, Some(fd)) => Some(Helper::adopt(fd).await?),
            (true, None) => return Err(ErrorInfo::new(ErrorCode::AgentProtocol, "the helper's socket wasn't handed over")),
            (false, _) => None,
        };
        let mut entries = Vec::with_capacity(c.apps.len());
        let mut listeners = Vec::with_capacity(c.apps.len());
        for (app, fd) in c.apps.into_iter().zip(fds).take(super::rules::MAX_APPS) {
            let listener = fd.ok_or_else(|| ErrorInfo::new(ErrorCode::AgentProtocol, "a listener wasn't handed over")).and_then(|fd| {
                Listener::from_fd(fd, app.protocol).map_err(|e| ErrorInfo::new(ErrorCode::AgentProtocol, e.to_string()))
            });
            let listener = match listener {
                Ok(l) => l,
                Err(e) => {
                    if let Some(h) = &helper {
                        let_go(h).await;
                    }
                    return Err(e);
                }
            };
            entries.push(Entry { handed: listener.handed().ok(), app, stop: CancellationToken::new() });
            listeners.push(listener);
        }
        access::raise_open_files(OPEN_FILES);
        let start = Start {
            server: c.server,
            domain: c.domain,
            names: c.names,
            since: c.since,
            detach: c.detach,
            link: Arc::new(link),
            helper,
            down: CancellationToken::new(),
            awaiting: c.attached,
        };
        let running = Running::new(start, entries);
        *running.as_whom.lock().unwrap_or_else(|e| e.into_inner()) = c.as_whom.map(|a| a.chars().take(list::MAX_AS).collect());
        // A refused token stays refused here too: connections are refused, as they were.
        running.signed_out.store(c.token_refused, Ordering::SeqCst);
        self.set(Slot::Up(running.clone()));
        let finished = spawn_serving(self.clone(), running.clone(), listeners, shutdown);
        if c.attached {
            *running.finished.lock().unwrap_or_else(|e| e.into_inner()) = Some(finished);
            let waiting = running.clone();
            tokio::spawn(async move {
                tokio::time::sleep(REJOIN_WITHIN).await;
                if waiting.awaiting.swap(false, Ordering::SeqCst) {
                    tracing::info!("the command attached to magicpipes up didn't attach again; going down");
                    waiting.down.cancel();
                }
            });
        }
        tracing::info!(apps = running.apps.lock().unwrap_or_else(|e| e.into_inner()).len(), "took over magicpipes up from the agent before");
        Ok(())
    }

    /// For a new agent taking over: what it needs to carry on, and descriptors for the listeners
    /// and the helper's socket, named as [`restore`](Self::restore) takes them. `None` if down.
    /// Until [`moved`](Self::moved), this agent carries on as before.
    pub fn carry(&self) -> Result<Option<Carry>, ErrorInfo> {
        let running = match &*self.slot.lock().unwrap_or_else(|e| e.into_inner()) {
            Slot::Down => return Ok(None),
            Slot::Starting(_) | Slot::Held => return Err(ErrorInfo::new(ErrorCode::Busy, "magicpipes up or down is under way; try again in a moment")),
            Slot::Up(r) => r.clone(),
        };
        let failed = |e: std::io::Error| ErrorInfo::new(ErrorCode::UpgradeFailed, format!("handing over magicpipes up: {e}"));
        let mut fds = Vec::new();
        let mut apps = Vec::new();
        for e in running.apps.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            let Some(fd) = &e.handed else { continue };
            fds.push((format!("{FD_PREFIX}{}", apps.len()), fd.try_clone().map_err(failed)?));
            apps.push(e.app.clone());
        }
        if let Some(h) = &running.helper {
            fds.push((format!("{FD_PREFIX}{FD_HELPER}"), h.socket().map_err(failed)?));
        }
        let (ca_pem, api_token) = running.link.carried();
        let (pass, token_refused) = running.link.carried_pass();
        let c = Carried {
            server: running.server.clone(),
            ca_pem: ca_pem.map(str::to_string),
            api_token: api_token.map(str::to_string),
            domain: running.domain.clone(),
            since: running.since,
            admin: running.helper.is_some(),
            detach: running.detach,
            attached: running.attached.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            names: running.names.clone(),
            apps,
            as_whom: running.as_whom.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            pass,
            token_refused,
        };
        let text = serde_json::to_vec(&c).map_err(|e| failed(std::io::Error::other(e)))?;
        if text.len() > MAX_CARRIED {
            return Err(failed(std::io::Error::other("too much to carry")));
        }
        Ok(Some((text, fds)))
    }

    /// The new agent took over: stop accepting, leave the connections open to finish, and tell the
    /// attached command to attach to the new agent. The helper is the new agent's now.
    pub fn moved(&self) {
        if let Some(r) = self.running() {
            *self.draining.lock().unwrap_or_else(|e| e.into_inner()) = Some((r.open.clone(), r.told.clone()));
            r.moved.cancel();
        }
    }
}

/// What [`Reach::carry`] gives: the rest, as one line, and the descriptors, by name.
pub type Carry = (Vec<u8>, Vec<(String, OwnedFd)>);

/// What the agent before hands a new one taking over, on their own channel (never logged: it may
/// hold an API token).
#[derive(Serialize, Deserialize)]
struct Carried {
    server: String,
    #[serde(default)]
    ca_pem: Option<String>,
    #[serde(default)]
    api_token: Option<String>,
    #[serde(default)]
    domain: Option<String>,
    since: i64,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    detach: bool,
    /// A command was attached, which will attach again.
    #[serde(default)]
    attached: bool,
    /// The names typed, which narrow the list.
    #[serde(default)]
    names: Vec<String>,
    /// The apps open, in the order of their listeners' descriptors.
    apps: Vec<App>,
    /// Whom the list is for, as the server last said. Optional, like the next two: an agent of
    /// IPC 15 without them ignores them, or, given none, says no `as` and no `signed_in_until`
    /// until it next reads the list or trades a pass, as before.
    #[serde(default, rename = "as", skip_serializing_if = "Option::is_none")]
    as_whom: Option<String>,
    /// The pass traded for the API token, when it expires and when it was got.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pass: Option<(String, i64, i64)>,
    /// The server refused the API token: the new agent never presents it either.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    token_refused: bool,
}

/// How serving ended.
enum Outcome {
    /// Went down, saying why if it wasn't asked to.
    Down(Ending),
    /// A new agent took over.
    Moved,
}

type Finished = oneshot::Receiver<Outcome>;

/// Stays attached to the command: passes on what serving says, and goes down when the command's
/// side of the connection closes, or a line to it can't be written in time. Ends with the last
/// line: the `up` went down (`ok`, or the error), or moved to a new agent.
async fn attach(running: Arc<Running>, up: IpcEvent, mut rx: mpsc::Receiver<IpcEvent>, mut r: OwnedReadHalf, mut w: OwnedWriteHalf, mut finished: Finished) {
    let mut writing = matches!(tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &up)).await, Ok(Ok(())));
    if !writing {
        running.down.cancel();
    }
    let mut reading = true;
    let mut sink = [0u8; 64];
    loop {
        tokio::select! {
            outcome = &mut finished => {
                *running.attached.lock().unwrap_or_else(|e| e.into_inner()) = None;
                while let Ok(event) = rx.try_recv() {
                    writing = writing && matches!(tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &event)).await, Ok(Ok(())));
                }
                let last = match outcome {
                    Ok(Outcome::Moved) => IpcEvent::Moved,
                    Ok(Outcome::Down(None)) => IpcEvent::Ok { data: json!({ "stopped": true }) },
                    Ok(Outcome::Down(Some(e))) => IpcEvent::Error(e),
                    Err(_) => IpcEvent::Error(ErrorInfo::new(ErrorCode::Internal, "serving the apps ended unexpectedly")),
                };
                if writing {
                    let _ = tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &last)).await;
                }
                running.told.cancel();
                return;
            }
            Some(event) = rx.recv(), if writing => {
                if !matches!(tokio::time::timeout(WRITE_WITHIN, ipc::write_line(&mut w, &event)).await, Ok(Ok(()))) {
                    writing = false;
                    running.down.cancel();
                }
            }
            n = r.read(&mut sink), if reading => {
                // Its side closing asks to go down; a line from it says it signed in again.
                match n {
                    Ok(n) if n > 0 => running.refresh.notify_one(),
                    _ => {
                        reading = false;
                        running.down.cancel();
                    }
                }
            }
        }
    }
}

/// Serves the apps until it goes down or moves, then lets go of what it held: on going down, the
/// connections open through it, and what the helper did.
fn spawn_serving(reach: Arc<Reach>, running: Arc<Running>, listeners: Vec<Listener>, shutdown: CancellationToken) -> Finished {
    let (tx, rx) = oneshot::channel();
    {
        let entries = running.apps.lock().unwrap_or_else(|e| e.into_inner());
        let started: Vec<(String, CancellationToken)> = entries.iter().map(|e| (e.app.label.clone(), e.stop.clone())).collect();
        drop(entries);
        for ((label, stop), listener) in started.into_iter().zip(listeners) {
            running.serve_app(&label, listener, stop);
        }
    }
    tokio::spawn(async move {
        // Once handed on, it can only end as moved: the agent stopping afterwards (or anything
        // else that fires at the same moment) never makes it go down here, and the helper, the new
        // agent's now, is never let go.
        let outcome = match serve(&running, &shutdown).await {
            _ if running.moved.is_cancelled() => Outcome::Moved,
            outcome => outcome,
        };
        // Its listeners, and their other descriptors too, so nothing accepts into them any more.
        for e in running.apps.lock().unwrap_or_else(|e| e.into_inner()).iter_mut() {
            e.stop.cancel();
            e.handed = None;
        }
        match &outcome {
            Outcome::Moved => tracing::info!("handed magicpipes up to the new agent"),
            Outcome::Down(why) => {
                running.ended.cancel();
                if let Some(h) = &running.helper {
                    let_go(h).await;
                }
                tracing::info!(why = why.as_ref().map(|e| e.message.as_str()).unwrap_or("asked to"), "stopped reaching apps (down)");
            }
        }
        reach.set(Slot::Down);
        // Nobody to tell it moved: no command attached, or none reading what this ends with.
        if running.attached.lock().unwrap_or_else(|e| e.into_inner()).is_none() {
            running.told.cancel();
        }
        if tx.send(outcome).is_err() {
            running.told.cancel();
        }
    });
    rx
}

/// What a read of the list gives.
type Fetched = Pin<Box<dyn Future<Output = Result<list::List, ErrorInfo>> + Send>>;

fn fetch(link: Arc<Link>) -> Fetched {
    Box::pin(async move { list::parse(&link.apps(list::MAX_LIST_BYTES).await?, link.server()) })
}

/// Keeps the apps as the server lists them until it goes down or moves, or the helper goes away.
async fn serve(r: &Arc<Running>, shutdown: &CancellationToken) -> Outcome {
    let mut fatal = r.fatal_rx.lock().unwrap_or_else(|e| e.into_inner()).take();
    let gone = async {
        match &r.helper {
            Some(h) => h.gone().await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(gone);
    // Just read, by setting up or by the agent before.
    let mut last = tokio::time::Instant::now();
    let mut due = last + REFRESH_EVERY;
    let mut fetching: Option<Fetched> = None;
    loop {
        // As soon as allowed: one read at a time, at most every REFRESH_MIN.
        let soon = |due: tokio::time::Instant, last: tokio::time::Instant| due.min((last + REFRESH_MIN).max(tokio::time::Instant::now()));
        tokio::select! {
            // Moved first, whatever else is ready at the same time.
            biased;
            _ = r.moved.cancelled() => return Outcome::Moved,
            _ = r.down.cancelled() => return Outcome::Down(r.why.lock().unwrap_or_else(|e| e.into_inner()).take()),
            _ = shutdown.cancelled() => return Outcome::Down(Some(stopping())),
            _ = &mut gone => {
                return Outcome::Down(Some(ErrorInfo::new(ErrorCode::AdminUnavailable, "the helper with administrator rights ended, so the apps are disconnected")));
            }
            Some((_, e)) = async { match fatal.as_mut() { Some(rx) => rx.recv().await, None => std::future::pending().await } } => {
                if e.is(ErrorCode::Unauthenticated) || e.is(ErrorCode::Unauthorized) {
                    r.signed_out();
                } else {
                    // Gone, or not shared any more: the list says which.
                    due = soon(due, last);
                }
            }
            _ = r.refresh.notified() => due = soon(due, last),
            _ = tokio::time::sleep_until(due), if fetching.is_none() => fetching = Some(fetch(r.link.clone())),
            got = async { match fetching.as_mut() { Some(f) => f.await, None => std::future::pending().await } } => {
                fetching = None;
                last = tokio::time::Instant::now();
                due = last + REFRESH_EVERY;
                follow(r, got).await;
            }
        }
    }
}

/// What a read of the list changes.
async fn follow(r: &Arc<Running>, got: Result<list::List, ErrorInfo>) {
    let listed = match got {
        Ok(l) => l,
        Err(e) if e.is(ErrorCode::Unauthenticated) || e.is(ErrorCode::Unauthorized) => return r.signed_out(),
        Err(e) => {
            // Unreachable for now, or refused: the apps stay as they are, and it's tried again.
            tracing::debug!(error = %e.message, "magicpipes up: reading the list of apps");
            if e.is(ErrorCode::Protocol) || e.is(ErrorCode::ServerOutdated) {
                r.refuse(format!("The list of apps couldn't be followed: {}", e.message));
            }
            return;
        }
    };
    if r.signed_out.swap(false, Ordering::SeqCst) {
        r.notice("Signed in again: connections go through.".into());
    }
    *r.as_whom.lock().unwrap_or_else(|e| e.into_inner()) = listed.as_whom.clone();
    if let Some(approved) = r.domain.as_deref().filter(|d| *d != listed.domain) {
        return r.refuse(format!(
            "The server now says its apps' names are under {}, not {approved}, which you approved; the list isn't followed until you approve it (magicpipes down, then magicpipes up).",
            listed.domain
        ));
    }
    let chosen = match list::narrow(&listed, &r.filter, false) {
        Ok(c) => c,
        Err(e) => return r.refuse(format!("The list of apps isn't followed: {}.", e.message)),
    };
    *r.refused.lock().unwrap_or_else(|e| e.into_inner()) = None;
    changes(r, chosen).await;
}

/// Closes the apps that went (or changed), and opens those that came.
async fn changes(r: &Arc<Running>, chosen: Vec<Listed>) {
    let (gone, new, keep) = {
        let mut apps = r.apps.lock().unwrap_or_else(|e| e.into_inner());
        let mut gone = Vec::new();
        apps.retain_mut(|e| match chosen.iter().find(|c| c.name == e.app.label) {
            Some(c) if c.kind == e.app.kind && c.port == e.app.usual => {
                (e.app.online, e.app.title) = (c.online, c.title.clone());
                true
            }
            _ => {
                e.stop.cancel();
                gone.push(e.app.clone());
                false
            }
        });
        let have: HashSet<&str> = apps.iter().map(|e| e.app.label.as_str()).collect();
        let new: Vec<Listed> = chosen.iter().filter(|c| !have.contains(c.name.as_str())).cloned().collect();
        (gone, new, apps.iter().map(|e| e.app.label.clone()).collect::<Vec<_>>())
    };
    if gone.is_empty() && new.is_empty() {
        return;
    }
    for app in &gone {
        r.notice(format!("{} went: it isn't shared with you any more, or it changed. Closed it.", app.label));
        if app.added
            && let Some(h) = &r.helper
        {
            let _ = h.call(Request::RemoveAddress { address: app.spot.address.to_string() }).await;
        }
    }
    let mut warn = Vec::new();
    if !new.is_empty() {
        match place(&r.server, &new, &keep, None).await {
            Ok((spots, _)) => {
                let opened = open_apps(&new, &spots, r.helper.as_ref(), &mut warn).await;
                let mut apps = r.apps.lock().unwrap_or_else(|e| e.into_inner());
                for (mut app, listener) in opened {
                    if r.names_wanted() && app.nameable {
                        app.hostname = r.domain.as_ref().map(|d| format!("{}.{d}", app.label));
                    }
                    let stop = CancellationToken::new();
                    r.serve_app(&app.label, listener.0, stop.clone());
                    r.notice(format!("{} is here now: {}.", app.label, app.at()));
                    apps.push(Entry { app, stop, handed: listener.1 });
                }
            }
            Err(e) => warn.push(e.message),
        }
    }
    if let Some(h) = &r.helper {
        let all: Vec<App> = r.apps.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|e| e.app.clone()).collect();
        if h.mode == Mode::Redirect && let Err(e) = set_redirects(h, &all).await {
            warn.push(format!("The redirect table couldn't be changed: {e}"));
        }
        if r.names_wanted() && let Err(e) = set_names(h, &all).await {
            warn.push(format!("The names couldn't be changed: {e}"));
        }
    }
    for w in warn {
        r.notice(w);
    }
}

fn stopped_early() -> ErrorInfo {
    ErrorInfo::new(ErrorCode::Busy, "magicpipes down stopped it before the apps were up")
}

/// Has the helper undo, and, while this agent lives to say so, notes that no redirect table is
/// left (`Book::table`), so the next `down` doesn't ask for a password for nothing.
async fn let_go(h: &Helper) {
    // A helper gone already undid when it went.
    h.release().await;
    if h.mode == Mode::Redirect {
        let _ = tokio::task::spawn_blocking(|| {
            let mut book = Book::load();
            book.table = false;
            book.save()
        })
        .await;
    }
}

fn stopping() -> ErrorInfo {
    ErrorInfo::new(ErrorCode::AgentUnavailable, "the agent stopped, so the apps are disconnected")
}

async fn set_redirects(h: &Helper, apps: &[App]) -> Result<(), String> {
    let entries = apps
        .iter()
        .filter_map(|a| a.redirect)
        .map(|r| RedirectEntry { address: r.address.to_string(), protocol: r.protocol, port: r.port, to: r.to })
        .collect();
    h.call(Request::Redirects { entries }).await.map(drop)
}

async fn set_names(h: &Helper, apps: &[App]) -> Result<(), String> {
    let entries = apps.iter().filter_map(|a| a.hostname.as_ref().map(|n| NameEntry { address: a.spot.address.to_string(), name: n.clone() })).collect();
    h.call(Request::Names { entries }).await.map(drop)
}

/// The agent's way to the server for `up`: never signing in itself, with the pass the command kept
/// or the API token it gave. Its files are read off the agent's other threads.
async fn link_for(server: Option<String>, ca_pem: Option<String>, api_token: Option<String>) -> Result<Link, ErrorInfo> {
    tokio::task::spawn_blocking(move || {
        Link::new(&LinkOptions {
            server: server.as_deref(),
            ca_pem,
            api_token: api_token.as_deref(),
            no_browser: true,
            quiet: true,
            command: "up",
            interactive: false,
        })
    })
    .await
    .map_err(|e| ErrorInfo::new(ErrorCode::Internal, e.to_string()))?
}

/// Asks the command for the helper's socket and takes it: one byte with one descriptor, which
/// must be a local stream socket a helper answers on before it is trusted with anything.
async fn receive_helper(stream: &mut UnixStream, domain: Option<String>) -> Result<Helper, ErrorInfo> {
    let gone = |e: std::io::Error| ErrorInfo::new(ErrorCode::AdminUnavailable, format!("the command didn't hand over the helper: {e}"));
    ipc::write_line(stream, &IpcEvent::Helper { domain }).await.map_err(gone)?;
    let received = async {
        loop {
            stream.readable().await?;
            let (mut byte, mut fds) = ([0u8; 1], Vec::new());
            match stream.try_io(Interest::READABLE, || access::recv_fds_on(stream.as_fd(), &mut byte, &mut fds)) {
                Ok(0) => return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "it closed the connection")),
                // Any other descriptor is dropped, which closes it.
                Ok(_) if fds.len() == 1 => return fds.pop().ok_or_else(|| std::io::Error::other("no descriptor")),
                Ok(_) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "not exactly one descriptor came")),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    };
    let fd = tokio::time::timeout(HELPER_WITHIN, received).await.map_err(|_| gone(std::io::ErrorKind::TimedOut.into()))?.map_err(gone)?;
    Helper::adopt(fd).await
}

/// What `set_up` made: the `up`, its listeners in the order of its apps, the lines to show before
/// the list, and those to show after it.
type SetUp = (Arc<Running>, Vec<Listener>, Vec<String>, Vec<String>);

/// Each app's place, kept for next time (one job for the file and the ports looked at), and, when
/// `approve` says so, the domain the person approved for the server's names. `keep` are this run's
/// apps already placed, which a full book doesn't give up.
async fn place(server: &str, apps: &[Listed], keep: &[String], approve: Option<String>) -> Result<(Vec<Spot>, Option<String>), ErrorInfo> {
    let server = server.to_string();
    let labels: Vec<String> = apps.iter().map(|a| a.name.clone()).collect();
    let keep: HashSet<(String, String)> = labels.iter().chain(keep).map(|l| (server.clone(), l.clone())).collect();
    tokio::task::spawn_blocking(move || {
        let mut book = Book::load();
        if let Some(d) = &approve {
            book.pin_domain(&server, Some(d), true).map_err(|e| ErrorInfo::new(ErrorCode::DomainNotApproved, e))?;
        }
        let now = magicpipes_core::unix_now();
        let mut spots = Vec::with_capacity(labels.len());
        for label in &labels {
            spots.push(book.spot(&server, label, now, &keep, port_free).map_err(|e| ErrorInfo::new(ErrorCode::LimitReached, format!("{label}: {e}")))?);
        }
        let saved = book.save().err().map(|e| format!("Warning: couldn't keep the apps' addresses for next time: {e:#}"));
        Ok::<_, ErrorInfo>((spots, saved))
    })
    .await
    .map_err(|e| ErrorInfo::new(ErrorCode::Internal, e.to_string()))?
}

/// Everything up to serving: the server's list, each app's place, the helper, each listener, the
/// redirects and the names. The helper is kept in `held` until the `up` takes it, so the caller
/// lets it go if this fails or is dropped. `down` is the `up`'s own token, cancelled by a `down`
/// while it sets up too.
async fn set_up(req: UpRequest, stream: &mut UnixStream, held: &mut Option<Helper>, down: CancellationToken) -> Result<SetUp, ErrorInfo> {
    if req.helper && req.detach {
        return Err(ErrorInfo::new(ErrorCode::InvalidRequest, "--detach works only with --no-admin for now"));
    }
    let typed = list::typed(&req.names)?;
    let link = Arc::new(link_for(req.server.clone(), req.ca_pem.clone(), req.api_token.clone()).await?);
    let server = link.server().to_string();

    // What the person may reach, before anything is set up: a refusal ends it here, before anyone
    // is asked for a password.
    let listed = list::parse(&link.apps(list::MAX_LIST_BYTES).await?, link.server())?;
    let chosen = list::narrow(&listed, &typed, true)?;
    let domain = req.domain.clone().filter(|_| req.helper && !req.no_names);
    if let Some(d) = domain.as_deref().filter(|d| *d != listed.domain) {
        return Err(ErrorInfo::new(ErrorCode::DomainNotApproved, format!("the server says its apps' names are under {}, not {d}, which was approved", listed.domain)));
    }
    access::raise_open_files(OPEN_FILES);
    let mut before = Vec::new();
    let (spots, saved) = place(&server, &chosen, &[], domain.clone()).await?;
    before.extend(saved);
    if chosen.is_empty() {
        before.push("No apps to reach yet. When one is shared with you, it appears here.".into());
    }
    if listed.unknown > 0 {
        before.push(format!("{} of your apps are of a kind this version of magicpipes can't reach; upgrade it to reach them.", listed.unknown));
    }

    if req.helper {
        *held = Some(receive_helper(stream, domain.clone()).await?);
    }
    let helper = held.as_ref();
    if helper.is_some_and(|h| h.mode == Mode::Redirect) {
        // Set first: if this agent is killed, `down` knows to clear the table, which only root sees.
        let _ = tokio::task::spawn_blocking(|| {
            let mut book = Book::load();
            book.table = true;
            book.save()
        })
        .await;
    }
    let opened = open_apps(&chosen, &spots, helper, &mut before).await;
    if opened.is_empty() && !chosen.is_empty() {
        return Err(ErrorInfo::new(ErrorCode::InvalidPort, "none of the apps could be given a listener here"));
    }
    let (mut apps, listeners): (Vec<App>, Vec<(Listener, Option<OwnedFd>)>) = opened.into_iter().unzip();

    if let Some(h) = helper {
        if h.mode == Mode::Redirect && let Err(e) = set_redirects(h, &apps).await {
            before.push(format!("The redirect table couldn't be set ({e}); apps are at their own ports, without names."));
            for app in &mut apps {
                (app.redirect, app.port, app.nameable) = (None, app.spot.port, false);
            }
        }
        if let Some(d) = domain.as_deref() {
            for app in apps.iter_mut().filter(|a| a.nameable) {
                app.hostname = Some(format!("{}.{d}", app.label));
            }
            if let Err(e) = set_names(h, &apps).await {
                before.push(format!("Names are unavailable ({e}); the apps still work at their addresses."));
                for app in &mut apps {
                    app.hostname = None;
                }
            }
        }
    }
    let mut after = Vec::new();
    if helper.is_none() {
        after.push("Without --no-admin, apps also get names and their usual ports.".to_string());
    }
    let helper = held.take();
    let (listeners, handed): (Vec<Listener>, Vec<Option<OwnedFd>>) = listeners.into_iter().unzip();
    let entries = apps.into_iter().zip(handed).map(|(app, handed)| Entry { app, stop: CancellationToken::new(), handed }).collect();
    let start = Start { server, domain, names: req.names, since: magicpipes_core::unix_now(), detach: req.detach, link, helper, down, awaiting: false };
    let running = Running::new(start, entries);
    *running.as_whom.lock().unwrap_or_else(|e| e.into_inner()) = listed.as_whom;
    Ok((running, listeners, before, after))
}

/// Each app's listener, and another descriptor for it to hand on: where an ordinary user may listen
/// without the helper; with it, at its address and usual port (macOS, which the helper opens) or
/// redirected there (Linux, `nft`). An app that can't be given one is left out, saying why.
async fn open_apps(chosen: &[Listed], spots: &[Spot], helper: Option<&Helper>, warn: &mut Vec<String>) -> Vec<(App, (Listener, Option<OwnedFd>))> {
    let mut opened = Vec::with_capacity(chosen.len());
    for (a, spot) in chosen.iter().zip(spots) {
        let protocol = if a.kind == Kind::Udp { Protocol::Udp } else { Protocol::Tcp };
        let mut app = App {
            label: a.name.clone(),
            title: a.title.clone(),
            kind: a.kind,
            online: a.online,
            protocol,
            spot: *spot,
            address: spot.address,
            port: spot.port,
            usual: a.port,
            hostname: None,
            redirect: None,
            added: false,
            nameable: false,
        };
        let own = SocketAddrV4::new(app.spot.address, app.spot.port);
        let listener = match helper.map(|h| (h, h.mode)) {
            None => {
                // Where an ordinary user may listen: the app's own address, or 127.0.0.1 on macOS.
                let at = if access::ADDRESSES_NEED_ADMIN { SocketAddrV4::new(Ipv4Addr::LOCALHOST, app.spot.port) } else { own };
                app.address = *at.ip();
                Listener::bind(at, app.protocol).await.map_err(|e| format!("can't listen on {at}: {e}"))
            }
            Some((h, Mode::Listen)) => match h.call(Request::AddAddress { address: app.spot.address.to_string() }).await {
                Err(e) => Err(format!("couldn't add the address {}: {e}", app.spot.address)),
                Ok(_) => {
                    app.added = true;
                    let port = a.port.unwrap_or(app.spot.port);
                    let request = Request::Listen { address: app.spot.address.to_string(), port, protocol: app.protocol };
                    match h.call(request).await.and_then(|mut fds| fds.pop().ok_or_else(|| "no socket came with the answer".to_string())) {
                        Ok(fd) => {
                            (app.port, app.nameable) = (port, true);
                            Listener::from_fd(fd, app.protocol).map_err(|e| e.to_string())
                        }
                        Err(e) => {
                            // Its port is taken here: at its own port instead, and without a name,
                            // which would lead to whatever holds the port.
                            warn.push(format!("{}: port {port} isn't free on this computer ({e}); it's at {own} instead, without a name.", app.label));
                            Listener::bind(own, app.protocol).await.map_err(|e| format!("can't listen on {own}: {e}"))
                        }
                    }
                }
            },
            Some((_, Mode::Redirect)) => {
                let listener = Listener::bind(own, app.protocol).await.map_err(|e| format!("can't listen on {own}: {e}"));
                if listener.is_ok() {
                    let port = a.port.unwrap_or(app.spot.port);
                    app.redirect = Some(Redirect { address: app.spot.address, protocol: app.protocol, port, to: app.spot.port });
                    (app.port, app.nameable) = (port, true);
                }
                listener
            }
        };
        match listener {
            Ok(l) => {
                let handed = l.handed().ok();
                opened.push((app, (l, handed)));
            }
            Err(e) => {
                warn.push(format!("{}: {e}; left out.", app.label));
                if app.added
                    && let Some(h) = helper
                {
                    let _ = h.call(Request::RemoveAddress { address: app.spot.address.to_string() }).await;
                }
            }
        }
    }
    opened
}
#[cfg(test)]
mod tests {
    use super::*;

    /// What an agent hands a new one taking over reads back as written, and a state with only the
    /// fields every version writes still reads.
    #[test]
    fn what_is_carried_reads_back() {
        let spot = Spot { address: Ipv4Addr::new(127, 77, 0, 10), port: 20000, used: 1 };
        let app = App {
            label: "db".into(),
            title: Some("Postgres".into()),
            usual: Some(5432),
            kind: Kind::Tcp,
            online: true,
            protocol: Protocol::Tcp,
            spot,
            address: spot.address,
            port: 5432,
            hostname: Some("db.t.example.com".into()),
            redirect: Some(Redirect { address: spot.address, protocol: Protocol::Tcp, port: 5432, to: 20000 }),
            added: false,
            nameable: true,
        };
        let c = Carried {
            server: "https://mp.example.com".into(),
            ca_pem: None,
            api_token: Some("tok_x".into()),
            domain: Some("t.example.com".into()),
            since: 5,
            admin: true,
            detach: false,
            attached: true,
            names: vec!["db".into()],
            apps: vec![app],
            as_whom: Some("ann@example.com".into()),
            pass: Some(("mpp_x".into(), 9, 3)),
            token_refused: false,
        };
        let text = serde_json::to_vec(&c).unwrap();
        let back: Carried = serde_json::from_slice(&text).unwrap();
        assert_eq!((back.apps.len(), back.attached, back.api_token.as_deref(), back.names.len()), (1, true, Some("tok_x"), 1));
        assert_eq!((back.as_whom.as_deref(), back.pass.clone(), back.token_refused), (Some("ann@example.com"), Some(("mpp_x".into(), 9, 3)), false));
        assert!(serde_json::to_value(&back).unwrap().get("token_refused").is_none(), "left out when false");
        assert_eq!((back.apps[0].usual, back.apps[0].title.as_deref()), (Some(5432), Some("Postgres")));
        assert_eq!(back.apps[0].json(), c.apps[0].json());
        let least: Carried = serde_json::from_str(r#"{"server":"https://mp.example.com","since":1,"apps":[]}"#).unwrap();
        assert!(!least.admin && !least.attached && least.apps.is_empty() && least.names.is_empty());
        assert!(least.as_whom.is_none() && least.pass.is_none() && !least.token_refused, "an IPC-15 agent carries none of these");
        // An app as an agent at IPC 14 carried it, without a title or the server's port.
        let old = r#"{"label":"db","kind":"tcp","online":true,"protocol":"tcp","spot":{"address":"127.77.0.10","port":20000},"address":"127.77.0.10","port":20000,"hostname":null,"redirect":null,"added":false,"nameable":false}"#;
        let app: App = serde_json::from_str(old).unwrap();
        assert_eq!((app.title, app.usual), (None, None));
    }

    /// An agent that isn't reaching apps lists nothing for `up`, carries nothing to a new agent,
    /// and isn't kept from stopping.
    #[tokio::test]
    async fn down_until_the_first_up() {
        let reach = Reach::default();
        assert!(reach.is_down() && reach.listed().is_null() && reach.status().is_null());
        assert!(matches!(reach.carry(), Ok(None)));
        assert_eq!(reach.draining(), 0);
        reach.stop().await;
        reach.moved();
        assert!(reach.is_down());
    }

    /// The answer a `down` command reads from `Reach::down`.
    async fn answer_to_down(reach: &Reach, hold: bool) -> Value {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut reader = tokio::io::BufReader::new(ours);
        let mut line = Vec::new();
        let (_, event) = tokio::join!(reach.down(hold, theirs), ipc::read_event(&mut reader, &mut line));
        serde_json::to_value(event.unwrap().unwrap()).unwrap()
    }

    /// F4: `down` lets its command clear only when nothing is up and nobody else clears: a second
    /// `down` while one holds answers `busy`. The control, a `down` with nothing up, holds and
    /// answers `stopped: false`.
    #[tokio::test]
    async fn a_second_down_clears_nothing_while_one_holds() {
        let reach = Arc::new(Reach::default());
        // The control: held until its command lets go.
        let (ours, theirs) = UnixStream::pair().unwrap();
        let holding = tokio::spawn({
            let reach = reach.clone();
            async move { reach.down(true, theirs).await }
        });
        let mut reader = tokio::io::BufReader::new(ours);
        let mut line = Vec::new();
        let first = serde_json::to_value(ipc::read_event(&mut reader, &mut line).await.unwrap().unwrap()).unwrap();
        assert_eq!((first["event"].as_str(), first["data"]["stopped"].as_bool()), (Some("ok"), Some(false)), "{first}");
        assert!(!reach.is_down(), "held");

        let second = answer_to_down(&reach, true).await;
        assert_eq!((second["event"].as_str(), second["code"].as_str()), (Some("error"), Some("busy")), "{second}");
        drop(reader);
        holding.await.unwrap();
        assert!(reach.is_down(), "let go once its command closed");
    }

    /// F4: an `up` that doesn't go down when asked: `down` gives up after a while and says so, so
    /// its command doesn't clear the live `up`'s names.
    #[tokio::test(start_paused = true)]
    async fn a_down_that_waited_in_vain_clears_nothing() {
        let reach = Reach::default();
        reach.set(Slot::Starting(CancellationToken::new()));
        let stuck = answer_to_down(&reach, true).await;
        assert_eq!((stuck["event"].as_str(), stuck["code"].as_str()), (Some("error"), Some("busy")), "{stuck}");
        assert!(stuck["message"].as_str().unwrap().contains("nothing was cleared"), "{stuck}");
    }

    /// F6: the agent itself refuses the helper with `--detach`, before anything is asked.
    #[tokio::test]
    async fn the_agent_refuses_a_helper_with_detach() {
        let (mut ours, _theirs) = UnixStream::pair().unwrap();
        let req = UpRequest { names: vec!["db".into()], helper: true, detach: true, ..UpRequest::default() };
        let mut held = None;
        let e = set_up(req, &mut ours, &mut held, CancellationToken::new()).await.err().unwrap();
        assert!(e.is(ErrorCode::InvalidRequest) && held.is_none(), "{e:?}");
    }
}
