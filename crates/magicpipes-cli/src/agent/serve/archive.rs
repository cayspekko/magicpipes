//! Bulk download: selected entries of one directory as a `.tar.gz`, streamed while it is built.
//!
//! The archive is written on a blocking thread into a bounded channel, so nothing touches the
//! disk, memory stays flat for any size, and a client that stops reading pauses the writer (and
//! stops it once it disconnects). The writers are shared by every client of every tunnel, so a
//! download that falls below a minimum rate is ended: reading a trickle can't hold one forever. The same rules as serving apply: hidden entries are skipped,
//! everything must resolve inside the root, and directory symlinks are not followed (which also
//! rules out cycles). Files and folders are read through what was opened (see
//! `super::open_servable`), so swapping a name for a symlink can't lead outside the root. Unreadable
//! files are skipped; a failure while streaming aborts the response so the client sees a broken
//! download rather than a silently truncated archive.

use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use hyper::body::{Body, Frame};
use http::HeaderMap;
use tokio::sync::mpsc;

use super::{open_servable, servable_name};

const CHUNK: usize = 64 * 1024;
/// Archives being written at once, across all tunnels: each holds a blocking thread.
const MAX_CONCURRENT: usize = 8;
/// Of those, at most this many for one client and this many for one tunnel, so that one visitor
/// who reads nothing can't hold every download of the agent, nor one tunnel those of its siblings
/// (SEC-052).
const PER_CLIENT: usize = 2;
const PER_TUNNEL: usize = MAX_CONCURRENT - 2;
/// A client that reads nothing for this long is dropped, freeing its thread.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// After [`RATE_GRACE`], a download averaging less than this many bytes a second is dropped.
const MIN_RATE: u64 = 16 * 1024;
const RATE_GRACE: Duration = Duration::from_secs(30);

/// Who holds each download in progress: as long as [`MAX_CONCURRENT`], whatever the number of
/// clients, so it never grows.
static HOLDERS: Mutex<[Option<Holder>; MAX_CONCURRENT]> = Mutex::new([None; MAX_CONCURRENT]);
/// Keys for [`Holder`]'s digests, chosen at random once, so that nobody can pick a client whose
/// digest is someone else's.
static KEYS: LazyLock<std::hash::RandomState> = LazyLock::new(std::hash::RandomState::new);

/// Who asks for a download: the tunnel, and the client as the server's `X-Forwarded-For` chain
/// names it (each address, IPv6 as its /64). Without a trusted proxy the server starts that chain
/// itself, so it is exactly the client's address; behind one, a client that varies what it sends
/// the proxy counts as several clients, but never as someone else.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Holder {
    client: u64,
    tunnel: u64,
}

impl Holder {
    pub fn of(tunnel_id: &str, headers: &HeaderMap) -> Self {
        let chain = headers.get_all(http::header::HeaderName::from_static("x-forwarded-for")).iter().filter_map(|v| v.to_str().ok());
        let entries = chain.flat_map(|v| v.split(',')).map(|e| match e.trim().parse::<IpAddr>().map(|ip| ip.to_canonical()) {
            Ok(IpAddr::V6(v6)) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()).to_string(),
            Ok(v4) => v4.to_string(),
            Err(_) => e.trim().to_string(),
        });
        Self { client: KEYS.hash_one(entries.collect::<Vec<_>>()), tunnel: KEYS.hash_one(tunnel_id) }
    }
}

/// A download's place in [`HOLDERS`], given up when its writer ends.
struct Slot(usize);

impl Slot {
    fn take(who: Holder) -> Option<Self> {
        let mut held = HOLDERS.lock().unwrap_or_else(PoisonError::into_inner);
        let (mine, tunnels) = held.iter().flatten().fold((0, 0), |(c, t), h| (c + usize::from(h.client == who.client), t + usize::from(h.tunnel == who.tunnel)));
        if mine >= PER_CLIENT || tunnels >= PER_TUNNEL {
            return None;
        }
        let free = held.iter().position(Option::is_none)?;
        held[free] = Some(who);
        Some(Self(free))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        HOLDERS.lock().unwrap_or_else(PoisonError::into_inner)[self.0] = None;
    }
}

/// Starts writing the archive and returns its body; `None` when too many are in progress, for
/// this client, this tunnel or the agent. `names` are entries of `dir` (already validated as
/// servable names); `root` is the canonical served root.
pub fn stream(root: PathBuf, dir: PathBuf, names: Vec<String>, who: Holder) -> Option<ChannelBody> {
    let slot = Slot::take(who)?;
    let (tx, rx) = mpsc::channel(8);
    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut out = ChannelWriter { tx: tx.clone(), buf: Vec::with_capacity(CHUNK), rt, started: Instant::now(), sent: 0 };
        let result = write(&root, &dir, &names, &mut out).and_then(|()| out.send());
        if let Err(e) = result {
            tracing::debug!(error = %e, "archive download ended early");
            let _ = tx.try_send(Err(e)); // best effort: the client may have stopped reading
        }
    });
    Some(ChannelBody(rx))
}

fn write(root: &Path, dir: &Path, names: &[String], out: &mut ChannelWriter) -> io::Result<()> {
    let mut tar = tar::Builder::new(GzEncoder::new(out, Compression::default()));
    for name in names {
        add(&mut tar, root, &dir.join(name), Path::new(name))?;
    }
    tar.into_inner()?.finish()?;
    Ok(())
}

/// A file's content as exactly `size` bytes, whatever it does while being read. The size is in the
/// entry's header: bytes appended after that would be read as further entries, and a file that
/// shrank would shift everything after it.
fn exactly(file: impl Read, size: u64) -> impl Read {
    file.take(size).chain(io::repeat(0)).take(size)
}

/// Adds `path` as `name`, and everything below it: each folder's entry, then its children sorted,
/// depth first. The folders being walked are kept on the heap, not the stack: their depth isn't
/// ours to choose, and a blocking thread's stack is 2 MiB.
pub(super) fn add<W: Write>(tar: &mut tar::Builder<W>, root: &Path, path: &Path, name: &Path) -> io::Result<()> {
    let Some(folder) = entry(tar, root, path, name)? else { return Ok(()) };
    let mut folders = vec![folder];
    while let Some(folder) = folders.last_mut() {
        let Some(child) = folder.children.next() else {
            folders.pop();
            continue;
        };
        let (path, name) = (folder.real.join(&child), folder.name.join(&child));
        if let Some(below) = entry(tar, root, &path, &name)? {
            folders.push(below);
        }
    }
    Ok(())
}

/// A folder being walked: where it really is, its name in the archive, and the children still to add.
struct Folder {
    real: PathBuf,
    name: PathBuf,
    children: std::vec::IntoIter<String>,
}

/// Adds one entry; for a folder, returns what to walk below it.
fn entry<W: Write>(tar: &mut tar::Builder<W>, root: &Path, path: &Path, name: &Path) -> io::Result<Option<Folder>> {
    let Ok(link) = std::fs::symlink_metadata(path) else { return Ok(None) };
    // Opened before the header is written: an unreadable file is skipped, not half-written.
    let Some(opened) = open_servable(root, path) else { return Ok(None) };
    if opened.meta.is_file() {
        let mut header = tar::Header::new_gnu();
        header.set_metadata(&opened.meta);
        return tar.append_data(&mut header, name, exactly(opened.file(), opened.meta.len())).map(|()| None);
    }
    if link.file_type().is_symlink() {
        return Ok(None);
    }
    tar.append_dir(name, &opened.path)?;
    // The download is already under way, so this can only be skipped, and said here.
    let rd = match opened.read_dir() {
        Ok(rd) => rd,
        Err(e) => {
            tracing::warn!(path = %opened.path.display(), error = %e, "left a folder out of a download: could not read it");
            return Ok(None);
        }
    };
    let mut children: Vec<String> =
        rd.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| servable_name(n)).collect();
    children.sort();
    // Not kept open while walking the folders below: their depth isn't ours to choose.
    Ok(Some(Folder { real: opened.path, name: name.to_path_buf(), children: children.into_iter() }))
}

/// Collects writes into chunks and hands them to the response body.
struct ChannelWriter {
    tx: mpsc::Sender<io::Result<Bytes>>,
    buf: Vec<u8>,
    rt: tokio::runtime::Handle,
    started: Instant,
    sent: u64,
}

/// Is a download that sent `sent` bytes in `elapsed` too slow to keep its writer?
fn too_slow(sent: u64, elapsed: Duration) -> bool {
    elapsed > RATE_GRACE && u128::from(sent) * 1000 < u128::from(MIN_RATE) * elapsed.as_millis()
}

impl ChannelWriter {
    fn send(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        if too_slow(self.sent, self.started.elapsed()) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "client reads too slowly"));
        }
        let chunk = Bytes::from(std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK)));
        self.sent += chunk.len() as u64;
        match self.rt.block_on(tokio::time::timeout(SEND_TIMEOUT, self.tx.send(Ok(chunk)))) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "client went away")),
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "client stopped reading")),
        }
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        if self.buf.len() >= CHUNK {
            self.send()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct ChannelBody(mpsc::Receiver<io::Result<Bytes>>);

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.0.poll_recv(cx).map(|item| item.map(|r| r.map(Frame::data)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_exactly_the_size_its_header_says() {
        let read = |content: &[u8], size| {
            let mut out = Vec::new();
            exactly(content, size).read_to_end(&mut out).unwrap();
            out
        };
        assert_eq!(read(b"12345", 5), b"12345");
        assert_eq!(read(b"12345 appended later", 5), b"12345", "what grew is left out");
        assert_eq!(read(b"123", 5), b"123\0\0", "what shrank is padded");
    }

    #[test]
    fn slow_downloads_lose_their_writer() {
        assert!(!too_slow(0, Duration::from_secs(10)), "a grace period first");
        assert!(too_slow(70 * 1024, Duration::from_secs(50)), "a trickle");
        assert!(!too_slow(MIN_RATE * 60, Duration::from_secs(60)));
    }

    #[test]
    fn a_client_and_a_tunnel_each_get_a_share_of_the_downloads() {
        let who = |tunnel: &str, chain: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", chain.parse().unwrap());
            Holder::of(tunnel, &h)
        };
        assert!(who("t", "2001:db8::1") == who("t", "2001:db8::2"), "an IPv6 /64 is one client");
        assert!(who("t", "203.0.113.1, 127.0.0.1") != who("t", "203.0.113.2, 127.0.0.1"), "behind a proxy, each client is its own");
        let eve: Vec<Slot> = (0..MAX_CONCURRENT).filter_map(|_| Slot::take(who("files", "203.0.113.66"))).collect();
        assert_eq!(eve.len(), PER_CLIENT);
        let others: Vec<Slot> = (0..MAX_CONCURRENT).filter_map(|i| Slot::take(who("files", &format!("198.51.100.{i}")))).collect();
        assert_eq!(eve.len() + others.len(), PER_TUNNEL, "one tunnel leaves the others a share");
        let more = Slot::take(who("more", "198.51.100.200"));
        assert!(more.is_some(), "another tunnel still gets one");
        drop(eve);
        assert!(Slot::take(who("files", "203.0.113.66")).is_some(), "given back when a download ends");
    }
}
