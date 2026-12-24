//! Built-in static file server for `magicpipes add --serve <dir>`.
//!
//! It runs inside the agent: each data stream of a static tunnel is served directly by hyper, so
//! no local port is opened. tower-http's `ServeFile` produces the file responses (`Range`,
//! `Last-Modified`/`If-Modified-Since`, `HEAD`); this module decides *which* file, and is strict
//! about it because the directory is exposed to the internet:
//!
//! - Read-only: GET and HEAD, plus POST on a listed directory to download a selection as a
//!   `.tar.gz` (the POST only carries the names; nothing is ever written).
//! - Hidden entries (names starting with `.`) are neither listed, served nor archived.
//! - The path is decoded segment by segment; `.`/`..`, backslashes, NUL and (on Windows) `:` are
//!   refused, and the canonical result must lie inside the canonical root, so symlinks that point
//!   outside the root are refused (and not listed). That result is then opened without following
//!   anything ([`open_servable`]), and only the open file is used: someone who can write to the
//!   directory can't swap in a link between the check and the read. On Windows the open file is
//!   handed to tower-http as it is (`checked`), since it has no path there.
//! - HTML, SVG and XML can't run scripts on the tunnel's origin unless the tunnel was added with
//!   `--site`: a file in a shared folder shouldn't be able to read the rest of it, with a signed-in
//!   visitor's session, and send it elsewhere.
//! - A directory's `index.html` is served either way. Directories without one are listed, and can
//!   be downloaded as an archive, only when listing is on (`--no-list` turns both off).
//!
//! * `kinds` — file kinds: icons, open-in-browser vs download, `Content-Type`.
//! * `listing` — the directory page.
//! * `archive` — streamed `.tar.gz` downloads.

mod archive;
#[cfg(windows)]
mod checked;
mod kinds;
mod listing;

use std::convert::Infallible;
use std::fs::{File, Metadata};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use magicpipes_core::error::ErrorCode;
use magicpipes_core::url;
use tokio::io::{AsyncRead, AsyncWrite};
#[cfg(unix)]
use tower_http::services::ServeFile;

use listing::{Entry, Page};

use crate::ipc::ErrorInfo;

pub(super) type Body = UnsyncBoxBody<Bytes, std::io::Error>;

/// Entries beyond this are left out of a listing (and counted in a note).
const MAX_LISTED: usize = 5000;
/// Largest accepted selection form (names of the entries to archive).
const MAX_FORM: usize = 1024 * 1024;
/// What a file that could run scripts gets without `--site`. Scripts and forms stay off; its own
/// styles and images still load, with the visitor's session on a private tunnel.
const NO_SCRIPTS: &str = "sandbox allow-same-origin allow-downloads allow-popups allow-popups-to-escape-sandbox";

pub struct Site {
    /// Canonical path of the served directory.
    pub root: PathBuf,
    pub list: bool,
    /// Pages may run scripts (`--site`).
    pub scripts: bool,
    /// The tunnel it is served on, whose share of downloads a request takes.
    pub tunnel_id: String,
}

/// What publishing `root` would give away, if it's somewhere nobody means to publish whole: the
/// filesystem, a home folder, a hidden folder in one (`~/.ssh`), or anything holding this agent's
/// credentials. Hidden names are never served, but plenty of secrets don't have one.
fn sensitive_root(root: &Path) -> Option<&'static str> {
    if root.parent().is_none() {
        return Some("the whole filesystem");
    }
    let state = std::fs::canonicalize(crate::state::home()).unwrap_or_else(|_| crate::state::home());
    if state.starts_with(root) || root.starts_with(&state) {
        return Some("this agent's credentials");
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).and_then(|h| std::fs::canonicalize(h).ok())?;
    if home.starts_with(root) {
        return Some("your whole home folder");
    }
    let hidden = root.strip_prefix(&home).ok()?.components().any(|c| c.as_os_str().to_string_lossy().starts_with('.'));
    hidden.then_some("a hidden folder in your home folder")
}

/// Validates a directory for `--serve` and returns its canonical path.
pub async fn check_root(dir: &Path, allow_sensitive: bool) -> Result<PathBuf, ErrorInfo> {
    let bad = |m: String| ErrorInfo::new(ErrorCode::InvalidDirectory, m);
    let root = tokio::fs::canonicalize(dir).await.map_err(|e| bad(format!("cannot serve {}: {e}", dir.display())))?;
    let meta = tokio::fs::metadata(&root).await.map_err(|e| bad(format!("cannot serve {}: {e}", dir.display())))?;
    if !meta.is_dir() {
        return Err(bad(format!("{} is not a directory", dir.display())));
    }
    let _ = tokio::fs::read_dir(&root).await.map_err(|e| bad(format!("cannot read {}: {e}", dir.display())))?;
    if !allow_sensitive
        && let Some(what) = sensitive_root(&root)
    {
        return Err(bad(format!(
            "{} would publish {what}. Serve a folder inside it, or pass --allow-sensitive-root if you really mean this one",
            dir.display()
        )));
    }
    Ok(root)
}

/// Serves HTTP/1.1 on one data stream until the peer closes it.
pub async fn serve<S>(stream: S, site: Arc<Site>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| {
        let site = site.clone();
        async move { Ok::<_, Infallible>(handle(&site, req).await) }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .serve_connection(TokioIo::new(stream), service);
    if let Err(e) = conn.await {
        tracing::debug!(error = %e, "static file connection ended");
    }
}

async fn handle(site: &Site, req: Request<Incoming>) -> Response<Body> {
    let method = req.method().clone();
    if method != Method::GET && method != Method::HEAD && method != Method::POST {
        return method_not_allowed();
    }
    let Some(segments) = parse_path(req.uri().path()) else { return not_found() };
    let requested: PathBuf = segments.iter().fold(site.root.clone(), |p, s| p.join(s));
    let Some(opened) = open(&site.root, requested).await else { return not_found() };
    let query = req.uri().query().unwrap_or("").to_string();
    if opened.meta.is_file() {
        if method == Method::POST {
            return method_not_allowed();
        }
        let name = segments.last().map(String::as_str).unwrap_or("");
        return file(&opened, name, has_flag(&query, "download"), site.scripts, req).await;
    }
    if !req.uri().path().ends_with('/') {
        // Built from the validated segments, never the raw path, so it cannot become `//host`.
        let mut location = encode_path(&segments);
        location.push('/');
        if !query.is_empty() {
            location.push('?');
            location.push_str(&query);
        }
        return redirect(&location);
    }
    if let Some(index) = open(&site.root, opened.path.join("index.html")).await
        && index.meta.is_file()
    {
        if method == Method::POST {
            return method_not_allowed();
        }
        return file(&index, "index.html", false, site.scripts, req).await;
    }
    if !site.list {
        return if method == Method::POST { method_not_allowed() } else { not_found() };
    }
    let site_name = site_name(&site.root);
    let folder = segments.last().cloned().unwrap_or(site_name.clone());
    let who = archive::Holder::of(&site.tunnel_id, req.headers());
    if method == Method::POST {
        let names = match selection(req).await {
            Ok(n) if !n.is_empty() => n,
            Ok(_) => return text(StatusCode::BAD_REQUEST, "nothing selected\n"),
            Err((status, msg)) => return text(status, msg),
        };
        return archive_response(&site.root, opened.path, &folder, names, who);
    }
    let path = opened.path.clone();
    // Not an empty listing: that would say there's nothing here.
    let Ok((entries, omitted)) = read_entries(&site.root, opened).await else {
        return text(StatusCode::INTERNAL_SERVER_ERROR, "this folder can't be read right now\n");
    };
    if has_flag(&query, "archive") {
        let names = entries.into_iter().map(|e| e.name).collect();
        return archive_response(&site.root, path, &folder, names, who);
    }
    let nonce = magicpipes_core::secret::random_string(22);
    let html = listing::render(&Page { site: &site_name, segments: &segments, entries: &entries, omitted, nonce: &nonce });
    let mut resp = Response::new(full(html));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; img-src 'self' data:; \
         form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    resp
}

/// The name shown for the served directory (its folder name).
fn site_name(root: &Path) -> String {
    root.file_name().and_then(|n| n.to_str()).filter(|n| !n.is_empty()).unwrap_or("files").to_string()
}

/// Whether a query string contains `key` (with or without a value).
fn has_flag(query: &str, key: &str) -> bool {
    query.split('&').any(|p| p.split('=').next() == Some(key))
}

/// Reads the `f` fields of a posted selection form; the status and message for an error.
async fn selection(req: Request<Incoming>) -> Result<Vec<String>, (StatusCode, &'static str)> {
    let body = Limited::new(req.into_body(), MAX_FORM)
        .collect()
        .await
        .map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "selection too large\n"))?
        .to_bytes();
    let body = std::str::from_utf8(&body).map_err(|_| (StatusCode::BAD_REQUEST, "invalid form\n"))?;
    parse_selection(body)
}

/// The distinct `f` fields of a selection form, in order.
fn parse_selection(body: &str) -> Result<Vec<String>, (StatusCode, &'static str)> {
    let (mut names, mut seen) = (Vec::new(), std::collections::HashSet::new());
    for pair in body.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k != "f" {
            continue;
        }
        match url::decode(&v.replace('+', " ")) {
            Some(name) if servable_name(&name) => {
                if seen.insert(name.clone()) {
                    names.push(name);
                }
            }
            _ => return Err((StatusCode::BAD_REQUEST, "invalid file name in selection\n")),
        }
        // A listing shows at most this many entries to pick from.
        if names.len() > MAX_LISTED {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "too many files selected\n"));
        }
    }
    Ok(names)
}

fn archive_response(root: &Path, dir: PathBuf, folder: &str, names: Vec<String>, who: archive::Holder) -> Response<Body> {
    let Some(body) = archive::stream(root.to_path_buf(), dir, names, who) else {
        return text(StatusCode::SERVICE_UNAVAILABLE, "too many downloads in progress; try again shortly\n");
    };
    let body = body.boxed_unsync();
    let mut resp = Response::new(body);
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/gzip"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if let Ok(v) = HeaderValue::from_str(&attachment(&format!("{folder}.tar.gz"))) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

/// `Content-Disposition: attachment` with an ASCII fallback and the exact UTF-8 name.
fn attachment(name: &str) -> String {
    let ascii: String = name.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' }).collect();
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{}", url::encode(name))
}

/// Servable entries of a directory, folders first, then by name. One blocking call for the whole
/// listing, instead of a hand-off to another thread for each file system call.
async fn read_entries(root: &Path, dir: Opened) -> std::io::Result<(Vec<Entry>, usize)> {
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || list_entries(&root, &dir)).await.unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

fn list_entries(root: &Path, dir: &Opened) -> std::io::Result<(Vec<Entry>, usize)> {
    let mut entries = Vec::new();
    let mut omitted = 0usize;
    let rd = dir.read_dir().inspect_err(|e| tracing::warn!(path = %dir.path.display(), error = %e, "could not list a served folder"))?;
    for e in rd.flatten() {
        let Ok(name) = e.file_name().into_string() else { continue };
        if !servable_name(&name) {
            continue;
        }
        // Only counted from here on, so a huge folder costs no more than the entries shown.
        if entries.len() == MAX_LISTED {
            omitted += 1;
            continue;
        }
        // Follow symlinks only when they stay inside the root, exactly like serving does.
        let Ok(real) = std::fs::canonicalize(dir.path.join(&name)) else { continue };
        if !servable_path(root, &real) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&real) else { continue };
        if !meta.is_dir() && !meta.is_file() {
            continue;
        }
        let modified = meta.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64);
        entries.push(Entry { name, dir: meta.is_dir(), size: meta.len(), modified });
    }
    entries.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Ok((entries, omitted))
}

/// Splits and percent-decodes a request path; `None` if any segment is not servable.
fn parse_path(raw: &str) -> Option<Vec<String>> {
    raw.split('/').filter(|s| !s.is_empty()).map(|s| url::decode(s).filter(|s| servable_name(s))).collect()
}

/// Whether a single file name may be served or listed.
fn servable_name(name: &str) -> bool {
    let windows_special = cfg!(windows) && name.contains(':');
    !(name.is_empty() || name.starts_with('.') || name.contains(['/', '\\', '\0']) || windows_special)
}

fn encode_path(segments: &[String]) -> String {
    segments.iter().fold(String::new(), |mut p, s| {
        p.push('/');
        p.push_str(&url::encode(s));
        p
    })
}

/// A file or directory to serve, open. Its name may point elsewhere by now; the handle can't.
pub(super) struct Opened {
    /// The canonical path it was opened at.
    pub path: PathBuf,
    file: File,
    pub meta: Metadata,
}

impl Opened {
    /// A path to the open file or directory itself.
    #[cfg(unix)]
    fn handle(&self) -> PathBuf {
        crate::platform::handle_path(&self.file).unwrap_or_else(|| self.path.clone())
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    /// By path, not through the handle: on macOS 15 a directory reads as empty through `/dev/fd`.
    /// That's as safe, because whoever uses an entry opens it with [`open_servable`] or checks it
    /// with [`servable_path`], so a folder swapped for a link meanwhile can't show what's outside.
    pub fn read_dir(&self) -> std::io::Result<std::fs::ReadDir> {
        std::fs::read_dir(&self.path)
    }
}

/// Resolves `path` and opens what it leads to; `None` unless that is a regular file or directory,
/// inside the root and servable (see [`servable_path`]). Resolving first keeps symlinks inside the
/// root working; opening the real path follows nothing, so a component swapped for a symlink
/// since then makes the open fail, instead of leaving the root.
pub(super) fn open_servable(root: &Path, path: &Path) -> Option<Opened> {
    let real = std::fs::canonicalize(path).ok()?;
    if !servable_path(root, &real) {
        return None;
    }
    let file = crate::platform::open_beneath(root, real.strip_prefix(root).ok()?).ok()?;
    let meta = file.metadata().ok()?;
    (meta.is_file() || meta.is_dir()).then_some(Opened { path: real, file, meta })
}

async fn open(root: &Path, path: PathBuf) -> Option<Opened> {
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || open_servable(&root, &path)).await.ok()?
}

/// Whether a canonical path lies inside `root` with every component servable. Checking the
/// resolved path, not just the requested one, keeps hidden entries hidden behind a symlink
/// (`notes.txt -> .env`) and behind Windows short names (`GIT~1` for `.git`).
fn servable_path(root: &Path, real: &Path) -> bool {
    real.strip_prefix(root).is_ok_and(|rel| {
        rel.components().all(|c| matches!(c, std::path::Component::Normal(n) if n.to_str().is_some_and(servable_name)))
    })
}

async fn file(opened: &Opened, name: &str, download: bool, scripts: bool, req: Request<Incoming>) -> Response<Body> {
    let mime = kinds::content_type(name);
    // Either way from the file that was opened and checked, not from whatever has its name by now.
    #[cfg(unix)]
    let answered = ServeFile::new_with_mime(opened.handle(), &mime).try_call(req).await;
    #[cfg(windows)]
    let answered = checked::answer(opened.file(), &opened.meta, &mime, req).await;
    match answered {
        Ok(resp) => {
            let mut resp = resp.map(|b| b.boxed_unsync());
            let h = resp.headers_mut();
            h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
            if !scripts && kinds::can_run_scripts(&mime) {
                h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(NO_SCRIPTS));
            }
            if download && let Ok(v) = HeaderValue::from_str(&attachment(name)) {
                h.insert(header::CONTENT_DISPOSITION, v);
            }
            resp
        }
        Err(e) => {
            tracing::warn!(path = %opened.path.display(), error = %e, "could not serve file");
            text(StatusCode::INTERNAL_SERVER_ERROR, "could not read file\n")
        }
    }
}

fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1024.0;
    let mut unit = 0;
    while v >= 1024.0 && unit < UNITS.len() - 1 {
        v /= 1024.0;
        unit += 1;
    }
    format!("{v:.1} {}", UNITS[unit])
}

pub(super) fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

pub(super) fn full(body: impl Into<Bytes>) -> Body {
    Full::new(body.into()).map_err(|never| match never {}).boxed_unsync()
}

pub(super) fn text(status: StatusCode, body: &'static str) -> Response<Body> {
    let mut resp = Response::new(full(body));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    resp
}

pub(super) fn method_not_allowed() -> Response<Body> {
    let mut resp = text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n");
    resp.headers_mut().insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
    resp
}

pub(super) fn not_found() -> Response<Body> {
    text(StatusCode::NOT_FOUND, "not found\n")
}

fn redirect(location: &str) -> Response<Body> {
    let mut resp = text(StatusCode::MOVED_PERMANENTLY, "moved\n");
    if let Ok(v) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_are_decoded_and_filtered() {
        assert_eq!(parse_path("/"), Some(vec![]));
        assert_eq!(parse_path("//a//b%20c/"), Some(vec!["a".into(), "b c".into()]));
        assert_eq!(parse_path("/caf%C3%A9.txt"), Some(vec!["café.txt".into()]));
        for bad in ["/..", "/a/../b", "/%2e%2e/x", "/.env", "/a/.git/config", "/a%2Fb", "/a%5Cb", "/a%00", "/%zz", "/%C3", "/%"] {
            assert_eq!(parse_path(bad), None, "{bad}");
        }
    }

    #[test]
    fn selections_are_distinct_and_bounded() {
        assert_eq!(parse_selection("f=a&x=1&f=b+c&f=a").unwrap(), ["a", "b c"]);
        assert!(parse_selection("f=.env").is_err());
        // About a megabyte of distinct names: refused at once rather than compared pairwise.
        let many: String = (0..140_000).map(|i| format!("f={i}&")).collect();
        let started = std::time::Instant::now();
        assert_eq!(parse_selection(&many).unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_to_hidden_entries_stay_hidden() {
        let dir = std::env::temp_dir().join(format!("mp-serve-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::write(dir.join(".env"), "secret").unwrap();
        std::fs::write(dir.join("ok.txt"), "fine").unwrap();
        std::os::unix::fs::symlink(".env", dir.join("notes.txt")).unwrap();
        std::os::unix::fs::symlink(".git", dir.join("repo")).unwrap();
        std::os::unix::fs::symlink("ok.txt", dir.join("alias.txt")).unwrap();
        let root = std::fs::canonicalize(&dir).unwrap();
        assert!(open_servable(&root, &root.join("ok.txt")).is_some());
        assert!(open_servable(&root, &root.join("alias.txt")).is_some());
        assert!(open_servable(&root, &root.join("notes.txt")).is_none());
        assert!(open_servable(&root, &root.join("repo")).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Someone who can write to the served folder flips a name between a file and a symlink while
    /// it is being requested. Whatever they manage, what gets read is never the outside file.
    #[cfg(unix)]
    #[test]
    fn swapping_in_a_symlink_never_leaves_the_root() {
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = std::env::temp_dir().join(format!("mp-serve-{}", magicpipes_core::secret::random_string(8)));
        let site = dir.join("site");
        std::fs::create_dir_all(site.join("sub")).unwrap();
        std::fs::write(dir.join("secret.txt"), "SECRET").unwrap();
        let root = std::fs::canonicalize(&site).unwrap();
        let (real_file, real_sub) = (root.join("a.txt"), root.join("sub"));
        std::fs::write(&real_file, "fine").unwrap();
        std::fs::write(real_sub.join("b.txt"), "fine").unwrap();
        let outside = std::fs::canonicalize(&dir).unwrap();
        std::fs::create_dir_all(outside.join("elsewhere")).unwrap();
        std::fs::write(outside.join("elsewhere/b.txt"), "SECRET").unwrap();
        std::fs::write(outside.join("elsewhere/only-outside.txt"), "SECRET").unwrap();

        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let swapper = {
            let (stop, real_file, real_sub, outside) = (stop.clone(), real_file.clone(), real_sub.clone(), outside.clone());
            std::thread::spawn(move || {
                let (file2, sub2) = (real_file.with_extension("new"), real_sub.with_extension("new"));
                let (keep_file, keep_sub) = (real_file.with_extension("keep"), real_sub.with_extension("keep"));
                while !stop.load(Ordering::Relaxed) {
                    // Swap a file for a link out, and a directory on the path for a link out.
                    symlink(outside.join("secret.txt"), &file2).unwrap();
                    std::fs::rename(&real_file, &keep_file).unwrap();
                    std::fs::rename(&file2, &real_file).unwrap();
                    symlink(outside.join("elsewhere"), &sub2).unwrap();
                    std::fs::rename(&real_sub, &keep_sub).unwrap();
                    std::fs::rename(&sub2, &real_sub).unwrap();
                    std::thread::yield_now();
                    std::fs::remove_file(&real_file).unwrap();
                    std::fs::rename(&keep_file, &real_file).unwrap();
                    std::fs::remove_file(&real_sub).unwrap();
                    std::fs::rename(&keep_sub, &real_sub).unwrap();
                    std::thread::yield_now();
                }
            })
        };
        let (mut served, mut listed, mut archived) = (0, 0, 0);
        for i in 0..4000 {
            let path = if i % 2 == 0 { real_file.clone() } else { real_sub.join("b.txt") };
            if let Some(opened) = open_servable(&root, &path)
                && let Ok(body) = std::fs::read_to_string(opened.handle())
            {
                assert_ne!(body, "SECRET", "read a file outside the root through {}", path.display());
                served += 1;
            }
            // A folder's listing and its download read it by path, and check every entry.
            if i % 16 == 0 {
                if let Some(opened) = open_servable(&root, &real_sub)
                    && let Ok((entries, _)) = list_entries(&root, &opened)
                {
                    assert!(entries.iter().all(|e| e.name != "only-outside.txt"), "listed a file outside the root");
                    listed += 1;
                }
                let mut tar = tar::Builder::new(Vec::new());
                // It may stop when a name changes under it, which ends the download. It's what got
                // in before that counts.
                archived += usize::from(archive::add(&mut tar, &root, &real_sub, Path::new("sub")).is_ok());
                let bytes = tar.into_inner().unwrap();
                let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
                assert!(!contains(b"only-outside.txt") && !contains(b"SECRET"), "archived a file outside the root");
            }
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
        assert!(served > 0 && listed > 0 && archived > 0, "the checks don't simply refuse everything");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Makes `link` a junction to the folder `to`: the link Windows lets any account make. (A link
    /// to a file needs a privilege ordinary accounts don't have.)
    #[cfg(windows)]
    fn junction(link: &Path, to: &Path) {
        let made = std::process::Command::new("cmd").args(["/d", "/c", "mklink", "/j"]).arg(link).arg(to).output().unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
    }

    /// A served folder with a file in a folder of its own, and beside it, outside, a folder with a
    /// file of the same name and one more: (the folder of it all, the canonical root).
    #[cfg(windows)]
    fn site_with_a_neighbour() -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("mp-serve-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(dir.join("site").join("sub")).unwrap();
        std::fs::create_dir_all(dir.join("elsewhere")).unwrap();
        std::fs::write(dir.join("site").join("sub").join("b.txt"), "fine").unwrap();
        std::fs::write(dir.join("elsewhere").join("b.txt"), "SECRET").unwrap();
        std::fs::write(dir.join("elsewhere").join("only-outside.txt"), "SECRET").unwrap();
        let root = std::fs::canonicalize(dir.join("site")).unwrap();
        (dir, root)
    }

    /// Windows (SEC-050): a folder on the way to a file is a junction to a folder outside. Opening
    /// "the path that was checked" by name would follow it, so each name is opened in the folder
    /// before it, as itself.
    #[cfg(windows)]
    #[test]
    fn a_junction_on_the_way_to_a_file_is_not_followed() {
        let (dir, root) = site_with_a_neighbour();
        junction(&dir.join("site").join("away"), &dir.join("elsewhere"));
        // Asked for by its name, the link is resolved first and found to lead outside.
        assert!(open_servable(&root, &root.join("away").join("b.txt")).is_none());
        assert!(open_servable(&root, &root.join("away")).is_none());
        // Swapped in after that check, it is refused when opened: as a link itself, and on the way.
        assert!(crate::platform::open_beneath(&root, Path::new("away")).is_err());
        assert!(crate::platform::open_beneath(&root, Path::new("away\\b.txt")).is_err(), "a junction on the way was followed");
        assert!(crate::platform::open_beneath(&root, Path::new("away\\only-outside.txt")).is_err());
        // What is really there opens, the root itself too.
        let mut inside = crate::platform::open_beneath(&root, Path::new("sub\\b.txt")).unwrap();
        assert_eq!(std::io::read_to_string(&mut inside).unwrap(), "fine");
        assert!(crate::platform::open_beneath(&root, Path::new("")).unwrap().metadata().unwrap().is_dir());
        assert!(crate::platform::open_beneath(&root, Path::new("sub")).unwrap().metadata().unwrap().is_dir());
        // Names as Windows compares them, and nothing that isn't a plain name under the root.
        assert!(crate::platform::open_beneath(&root, Path::new("SUB\\B.TXT")).is_ok());
        for not_beneath in ["..\\elsewhere\\b.txt", "sub\\..\\sub\\b.txt", ".\\sub", "sub\\missing.txt", "sub\\b.txt\\x"] {
            assert!(crate::platform::open_beneath(&root, Path::new(not_beneath)).is_err(), "{not_beneath}");
        }
        assert!(crate::platform::open_beneath(&root, &dir.join("elsewhere").join("b.txt")).is_err());
        std::fs::remove_dir(dir.join("site").join("away")).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Windows (SEC-050): the file that was opened and checked is the one a request is answered
    /// from, whatever has its name by then. Another file stands in for a link here, which an
    /// ordinary account can't make for a file; a folder on the way is swapped for a real one.
    #[cfg(windows)]
    #[test]
    fn the_file_that_was_checked_is_the_one_served() {
        let (dir, root) = site_with_a_neighbour();
        let site = dir.join("site");
        let opened = open_servable(&root, &root.join("sub").join("b.txt")).unwrap();
        std::fs::rename(site.join("sub").join("b.txt"), site.join("sub").join("b.old")).unwrap();
        std::fs::write(site.join("sub").join("b.txt"), "SWAPPED").unwrap();
        assert_eq!(read_as_served(&opened).unwrap(), "fine", "the name was opened again");
        drop(opened);

        // The folder it is in, swapped for a junction to a folder outside. Windows refuses to move
        // a folder while a file in it is open; where it doesn't, the answer is still the file.
        std::fs::rename(site.join("sub").join("b.old"), site.join("sub").join("c.txt")).unwrap();
        let opened = open_servable(&root, &root.join("sub").join("c.txt")).unwrap();
        junction(&site.join("sub.link"), &dir.join("elsewhere"));
        std::fs::write(dir.join("elsewhere").join("c.txt"), "SECRET").unwrap();
        let swapped = std::fs::rename(site.join("sub"), site.join("sub.keep")).and_then(|()| std::fs::rename(site.join("sub.link"), site.join("sub"))).is_ok();
        assert_eq!(read_as_served(&opened).unwrap(), "fine", "served from outside the folder (swapped: {swapped})");
        drop(opened);
        for link in ["sub.link", if swapped { "sub" } else { "sub.link" }] {
            let _ = std::fs::remove_dir(site.join(link));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Windows (SEC-050): someone who can write to the served folder flips a folder on the way to
    /// a file between itself and a junction to a folder outside, while the file is requested.
    /// Whatever they manage, what is read is never the outside file. A swap takes two renames
    /// here, so it seldom lands between the check and the open (this test passed before the fix
    /// too): the two tests above put the link there on purpose. This one shows that requests are
    /// still answered while it goes on.
    #[cfg(windows)]
    #[test]
    fn swapping_in_a_junction_never_leaves_the_root() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (dir, root) = site_with_a_neighbour();
        let (sub, link, keep) = (dir.join("site").join("sub"), dir.join("site").join("sub.link"), dir.join("site").join("sub.keep"));
        junction(&link, &dir.join("elsewhere"));
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let swapper = {
            let (stop, sub, link, keep) = (stop.clone(), sub.clone(), link.clone(), keep.clone());
            std::thread::spawn(move || {
                // A folder with a file open in it can't be renamed for that moment: tried again.
                let moved = |from: &Path, to: &Path| {
                    while std::fs::rename(from, to).is_err() {
                        std::thread::yield_now();
                    }
                };
                let mut swaps = 0u32;
                while !stop.load(Ordering::Relaxed) {
                    moved(&sub, &keep);
                    moved(&link, &sub);
                    std::thread::yield_now();
                    moved(&sub, &link);
                    moved(&keep, &sub);
                    std::thread::yield_now();
                    swaps += 1;
                }
                swaps
            })
        };
        let (mut served, mut listed, mut archived) = (0, 0, 0);
        for i in 0..4000 {
            if let Some(opened) = open_servable(&root, &root.join("sub").join("b.txt"))
                && let Ok(body) = read_as_served(&opened)
            {
                assert_ne!(body, "SECRET", "read a file outside the root (request {i})");
                served += 1;
            }
            if i % 16 == 0 {
                if let Some(opened) = open_servable(&root, &root.join("sub"))
                    && let Ok((entries, _)) = list_entries(&root, &opened)
                {
                    assert!(entries.iter().all(|e| e.name != "only-outside.txt"), "listed a file outside the root");
                    listed += 1;
                }
                let mut tar = tar::Builder::new(Vec::new());
                archived += usize::from(archive::add(&mut tar, &root, &root.join("sub"), Path::new("sub")).is_ok());
                let bytes = tar.into_inner().unwrap();
                let contains = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
                assert!(!contains(b"only-outside.txt") && !contains(b"SECRET"), "archived a file outside the root");
            }
        }
        stop.store(true, Ordering::Relaxed);
        let swaps = swapper.join().unwrap();
        assert!(served > 0 && listed > 0 && archived > 0, "the checks don't simply refuse everything");
        assert!(swaps > 20, "the folder was swapped only {swaps} times");
        std::fs::remove_dir(&link).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// What a request for this file is answered with.
    #[cfg(windows)]
    fn read_as_served(opened: &Opened) -> std::io::Result<String> {
        let asked = Request::new(http_body_util::Empty::<Bytes>::new());
        let answered = async { Ok::<_, std::io::Error>(checked::answer(opened.file(), &opened.meta, &mime::TEXT_PLAIN, asked).await?.into_body().collect().await?.to_bytes()) };
        let body = tokio::runtime::Builder::new_current_thread().build()?.block_on(answered)?;
        String::from_utf8(body.to_vec()).map_err(std::io::Error::other)
    }

    /// Windows: the answers from the open file are tower-http's own for the file by its name, to
    /// the byte and the header: whole, in part, to conditions, and to what it refuses.
    #[cfg(windows)]
    #[test]
    fn answers_from_the_open_file_are_those_for_its_name() {
        use tower_http::services::ServeFile;

        let dir = std::env::temp_dir().join(format!("mp-serve-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let root = std::fs::canonicalize(&dir).unwrap();
        let content: Vec<u8> = (0..200_000u32).flat_map(|n| n.to_le_bytes()).collect();
        std::fs::write(root.join("page.html"), &content).unwrap();
        std::fs::write(root.join("empty.bin"), b"").unwrap();
        let mime: mime::Mime = "text/html; charset=utf-8".parse().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        type Answer = (StatusCode, Vec<(String, Vec<u8>)>, Bytes);
        let told = |resp: Response<tower_http::services::fs::ServeFileSystemResponseBody>| -> Answer {
            let (parts, body) = resp.into_parts();
            let mut headers: Vec<_> = parts.headers.iter().map(|(name, value)| (name.to_string(), value.as_bytes().to_vec())).collect();
            headers.sort();
            (parts.status, headers, runtime.block_on(body.collect()).unwrap().to_bytes())
        };
        let asked = |method: &Method, headers: &[(header::HeaderName, &str)]| {
            let mut req = Request::new(http_body_util::Empty::<Bytes>::new());
            *req.method_mut() = method.clone();
            // The path a visitor asked for, which is no file's name to either.
            *req.uri_mut() = http::Uri::from_static("/some%20folder/");
            for (name, value) in headers {
                req.headers_mut().insert(name, HeaderValue::from_str(value).unwrap());
            }
            req
        };
        let mut compared = 0;
        for name in ["page.html", "empty.bin"] {
            let opened = open_servable(&root, &root.join(name)).unwrap();
            let by_name = |method: &Method, headers: &[(header::HeaderName, &str)]| told(runtime.block_on(ServeFile::new_with_mime(&opened.path, &mime).try_call(asked(method, headers))).unwrap());
            let from_open = |method: &Method, headers: &[(header::HeaderName, &str)]| told(runtime.block_on(checked::answer(opened.file(), &opened.meta, &mime, asked(method, headers))).unwrap());
            let whole = by_name(&Method::GET, &[]);
            assert_eq!((whole.0, whole.2.len()), (StatusCode::OK, std::fs::read(root.join(name)).unwrap().len()));
            let header_of = |wanted: &str| whole.1.iter().find(|(name, _)| name == wanted).map(|(_, value)| String::from_utf8(value.clone()).unwrap()).unwrap_or_default();
            let (etag, modified) = (header_of("etag"), header_of("last-modified"));
            assert!(!modified.is_empty() && header_of("content-type") == "text/html; charset=utf-8", "{:?}", whole.1);
            let cases: Vec<(Method, Vec<(header::HeaderName, &str)>)> = vec![
                (Method::GET, vec![]),
                (Method::HEAD, vec![]),
                (Method::GET, vec![(header::RANGE, "bytes=2-5")]),
                (Method::GET, vec![(header::RANGE, "bytes=700000-")]),
                (Method::GET, vec![(header::RANGE, "bytes=-3")]),
                (Method::HEAD, vec![(header::RANGE, "bytes=0-0")]),
                (Method::GET, vec![(header::RANGE, "bytes=900000-900001")]),
                (Method::GET, vec![(header::RANGE, "bytes=0-1,4-5")]),
                (Method::GET, vec![(header::RANGE, "lines=1-2")]),
                (Method::GET, vec![(header::IF_MODIFIED_SINCE, &modified)]),
                (Method::GET, vec![(header::IF_MODIFIED_SINCE, "Sat, 01 Jan 2000 00:00:00 GMT")]),
                (Method::GET, vec![(header::IF_UNMODIFIED_SINCE, "Sat, 01 Jan 2000 00:00:00 GMT")]),
                (Method::GET, vec![(header::IF_NONE_MATCH, &etag)]),
                (Method::HEAD, vec![(header::IF_NONE_MATCH, &etag)]),
                (Method::GET, vec![(header::IF_NONE_MATCH, "\"another\"")]),
                (Method::GET, vec![(header::IF_MATCH, "\"another\"")]),
                (Method::GET, vec![(header::IF_MATCH, &etag), (header::RANGE, "bytes=10-19")]),
                (Method::GET, vec![(header::ACCEPT_ENCODING, "gzip, br")]),
                (Method::POST, vec![]),
                (Method::DELETE, vec![]),
            ];
            let mut statuses = std::collections::BTreeSet::new();
            for (method, headers) in &cases {
                let (named, open) = (by_name(method, headers), from_open(method, headers));
                assert_eq!((open.0, &open.1), (named.0, &named.1), "{name}: {method} {headers:?}");
                assert!(open.2 == named.2, "{name}: {method} {headers:?}: the bodies differ ({} and {} bytes)", open.2.len(), named.2.len());
                statuses.insert(named.0.as_u16());
                compared += 1;
            }
            // The cases are worth something only if they reach each kind of answer.
            for status in [200, 304, 405, 412, 416] {
                assert!(statuses.contains(&status), "{name}: no case was answered {status}: {statuses:?}");
            }
            assert!(name == "empty.bin" || statuses.contains(&206), "{statuses:?}");
        }
        assert_eq!(compared, 40);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A folder is read by its path, so it can be swapped for a link between being opened and being
    /// listed. Each entry's own check is what keeps that from showing anything outside.
    #[cfg(unix)]
    #[test]
    fn a_folder_swapped_for_a_link_lists_nothing_from_outside() {
        let dir = std::env::temp_dir().join(format!("mp-serve-{}", magicpipes_core::secret::random_string(8)));
        let site = dir.join("site");
        std::fs::create_dir_all(site.join("sub")).unwrap();
        std::fs::create_dir_all(dir.join("elsewhere")).unwrap();
        std::fs::write(dir.join("elsewhere/only-outside.txt"), "SECRET").unwrap();
        let (root, outside) = (std::fs::canonicalize(&site).unwrap(), std::fs::canonicalize(dir.join("elsewhere")).unwrap());
        let opened = open_servable(&root, &root.join("sub")).unwrap();

        std::fs::rename(root.join("sub"), root.join("was-sub")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("sub")).unwrap();

        let (entries, omitted) = list_entries(&root, &opened).unwrap();
        assert!(entries.is_empty() && omitted == 0, "{:?}", entries.iter().map(|e| &e.name).collect::<Vec<_>>());
        std::fs::remove_dir_all(dir).ok();
    }

    /// Not on Windows, where an open folder can't be removed.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_cant_be_read_doesnt_look_empty() {
        let dir = std::env::temp_dir().join(format!("mp-serve-{}", magicpipes_core::secret::random_string(8)));
        let site = dir.join("site");
        std::fs::create_dir_all(site.join("sub")).unwrap();
        let root = std::fs::canonicalize(&site).unwrap();
        let opened = open_servable(&root, &root.join("sub")).unwrap();
        // Gone since it was opened: nothing can be said about what's in it.
        std::fs::remove_dir(root.join("sub")).unwrap();
        assert!(list_entries(&root, &opened).is_err(), "this mustn't read as a folder with nothing in it");
        std::fs::remove_dir_all(dir).ok();
    }

    /// A FIFO in a served folder neither blocks the server nor gets served.
    #[cfg(unix)]
    #[test]
    fn only_files_and_directories_are_opened() {
        let dir = std::env::temp_dir().join(format!("mp-serve-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let root = std::fs::canonicalize(&dir).unwrap();
        let fifo = std::ffi::CString::new(root.join("pipe").to_str().unwrap()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(open_servable(&root, &root.join("pipe")).is_none());
        assert!(open_servable(&root, &root).is_some_and(|o| o.meta.is_dir()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn folders_nobody_means_to_publish_are_recognized() {
        assert!(sensitive_root(Path::new("/")).is_some());
        let state = std::fs::canonicalize(crate::state::home()).unwrap_or_else(|_| crate::state::home());
        assert!(sensitive_root(&state).is_some(), "the agent's own state");
        assert!(sensitive_root(&state.join("inside")).is_some());
        if let Some(home) = std::env::var_os("HOME").and_then(|h| std::fs::canonicalize(h).ok()) {
            assert!(sensitive_root(&home).is_some());
            assert!(sensitive_root(&home.join(".ssh")).is_some());
            assert!(sensitive_root(&home.join(".config/app")).is_some());
            assert_eq!(sensitive_root(&home.join("project/dist")), None);
        }
    }

    #[test]
    fn encoding_round_trips() {
        let name = "a b&c/é?#%.txt";
        assert_eq!(url::decode(&url::encode(name)).as_deref(), Some(name));
        assert_eq!(encode_path(&["x y".into(), "z".into()]), "/x%20y/z");
    }

    #[test]
    fn sizes_and_escaping() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(esc(r#"<a href="x">'&"#), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;");
    }
    /// LR-35, ISO-Q5, ISO-Q6. An archive of the deepest folder this system lets a served folder
    /// hold (one-letter names, until a path is too long to make) is written on a thread with the
    /// stack a blocking thread of the agent's runtime has (Tokio's 2 MiB), without overflowing it.
    /// An overflow aborts the process, so the archive is written in a copy of this test binary; the
    /// control: the archive holds the deepest folder.
    ///
    /// Windows allows some 16,000 folders, and every one of them on the way is opened each time a
    /// path is (`open_beneath`): hours, by the arithmetic. There a sixteenth of the depth gets a sixteenth of the
    /// stack, which leaves each folder as little as the whole depth would; the test below does the
    /// whole.
    #[test]
    fn an_archive_of_the_deepest_folder_possible_fits_a_blocking_threads_stack() {
        if let Some(root) = std::env::var_os(DEEP_ARCHIVE) {
            return write_deep_archive(PathBuf::from(root));
        }
        if cfg!(windows) { deep_archive(1024, BLOCKING_STACK / 16) } else { deep_archive(usize::MAX, BLOCKING_STACK) }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "takes hours, by the arithmetic: not run since each folder on the way is opened"]
    fn an_archive_of_the_deepest_folder_windows_allows_fits_a_blocking_threads_stack() {
        deep_archive(usize::MAX, BLOCKING_STACK);
    }

    /// Tokio's default.
    const BLOCKING_STACK: usize = 2 << 20;
    const DEEP_ARCHIVE: &str = "MAGICPIPES_TEST_DEEP_ARCHIVE";
    const DEEP_ARCHIVE_STACK: &str = "MAGICPIPES_TEST_DEEP_ARCHIVE_STACK";

    /// What the copy of this test binary does.
    fn write_deep_archive(root: PathBuf) {
        let stack = std::env::var(DEEP_ARCHIVE_STACK).unwrap().parse().unwrap();
        let written = std::thread::Builder::new()
            .stack_size(stack)
            .spawn(move || {
                let mut tar = tar::Builder::new(Vec::new());
                archive::add(&mut tar, &root, &root.join("a"), Path::new("a"))
                    .map(|()| tar.into_inner().is_ok_and(|b| b.windows(7).any(|w| w == b"deepest")))
            })
            .unwrap()
            .join()
            .unwrap();
        assert!(matches!(written, Ok(true)), "{written:?}");
        println!("ARCHIVED");
    }

    /// Archives a folder `limit` deep, or as deep as the system allows, on a thread with this stack.
    fn deep_archive(limit: usize, stack: usize) {
        let root = std::fs::canonicalize(std::env::temp_dir()).unwrap().join(format!("mpdeep{}-{stack}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        // Folders are made until one can't be, then those that can't be canonicalized are taken back
        // but the first, as a loop that stopped at the first folder failing either way leaves them.
        // Canonicalizing as each one is made costs time cubic in the depth (each call looks up every
        // prefix of the path): on Linux, whose paths are four times as long as macOS's, that was
        // half of this test's time.
        let mut deepest = root.clone();
        let mut depth = 0;
        while depth < limit && std::fs::create_dir(deepest.join("a")).is_ok() {
            deepest.push("a");
            depth += 1;
        }
        while depth > 0 && std::fs::canonicalize(&deepest).is_err() {
            if deepest.parent().is_some_and(|p| std::fs::canonicalize(p).is_err()) {
                let _ = std::fs::remove_dir(&deepest);
            }
            deepest.pop();
            depth -= 1;
        }
        // The deepest place a file can still be made, and opened by its path.
        let mut at = deepest.clone();
        while (std::fs::write(at.join("f"), "deepest").is_err() || std::fs::canonicalize(at.join("f")).is_err()) && at != root {
            at.pop();
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "agent::serve::tests::an_archive_of_the_deepest_folder_possible_fits_a_blocking_threads_stack", "--nocapture"])
            .env(DEEP_ARCHIVE, &root)
            .env(DEEP_ARCHIVE_STACK, stack.to_string())
            .output()
            .unwrap();
        // Removed bottom up: a path this deep is too long to remove in one call.
        let mut p = deepest;
        while p != root {
            let _ = std::fs::remove_dir_all(&p);
            p.pop();
        }
        let _ = std::fs::remove_dir_all(&root);
        let said = String::from_utf8_lossy(&out.stdout);
        println!("depth {depth}: {:?}", out.status);
        assert!(out.status.success() && said.contains("ARCHIVED"), "an archive {depth} folders deep: {:?}\n{}", out.status, String::from_utf8_lossy(&out.stderr));
    }
}
