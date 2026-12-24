//! Windows: answers for a file from the handle that was opened and checked (SEC-050).
//!
//! tower-http opens what it serves by name, and Windows has no name for a file that is open, as
//! `/proc/self/fd` is one on Linux. A name opened a second time is whatever has it by then: a link
//! put there since the check leads anywhere the agent's account can read. So tower-http is given a
//! file system that holds one file: whatever name it asks for, it gets the file that is open.
//! Ranges, conditions and `HEAD` stay its own, as on the other systems.

use std::future::{Ready, ready};
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderValue, Request, Response, Uri, header};
use http_body_util::Empty;
use tokio::io::{AsyncRead, AsyncSeek, ReadBuf};
use tower_http::services::fs::{Backend, ServeDir, ServeFileSystemResponseBody};

/// The one file, and what it was found to be when it was checked.
#[derive(Clone)]
struct OneFile {
    file: Arc<std::fs::File>,
    meta: std::fs::Metadata,
}

struct Open {
    file: tokio::fs::File,
    meta: std::fs::Metadata,
}

impl AsyncRead for Open {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.file).poll_read(cx, buf)
    }
}

impl AsyncSeek for Open {
    fn start_seek(mut self: Pin<&mut Self>, position: io::SeekFrom) -> io::Result<()> {
        Pin::new(&mut self.file).start_seek(position)
    }

    fn poll_complete(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Pin::new(&mut self.file).poll_complete(cx)
    }
}

impl tower_http::services::fs::File for Open {
    type Metadata = std::fs::Metadata;
    type MetadataFuture<'a> = Ready<io::Result<std::fs::Metadata>>;

    fn metadata(&self) -> Self::MetadataFuture<'_> {
        ready(Ok(self.meta.clone()))
    }
}

impl Backend for OneFile {
    type File = Open;
    type Metadata = std::fs::Metadata;
    type OpenFuture = Ready<io::Result<Open>>;
    type MetadataFuture = Ready<io::Result<std::fs::Metadata>>;

    /// Another handle on the same open file; the name isn't looked at. Neither call reads the
    /// disk. The handles share one position, so it is set to the start, wherever an earlier read
    /// left it.
    fn open(&self, _name: PathBuf) -> Self::OpenFuture {
        let opened = self.file.try_clone().and_then(|mut file| {
            std::io::Seek::rewind(&mut file)?;
            Ok(Open { file: tokio::fs::File::from_std(file), meta: self.meta.clone() })
        });
        ready(opened)
    }

    fn metadata(&self, _name: PathBuf) -> Self::MetadataFuture {
        ready(Ok(self.meta.clone()))
    }
}

/// The answer to `req` for the open file `file`, which `meta` describes, as `mime`.
pub(super) async fn answer<B: Send + 'static>(
    file: &std::fs::File,
    meta: &std::fs::Metadata,
    mime: &mime::Mime,
    req: Request<B>,
) -> io::Result<Response<ServeFileSystemResponseBody>> {
    let one = OneFile { file: Arc::new(file.try_clone()?), meta: meta.clone() };
    // The request's own path is of no use to a file system of one file, and could be one tower-http
    // refuses or takes for a folder.
    let (parts, _) = req.into_parts();
    let mut asked = Request::new(Empty::<Bytes>::new());
    *asked.method_mut() = parts.method;
    *asked.headers_mut() = parts.headers;
    *asked.uri_mut() = Uri::from_static("/file");
    let mut resp = ServeDir::with_backend("", one).try_call(asked).await?;
    // It guessed a type from the name it made up; where it sent one, it is the file's.
    if resp.headers().contains_key(header::CONTENT_TYPE)
        && let Ok(mime) = HeaderValue::from_str(mime.as_ref())
    {
        resp.headers_mut().insert(header::CONTENT_TYPE, mime);
    }
    Ok(resp)
}
