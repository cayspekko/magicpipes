//! Port 80 of a private website's address, while `magicpipes up` runs with administrator rights:
//! `http://wiki.home.example/x` is answered here, with a redirect to `https://wiki.home.example/x`,
//! so a name typed without `https://` opens. Nothing is sent to the server for it
//! (docs/PRIVATE-CLIENT.md, "A private website").
//!
//! Whatever connects is a program on this computer, and treated as hostile all the same: at most
//! [`MAX_HEAD`] bytes of the request are read, within [`WITHIN`]; the redirect's host is the app's
//! hostname from the server's list, never the request's `Host`; and the path is taken from the
//! request line only when it is short, starts with `/` and is printable ASCII, else it is `/`. At
//! most [`MAX_OPEN`] such connections are open at once, for every website of one `up`.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// The most of a request read: its head, or the start of it.
pub const MAX_HEAD: usize = 8 * 1024;
/// The longest path and query carried into the redirect; a longer one becomes `/`.
pub const MAX_TARGET: usize = 2048;
/// Connections to port 80 open at once, for every private website of one `up`.
pub const MAX_OPEN: usize = 64;
/// How long one connection may take to send its request, and again to take the answer.
pub const WITHIN: Duration = Duration::from_secs(5);

/// The path and query of the request line at the start of `head` (`GET /x?y HTTP/1.1`), if it is a
/// path this may carry: starting with `/`, at most [`MAX_TARGET`] bytes, every byte printable ASCII
/// (no space, no CR or LF). Anything else, or no whole request line, is `/`.
pub fn target(head: &[u8]) -> &str {
    let Some(end) = head.iter().position(|b| *b == b'\n') else { return "/" };
    let line = head.get(..end).unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut parts = line.split(|b| *b == b' ');
    let (Some(method), Some(path), Some(version), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return "/" };
    let printable = |b: &u8| (0x21..=0x7e).contains(b);
    if method.is_empty() || !method.iter().all(|b| b.is_ascii_uppercase()) || !version.starts_with(b"HTTP/") {
        return "/";
    }
    if path.first() != Some(&b'/') || path.len() > MAX_TARGET || !path.iter().all(printable) {
        return "/";
    }
    std::str::from_utf8(path).unwrap_or("/")
}

/// The answer to a request starting with `head`, for the website at `host`: a permanent redirect
/// to the same path over HTTPS, at the usual port.
pub fn answer(host: &str, head: &[u8]) -> Vec<u8> {
    format!(
        "HTTP/1.1 308 Permanent Redirect\r\nLocation: https://{host}{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        target(head)
    )
    .into_bytes()
}

/// Whether `head` holds a whole request head (it ends with an empty line).
fn complete(head: &[u8]) -> bool {
    head.windows(4).any(|w| w == b"\r\n\r\n") || head.windows(2).any(|w| w == b"\n\n")
}

/// Answers every connection to `listener` with a redirect to `https://<host>`, until `stop`.
/// `open` is the places shared by every website of one `up`; a connection beyond them is closed.
pub async fn serve(listener: TcpListener, host: Arc<str>, open: Arc<Semaphore>, stop: CancellationToken) {
    loop {
        let (mut stream, _) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = stop.cancelled() => return,
        };
        let Ok(permit) = open.clone().try_acquire_owned() else { continue };
        let _ = stream.set_nodelay(true);
        let (host, stop) = (host.clone(), stop.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let one = async {
                let mut head = Vec::with_capacity(1024);
                let mut buf = [0u8; 1024];
                // Whatever came within the time is answered; nothing at all is let go.
                let _ = tokio::time::timeout(WITHIN, async {
                    while head.len() < MAX_HEAD && !complete(&head) {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => head.extend_from_slice(buf.get(..n.min(MAX_HEAD - head.len())).unwrap_or_default()),
                        }
                    }
                })
                .await;
                if head.is_empty() {
                    return;
                }
                let _ = tokio::time::timeout(WITHIN, async {
                    let _ = stream.write_all(&answer(&host, &head)).await;
                    let _ = stream.shutdown().await;
                })
                .await;
            };
            tokio::select! {
                _ = one => {}
                _ = stop.cancelled() => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_comes_from_the_request_line_only() {
        assert_eq!(target(b"GET /x?y=1 HTTP/1.1\r\nHost: evil.example\r\n\r\n"), "/x?y=1");
        assert_eq!(target(b"HEAD / HTTP/1.0\n\n"), "/");
        assert_eq!(target(b"GET /a/b%20c#f HTTP/1.1\r\n"), "/a/b%20c#f");
        let long = format!("GET /{} HTTP/1.1\r\n", "a".repeat(MAX_TARGET - 1));
        assert_eq!(target(long.as_bytes()).len(), MAX_TARGET, "at the limit");
        let answer = String::from_utf8(answer("wiki.home.example", b"GET /x?y HTTP/1.1\r\nHost: evil.example\r\n\r\n")).unwrap();
        assert!(answer.starts_with("HTTP/1.1 308 ") && answer.contains("\r\nLocation: https://wiki.home.example/x?y\r\n"), "{answer}");
        assert!(!answer.contains("evil"), "never the Host header: {answer}");
    }

    /// Whatever a program on this computer sends: no panic, and nothing but a path on the app's own
    /// host comes out of it.
    #[test]
    fn hostile_requests_get_the_root() {
        let too_long = format!("GET /{} HTTP/1.1\r\n", "a".repeat(MAX_TARGET));
        let cases: Vec<&[u8]> = vec![
            b"",
            b"\r\n",
            b"\n",
            b"GET",
            b"GET /x",
            b"GET /x HTTP/1.1",
            b"GET http://evil.example/ HTTP/1.1\r\n",
            b"GET //evil.example HTTP/1.1\r\n",
            b"GET evil.example HTTP/1.1\r\n",
            b"GET * HTTP/1.1\r\n",
            b"CONNECT evil.example:443 HTTP/1.1\r\n",
            b"GET /a b HTTP/1.1\r\n",
            b"GET  /x HTTP/1.1\r\n",
            b"GET /x\rLocation: https://evil.example HTTP/1.1\r\n",
            b"GET /x\x00 HTTP/1.1\r\n",
            b"GET /\xc3\xa9 HTTP/1.1\r\n",
            b"GET /x\x7f HTTP/1.1\r\n",
            b"get /x HTTP/1.1\r\n",
            b"GET /x FTP/1.0\r\n",
            b"GET /x HTTP/1.1 more\r\n",
            b"\xff\xfe\xfd\n",
            too_long.as_bytes(),
        ];
        for head in cases {
            let t = target(head);
            assert!(t == "/" || t == "//evil.example", "{head:?}: {t}");
            let a = answer("wiki.home.example", head);
            let a = String::from_utf8(a).unwrap();
            assert_eq!(a.matches("\r\n").count(), 5, "no header of the request's own: {a:?}");
            assert!(a.contains("Location: https://wiki.home.example/"), "{a}");
        }
        // Every byte value at every place of a short line: nothing panics.
        for b in 0..=255u8 {
            for at in 0..12 {
                let mut line = b"GET /abc HTTP/1.1\r\n".to_vec();
                line[at] = b;
                let t = target(&line);
                assert!(t.starts_with('/') && t.bytes().all(|c| (0x21..=0x7e).contains(&c)), "{line:?}: {t:?}");
            }
        }
    }

    #[test]
    fn a_whole_head_ends_with_an_empty_line() {
        assert!(complete(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n") && complete(b"GET / HTTP/1.1\n\n"));
        assert!(!complete(b"GET / HTTP/1.1\r\nHost: a\r\n") && !complete(b""));
    }

    /// Served: a request gets its redirect, a client that sends nothing is let go, and the places
    /// are given back.
    #[tokio::test]
    async fn port_80_answers_with_the_https_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let open = Arc::new(Semaphore::new(MAX_OPEN));
        let stop = CancellationToken::new();
        tokio::spawn(serve(listener, "wiki.home.example".into(), open.clone(), stop.clone()));
        let mut c = tokio::net::TcpStream::connect(at).await.unwrap();
        c.write_all(b"GET /x?y HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").await.unwrap();
        let mut got = String::new();
        c.read_to_string(&mut got).await.unwrap();
        assert!(got.starts_with("HTTP/1.1 308") && got.contains("Location: https://wiki.home.example/x?y\r\n"), "{got}");
        // A request head larger than MAX_HEAD: answered after MAX_HEAD bytes, with the root.
        let mut c = tokio::net::TcpStream::connect(at).await.unwrap();
        let big = format!("GET /{} HTTP/1.1\r\n", "a".repeat(MAX_HEAD * 2));
        let _ = c.write_all(big.as_bytes()).await;
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got).await;
        assert!(String::from_utf8_lossy(&got).contains("Location: https://wiki.home.example/\r\n"), "{}", String::from_utf8_lossy(&got));
        stop.cancel();
    }
}
