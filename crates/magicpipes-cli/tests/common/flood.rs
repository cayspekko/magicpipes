//! Applications and measurements for the tests that fill buffers on purpose (`trust.rs` and
//! `flood.rs`).

/// The server's resident size, in KiB, as `ps` reports it.
pub fn resident_kib(pid: i32) -> u64 {
    let out = super::finished_blocking(std::process::Command::new("ps").args(["-o", "rss=", "-p", &pid.to_string()])).expect("ps");
    String::from_utf8_lossy(&out.stdout).trim().parse().unwrap_or_else(|_| panic!("ps said {:?}", String::from_utf8_lossy(&out.stdout)))
}

/// An application that answers every request's head at once and never reads its body: with
/// `writes`, a body that never ends, as fast as it is taken (as `trust.rs`'s `firehose`); without, nothing
/// after the head. Its port, how many bytes it has written, and how many connections it accepted.
pub async fn deaf_app(writes: bool) -> (u16, std::sync::Arc<std::sync::atomic::AtomicU64>, std::sync::Arc<std::sync::atomic::AtomicU64>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let written = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let (w, a) = (written.clone(), accepted.clone());
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            a.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let w = w.clone();
            tokio::spawn(async move {
                // The head, a byte at a time, so nothing of the body is read with it.
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 65536 {
                    match c.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) => head.push(b[0]),
                    }
                }
                if c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 1000000000000\r\n\r\n").await.is_err() {
                    return;
                }
                if !writes {
                    std::future::pending::<()>().await;
                }
                let chunk = vec![b'x'; 256 * 1024];
                while c.write_all(&chunk).await.is_ok() {
                    w.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
                }
            });
        }
    });
    (port, written, accepted)
}
