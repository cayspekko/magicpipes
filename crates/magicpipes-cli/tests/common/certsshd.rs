//! A stand-in for OpenSSH's server, for the terminal the agent serves (`add --ssh --web`), on
//! every system the tests run on (Windows has no `sshd` to start).
//!
//! It lets in what sshd would with an account's `authorized_keys`: a certificate from an
//! authority a `cert-authority` line of that account names, for one of that line's `principals`
//! (or, without any, the account's own name), within its validity, with no critical option. Then
//! it gives a shell of its own: what is typed comes back, `whoami` says the account, `size` the
//! terminal's size, `burst <KiB>` writes that much numbered output ([`burst`]), and `exit [n]` ends
//! the session.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{Certificate, HashAlg, PrivateKey, PublicKey};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelMsg};

/// A login it let in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub account: String,
    pub principals: Vec<String>,
    pub key_id: String,
    /// How long the certificate is good for, in all.
    pub valid_secs: u64,
    pub extensions: Vec<String>,
}

#[derive(Default)]
struct Shared {
    /// `authorized_keys`, by account.
    authorized: HashMap<String, Vec<String>>,
    logins: Vec<Login>,
    /// Certificates it turned away, as `account: why`.
    refused: Vec<String>,
    /// Shells running now.
    open: usize,
    /// Every connection it took, to end them when it stops.
    sessions: Vec<russh::server::Handle>,
}

/// A shell's place in [`Shared::open`], given back however the shell ends.
struct Open(Arc<Mutex<Shared>>);

impl Drop for Open {
    fn drop(&mut self) {
        let mut shared = self.0.lock().unwrap();
        shared.open = shared.open.saturating_sub(1);
    }
}

/// What `burst <kib>` writes: lines of 64 bytes, numbered from 0, so that a piece lost, repeated or
/// out of place shows.
pub fn burst(kib: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(kib * 1024);
    for line in 0..kib * 16 {
        out.extend_from_slice(format!("{line:010} {}\r\n", "x".repeat(51)).as_bytes());
    }
    out
}

pub struct CertSshd {
    pub port: u16,
    /// Its host key's fingerprint, as `ssh-keygen -lf` prints it.
    pub host_key: String,
    shared: Arc<Mutex<Shared>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for CertSshd {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn new_key() -> PrivateKey {
    let mut seed = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed).unwrap();
    PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed)), "stand-in").unwrap()
}

/// The options field of an `authorized_keys` line, split at commas outside quotes.
fn options(field: &str) -> Vec<String> {
    let (mut all, mut one, mut quoted) = (Vec::new(), String::new(), false);
    for c in field.chars() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => all.push(std::mem::take(&mut one)),
            c => one.push(c),
        }
    }
    all.push(one);
    all
}

/// A `cert-authority` line: the principals it names (`None`: the account's own name) and the
/// authority. `None` for any other line, as sshd reads a plain key, which lets no certificate in.
fn authority(line: &str) -> Option<(Option<Vec<String>>, PublicKey)> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let (opts, key) = line.split_once(' ')?;
    let opts = options(opts);
    if !opts.iter().any(|o| o == "cert-authority") {
        return None;
    }
    let principals = opts.iter().find_map(|o| o.strip_prefix("principals=")).map(|p| p.split(',').map(str::to_string).collect());
    Some((principals, PublicKey::from_openssh(key).ok()?))
}

/// Why sshd would turn this certificate away for `account`, given its `authorized_keys`.
fn refusal(lines: &[String], account: &str, cert: &Certificate) -> Option<&'static str> {
    if !matches!(cert.cert_type(), CertType::User) {
        return Some("not a user certificate");
    }
    if !cert.critical_options().is_empty() {
        return Some("a critical option it doesn't know");
    }
    if cert.valid_principals().is_empty() {
        return Some("no principals");
    }
    let mut why = "no cert-authority line";
    for (principals, ca) in lines.iter().filter_map(|l| authority(l)) {
        if cert.validate([&ca.fingerprint(HashAlg::Sha256)]).is_err() {
            why = "not from an authority the account trusts, or not valid now";
            continue;
        }
        let allowed = principals.unwrap_or_else(|| vec![account.to_string()]);
        if cert.valid_principals().iter().any(|p| allowed.contains(p)) {
            return None;
        }
        why = "none of its principals is one the account's line names";
    }
    Some(why)
}

struct Handler {
    shared: Arc<Mutex<Shared>>,
    account: String,
}

impl russh::server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_openssh_certificate(&mut self, user: &str, cert: &Certificate) -> Result<Auth, Self::Error> {
        let mut shared = self.shared.lock().unwrap();
        let lines = shared.authorized.get(user).cloned().unwrap_or_default();
        if let Some(why) = refusal(&lines, user, cert) {
            shared.refused.push(format!("{user}: {why}"));
            return Ok(Auth::reject());
        }
        shared.logins.push(Login {
            account: user.to_string(),
            principals: cert.valid_principals().to_vec(),
            key_id: cert.key_id().to_string(),
            valid_secs: cert.valid_before().saturating_sub(cert.valid_after()),
            extensions: cert.extensions().keys().cloned().collect(),
        });
        self.account = user.to_string();
        Ok(Auth::Accept)
    }

    async fn channel_open_session(&mut self, channel: Channel<Msg>, reply: ChannelOpenHandle, _session: &mut Session) -> Result<(), Self::Error> {
        reply.accept().await;
        self.shared.lock().unwrap().open += 1;
        tokio::spawn(shell(channel, self.account.clone(), Open(self.shared.clone())));
        Ok(())
    }
}

/// The stand-in's shell, on one channel.
async fn shell(channel: Channel<Msg>, account: String, _open: Open) {
    let (mut size, mut line, mut started) = ((0u32, 0u32), String::new(), false);
    let (mut input, channel) = channel.split();
    let channel = Arc::new(channel);
    // What `raw` sends back, on its way: written by a task of its own, so that input is read
    // meanwhile, as sshd reads its client while a shell's output waits. Read only between writes,
    // the session would stop taking the client's window updates once its queue of input is
    // full, and never write again.
    let mut raw: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>> = None;
    while let Some(msg) = input.wait().await {
        match msg {
            ChannelMsg::RequestPty { col_width, row_height, .. } => size = (col_width, row_height),
            ChannelMsg::WindowChange { col_width, row_height, .. } => size = (col_width, row_height),
            ChannelMsg::RequestShell { .. } => {
                started = true;
                let _ = channel.data_bytes(format!("stand-in sshd, {account}\r\n$ ").into_bytes()).await;
            }
            ChannelMsg::Data { data } if raw.is_some() => {
                if let Some(back) = &raw {
                    let _ = back.send(data.to_vec());
                }
            }
            ChannelMsg::Data { data } if started => {
                for c in String::from_utf8_lossy(&data).chars() {
                    if c != '\r' {
                        line.push(c);
                        let _ = channel.data_bytes(c.to_string().into_bytes()).await;
                        continue;
                    }
                    let typed = std::mem::take(&mut line);
                    let said = match typed.trim() {
                        "whoami" => account.clone(),
                        "size" => format!("{}x{}", size.0, size.1),
                        "raw" => {
                            let (back, mut echoed) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                            let out = channel.clone();
                            tokio::spawn(async move {
                                while let Some(data) = echoed.recv().await {
                                    if out.data_bytes(data).await.is_err() {
                                        return;
                                    }
                                }
                            });
                            raw = Some(back);
                            "raw from here".into()
                        }
                        burst if burst.starts_with("burst ") => {
                            let all = self::burst(burst[6..].trim().parse().unwrap_or(0));
                            let _ = channel.data_bytes(&b"\r\n"[..]).await;
                            for piece in all.chunks(32 * 1024) {
                                if channel.data_bytes(piece.to_vec()).await.is_err() {
                                    return;
                                }
                            }
                            "burst done".to_string()
                        }
                        exit if exit == "exit" || exit.starts_with("exit ") => {
                            let code = exit.strip_prefix("exit").and_then(|n| n.trim().parse().ok()).unwrap_or(0);
                            let _ = channel.data_bytes(&b"\r\nlogout\r\n"[..]).await;
                            let _ = channel.exit_status(code).await;
                            let _ = channel.eof().await;
                            let _ = channel.close().await;
                            return;
                        }
                        _ => String::new(),
                    };
                    let _ = channel.data_bytes(format!("\r\n{said}\r\n$ ").into_bytes()).await;
                }
            }
            ChannelMsg::Eof | ChannelMsg::Close => return,
            _ => {}
        }
    }
}

impl CertSshd {
    pub async fn start() -> CertSshd {
        Self::start_on(0).await
    }

    /// On `port` (0: any), with a new host key: started again where another one stood, it is a
    /// machine whose host key changed.
    pub async fn start_on(port: u16) -> CertSshd {
        let key = new_key();
        let host_key = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let config = Arc::new(russh::server::Config {
            keys: vec![key],
            // No more input on its way at once than a socket holds unread. This server, like the
            // client in the agent, reads nothing while it writes to the socket (OpenSSH's sshd
            // does both at once); with megabytes allowed each way, two of them can each wait for
            // the other to read.
            window_size: 32 * 1024,
            maximum_packet_size: 16 * 1024,
            inactivity_timeout: None,
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..russh::server::Config::default()
        });
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared: Arc<Mutex<Shared>> = Arc::default();
        let kept = shared.clone();
        let task = tokio::spawn(async move {
            let mut sessions = tokio::task::JoinSet::new();
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let (config, shared) = (config.clone(), kept.clone());
                // In the set, so that a connection still shaking hands ends with the stand-in. One
                // past that runs in a task of russh's own, which [`CertSshd::stop`] disconnects.
                sessions.spawn(async move {
                    let kept = shared.clone();
                    if let Ok(running) = russh::server::run_stream(config, tcp, Handler { shared, account: String::new() }).await {
                        kept.lock().unwrap().sessions.push(running.handle());
                        let _ = running.await;
                    }
                });
            }
        });
        CertSshd { port, host_key, shared, task }
    }

    /// Adds a line to `account`'s `authorized_keys`.
    pub fn authorize(&self, account: &str, line: &str) {
        self.shared.lock().unwrap().authorized.entry(account.to_string()).or_default().push(line.to_string());
    }

    /// Empties `account`'s `authorized_keys`.
    pub fn forget(&self, account: &str) {
        self.shared.lock().unwrap().authorized.remove(account);
    }

    pub fn logins(&self) -> Vec<Login> {
        self.shared.lock().unwrap().logins.clone()
    }

    pub fn refused(&self) -> Vec<String> {
        self.shared.lock().unwrap().refused.clone()
    }

    /// Shells running on it now: sessions the machine still has.
    pub fn open(&self) -> usize {
        self.shared.lock().unwrap().open
    }

    /// Stops listening and leaves the sessions open on it as they are, as restarting a real sshd
    /// does: another can then be started on its port.
    pub async fn stop_listening(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }

    /// Stops it, and ends the sessions open on it: a stopped machine answers nobody.
    pub async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
        let sessions = std::mem::take(&mut self.shared.lock().unwrap().sessions);
        for session in sessions {
            let _ = session.disconnect(russh::Disconnect::ByApplication, String::new(), String::new()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_read_as_sshd_reads_them() {
        let key = new_key().public_key().to_openssh().unwrap();
        let (principals, _) = authority(&format!("cert-authority,principals=\"ann@example.com,bob@example.com\" {key}")).unwrap();
        assert_eq!(principals.unwrap(), ["ann@example.com", "bob@example.com"]);
        assert!(authority(&format!("cert-authority {key}")).unwrap().0.is_none());
        assert!(authority(&key).is_none(), "a plain key lets no certificate in");
        assert!(authority(&format!("# cert-authority {key}")).is_none());
    }
}
