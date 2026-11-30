//! A small authoritative DNS responder for ACME DNS-01 (`[tls.dns01]`): it answers TXT queries with
//! the challenge values this server's own orders publish, and refuses everything else. No API key
//! for any DNS host is involved: each domain's `_acme-challenge` name leads here once, by an NS
//! record (`_acme-challenge.<domain>` delegated to this server) or by a CNAME to `<domain>.<zone>`
//! with the zone delegated here.
//!
//! It's on the internet, so it's deliberately narrow: one question per query, no recursion, no
//! compression to follow in what it reads, answers that stay small (amplification), a rate limit
//! with a share per source, bounded TCP connections, and nothing it reads goes anywhere but into its
//! answer. A query for a name with a challenge waiting is answered first (SEC-065): it may use the
//! part of the rate that other queries can't, so a flood of anything else, from forged sources
//! too, doesn't keep a certificate authority's resolvers from their answer.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;

use crate::forwarded::client_key;

const TYPE_NS: u16 = 2;
const TYPE_SOA: u16 = 6;
const TYPE_TXT: u16 = 16;
const TYPE_ANY: u16 = 255;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;

const RCODE_FORMERR: u16 = 1;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_NOTIMP: u16 = 4;
const RCODE_REFUSED: u16 = 5;

/// The largest UDP query read and answer sent: classic DNS, so answers never need EDNS.
const MAX_UDP: usize = 512;
/// The largest query read over TCP.
const MAX_TCP_QUERY: usize = 1024;
/// TCP connections served at once (of which one source address, IPv6 by /64, holds at most a
/// quarter), queries on each, and how long one waits for the next. When the connections run out,
/// the oldest gives way to the newcomer: the newcomer's own oldest if its source holds its quarter.
const MAX_TCP_CONNECTIONS: usize = 32;
const MAX_TCP_PER_SOURCE: usize = MAX_TCP_CONNECTIONS / 4;
const MAX_TCP_QUERIES: usize = 8;
const TCP_IDLE: Duration = Duration::from_secs(10);
/// Answers per second over both transports, with a burst: far more than ACME validation needs. Only
/// queries for a name with a challenge waiting may use the last `RESERVED` of the burst, and any
/// other query is also held to its source's share (IPv6 by /64), kept for at most `MAX_SOURCES`
/// sources at once; a new source past that gets only challenge answers until room is made.
const RATE: f64 = 200.0;
const BURST: f64 = 400.0;
const RESERVED: f64 = BURST / 4.0;
const SOURCE_RATE: f64 = RATE / 8.0;
const SOURCE_BURST: f64 = BURST / 8.0;
const MAX_SOURCES: usize = 4096;
/// Values per domain (a certificate for `D` and `*.D` needs two), and how long one is served if
/// the order that published it never withdraws it.
const MAX_VALUES: usize = 4;
const VALUE_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// TTLs: challenge values change with every order, so they're barely cached.
const TXT_TTL: u32 = 1;
const ZONE_TTL: u32 = 300;

/// The challenge values being served, and the names they're served at.
pub struct DnsChallenges {
    /// `[tls.dns01] domains`, lowercase.
    domains: Vec<String>,
    zone: Option<String>,
    nameserver: String,
    values: Mutex<HashMap<String, Vec<(String, Instant)>>>,
    rate: Mutex<Rate>,
}

/// The responder's token bucket and each source's.
struct Rate {
    all: (f64, Instant),
    sources: HashMap<IpAddr, (f64, Instant)>,
}

/// Fills `bucket` for the time since it was last used, up to `burst`.
fn refill(bucket: &mut (f64, Instant), now: Instant, rate: f64, burst: f64) {
    bucket.0 = (bucket.0 + now.saturating_duration_since(bucket.1).as_secs_f64() * rate).min(burst);
    bucket.1 = now;
}

/// What a query's name is to this responder.
#[derive(Debug, PartialEq, Eq)]
enum Name {
    /// A name a domain's challenge is read at; `apex` when it is the top of a zone delegated here
    /// (`_acme-challenge.<domain>`), not a name inside `zone` (`<domain>.<zone>`).
    Challenge { domain: usize, apex: bool },
    ZoneApex,
    /// Inside `zone`, but nothing's there.
    InZone,
    Outside,
}

impl DnsChallenges {
    pub fn new(domains: &[String], zone: Option<&str>, nameserver: &str) -> Self {
        Self {
            domains: domains.iter().map(|d| d.to_ascii_lowercase()).collect(),
            zone: zone.map(str::to_ascii_lowercase),
            nameserver: nameserver.to_ascii_lowercase(),
            values: Mutex::new(HashMap::new()),
            rate: Mutex::new(Rate { all: (BURST, Instant::now()), sources: HashMap::new() }),
        }
    }

    /// Serves `value` at `domain`'s challenge names until [`DnsChallenges::withdraw`], for at most
    /// [`VALUE_LIFETIME`]. False if `domain` isn't one of this server's, or has too many already.
    pub fn publish(&self, domain: &str, value: &str) -> bool {
        let domain = domain.to_ascii_lowercase();
        if !self.domains.contains(&domain) || value.len() > 255 {
            return false;
        }
        let mut values = self.values.lock().unwrap_or_else(|e| e.into_inner());
        let list = values.entry(domain).or_default();
        list.retain(|(_, at)| at.elapsed() < VALUE_LIFETIME);
        if list.len() >= MAX_VALUES {
            return false;
        }
        list.push((value.to_string(), Instant::now()));
        true
    }

    pub fn withdraw(&self, domain: &str, value: &str) {
        let mut values = self.values.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = values.get_mut(&domain.to_ascii_lowercase()) {
            if let Some(i) = list.iter().position(|(v, _)| v == value) {
                list.remove(i);
            }
            if list.is_empty() {
                values.remove(&domain.to_ascii_lowercase());
            }
        }
    }

    fn current(&self, domain: usize) -> Vec<String> {
        let values = self.values.lock().unwrap_or_else(|e| e.into_inner());
        values.get(&self.domains[domain]).map(|l| l.iter().filter(|(_, at)| at.elapsed() < VALUE_LIFETIME).map(|(v, _)| v.clone()).collect()).unwrap_or_default()
    }

    /// The names that must lead here, for the page that says what to add at the DNS host: per
    /// domain, its challenge name, and the CNAME target when there's a zone.
    pub fn records(&self) -> Vec<(String, Option<String>)> {
        self.domains.iter().map(|d| (format!("_acme-challenge.{d}"), self.zone.as_ref().map(|z| format!("{d}.{z}")))).collect()
    }

    fn classify(&self, name: &str) -> Name {
        if let Some(d) = name.strip_prefix("_acme-challenge.").and_then(|d| self.domains.iter().position(|x| x == d)) {
            return Name::Challenge { domain: d, apex: true };
        }
        let Some(zone) = &self.zone else { return Name::Outside };
        if name == zone {
            return Name::ZoneApex;
        }
        match name.strip_suffix(zone.as_str()).and_then(|rest| rest.strip_suffix('.')) {
            Some(d) => match self.domains.iter().position(|x| x == d) {
                Some(d) => Name::Challenge { domain: d, apex: false },
                None => Name::InZone,
            },
            None => Name::Outside,
        }
    }

    /// True if `packet` asks for a name with a challenge waiting.
    fn for_a_live_challenge(&self, packet: &[u8]) -> bool {
        match read_name(packet, 12).map(|(name, _)| self.classify(&name)) {
            Some(Name::Challenge { domain, .. }) => {
                let values = self.values.lock().unwrap_or_else(|e| e.into_inner());
                values.get(&self.domains[domain]).is_some_and(|l| l.iter().any(|(_, at)| at.elapsed() < VALUE_LIFETIME))
            }
            _ => false,
        }
    }

    /// One more answer to `packet` from `source`, if the rate allows it: a query for a live challenge
    /// needs one token of the whole, any other one of its source's and one beyond `RESERVED`.
    fn allow(&self, source: IpAddr, packet: &[u8]) -> bool {
        let challenge = self.for_a_live_challenge(packet);
        let mut rate = self.rate.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        refill(&mut rate.all, now, RATE, BURST);
        if challenge {
            if rate.all.0 < 1.0 {
                return false;
            }
            rate.all.0 -= 1.0;
            return true;
        }
        if rate.all.0 < RESERVED + 1.0 {
            return false;
        }
        let key = client_key(source);
        if !rate.sources.contains_key(&key) && rate.sources.len() >= MAX_SOURCES {
            // Forget the sources whose share has filled up again: they hold nothing back.
            rate.sources.retain(|_, b| b.0 + now.saturating_duration_since(b.1).as_secs_f64() * SOURCE_RATE < SOURCE_BURST);
            if rate.sources.len() >= MAX_SOURCES {
                return false;
            }
        }
        let share = rate.sources.entry(key).or_insert((SOURCE_BURST, now));
        refill(share, now, SOURCE_RATE, SOURCE_BURST);
        if share.0 < 1.0 {
            return false;
        }
        share.0 -= 1.0;
        rate.all.0 -= 1.0;
        true
    }

    /// The answer to `packet`, at most `limit` bytes (truncated past that); `None` to send nothing.
    pub fn respond(&self, packet: &[u8], limit: usize) -> Option<Vec<u8>> {
        if packet.len() < 12 {
            return None;
        }
        let id = u16::from_be_bytes([packet[0], packet[1]]);
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        // An answer, not a question: never answer one (reflection loops).
        if flags & 0x8000 != 0 {
            return None;
        }
        let opcode = (flags >> 11) & 0xF;
        let rd = flags & 0x0100;
        let header = |rcode: u16, aa: bool, counts: [u16; 4]| {
            let mut h = Vec::with_capacity(12);
            h.extend_from_slice(&id.to_be_bytes());
            h.extend_from_slice(&(0x8000 | (opcode << 11) | if aa { 0x0400 } else { 0 } | rd | rcode).to_be_bytes());
            for c in counts {
                h.extend_from_slice(&c.to_be_bytes());
            }
            h
        };
        if opcode != 0 {
            return Some(header(RCODE_NOTIMP, false, [0; 4]));
        }
        if u16::from_be_bytes([packet[4], packet[5]]) != 1 {
            return Some(header(RCODE_FORMERR, false, [0; 4]));
        }
        let Some((name, end)) = read_name(packet, 12) else { return Some(header(RCODE_FORMERR, false, [0; 4])) };
        let Some(tail) = packet.get(end..end + 4) else { return Some(header(RCODE_FORMERR, false, [0; 4])) };
        let (qtype, qclass) = (u16::from_be_bytes([tail[0], tail[1]]), u16::from_be_bytes([tail[2], tail[3]]));
        let question = &packet[12..end + 4];
        if qclass != CLASS_IN && qclass != CLASS_ANY {
            return Some([header(RCODE_REFUSED, false, [1, 0, 0, 0]), question.to_vec()].concat());
        }

        // Records: owner (as a pointer to the question's name, or written out), type, data.
        let mut answers: Vec<(Option<String>, u16, u32, Vec<u8>)> = Vec::new();
        let mut authority: Vec<(Option<String>, u16, u32, Vec<u8>)> = Vec::new();
        let mut rcode = 0;
        let apex_of = |n: &Name| match n {
            Name::Challenge { domain, apex: true } => Some(format!("_acme-challenge.{}", self.domains[*domain])),
            _ => self.zone.clone(),
        };
        let class = self.classify(&name);
        match &class {
            Name::Outside => return Some([header(RCODE_REFUSED, false, [1, 0, 0, 0]), question.to_vec()].concat()),
            Name::Challenge { domain, apex } => {
                if qtype == TYPE_TXT || qtype == TYPE_ANY {
                    for v in self.current(*domain) {
                        answers.push((None, TYPE_TXT, TXT_TTL, txt(&v)));
                    }
                }
                if *apex && qtype == TYPE_SOA {
                    answers.push((None, TYPE_SOA, ZONE_TTL, self.soa()));
                } else if *apex && qtype == TYPE_NS {
                    answers.push((None, TYPE_NS, ZONE_TTL, encode_name(&self.nameserver)));
                }
            }
            Name::ZoneApex => match qtype {
                TYPE_SOA => answers.push((None, TYPE_SOA, ZONE_TTL, self.soa())),
                TYPE_NS => answers.push((None, TYPE_NS, ZONE_TTL, encode_name(&self.nameserver))),
                _ => {}
            },
            Name::InZone => rcode = RCODE_NXDOMAIN,
        }
        // Nothing to say: the zone's SOA, so resolvers know how long to remember that.
        if answers.is_empty() {
            let apex = apex_of(&class).unwrap_or_default();
            let owner = if apex == name { None } else { Some(apex) };
            authority.push((owner, TYPE_SOA, TXT_TTL, self.soa()));
        }

        let mut out = header(rcode, true, [1, answers.len() as u16, authority.len() as u16, 0]);
        out.extend_from_slice(question);
        for (owner, rtype, ttl, data) in answers.iter().chain(&authority) {
            match owner {
                None => out.extend_from_slice(&[0xC0, 0x0C]),
                Some(n) => out.extend_from_slice(&encode_name(n)),
            }
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&CLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
            out.extend_from_slice(data);
        }
        if out.len() > limit {
            // Truncated: the question alone, and TC so the resolver asks again over TCP.
            let mut short = header(rcode, true, [1, 0, 0, 0]);
            short[2] |= 0x02;
            short.extend_from_slice(question);
            return Some(short);
        }
        Some(out)
    }

    fn soa(&self) -> Vec<u8> {
        let mut d = encode_name(&self.nameserver);
        d.extend_from_slice(&encode_name(&format!("hostmaster.{}", self.nameserver)));
        // Minutes since 1970: increases, and fits in 32 bits for millennia.
        let serial = (magicpipes_core::unix_now().max(0) / 60) as u32;
        for v in [serial, 3600, 600, 86_400, TXT_TTL] {
            d.extend_from_slice(&v.to_be_bytes());
        }
        d
    }
}

/// The name at `at` in `packet`, lowercase, and where it ends. Plain labels only: a query has no
/// reason to compress its one name, so a pointer is refused rather than followed.
fn read_name(packet: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    loop {
        let len = *packet.get(at)? as usize;
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let label = packet.get(at..at + len)?;
        at += len;
        if !name.is_empty() {
            name.push('.');
        }
        // Bytes outside printable ASCII can't be one of this server's names anyway.
        name.extend(label.iter().map(|b| if b.is_ascii_graphic() { b.to_ascii_lowercase() as char } else { '?' }));
        if name.len() > 253 {
            return None;
        }
    }
    Some((name, at))
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let label = &label.as_bytes()[..label.len().min(63)];
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out
}

fn txt(value: &str) -> Vec<u8> {
    let v = &value.as_bytes()[..value.len().min(255)];
    let mut out = Vec::with_capacity(v.len() + 1);
    out.push(v.len() as u8);
    out.extend_from_slice(v);
    out
}

/// Answers DNS over UDP until `stop`.
pub async fn serve_udp(socket: UdpSocket, ch: Arc<DnsChallenges>, stop: CancellationToken) {
    let mut buf = [0u8; MAX_UDP];
    loop {
        let (n, peer) = tokio::select! {
            _ = stop.cancelled() => return,
            r = socket.recv_from(&mut buf) => match r {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!(error = %e, "dns: receive failed");
                    continue;
                }
            },
        };
        if !ch.allow(peer.ip(), &buf[..n]) {
            continue;
        }
        if let Some(answer) = ch.respond(&buf[..n], MAX_UDP) {
            let _ = socket.send_to(&answer, peer).await;
        }
    }
}

/// The TCP connections being served, oldest first, with their source and what tells one to give way.
#[derive(Default)]
struct Connections {
    open: BTreeMap<u64, (IpAddr, CancellationToken)>,
    next: u64,
}

impl Connections {
    /// Room for a connection from `source`, made by asking the oldest to give way if needed: the
    /// source's own oldest if it holds its share, otherwise the oldest of all if every place is taken.
    fn admit(&mut self, source: IpAddr) -> (u64, CancellationToken) {
        let key = client_key(source);
        let oldest = if self.open.values().filter(|(k, _)| *k == key).count() >= MAX_TCP_PER_SOURCE {
            self.open.iter().find(|(_, (k, _))| *k == key).map(|(seq, _)| *seq)
        } else if self.open.len() >= MAX_TCP_CONNECTIONS {
            self.open.keys().next().copied()
        } else {
            None
        };
        if let Some((_, gave_way)) = oldest.and_then(|seq| self.open.remove(&seq)) {
            gave_way.cancel();
        }
        let (seq, gave_way) = (self.next, CancellationToken::new());
        self.next += 1;
        self.open.insert(seq, (key, gave_way.clone()));
        (seq, gave_way)
    }
}

/// Answers DNS over TCP until `stop`: a few queries per connection, a few connections at once.
pub async fn serve_tcp(listener: TcpListener, ch: Arc<DnsChallenges>, stop: CancellationToken) {
    let conns = Arc::new(Mutex::new(Connections::default()));
    loop {
        let (stream, peer) = tokio::select! {
            _ = stop.cancelled() => return,
            r = listener.accept() => match r {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!(error = %e, "dns: accept failed");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let (seq, gave_way) = conns.lock().unwrap_or_else(|e| e.into_inner()).admit(peer.ip());
        let (ch, stop, conns) = (ch.clone(), stop.clone(), conns.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = stop.cancelled() => {}
                _ = gave_way.cancelled() => tracing::debug!(%peer, "dns: a TCP connection gave way to a newer one"),
                _ = tcp_connection(stream, peer, &ch) => {}
            }
            conns.lock().unwrap_or_else(|e| e.into_inner()).open.remove(&seq);
        });
    }
}

async fn tcp_connection(mut stream: TcpStream, peer: SocketAddr, ch: &DnsChallenges) {
    let _ = stream.set_nodelay(true);
    let mut buf = vec![0u8; MAX_TCP_QUERY];
    for _ in 0..MAX_TCP_QUERIES {
        let mut len = [0u8; 2];
        if !matches!(tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut len)).await, Ok(Ok(_))) {
            return;
        }
        let n = u16::from_be_bytes(len) as usize;
        if n > MAX_TCP_QUERY || !matches!(tokio::time::timeout(TCP_IDLE, stream.read_exact(&mut buf[..n])).await, Ok(Ok(_))) {
            return;
        }
        if !ch.allow(peer.ip(), &buf[..n]) {
            return;
        }
        let Some(answer) = ch.respond(&buf[..n], u16::MAX as usize) else { return };
        let mut out = Vec::with_capacity(answer.len() + 2);
        out.extend_from_slice(&(answer.len() as u16).to_be_bytes());
        out.extend_from_slice(&answer);
        if tokio::time::timeout(TCP_IDLE, stream.write_all(&out)).await.is_err() {
            tracing::debug!(%peer, "dns: a TCP client stopped reading");
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(&encode_name(name));
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    fn rcode(a: &[u8]) -> u16 {
        u16::from_be_bytes([a[2], a[3]]) & 0xF
    }

    fn counts(a: &[u8]) -> [u16; 3] {
        [u16::from_be_bytes([a[6], a[7]]), u16::from_be_bytes([a[8], a[9]]), u16::from_be_bytes([a[10], a[11]])]
    }

    /// The TXT strings of an answer whose records all point at the question's name.
    fn txts(a: &[u8], question_len: usize) -> Vec<String> {
        let mut at = 12 + question_len;
        let mut out = Vec::new();
        for _ in 0..counts(a)[0] {
            assert_eq!(&a[at..at + 2], &[0xC0, 0x0C]);
            let rtype = u16::from_be_bytes([a[at + 2], a[at + 3]]);
            let len = u16::from_be_bytes([a[at + 10], a[at + 11]]) as usize;
            if rtype == TYPE_TXT {
                let data = &a[at + 12..at + 12 + len];
                out.push(String::from_utf8(data[1..1 + data[0] as usize].to_vec()).unwrap());
            }
            at += 12 + len;
        }
        out
    }

    fn responder() -> DnsChallenges {
        DnsChallenges::new(&["example.com".into(), "sonasora.com".into()], Some("acme.example.com"), "mp.example.com")
    }

    #[test]
    fn challenge_values_are_served_at_both_names_while_published() {
        let ch = responder();
        let q = query("_ACME-Challenge.Example.com", TYPE_TXT);
        let qlen = q.len() - 12;
        let a = ch.respond(&q, MAX_UDP).unwrap();
        assert_eq!((rcode(&a), counts(&a)), (0, [0, 1, 0]), "nothing yet: no data, and the SOA");
        assert!(ch.publish("example.com", "value-for-the-domain") && ch.publish("example.com", "value-for-the-wildcard"));
        let a = ch.respond(&q, MAX_UDP).unwrap();
        assert_eq!(&a[..2], &[0x12, 0x34]);
        assert!(a[2] & 0x80 != 0 && a[2] & 0x04 != 0, "an authoritative answer");
        assert_eq!(&a[12..12 + qlen], &q[12..], "the question as asked, case and all");
        assert_eq!(txts(&a, qlen), ["value-for-the-domain", "value-for-the-wildcard"]);
        // Through the zone (CNAME to example.com.acme.example.com): the same values.
        let q2 = query("example.com.acme.example.com", TYPE_TXT);
        assert_eq!(txts(&ch.respond(&q2, MAX_UDP).unwrap(), q2.len() - 12).len(), 2);
        ch.withdraw("example.com", "value-for-the-domain");
        assert_eq!(txts(&ch.respond(&q, MAX_UDP).unwrap(), qlen), ["value-for-the-wildcard"]);
        // Only this server's domains, and only a few values each.
        assert!(!ch.publish("other.com", "v"));
        for i in 0..3 {
            assert!(ch.publish("sonasora.com", &format!("v{i}")));
        }
        assert!(ch.publish("sonasora.com", "v3") && !ch.publish("sonasora.com", "v4"));
    }

    #[test]
    fn everything_else_is_refused_or_empty() {
        let ch = responder();
        let refused = ch.respond(&query("example.org", TYPE_TXT), MAX_UDP).unwrap();
        assert_eq!((rcode(&refused), counts(&refused)), (RCODE_REFUSED, [0, 0, 0]), "not a recursive resolver");
        assert_eq!(rcode(&ch.respond(&query("_acme-challenge.other.com", TYPE_TXT), MAX_UDP).unwrap()), RCODE_REFUSED);
        let nx = ch.respond(&query("nothing.acme.example.com", TYPE_A_FOR_TESTS), MAX_UDP).unwrap();
        assert_eq!((rcode(&nx), counts(&nx)), (RCODE_NXDOMAIN, [0, 1, 0]));
        let ns = ch.respond(&query("acme.example.com", TYPE_NS), MAX_UDP).unwrap();
        assert_eq!((rcode(&ns), counts(&ns)), (0, [1, 0, 0]));
        let soa = ch.respond(&query("_acme-challenge.example.com", TYPE_SOA), MAX_UDP).unwrap();
        assert_eq!(counts(&soa), [1, 0, 0]);
        // An answer is never answered, and broken queries get FORMERR or nothing.
        let mut answer = query("_acme-challenge.example.com", TYPE_TXT);
        answer[2] |= 0x80;
        assert!(ch.respond(&answer, MAX_UDP).is_none());
        assert!(ch.respond(&[0; 11], MAX_UDP).is_none());
        let mut pointer = query("x", TYPE_TXT);
        pointer.truncate(12);
        pointer.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1]);
        assert_eq!(rcode(&ch.respond(&pointer, MAX_UDP).unwrap()), RCODE_FORMERR, "no pointers in a question");
        let mut cut = query("_acme-challenge.example.com", TYPE_TXT);
        cut.truncate(cut.len() - 3);
        assert_eq!(rcode(&ch.respond(&cut, MAX_UDP).unwrap()), RCODE_FORMERR);
        let mut two = query("x.com", TYPE_TXT);
        two[5] = 2;
        assert_eq!(rcode(&ch.respond(&two, MAX_UDP).unwrap()), RCODE_FORMERR);
        let mut update = query("x.com", TYPE_TXT);
        update[2] = 5 << 3;
        assert_eq!(rcode(&ch.respond(&update, MAX_UDP).unwrap()), RCODE_NOTIMP);
    }

    const TYPE_A_FOR_TESTS: u16 = 1;

    #[test]
    fn an_answer_too_long_for_udp_is_truncated() {
        let ch = DnsChallenges::new(&["example.com".into()], None, "mp.example.com");
        for i in 0..4 {
            assert!(ch.publish("example.com", &format!("{i}{}", "x".repeat(200))));
        }
        let q = query("_acme-challenge.example.com", TYPE_TXT);
        let short = ch.respond(&q, MAX_UDP).unwrap();
        assert!(short.len() <= MAX_UDP && short[2] & 0x02 != 0 && counts(&short) == [0, 0, 0], "TC, so the resolver asks over TCP");
        assert_eq!(txts(&ch.respond(&q, 65_535).unwrap(), q.len() - 12).len(), 4);
    }

    #[test]
    fn random_bytes_never_panic() {
        let ch = responder();
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for len in 0..600 {
            let packet: Vec<u8> = (0..len)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed as u8
                })
                .collect();
            if let Some(a) = ch.respond(&packet, MAX_UDP) {
                assert!(a.len() <= MAX_UDP);
            }
        }
    }

    #[tokio::test]
    async fn it_answers_over_udp_and_tcp() {
        let ch = Arc::new(responder());
        ch.publish("example.com", "over-the-wire");
        let stop = CancellationToken::new();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (udp_addr, tcp_addr) = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
        tokio::spawn(serve_udp(udp, ch.clone(), stop.clone()));
        tokio::spawn(serve_tcp(tcp, ch.clone(), stop.clone()));
        let q = query("_acme-challenge.example.com", TYPE_TXT);

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&q, udp_addr).await.unwrap();
        let mut buf = [0u8; 600];
        let n = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf)).await.unwrap().unwrap();
        assert_eq!(txts(&buf[..n], q.len() - 12), ["over-the-wire"]);

        let mut s = TcpStream::connect(tcp_addr).await.unwrap();
        for _ in 0..2 {
            s.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat()).await.unwrap();
            let mut len = [0u8; 2];
            s.read_exact(&mut len).await.unwrap();
            let mut a = vec![0u8; u16::from_be_bytes(len) as usize];
            s.read_exact(&mut a).await.unwrap();
            assert_eq!(txts(&a, q.len() - 12), ["over-the-wire"]);
        }
        stop.cancel();
    }

    /// Another address on loopback for the second client where the system has one (Linux has all
    /// of 127.0.0.0/8; macOS only 127.0.0.1, so there both clients share an address).
    fn second_loopback() -> &'static str {
        if std::net::UdpSocket::bind("127.0.0.2:0").is_ok() { "127.0.0.2" } else { "127.0.0.1" }
    }

    /// One answer to `q` from `client` within `wait`, its TXT strings; `None` if nothing came.
    async fn udp_answer(client: &UdpSocket, to: SocketAddr, q: &[u8], wait: Duration) -> Option<Vec<String>> {
        client.send_to(q, to).await.ok()?;
        let mut buf = [0u8; 600];
        let n = tokio::time::timeout(wait, client.recv(&mut buf)).await.ok()?.ok()?;
        Some(txts(&buf[..n], q.len() - 12))
    }

    /// SEC-065: a source's other queries stop at its share, and another source's still pass; when
    /// every source together has used all but the reserve, only a live challenge is answered.
    #[test]
    fn each_source_has_a_share_and_challenges_keep_a_reserve() {
        let ch = responder();
        ch.publish("example.com", "live-challenge");
        let (junk, live) = (query("example.org", TYPE_TXT), query("_acme-challenge.example.com", TYPE_TXT));
        let eve: IpAddr = "203.0.113.1".parse().unwrap();
        let passed = (0..100).filter(|_| ch.allow(eve, &junk)).count();
        assert_eq!(passed, SOURCE_BURST as usize, "one source's share");
        assert!(ch.allow("198.51.100.1".parse().unwrap(), &junk), "another source's");
        let mut n = 2u32;
        while ch.allow(IpAddr::from([10, 0, (n >> 8) as u8, n as u8]), &junk) {
            n += 1;
        }
        assert!(n < 400, "everyone together stops short of the burst");
        assert!(ch.allow(eve, &live), "a live challenge is still answered, even from Eve's address");
    }

    /// SEC-065, ISO-Q1: one source's burst of queries (twice the burst, for names that aren't this
    /// server's, never reading the refusals) must not leave a certificate authority's resolver,
    /// asking from another socket for a name with a live challenge, without an answer. Controls:
    /// the resolver is answered before, and again once the flood has passed.
    #[tokio::test]
    async fn one_sources_flood_of_udp_queries_leaves_a_resolver_its_answer() {
        let ch = Arc::new(responder());
        ch.publish("example.com", "live-challenge");
        let stop = CancellationToken::new();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        tokio::spawn(serve_udp(udp, ch.clone(), stop.clone()));
        let q = query("_acme-challenge.example.com", TYPE_TXT);
        let resolver = UdpSocket::bind((second_loopback(), 0)).await.unwrap();
        let wait = Duration::from_secs(1);
        assert_eq!(udp_answer(&resolver, addr, &q, wait).await.as_deref(), Some(&["live-challenge".to_string()][..]), "control");

        let eve = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let junk = query("example.org", TYPE_TXT);
        for _ in 0..(2.0 * BURST) as usize {
            let _ = eve.send_to(&junk, addr).await;
        }
        let during = udp_answer(&resolver, addr, &q, wait).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(udp_answer(&resolver, addr, &q, wait).await.as_deref(), Some(&["live-challenge".to_string()][..]), "control: once it passed");
        stop.cancel();
        assert_eq!(during.as_deref(), Some(&["live-challenge".to_string()][..]), "one source's flood took every answer");
    }

    /// SEC-065, ISO-Q1: `MAX_TCP_CONNECTIONS` idle connections from one address must not shut
    /// another client out of DNS over TCP. Controls: answered before, and once they close.
    #[tokio::test]
    async fn one_address_with_every_idle_tcp_connection_leaves_another_client_its_answer() {
        let ch = Arc::new(responder());
        ch.publish("example.com", "live-challenge");
        let stop = CancellationToken::new();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        tokio::spawn(serve_tcp(tcp, ch.clone(), stop.clone()));
        let q = query("_acme-challenge.example.com", TYPE_TXT);
        let ask = || async {
            let socket = tokio::net::TcpSocket::new_v4().ok()?;
            socket.bind(SocketAddr::new(second_loopback().parse().unwrap(), 0)).ok()?;
            let mut s = socket.connect(addr).await.ok()?;
            let work = async {
                s.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat()).await.ok()?;
                let mut len = [0u8; 2];
                s.read_exact(&mut len).await.ok()?;
                let mut a = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut a).await.ok()?;
                Some(txts(&a, q.len() - 12))
            };
            tokio::time::timeout(Duration::from_secs(1), work).await.ok()?
        };
        assert_eq!(ask().await.as_deref(), Some(&["live-challenge".to_string()][..]), "control");

        let mut idle = Vec::new();
        for _ in 0..MAX_TCP_CONNECTIONS {
            idle.push(TcpStream::connect(addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let during = ask().await;
        drop(idle);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(ask().await.as_deref(), Some(&["live-challenge".to_string()][..]), "control: once they close");
        stop.cancel();
        assert_eq!(during.as_deref(), Some(&["live-challenge".to_string()][..]), "one address held every TCP connection");
    }

    /// LR-48, ISO-Q5, ISO-Q1: clients stalled in the middle of a query over TCP (the length says 40
    /// bytes, 10 come, then nothing) hold only their own connections. `MAX_TCP_CONNECTIONS` of them,
    /// from as many addresses as the system has on loopback (Linux: 32; macOS: one, where the
    /// share per source applies too), and a certificate authority's resolver asking meanwhile from
    /// another address must be answered within 1 s, twice (a second query on its connection too).
    /// Controls: answered before, and the stalled ones are still open when it is.
    #[tokio::test]
    async fn clients_stalled_in_the_middle_of_a_query_leave_another_client_its_answer() {
        let ch = Arc::new(responder());
        ch.publish("example.com", "live-challenge");
        let stop = CancellationToken::new();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        tokio::spawn(serve_tcp(tcp, ch.clone(), stop.clone()));
        let q = query("_acme-challenge.example.com", TYPE_TXT);
        let ask = || async {
            let socket = tokio::net::TcpSocket::new_v4().ok()?;
            socket.bind(SocketAddr::new(second_loopback().parse().unwrap(), 0)).ok()?;
            let mut s = socket.connect(addr).await.ok()?;
            let mut answers = Vec::new();
            for _ in 0..2 {
                let work = async {
                    s.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat()).await.ok()?;
                    let mut len = [0u8; 2];
                    s.read_exact(&mut len).await.ok()?;
                    let mut a = vec![0u8; u16::from_be_bytes(len) as usize];
                    s.read_exact(&mut a).await.ok()?;
                    Some(txts(&a, q.len() - 12))
                };
                answers.push(tokio::time::timeout(Duration::from_secs(1), work).await.ok()??);
            }
            Some(answers)
        };
        let both = Some(vec![vec!["live-challenge".to_string()]; 2]);
        assert_eq!(ask().await, both, "control");

        let many = std::net::UdpSocket::bind("127.0.0.3:0").is_ok();
        let mut stalled = Vec::new();
        for i in 0..MAX_TCP_CONNECTIONS {
            let from = if many { format!("127.0.1.{}", i + 1) } else { "127.0.0.1".to_string() };
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(SocketAddr::new(from.parse().unwrap(), 0)).unwrap();
            let mut s = socket.connect(addr).await.unwrap();
            s.write_all(&[&40u16.to_be_bytes()[..], &q[..10]].concat()).await.unwrap();
            stalled.push(s);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let during = ask().await;
        // The control: the stalled connections the responder kept are still open (a read finds
        // neither an answer nor an end before the timeout).
        let mut open = 0;
        for s in &mut stalled {
            let mut b = [0u8; 1];
            if tokio::time::timeout(Duration::from_millis(20), s.read(&mut b)).await.is_err() {
                open += 1;
            }
        }
        stop.cancel();
        println!("LR-48: {} stalled clients from {}; {open} still open when the resolver asked", stalled.len(), if many { "32 addresses" } else { "one address" });
        assert!(open > 0, "the control: no stalled connection was still open");
        assert_eq!(during, both, "clients stalled mid-query kept the resolver from its answer");
    }
}

/// Seeded mutation tests: whatever arrives on the DNS port, the responder answers within the size
/// it may send, or not at all, without panicking.
#[cfg(test)]
mod mutation_tests {
    use super::*;

    /// SplitMix64: small, seeded and the same on every platform, so a failure names its case.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: usize) -> usize {
            if n == 0 { 0 } else { (self.next() % n as u64) as usize }
        }
    }

    /// One of `seeds`, changed one to four times: flip a bit, set, insert, delete, duplicate, truncate,
    /// splice in a token or a piece of another seed, or repeat a byte many times.
    fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], tokens: &[&[u8]]) -> Vec<u8> {
        let mut v = seeds[rng.below(seeds.len())].clone();
        for _ in 0..1 + rng.below(4) {
            let at = rng.below(v.len() + 1);
            match rng.below(10) {
                0 if !v.is_empty() => {
                    let i = rng.below(v.len());
                    v[i] ^= 1 << rng.below(8);
                }
                1 if !v.is_empty() => {
                    let i = rng.below(v.len());
                    v[i] = rng.next() as u8;
                }
                2 => {
                    for _ in 0..1 + rng.below(8) {
                        v.insert(at, rng.next() as u8);
                    }
                }
                3 => {
                    let end = (at + 1 + rng.below(16)).min(v.len());
                    v.drain(at.min(end)..end);
                }
                4 => {
                    let end = (at + 1 + rng.below(32)).min(v.len());
                    let piece = v[at.min(end)..end].to_vec();
                    v.splice(at..at, piece);
                }
                5 => v.truncate(at),
                6 => {
                    let t = tokens[rng.below(tokens.len())];
                    v.splice(at..at, t.iter().copied());
                }
                7 => {
                    let o = &seeds[rng.below(seeds.len())];
                    let s = rng.below(o.len() + 1);
                    let e = s + rng.below(o.len() - s + 1);
                    v.splice(at..at, o[s..e].iter().copied());
                }
                8 => {
                    let b = rng.next() as u8;
                    let n = 1 + rng.below(2048);
                    v.splice(at..at, std::iter::repeat_n(b, n));
                }
                _ if !v.is_empty() => {
                    let i = rng.below(v.len());
                    v[i] = INTERESTING[rng.below(INTERESTING.len())];
                }
                _ => v.push(rng.next() as u8),
            }
        }
        v
    }

    /// Runs one case; a panic names the seed, the case and the input.
    fn case(seed: u64, i: usize, input: &[u8], f: impl FnOnce()) {
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err() {
            panic!("seed {seed:#x}, case {i}: panicked on {} bytes: \"{}\"", input.len(), input.escape_ascii());
        }
    }


    const INTERESTING: &[u8] = b"\x00\x01\x02\x06\x10\x3f\x40\x80\xc0\xff._-aZ";

    const TOKENS: &[&[u8]] = &[
        b"\x0f_acme-challenge",
        b"\x07example\x03com\x00",
        b"\x04acme\x07example\x03com\x00",
        b"\xc0\x0c",
        b"\x3f",
        b"\x40",
        b"\x00\x10\x00\x01",
        b"\x00\xff\x00\xff",
        b"\x00\x06\x00\x01",
        b"\x00\x02\x00\x01",
        b"\xff\xff\xff\xff",
        b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00",
    ];

    fn query(name: &str, qtype: u16, flags: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34];
        q.extend_from_slice(&flags.to_be_bytes());
        q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        q.extend_from_slice(&encode_name(name));
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    fn seeds() -> Vec<Vec<u8>> {
        vec![
            query("_acme-challenge.example.com", TYPE_TXT, 0x0100),
            query("_ACME-Challenge.Sonasora.com", TYPE_ANY, 0),
            query("example.com.acme.example.com", TYPE_TXT, 0x0100),
            query("acme.example.com", TYPE_NS, 0),
            query("acme.example.com", TYPE_SOA, 0),
            query("_acme-challenge.example.com", TYPE_SOA, 0),
            query("nothing.acme.example.com", 1, 0),
            query("example.org", TYPE_TXT, 0x0100),
            query(&format!("{}.acme.example.com", vec!["a".repeat(63); 3].join(".")), TYPE_TXT, 0),
        ]
    }

    fn responder() -> DnsChallenges {
        let ch = DnsChallenges::new(&["example.com".into(), "sonasora.com".into()], Some("acme.example.com"), "mp.example.com");
        for i in 0..4 {
            assert!(ch.publish("example.com", &format!("{i}{}", "x".repeat(200))));
        }
        assert!(ch.publish("sonasora.com", "short"));
        ch
    }

    /// ISO-Q6, L33
    #[test]
    fn no_query_bytes_panic_the_dns_responder() {
        let ch = responder();
        let seeds = seeds();
        for seed in [0xd45u64, 0x6a09_e667_bb67_ae85, 13] {
            let mut rng = Rng(seed);
            for i in 0..3000 {
                let mut input = mutate(&mut rng, &seeds, TOKENS);
                // What each transport reads at most.
                let (read, limit) = if rng.below(2) == 0 { (MAX_UDP, MAX_UDP) } else { (MAX_TCP_QUERY, u16::MAX as usize) };
                input.truncate(read);
                case(seed, i, &input, || {
                    let Some(a) = ch.respond(&input, limit) else { return };
                    assert!(a.len() >= 12 && a.len() <= limit, "{} bytes", a.len());
                    assert!(a.len() <= limit.max(input.len()), "never more than allowed");
                    assert_eq!(&a[..2], &input[..2], "the query's id");
                    assert!(a[2] & 0x80 != 0, "an answer");
                    assert_eq!(a[2] & 0x78, input[2] & 0x78, "the query's opcode");
                });
            }
        }
    }

    /// ISO-Q6, L33
    #[test]
    fn no_tcp_stream_bytes_panic_a_dns_connection() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let seeds: Vec<Vec<u8>> = seeds()
            .into_iter()
            .map(|q| [&(q.len() as u16).to_be_bytes()[..], &q, &(q.len() as u16).to_be_bytes()[..], &q].concat())
            .collect();
        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            for seed in [0x7cu64, 0x3c6e_f372] {
                let mut rng = Rng(seed);
                for i in 0..150 {
                    let mut input = mutate(&mut rng, &seeds, TOKENS);
                    if input.len() >= 2 && rng.below(3) == 0 {
                        let len = [0u16, 1, 11, 12, MAX_TCP_QUERY as u16, MAX_TCP_QUERY as u16 + 1, u16::MAX][rng.below(7)];
                        input[..2].copy_from_slice(&len.to_be_bytes());
                    }
                    let mut client = TcpStream::connect(addr).await.unwrap();
                    let (server, peer) = listener.accept().await.unwrap();
                    let ch = responder();
                    let sent = input.clone();
                    let writer = async move {
                        let _ = client.write_all(&sent).await;
                        let _ = client.shutdown().await;
                        let mut answers = Vec::new();
                        let _ = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut answers)).await;
                        answers
                    };
                    let served = std::panic::AssertUnwindSafe(tcp_connection(server, peer, &ch));
                    let (answers, done) = tokio::join!(writer, futures_util::FutureExt::catch_unwind(served));
                    if done.is_err() {
                        panic!("seed {seed:#x}, case {i}: panicked on {} bytes: \"{}\"", input.len(), input.escape_ascii());
                    }
                    // Each answer is length-prefixed and whole.
                    let mut a = &answers[..];
                    while a.len() >= 2 {
                        let n = usize::from(u16::from_be_bytes([a[0], a[1]]));
                        assert!(a.len() >= 2 + n && n >= 12, "seed {seed:#x}, case {i}");
                        a = &a[2 + n..];
                    }
                    assert!(a.is_empty(), "seed {seed:#x}, case {i}");
                }
            }
        });
    }
}
