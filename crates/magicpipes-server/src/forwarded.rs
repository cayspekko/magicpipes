//! Client addresses behind reverse proxies. Only peers in `trusted_proxies` may say who the
//! client is (X-Forwarded-For on the HTTPS listeners, a PROXY header on port tunnels); for any
//! other peer, the peer is the client and forwarding headers it sends are discarded.

use std::net::{IpAddr, SocketAddr};

use http::HeaderMap;
use magicpipes_core::cidr::Cidr;

pub const FORWARDED_FOR: &str = "x-forwarded-for";

/// Headers in which a proxy tells an application how a request reached it: the client's address,
/// scheme, port, host, path or server. From a peer that isn't a trusted proxy they say only what
/// the client chose, so they are dropped (SEC-020). `X-Forwarded-For`, `-Host` and `-Proto` are
/// then set by the server itself.
const FORWARDING: [&str; 19] = [
    "forwarded",
    "x-real-ip",
    "x-forwarded-port",
    "x-forwarded-prefix",
    "x-forwarded-server",
    "x-forwarded-scheme",
    "x-forwarded-ssl",
    "x-forwarded-protocol",
    "x-forwarded-uri",
    "x-forwarded-path",
    "x-original-url",
    "x-rewrite-url",
    "x-original-host",
    "x-original-uri",
    "x-host",
    "x-url-scheme",
    "front-end-https",
    "true-client-ip",
    "x-client-ip",
];

/// Whether `name` (lowercase, with `-`) is a forwarding header the server drops or sets.
pub fn is_forwarding(name: &str) -> bool {
    name.starts_with("x-forwarded-") || FORWARDING.contains(&name)
}

#[derive(Debug, Clone, Default)]
pub struct TrustedProxies(Vec<Cidr>);

impl TrustedProxies {
    pub fn new(list: Vec<Cidr>) -> Self {
        Self(list)
    }

    /// An empty list trusts nobody (unlike a tunnel allow-list, where empty means anyone).
    pub fn trusts(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|c| c.contains(ip))
    }

    /// The client's address: `peer` unless it is a trusted proxy, then the right-most
    /// X-Forwarded-For entry that is not one. Entries to the left of that were written by the
    /// client and prove nothing.
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let mut client = peer.to_canonical();
        if !self.trusts(client) {
            return client;
        }
        for entry in forwarded_for(headers).iter().rev() {
            let Some(ip) = parse_entry(entry) else { break };
            client = ip;
            if !self.trusts(client) {
                break;
            }
        }
        client
    }

    /// Rewrites forwarding headers for a request about to be passed to a tunnel. A trusted
    /// proxy's X-Forwarded-For chain is kept and the peer appended; from anyone else, all
    /// client-supplied forwarding headers are dropped and the chain starts at the peer.
    pub fn rewrite(&self, peer: IpAddr, headers: &mut HeaderMap) {
        let peer = peer.to_canonical();
        let mut chain = if self.trusts(peer) { forwarded_for(headers) } else { Vec::new() };
        if !self.trusts(peer) {
            for h in FORWARDING {
                headers.remove(h);
            }
        }
        chain.push(peer.to_string());
        headers.remove(FORWARDED_FOR);
        if let Ok(v) = chain.join(", ").parse() {
            headers.insert(FORWARDED_FOR, v);
        }
    }
}

/// The unit for per-client limits: the address, or its /64 for IPv6 (one client usually
/// controls a whole /64).
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

/// The unit for open connections per client on the listeners: the address, or its /48 for IPv6,
/// the allocation one site (a home, an office, a cloud account, a free tunnel broker) usually gets.
/// Counted per /64, two /64s of one /48 held every place a request that never finishes can hold
/// on the tunnels' side, where a request under way never gives way (SEC-077). A /48 shares one
/// client's places, as everyone behind one IPv4 address does.
pub fn network_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !((1u128 << 80) - 1)).into()),
        v4 => v4,
    }
}

/// All X-Forwarded-For entries in order, across repeated header lines.
fn forwarded_for(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(FORWARDED_FOR)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// `1.2.3.4`, `2001:db8::1`, or either with a port (`1.2.3.4:80`, `[2001:db8::1]:80`).
fn parse_entry(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok().or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip())).map(|ip| ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted() -> TrustedProxies {
        TrustedProxies::new(vec![Cidr::parse("172.16.0.0/12").unwrap()])
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn xff(lines: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for l in lines {
            h.append(FORWARDED_FOR, l.parse().unwrap());
        }
        h
    }

    #[test]
    fn client_ip_trusts_only_listed_proxies() {
        let t = trusted();
        // Direct client: its own header is ignored.
        assert_eq!(t.client_ip(ip("203.0.113.9"), &xff(&["10.0.0.1"])), ip("203.0.113.9"));
        // Through the proxy: the right-most untrusted entry, not the spoofed left-most one.
        assert_eq!(t.client_ip(ip("172.20.0.2"), &xff(&["1.1.1.1, 203.0.113.9"])), ip("203.0.113.9"));
        assert_eq!(t.client_ip(ip("172.20.0.2"), &xff(&["1.1.1.1", "203.0.113.9:4711, 172.20.0.3"])), ip("203.0.113.9"));
        assert_eq!(t.client_ip(ip("::ffff:172.20.0.2"), &xff(&["[2001:db8::1]:80"])), ip("2001:db8::1"));
        // Proxy without a header, or with garbage: the proxy itself.
        assert_eq!(t.client_ip(ip("172.20.0.2"), &HeaderMap::new()), ip("172.20.0.2"));
        assert_eq!(t.client_ip(ip("172.20.0.2"), &xff(&["unknown"])), ip("172.20.0.2"));
        // Nobody is trusted by default.
        assert_eq!(TrustedProxies::default().client_ip(ip("172.20.0.2"), &xff(&["1.1.1.1"])), ip("172.20.0.2"));
    }

    /// SEC-077: connections are counted per IPv4 address or per IPv6 /48.
    #[test]
    fn a_network_is_an_ipv4_address_or_an_ipv6_slash_48() {
        assert_eq!(network_key(ip("2001:db8:1:2::1")), ip("2001:db8:1::"));
        assert_eq!(network_key(ip("2001:db8:1:ffff:1:2:3:4")), network_key(ip("2001:db8:1:1::1")));
        assert_ne!(network_key(ip("2001:db8:2::1")), network_key(ip("2001:db8:1::1")));
        assert_eq!(network_key(ip("203.0.113.9")), ip("203.0.113.9"));
        assert_eq!(network_key(ip("::ffff:203.0.113.9")), ip("203.0.113.9"));
        assert_ne!(network_key(ip("203.0.113.9")), network_key(ip("203.0.113.10")));
    }

    #[test]
    fn rewrite_drops_spoofed_headers() {
        let t = trusted();
        let mut h = xff(&["1.1.1.1", "2.2.2.2"]);
        h.insert("x-real-ip", "1.1.1.1".parse().unwrap());
        h.insert("forwarded", "for=1.1.1.1".parse().unwrap());
        t.rewrite(ip("203.0.113.9"), &mut h);
        let values: Vec<_> = h.get_all(FORWARDED_FOR).iter().map(|v| v.to_str().unwrap()).collect();
        assert_eq!(values, ["203.0.113.9"]);
        assert!(h.get("x-real-ip").is_none() && h.get("forwarded").is_none());
        // SEC-020: whatever else says how the request came; a header of the client's own stays.
        let mut h = HeaderMap::new();
        for name in FORWARDING.iter().chain(&["X-Forwarded-Port", "X-Original-URL", "x-theirs"]) {
            h.append(*name, "1".parse().unwrap());
        }
        t.rewrite(ip("203.0.113.9"), &mut h);
        assert_eq!(h.keys().map(|k| k.as_str()).collect::<Vec<_>>(), ["x-theirs", FORWARDED_FOR]);
        // From a trusted proxy they are its to say.
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-port", "443".parse().unwrap());
        t.rewrite(ip("172.20.0.2"), &mut h);
        assert_eq!(h.get("x-forwarded-port").unwrap(), "443");

        let mut h = xff(&["1.1.1.1", "203.0.113.9"]);
        t.rewrite(ip("172.20.0.2"), &mut h);
        assert_eq!(h.get(FORWARDED_FOR).unwrap(), "1.1.1.1, 203.0.113.9, 172.20.0.2");
    }
}

/// Seeded mutation tests: whatever a client or proxy puts in forwarding headers, the client address
/// is the peer or a trusted proxy's claim, and the rewrite never panics.
#[cfg(test)]
mod mutation_tests {
    use super::*;
    use http::HeaderValue;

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


    const INTERESTING: &[u8] = b",:[]. \t0123456789abcdef\x00\x7f\x80\xff";

    const TOKENS: &[&[u8]] = &[
        b", ",
        b",,,,",
        b"[2001:db8::1]:80",
        b"::ffff:172.20.0.3",
        b"172.20.0.9",
        b"unknown",
        b"1.2.3.4:65536",
        b"[::1]:99999999999",
        b"fe80::1%eth0",
        b"_hidden",
        b"\xc3\xa9",
    ];

    fn headers(values: &[Vec<u8>]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            if let Ok(v) = HeaderValue::from_bytes(v) {
                h.append(FORWARDED_FOR, v);
            }
        }
        h.insert("x-real-ip", HeaderValue::from_static("1.1.1.1"));
        h
    }

    /// ISO-Q6, L33
    #[test]
    fn no_forwarded_for_header_panics_or_names_an_untrusted_client() {
        let seeds: Vec<Vec<u8>> = ["1.1.1.1, 203.0.113.9", "203.0.113.9:4711, 172.20.0.3", "[2001:db8::1]:80", "unknown", "172.20.0.4, 172.20.0.5"]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        let t = TrustedProxies::new(vec![Cidr::parse("172.16.0.0/12").unwrap()]);
        let peers: [IpAddr; 4] = ["172.20.0.2".parse().unwrap(), "::ffff:172.20.0.2".parse().unwrap(), "203.0.113.50".parse().unwrap(), "2001:db8::50".parse().unwrap()];
        for seed in [0xf0u64, 0x1347_2b3c_a63d_1e83, 11] {
            let mut rng = Rng(seed);
            for i in 0..2000 {
                let lines: Vec<Vec<u8>> = (0..1 + rng.below(3)).map(|_| mutate(&mut rng, &seeds, TOKENS)).collect();
                let peer = peers[rng.below(peers.len())];
                case(seed, i, &lines.concat(), || {
                    let h = headers(&lines);
                    let entries = forwarded_for(&h);
                    let client = t.client_ip(peer, &h);
                    if t.trusts(peer.to_canonical()) {
                        assert!(client == peer.to_canonical() || entries.iter().any(|e| parse_entry(e) == Some(client)), "{client} came from somewhere");
                    } else {
                        assert_eq!(client, peer.to_canonical(), "an untrusted peer is the client");
                    }
                    assert_eq!(client_key(client_key(client)), client_key(client));
                    assert_eq!(network_key(client_key(client)), network_key(client));
                    let mut h2 = h.clone();
                    t.rewrite(peer, &mut h2);
                    let chain: Vec<_> = h2.get_all(FORWARDED_FOR).iter().map(|v| v.to_str().unwrap().to_string()).collect();
                    if t.trusts(peer.to_canonical()) {
                        let mut expected = entries.clone();
                        expected.push(peer.to_canonical().to_string());
                        assert_eq!(chain, [expected.join(", ")]);
                    } else {
                        assert_eq!(chain, [peer.to_canonical().to_string()]);
                        assert!(h2.get("x-real-ip").is_none());
                    }
                });
            }
        }
    }
}
