//! Client network allow-lists for port tunnels (`--allow-cidr`): `10.0.0.0/8`, `2001:db8::/32`,
//! or a bare address. The agent validates them when a tunnel is added; the server enforces them
//! on every connection.

use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| format!("'{s}' is not an IP address or CIDR range"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max).ok_or_else(|| format!("'{s}': prefix must be 0-{max}"))?,
            None => max,
        };
        // `::ffff:a.b.c.d/n` is the IPv4 range `a.b.c.d/(n - 96)`.
        let prefix = match (addr, canonical(addr)) {
            (IpAddr::V6(_), IpAddr::V4(_)) => {
                prefix.checked_sub(96).ok_or_else(|| format!("'{s}': an IPv4-mapped prefix must be 96-128"))?
            }
            _ => prefix,
        };
        Ok(Self { addr: canonical(addr), prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => masked(u32::from(net).into(), self.prefix, 32) == masked(u32::from(ip).into(), self.prefix, 32),
            (IpAddr::V6(net), IpAddr::V6(ip)) => masked(u128::from(net), self.prefix, 128) == masked(u128::from(ip), self.prefix, 128),
            _ => false,
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// IPv4 clients of a dual-stack listener arrive as `::ffff:a.b.c.d`.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

fn masked(bits: u128, prefix: u8, width: u32) -> u128 {
    if prefix == 0 { 0 } else { bits >> (width - u32::from(prefix)) }
}

impl Cidr {
    /// Whether every address in `self` is in `other`.
    pub fn within(&self, other: &Cidr) -> bool {
        self.addr.is_ipv4() == other.addr.is_ipv4() && other.prefix <= self.prefix && other.contains(self.addr)
    }
}

/// Whether allow-list `new` lets in no one that `old` doesn't (an empty list allows everyone).
pub fn narrows(new: &[Cidr], old: &[Cidr]) -> bool {
    old.is_empty() || (!new.is_empty() && new.iter().all(|n| old.iter().any(|o| n.within(o))))
}

/// Parses an allow-list (each entry displays in canonical `addr/prefix` form).
pub fn parse_list(items: &[String]) -> Result<Vec<Cidr>, String> {
    items.iter().map(|s| Cidr::parse(s)).collect()
}

/// Whether `ip` may connect: an empty list allows everyone.
pub fn allowed(list: &[Cidr], ip: IpAddr) -> bool {
    list.is_empty() || list.iter().any(|c| c.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn matching() {
        let net = Cidr::parse("10.1.0.0/16").unwrap();
        assert!(net.contains(ip("10.1.200.3")) && !net.contains(ip("10.2.0.1")));
        assert!(net.contains(ip("::ffff:10.1.0.9")), "IPv4-mapped clients match IPv4 ranges");
        assert!(!net.contains(ip("2001:db8::1")));
        let host = Cidr::parse("203.0.113.7").unwrap();
        assert!(host.contains(ip("203.0.113.7")) && !host.contains(ip("203.0.113.8")));
        assert_eq!(host.to_string(), "203.0.113.7/32");
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(ip("2001:db8:ffff::1")) && !v6.contains(ip("2001:db9::1")));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")));
        assert!(allowed(&[], ip("1.2.3.4")));
    }

    /// A mapped address must round-trip through its stored form, or the server would fail to
    /// re-parse it.
    #[test]
    fn ipv4_mapped_entries() {
        let host = Cidr::parse("::ffff:203.0.113.7").unwrap();
        assert_eq!(host.to_string(), "203.0.113.7/32");
        assert_eq!(Cidr::parse(&host.to_string()), Ok(host));
        assert!(host.contains(ip("203.0.113.7")) && !host.contains(ip("203.0.113.8")));
        let net = Cidr::parse("::ffff:10.0.0.0/104").unwrap();
        assert_eq!(net.to_string(), "10.0.0.0/8");
        assert!(net.contains(ip("10.9.9.9")) && !net.contains(ip("11.0.0.1")));
        assert!(Cidr::parse("::ffff:10.0.0.0/64").is_err());
    }

    #[test]
    fn rejects_bad_input() {
        for bad in ["", "10.0.0.0/33", "::/129", "example.com", "10.0.0.0/x", "1.2.3"] {
            assert!(Cidr::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_list_narrows_only_within_the_old_one() {
        let l = |items: &[&str]| parse_list(&items.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        let old = l(&["10.0.0.0/8", "2001:db8::/32"]);
        for ok in [&["10.1.0.0/16"][..], &["10.0.0.0/8"], &["10.1.2.3", "2001:db8:1::/48"], &["::ffff:10.0.0.1"]] {
            assert!(narrows(&l(ok), &old), "{ok:?}");
        }
        for wider in [&[][..], &["0.0.0.0/0"], &["::/0"], &["10.0.0.0/7"], &["10.0.0.0/8", "11.0.0.1"], &["0.0.0.0/1", "128.0.0.0/1"], &["2001:db8::/31"], &["::ffff:0.0.0.0/96"]] {
            assert!(!narrows(&l(wider), &old), "{wider:?}");
        }
        assert!(narrows(&l(&["0.0.0.0/0"]), &[]), "anyone before");
        assert!(narrows(&[], &[]));
    }
}

/// Seeded mutation and property tests: an allow-list entry from anyone parses or is refused, and a
/// range always holds its own addresses.
#[cfg(test)]
mod mutation_tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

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


    const INTERESTING: &[u8] = b"/.:0123456789abcdefABCDEF% \t\n\x00\xff-+[]";

    const TOKENS: &[&[u8]] = &[
        b"/0",
        b"/32",
        b"/33",
        b"/128",
        b"/129",
        b"/255",
        b"/256",
        b"/-1",
        b"/+8",
        b"/18446744073709551616",
        b"::ffff:",
        b"::",
        b"%eth0",
        b"0x7f",
        b"4294967296",
        b"\xe2\x80\x8b",
        b"\xff",
    ];

    /// ISO-Q6, L33
    #[test]
    fn no_text_panics_the_cidr_parser_and_what_it_accepts_reads_back() {
        let seeds: Vec<Vec<u8>> = ["10.1.0.0/16", "203.0.113.7", "2001:db8::/32", "0.0.0.0/0", "::ffff:10.0.0.0/104", "::ffff:203.0.113.7", "fe80::1/64", "::/0", " 10.0.0.1/8 "]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        for seed in [0xc1d7u64, 0x3c6e_f372_fe94_f82b, 7] {
            let mut rng = Rng(seed);
            for i in 0..3000 {
                let input = mutate(&mut rng, &seeds, TOKENS);
                case(seed, i, &input, || {
                    let text = String::from_utf8_lossy(&input);
                    let Ok(c) = Cidr::parse(&text) else { return };
                    assert!(c.prefix <= if c.addr.is_ipv4() { 32 } else { 128 }, "{c:?}");
                    assert_eq!(Cidr::parse(&c.to_string()), Ok(c), "the stored form parses to the same range");
                    assert!(c.contains(c.addr) && c.within(&c) && narrows(&[c], &[c]) && allowed(&[c], c.addr));
                    assert_eq!(parse_list(&[text.into_owned(), c.to_string()]), Ok(vec![c, c]));
                });
            }
        }
    }

    /// ISO-Q6, L33
    #[test]
    fn a_range_contains_its_own_addresses_and_no_others() {
        for seed in [0xa54f_f53a_5f1d_36f1u64, 42] {
            let mut rng = Rng(seed);
            for i in 0..3000 {
                let v4 = rng.below(2) == 0;
                let (ip, width): (IpAddr, u32) =
                    if v4 { (Ipv4Addr::from(rng.next() as u32).into(), 32) } else { (Ipv6Addr::from((u128::from(rng.next()) << 64) | u128::from(rng.next())).into(), 128) };
                // Mostly anywhere, sometimes at the ends.
                let prefix = match rng.below(4) {
                    0 => 0,
                    1 => width,
                    _ => rng.below(width as usize + 1) as u32,
                };
                let text = format!("{ip}/{prefix}");
                case(seed, i, text.as_bytes(), || {
                    let c = Cidr::parse(&text).unwrap();
                    assert!(c.contains(ip), "{text} holds its own address");
                    assert_eq!(Cidr::parse(&c.to_string()), Ok(c));
                    // The same address with one host bit changed is inside, one network bit outside.
                    let flip = |bit: u32| -> IpAddr {
                        match ip {
                            IpAddr::V4(a) => Ipv4Addr::from(u32::from(a) ^ (1 << (31 - bit))).into(),
                            IpAddr::V6(a) => Ipv6Addr::from(u128::from(a) ^ (1 << (127 - bit))).into(),
                        }
                    };
                    let bit = rng.below(width as usize) as u32;
                    let other = flip(bit);
                    // An IPv6 address that changes into an IPv4-mapped one is another family.
                    if canonical(other).is_ipv4() == canonical(ip).is_ipv4() {
                        assert_eq!(c.contains(other), bit >= prefix, "{text} and {other}");
                    }
                    if v4 {
                        // A client of a dual-stack listener, and the same range written mapped.
                        let IpAddr::V4(a) = ip else { unreachable!() };
                        assert!(c.contains(IpAddr::V6(a.to_ipv6_mapped())));
                        let mapped = Cidr::parse(&format!("::ffff:{a}/{}", prefix + 96)).unwrap();
                        assert_eq!(mapped, c);
                    }
                });
            }
        }
    }
}
