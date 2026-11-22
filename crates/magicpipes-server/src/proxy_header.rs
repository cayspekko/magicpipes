//! PROXY protocol (v1 text and v2 binary) as sent by HAProxy and other TCP load balancers, so
//! port tunnels see — and allow-lists check — the real client address rather than the proxy's.
//! Reads exactly the header and nothing after it. Used by every listener with `proxy_protocol`
//! enabled, and only for connections from `trusted_proxies`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::forwarded::TrustedProxies;

/// Time allowed for a load balancer's PROXY header.
const TIMEOUT: Duration = Duration::from_secs(5);

/// The client address of a new connection. A trusted proxy must send a PROXY header first;
/// anyone else connected directly and is the client (a header it sends is not read, so the
/// connection fails at the next protocol layer). `Err`: close the connection.
pub async fn client_addr<R: AsyncRead + Unpin>(r: &mut R, peer: SocketAddr, trusted: &TrustedProxies) -> io::Result<SocketAddr> {
    if !trusted.trusts(peer.ip()) {
        return Ok(peer);
    }
    match tokio::time::timeout(TIMEOUT, read(r)).await {
        Ok(Ok(client)) => Ok(client.unwrap_or(peer)), // LOCAL: the proxy's own health check
        Ok(Err(e)) => Err(e),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "no PROXY header from a trusted proxy")),
    }
}

const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// Longest v1 line, including CRLF (from the specification).
const V1_MAX: usize = 107;

/// The address given to a connection the proxy relayed without saying from whom (v1 `UNKNOWN`, v2
/// `PROXY` with an unspecified or Unix address): `[::]:0`, which no allow-list but "anyone" (or
/// one naming `::` itself) matches, and which isn't the proxy, so these connections share one
/// client's limits instead of the proxy's (SEC-036).
pub const UNKNOWN_CLIENT: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

/// The client address from a PROXY header: `None` for v2 `LOCAL`, the proxy's own connection (a
/// health check), and [`UNKNOWN_CLIENT`] for a relayed connection that names no address.
pub async fn read<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<SocketAddr>> {
    // Both versions are at least 12 bytes long ("PROXY UNKNOWN\r\n" is 15).
    let mut head = [0u8; 12];
    r.read_exact(&mut head).await?;
    if head == V2_SIGNATURE {
        return read_v2(r).await;
    }
    if !head.starts_with(b"PROXY ") {
        return Err(invalid("not a PROXY protocol header"));
    }
    let mut line = head.to_vec();
    while !line.ends_with(b"\r\n") {
        if line.len() >= V1_MAX {
            return Err(invalid("PROXY v1 header too long"));
        }
        line.push(r.read_u8().await?);
    }
    parse_v1(&line[..line.len() - 2])
}

fn parse_v1(line: &[u8]) -> io::Result<Option<SocketAddr>> {
    let line = std::str::from_utf8(line).map_err(|_| invalid("PROXY v1 header is not text"))?;
    let parts: Vec<&str> = line.split(' ').collect();
    match parts.as_slice() {
        ["PROXY", "UNKNOWN", ..] => Ok(Some(UNKNOWN_CLIENT)),
        ["PROXY", "TCP4" | "TCP6", src, _dst, sport, _dport] => {
            let ip: IpAddr = src.parse().map_err(|_| invalid("bad PROXY v1 source address"))?;
            let port: u16 = sport.parse().map_err(|_| invalid("bad PROXY v1 source port"))?;
            Ok(Some(SocketAddr::new(ip, port)))
        }
        _ => Err(invalid("malformed PROXY v1 header")),
    }
}

async fn read_v2<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<SocketAddr>> {
    let mut fixed = [0u8; 4];
    r.read_exact(&mut fixed).await?;
    let [ver_cmd, family, len_hi, len_lo] = fixed;
    if ver_cmd >> 4 != 2 {
        return Err(invalid("unsupported PROXY protocol version"));
    }
    let mut body = vec![0u8; usize::from(u16::from_be_bytes([len_hi, len_lo]))];
    r.read_exact(&mut body).await?;
    if ver_cmd & 0x0f == 0 {
        return Ok(None); // LOCAL
    }
    let addr = match family >> 4 {
        1 if body.len() >= 12 => {
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            Some(SocketAddr::new(ip.into(), u16::from_be_bytes([body[8], body[9]])))
        }
        2 if body.len() >= 36 => {
            let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&body[..16]).expect("16 bytes"));
            Some(SocketAddr::new(ip.into(), u16::from_be_bytes([body[32], body[33]])))
        }
        0 | 3 => Some(UNKNOWN_CLIENT), // UNSPEC or a Unix socket
        _ => return Err(invalid("short PROXY v2 address block")),
    };
    Ok(addr)
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn parse(bytes: &[u8]) -> (io::Result<Option<SocketAddr>>, Vec<u8>) {
        let mut r = bytes;
        let res = read(&mut r).await;
        (res, r.to_vec())
    }

    #[tokio::test]
    async fn v1() {
        let (res, rest) = parse(b"PROXY TCP4 203.0.113.9 10.0.0.1 51234 65500\r\nSSH-2.0").await;
        assert_eq!(res.unwrap(), Some("203.0.113.9:51234".parse().unwrap()));
        assert_eq!(rest, b"SSH-2.0", "bytes after the header are left alone");
        let (res, _) = parse(b"PROXY TCP6 2001:db8::5 2001:db8::1 4000 65500\r\n").await;
        assert_eq!(res.unwrap(), Some("[2001:db8::5]:4000".parse().unwrap()));
        assert_eq!(parse(b"PROXY UNKNOWN\r\n").await.0.unwrap(), Some(UNKNOWN_CLIENT));
        assert!(parse(b"GET / HTTP/1.1\r\n").await.0.is_err());
        assert!(parse(&[b"PROXY TCP4 ".as_slice(), &[b'1'; 120]].concat()).await.0.is_err());
    }

    #[tokio::test]
    async fn v2() {
        let mut h = V2_SIGNATURE.to_vec();
        h.extend([0x21, 0x11, 0, 12, 198, 51, 100, 7, 10, 0, 0, 1, 0x1f, 0x90, 0xff, 0xdc]);
        h.extend(b"data");
        let (res, rest) = parse(&h).await;
        assert_eq!(res.unwrap(), Some("198.51.100.7:8080".parse().unwrap()));
        assert_eq!(rest, b"data");

        let mut local = V2_SIGNATURE.to_vec();
        local.extend([0x20, 0x00, 0, 0]);
        assert_eq!(parse(&local).await.0.unwrap(), None);

        // Relayed, from nobody named: an unspecified family, or a Unix socket's addresses.
        let mut unspec = V2_SIGNATURE.to_vec();
        unspec.extend([0x21, 0x00, 0, 0]);
        assert_eq!(parse(&unspec).await.0.unwrap(), Some(UNKNOWN_CLIENT));
        let mut unix = V2_SIGNATURE.to_vec();
        unix.extend([0x21, 0x31, 0, 216]);
        unix.extend([0u8; 216]);
        assert_eq!(parse(&unix).await.0.unwrap(), Some(UNKNOWN_CLIENT));
    }
}

/// Seeded mutation and property tests: whatever a trusted proxy (or anyone it relays) sends as a
/// PROXY header, the reader answers or refuses without panicking, and never reads past it.
#[cfg(test)]
mod mutation_tests {
    use super::*;
    use magicpipes_core::cidr::Cidr;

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


    const INTERESTING: &[u8] = b" \r\n:.0123456789\x00\x01\x02\x11\x12\x20\x21\x31\xff";

    const TOKENS: &[&[u8]] = &[
        b"PROXY ",
        b"TCP4 ",
        b"TCP6 ",
        b"UNKNOWN",
        b"\r\n",
        b"65536",
        b"-1",
        b"99999999999999999999",
        b"::ffff:1.2.3.4",
        b"\r\n\r\n\0\r\nQUIT\n",
        b"\x21\x11\x00\x0c",
        b"\x21\x21\x00\x24",
        b"\x20\x00\x00\x00",
        b"\x21\x11\xff\xff",
        b"\x21\x11\x00\x00",
        b"\x21\x21\x00\x0c",
        b"\x21\x41\x00\x0c",
        b"\x31\x11\x00\x0c",
    ];

    fn v1(src: SocketAddr) -> Vec<u8> {
        let family = if src.is_ipv4() { "TCP4" } else { "TCP6" };
        let dst = if src.is_ipv4() { "10.0.0.1" } else { "2001:db8::1" };
        format!("PROXY {family} {} {dst} {} 65500\r\n", src.ip(), src.port()).into_bytes()
    }

    fn v2(src: SocketAddr) -> Vec<u8> {
        let mut h = V2_SIGNATURE.to_vec();
        match src {
            SocketAddr::V4(a) => {
                h.extend([0x21, 0x11, 0, 12]);
                h.extend(a.ip().octets());
                h.extend([10, 0, 0, 1]);
            }
            SocketAddr::V6(a) => {
                h.extend([0x21, 0x21, 0, 36]);
                h.extend(a.ip().octets());
                h.extend(Ipv6Addr::LOCALHOST.octets());
            }
        }
        h.extend(src.port().to_be_bytes());
        h.extend(65_500u16.to_be_bytes());
        h
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    /// ISO-Q6, L33
    #[test]
    fn no_proxy_header_bytes_panic_the_parser() {
        let rt = runtime();
        let mut seeds: Vec<Vec<u8>> = vec![
            b"PROXY TCP4 203.0.113.9 10.0.0.1 51234 65500\r\nSSH-2.0".to_vec(),
            b"PROXY TCP6 2001:db8::5 2001:db8::1 4000 65500\r\n".to_vec(),
            b"PROXY UNKNOWN\r\n".to_vec(),
            b"PROXY UNKNOWN ffff:f...f:ffff ffff:f...f:ffff 65535 65535\r\n".to_vec(),
            v2("198.51.100.7:8080".parse().unwrap()),
            v2("[2001:db8::7]:443".parse().unwrap()),
            [&V2_SIGNATURE[..], &[0x20, 0x00, 0, 0]].concat(),
            [&V2_SIGNATURE[..], &[0x21, 0x00, 0, 0]].concat(),
            [&V2_SIGNATURE[..], &[0x21, 0x31, 0, 216], &[0u8; 216]].concat(),
        ];
        // TLVs after the addresses, as HAProxy sends them.
        let mut tlv = v2("198.51.100.7:8080".parse().unwrap());
        tlv[15] += 7;
        tlv.extend([0x04, 0x00, 0x04, 1, 2, 3, 4]);
        seeds.push(tlv);
        let trusted = TrustedProxies::new(vec![Cidr::parse("172.16.0.0/12").unwrap()]);
        let proxy: SocketAddr = "172.20.0.2:40000".parse().unwrap();
        let direct: SocketAddr = "203.0.113.50:40000".parse().unwrap();
        for seed in [0x9001u64, 0x5be0_cd19_137e_2179, 3] {
            let mut rng = Rng(seed);
            for i in 0..3000 {
                let input = mutate(&mut rng, &seeds, TOKENS);
                case(seed, i, &input, || {
                    rt.block_on(async {
                        let mut r = &input[..];
                        let res = read(&mut r).await;
                        let used = input.len() - r.len();
                        if res.is_ok() {
                            if input.starts_with(&V2_SIGNATURE) {
                                assert_eq!(used, 16 + usize::from(u16::from_be_bytes([input[14], input[15]])), "a v2 header is read exactly");
                            } else {
                                assert!(used <= V1_MAX && input[..used].ends_with(b"\r\n"), "a v1 header is one short line");
                                assert!(!input[..used - 2].windows(2).any(|w| w == b"\r\n"), "it ends at the first CRLF");
                            }
                        }
                        assert!(used <= 16 + usize::from(u16::MAX), "nothing past the longest header is read");
                        let mut r = &input[..];
                        match client_addr(&mut r, proxy, &trusted).await {
                            Ok(addr) => assert_eq!(Some(addr), res.as_ref().ok().map(|a| a.unwrap_or(proxy))),
                            Err(_) => assert!(res.is_err()),
                        }
                        let mut r = &input[..];
                        assert_eq!(client_addr(&mut r, direct, &trusted).await.unwrap(), direct, "nobody else's header is read");
                        assert_eq!(r.len(), input.len());
                    })
                });
            }
        }
    }

    /// ISO-Q6, L33
    #[test]
    fn every_client_address_survives_both_header_versions() {
        let rt = runtime();
        for seed in [0x1u64, 0x243f_6a88_85a3_08d3] {
            let mut rng = Rng(seed);
            for i in 0..3000 {
                let port = rng.next() as u16;
                let src = if rng.below(2) == 0 {
                    SocketAddr::new(Ipv4Addr::from(rng.next() as u32).into(), port)
                } else {
                    SocketAddr::new(Ipv6Addr::from((u128::from(rng.next()) << 64) | u128::from(rng.next())).into(), port)
                };
                for header in [v1(src), v2(src)] {
                    let input = [&header[..], b"after"].concat();
                    case(seed, i, &input, || {
                        rt.block_on(async {
                            let mut r = &input[..];
                            assert_eq!(read(&mut r).await.unwrap(), Some(src));
                            assert_eq!(r, b"after");
                        })
                    });
                }
            }
        }
    }
}
