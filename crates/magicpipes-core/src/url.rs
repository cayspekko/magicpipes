//! Percent-encoding, for both binaries.

use std::fmt::Write;

/// Percent-encodes everything but RFC 3986's unreserved characters, which makes it safe in a path
/// segment, a query value, a form field and a header's `filename*`.
pub fn encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            // Writing to a String can't fail.
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The value of the two hex digits at the start of `b`.
fn hex_pair(b: &[u8]) -> Option<u8> {
    let digit = |c: &u8| (*c as char).to_digit(16);
    Some((digit(b.first()?)? * 16 + digit(b.get(1)?)?) as u8)
}

/// Decodes strictly, for what must mean one exact thing (a file name): `None` for a malformed
/// escape, or a result that isn't UTF-8. A `+` stays a `+`.
pub fn decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(hex_pair(b.get(i + 1..)?)?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Decodes a form or query value as browsers send it: a `+` is a space, and a malformed escape or
/// invalid UTF-8 is kept as well as it can be rather than refused.
pub fn decode_form(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match (b[i], b.get(i + 1..).and_then(hex_pair)) {
            (b'%', Some(v)) => {
                out.push(v);
                i += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                i += 1;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_keeps_only_unreserved_characters() {
        assert_eq!(encode("aZ09-._~"), "aZ09-._~");
        assert_eq!(encode("/p?q=1 2&r+é"), "%2Fp%3Fq%3D1%202%26r%2B%C3%A9");
        assert_eq!(encode(""), "");
    }

    #[test]
    fn what_is_encoded_comes_back() {
        for s in ["/p?q=1 2&r", "naïve café.txt", "a+b", "100%", "%41", "😀"] {
            assert_eq!(decode(&encode(s)).as_deref(), Some(s));
            assert_eq!(decode_form(&encode(s)), s);
        }
    }

    #[test]
    fn strict_decoding_refuses_what_is_malformed() {
        assert_eq!(decode("a%20b").as_deref(), Some("a b"));
        assert_eq!(decode("a+b").as_deref(), Some("a+b"), "a plus is only a space in a form");
        assert_eq!(decode("%2f").as_deref(), Some("/"), "either case of hex");
        for bad in ["%", "%2", "%zz", "a%2", "%+1", "%-1", "%c3", "%ff"] {
            assert_eq!(decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn form_decoding_keeps_what_is_malformed() {
        assert_eq!(decode_form("a+b%20c"), "a b c");
        assert_eq!(decode_form("100%"), "100%");
        assert_eq!(decode_form("%zz%2"), "%zz%2");
        assert_eq!(decode_form("%+1"), "% 1");
        assert_eq!(decode_form("%ff"), "\u{fffd}");
    }
}

/// Seeded mutation and property tests: any text from a request decodes or is refused, and what is
/// encoded comes back.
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


    const INTERESTING: &[u8] = b"%+0123456789abcdefABCDEFgG/ \x00\x7f\x80\xc3\xff";

    const TOKENS: &[&[u8]] = &[b"%", b"%2", b"%zz", b"%%", b"%25", b"%ff", b"%c3", b"%c3%a9", b"%ed%a0%80", b"%00", b"+", b"\xc3\xa9", b"\xf0\x9f\x98\x80"];

    /// ISO-Q6, L33
    #[test]
    fn no_text_panics_the_decoders_and_what_is_encoded_comes_back() {
        let seeds: Vec<Vec<u8>> = ["a%20b", "/p?q=1 2&r+é", "%2Fp%3Fq%3D1%202%26r%2B%C3%A9", "naïve café.txt", "100%", "😀", "", "a+b%20c"]
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        for seed in [0x0e1u64, 0x510e_527f_ade6_82d1, 99] {
            let mut rng = Rng(seed);
            for i in 0..3000 {
                let input = mutate(&mut rng, &seeds, TOKENS);
                case(seed, i, &input, || {
                    let text = String::from_utf8_lossy(&input);
                    let encoded = encode(&text);
                    assert!(encoded.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~%".contains(&b)), "{encoded}");
                    assert_eq!(decode(&encoded).as_deref(), Some(&*text));
                    assert_eq!(decode_form(&encoded), text);
                    if let Some(d) = decode(&text) {
                        assert!(d.len() <= text.len());
                        assert_eq!(decode(&encode(&d)), Some(d));
                    }
                    assert!(decode_form(&text).len() <= text.len() * 3, "a replacement character is three bytes");
                });
            }
        }
    }
}
