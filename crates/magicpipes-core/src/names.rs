//! Tunnel names are the first DNS label of the public hostname (`<name>.<base_domain>`).

use crate::secret::random_u64;

pub const MAX_NAME_LEN: usize = 40;

/// Labels that are never assigned to tunnels.
const RESERVED: &[&str] = &[
    "www", "api", "admin", "mgmt", "manage", "management", "dashboard", "agent", "agents", "mail",
    "smtp", "ns", "ns1", "ns2", "localhost", "magicpipes", "status", "acme", "_acme-challenge",
];

/// Validates a user-supplied tunnel name. Returns the normalized (lowercase) name.
pub fn validate(name: &str) -> Result<String, String> {
    let name = name.trim().to_ascii_lowercase();
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(format!("name must be 1-{MAX_NAME_LEN} characters"));
    }
    if !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
        return Err("name may only contain letters, digits and '-'".into());
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err("name must not start or end with '-'".into());
    }
    if name.starts_with("xn--") || name.get(2..4) == Some("--") {
        return Err("name must not look like an IDN label".into());
    }
    if RESERVED.contains(&name.as_str()) {
        return Err(format!("'{name}' is reserved"));
    }
    Ok(name)
}

const ADJECTIVES: &[&str] = &[
    "amber", "bold", "brave", "bright", "calm", "clever", "cosmic", "crisp", "daring", "eager",
    "fancy", "fluffy", "gentle", "golden", "happy", "humble", "jolly", "keen", "lively", "lucky",
    "mellow", "merry", "mighty", "nimble", "noble", "plucky", "proud", "quick", "quiet", "rapid",
    "rosy", "shiny", "silent", "silver", "sleek", "smooth", "snappy", "sunny", "swift", "tidy",
    "upbeat", "vivid", "warm", "witty", "zesty",
];

const ANIMALS: &[&str] = &[
    "badger", "beaver", "bison", "crane", "dingo", "dolphin", "eagle", "falcon", "ferret", "finch",
    "fox", "gecko", "heron", "ibis", "jaguar", "koala", "lemur", "lynx", "marmot", "moose",
    "narwhal", "newt", "ocelot", "orca", "otter", "owl", "panda", "panther", "puffin", "quokka",
    "raven", "robin", "salmon", "seal", "sparrow", "stoat", "swan", "tapir", "tiger", "toucan",
    "turtle", "walrus", "wombat", "yak", "zebra",
];

/// A random `adjective-animal` name. After `attempt` collisions a random suffix is appended.
pub fn random(attempt: u32) -> String {
    let r = random_u64();
    let adj = ADJECTIVES[(r % ADJECTIVES.len() as u64) as usize];
    let animal = ANIMALS[((r >> 16) % ANIMALS.len() as u64) as usize];
    if attempt < 3 {
        format!("{adj}-{animal}")
    } else {
        format!("{adj}-{animal}-{:04x}", (r >> 40) & 0xffff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation() {
        assert_eq!(validate("MyApp").unwrap(), "myapp");
        assert!(validate("my-app-2").is_ok());
        assert!(validate("").is_err());
        assert!(validate("-a").is_err());
        assert!(validate("a.b").is_err());
        assert!(validate("www").is_err());
        assert!(validate("xn--abc").is_err());
        assert!(validate(&"a".repeat(41)).is_err());
    }

    #[test]
    fn random_names_are_valid() {
        for i in 0..50 {
            validate(&random(i % 5)).unwrap();
        }
    }
}

/// Seeded mutation tests: any name a peer asks for is normalized or refused.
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


    const INTERESTING: &[u8] = b"-.aAzZ09_ \t\x00\x7f\x80\xc3\xff";

    const TOKENS: &[&[u8]] = &[b"xn--", b"--", b"www", b"_acme-challenge", b"\xc3\x89", b"\xe2\x80\x8b", b"\xe2\x80\xa8", b"\xc4\xb0", b"\xe2\x84\xaa"];

    /// ISO-Q6, L33
    #[test]
    fn no_text_panics_name_validation_and_a_valid_name_stays_valid() {
        let seeds: Vec<Vec<u8>> = ["MyApp", "my-app-2", "a", "shop", "bold-badger-0a1f", &"a".repeat(40), " Ab-9 "].iter().map(|s| s.as_bytes().to_vec()).collect();
        for seed in [0x9b05_688c_2b3e_6c1fu64, 0x1f83_d9ab_fb41_bd6b, 5] {
            let mut rng = Rng(seed);
            for i in 0..3000 {
                let input = mutate(&mut rng, &seeds, TOKENS);
                case(seed, i, &input, || {
                    let text = String::from_utf8_lossy(&input);
                    let Ok(name) = validate(&text) else { return };
                    assert!((1..=MAX_NAME_LEN).contains(&name.len()), "{name}");
                    assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'), "{name}");
                    assert!(!name.starts_with('-') && !name.ends_with('-') && !RESERVED.contains(&name.as_str()), "{name}");
                    assert_eq!(validate(&name).as_deref(), Ok(name.as_str()), "validating twice changes nothing");
                });
            }
        }
    }
}
