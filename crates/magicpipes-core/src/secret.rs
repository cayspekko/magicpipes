//! Secrets: random tokens, SHA-256 digests for storage, constant-time comparison.
//!
//! All tokens carry at least 192 bits of randomness, so an unsalted SHA-256 digest is an
//! adequate at-rest representation (there is nothing to brute-force).

use sha2::{Digest, Sha256};

const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// `len` random base62 characters (rejection sampling, no modulo bias).
pub fn random_string(len: usize) -> String {
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let mut buf = [0u8; 64];
        getrandom::fill(&mut buf).expect("OS random number generator failed");
        for b in buf {
            // 248 = 62 * 4: values >= 248 would bias the distribution.
            if b < 248 && out.len() < len {
                out.push(ALPHABET[(b % 62) as usize] as char);
            }
        }
    }
    out
}

pub fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).expect("OS random number generator failed");
    u64::from_le_bytes(buf)
}

/// Generates an identifier such as `tn_4f9Qx2LmT0aa`.
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", random_string(14))
}

/// A secret token: `<prefix>_<43 base62 chars>` (~256 bits).
pub fn new_token(prefix: &str) -> String {
    format!("{prefix}_{}", random_string(43))
}

pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Compares `token` against a stored SHA-256 hex digest.
pub fn verify(token: &str, stored_hash: &str) -> bool {
    constant_time_eq(sha256_hex(token).as_bytes(), stored_hash.as_bytes())
}

/// A parser's message about a file without the values it quotes: serde quotes a string of the wrong
/// type (`invalid type: string "…", expected u16`), which may be a secret written in the wrong
/// place, and the message goes to a terminal or a log (SEC-079). It puts other values in backticks
/// after their kind (``integer `83920174` ``, ``unknown variant `…` ``), which go too (SEC-085).
/// Names of settings, in backticks after `field` or in what was expected, stay.
pub fn without_quoted_values(message: &str) -> String {
    const VALUES: [&str; 5] = ["integer ", "floating point ", "boolean ", "character ", "variant "];
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars();
    while let Some(c) = chars.next() {
        if c == '`' && VALUES.iter().any(|kind| out.ends_with(kind)) {
            out.push_str("`…`");
            for c in chars.by_ref() {
                if c == '`' {
                    break;
                }
            }
            continue;
        }
        if c != '"' {
            out.push(c);
            continue;
        }
        out.push_str("\"…\"");
        // To the closing quote; an escaped one (`\"`, as Rust's `{:?}` writes it) doesn't close.
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => break,
                _ => {}
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_errors_lose_the_values_they_quote() {
        assert_eq!(without_quoted_values("invalid type: string \"hunter2\", expected u16"), "invalid type: string \"…\", expected u16");
        assert_eq!(without_quoted_values("unknown field `client_secret`, expected `id`"), "unknown field `client_secret`, expected `id`");
        assert_eq!(without_quoted_values("invalid type: integer `83920174`, expected a string"), "invalid type: integer `…`, expected a string");
        assert_eq!(without_quoted_values("invalid type: floating point `8.5`, expected u16"), "invalid type: floating point `…`, expected u16");
        assert_eq!(without_quoted_values("unknown variant `hunter2`, expected `acme` or `dev-ca`"), "unknown variant `…`, expected `acme` or `dev-ca`");
        assert_eq!(without_quoted_values("missing field `token`"), "missing field `token`");
        assert_eq!(without_quoted_values("an unclosed \"hunter2"), "an unclosed \"…\"");
        assert_eq!(without_quoted_values(r#"invalid type: string "ab\"cd", expected u16"#), "invalid type: string \"…\", expected u16");
    }

    #[test]
    fn tokens() {
        let t = new_token("mpa");
        assert!(t.starts_with("mpa_") && t.len() == 47);
        assert!(verify(&t, &sha256_hex(&t)));
        assert!(!verify("other", &sha256_hex(&t)));
        assert_ne!(new_token("x"), new_token("x"));
    }

    /// Stored token hashes must never change across dependency upgrades.
    #[test]
    fn sha256_known_answer() {
        assert_eq!(sha256_hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
