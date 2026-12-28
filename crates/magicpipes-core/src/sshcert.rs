//! Certificates for browser terminals that log in over SSH: the server's (`/terminal/<name>`,
//! signed by its `ssh-user-ca`) and the agent's (`magicpipes add --ssh --web`, signed by the
//! agent's own). Whoever is the SSH client makes a key for one session and a certificate for it
//! that names the person by their email address, good for five minutes and for a terminal only.
//! The machine decides which accounts that address may log in as.

use russh::keys::ssh_key::certificate::{Builder, CertType};
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{Certificate, PrivateKey};

/// How long a certificate is good for. It's only used to log in, once, right away; a little before
/// now as well, for a machine whose clock is behind.
pub const CERTIFICATE_SECS: u64 = 300;
pub const CLOCK_SKEW_SECS: u64 = 60;

/// Random bytes from the system.
pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| "no system randomness".to_string())?;
    Ok(bytes)
}

/// A new Ed25519 key.
pub fn new_key(comment: &str) -> Result<PrivateKey, String> {
    PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&random()?)), comment).map_err(|e| e.to_string())
}

/// A key made for one session, and a certificate for it from `ca` naming `principal`.
pub fn certificate(ca: &PrivateKey, principal: &str, key_id: &str) -> Result<(PrivateKey, Certificate), String> {
    let key = new_key("")?;
    let now = crate::unix_now().max(0) as u64;
    let made = || -> Result<Certificate, russh::keys::ssh_key::Error> {
        let nonce = random::<32>().map_err(|_| russh::keys::ssh_key::Error::Crypto)?.to_vec();
        let serial = random().map_err(|_| russh::keys::ssh_key::Error::Crypto)?;
        let mut cert = Builder::new(nonce, key.public_key().key_data().clone(), now.saturating_sub(CLOCK_SKEW_SECS), now + CERTIFICATE_SECS)?;
        cert.serial(u64::from_be_bytes(serial))?;
        cert.cert_type(CertType::User)?;
        cert.key_id(key_id)?;
        cert.valid_principal(principal)?;
        // A terminal, and nothing else: no forwarding, no agent, no X11.
        cert.extension("permit-pty", "")?;
        cert.sign(ca)
    };
    let cert = made().map_err(|e| e.to_string())?;
    Ok((key, cert))
}

/// A user name sshd could take: what POSIX allows, and nothing a shell or a log would misread.
pub fn valid_login(login: &str) -> bool {
    (1..=32).contains(&login.len()) && !login.starts_with('-') && login.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// An address a certificate may name and an `authorized_keys` line may quote: what a mail address
/// is made of, and nothing that ends a quoted list there (`"`, `,`), a line, or a word.
pub fn valid_principal(principal: &str) -> bool {
    (3..=254).contains(&principal.len())
        && principal.contains('@')
        && principal.bytes().all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_names_are_plain() {
        for ok in ["doug", "deploy-bot", "a.b_c", "x", &"a".repeat(32)] {
            assert!(valid_login(ok), "{ok}");
        }
        for bad in ["", "-oProxyCommand=x", "root@host", "a b", "dou\ng", "ü", &"a".repeat(33), "a;b", "$(id)"] {
            assert!(!valid_login(bad), "{bad:?}");
        }
    }

    #[test]
    fn principals_are_addresses_that_quote_safely() {
        for ok in ["ann@example.com", "a.b+c@x-y.example", "A@b"] {
            assert!(valid_principal(ok), "{ok}");
        }
        let long = format!("{}@example.com", "a".repeat(250));
        for bad in ["", "ann", "a\"b@example.com", "a,root@example.com", "a b@example.com", "a@b\n", "ü@example.com", "a@b#c", long.as_str()] {
            assert!(!valid_principal(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_certificate_is_brief_and_for_a_terminal_only() {
        let ca = new_key("ca").unwrap();
        let (key, cert) = certificate(&ca, "ann@example.com", "magicpipes us_a dev").unwrap();
        assert_eq!(cert.public_key(), key.public_key().key_data());
        assert_eq!(cert.cert_type(), CertType::User);
        assert_eq!(cert.valid_principals(), ["ann@example.com"]);
        assert_eq!(cert.key_id(), "magicpipes us_a dev");
        assert_eq!(cert.valid_before() - cert.valid_after(), CERTIFICATE_SECS + CLOCK_SKEW_SECS);
        assert!(cert.critical_options().is_empty());
        assert_eq!(cert.extensions().keys().collect::<Vec<_>>(), ["permit-pty"]);
        assert_eq!(cert.signature_key(), ca.public_key().key_data());
        // A new key every time.
        let (other, _) = certificate(&ca, "ann@example.com", "x").unwrap();
        assert_ne!(other.public_key(), key.public_key());
    }
}
