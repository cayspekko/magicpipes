//! A local certificate authority for development and automated tests (`tls.mode = "dev-ca"`).
//! Clients must trust `data_dir/dev-ca/ca.crt` explicitly.

use std::path::{Path, PathBuf};

use super::authority::Authority;

pub struct DevCa {
    dir: PathBuf,
    ca: Authority,
    /// What it may vouch for: these names and the names under them.
    domains: Vec<String>,
}

impl DevCa {
    /// A new CA may only vouch for `domains` and their subdomains (an X.509 name constraint), so
    /// trusting it for development cannot expose other sites. CAs created by older versions
    /// have no constraint; delete `dev-ca/` to get a new one.
    pub fn load_or_create(dir: &Path, domains: &[&str]) -> anyhow::Result<Self> {
        let ca = Authority::load_or_create(dir, "MagicPipes Development CA", domains)?;
        Ok(Self { dir: dir.to_path_buf(), ca, domains: domains.iter().map(|d| d.to_ascii_lowercase()).collect() })
    }

    pub fn ca_path(&self) -> PathBuf {
        self.dir.join("ca.crt")
    }

    /// Whether a certificate it issues for `host` is one clients that trust it accept: `host` is
    /// one of its domains or under one (a CA from an older version, which has no constraint, is
    /// taken to have one too).
    pub fn covers(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.domains.iter().any(|d| host == *d || host.strip_suffix(d.as_str()).is_some_and(|h| h.ends_with('.')))
    }

    pub fn issue(&self, host: &str) -> anyhow::Result<(String, String)> {
        self.ca.issue(host)
    }
}
