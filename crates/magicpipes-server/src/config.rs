//! `magicpipesd.toml` configuration. Every field except `base_domain` and
//! `management.hostname` has a default.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use magicpipes_core::cidr;
use serde::{Deserialize, Serialize};

use crate::forwarded::TrustedProxies;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Tunnels are served as `<name>.<base_domain>`; `*.<base_domain>` must resolve to this host.
    pub base_domain: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub public: PublicConfig,
    pub management: ManagementConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub agents: AgentsConfig,
    #[serde(default)]
    pub ports: PortsConfig,
    #[serde(default)]
    pub users: UsersConfig,
    #[serde(default)]
    pub monitoring: MonitoringConfig,
    #[serde(default)]
    pub upgrades: UpgradesConfig,
    /// Addresses (CIDR) of reverse proxies or load balancers in front of magicpipesd, such as
    /// HAProxy. Only these may name the client: X-Forwarded-For on the HTTPS listeners (used for
    /// login rate limits and passed on to tunnels) and PROXY headers on port tunnels.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Sign-in through an authenticating proxy in front of the management host. Off unless present.
    #[serde(default)]
    pub proxy_auth: Option<ProxyAuthConfig>,
    /// The mail server for invitations and sign-in links. Off unless present here or on the
    /// Settings page.
    #[serde(default)]
    pub smtp: Option<SmtpConfig>,
    /// The SSH gateway (`ssh -J`). Off unless present.
    #[serde(default)]
    pub ssh: Option<SshConfig>,
    /// Sign-in with OpenID Connect providers; one button each on the sign-in page.
    #[serde(default)]
    pub oidc: Vec<OidcConfig>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyAuthMode {
    /// The proxy forwards a signed token, which is checked here. A forged request can't make one.
    Jwt,
    /// The proxy names the user in a plain header, believed only from `trusted_proxies` and with
    /// a shared secret.
    Headers,
}

/// An authenticating proxy, such as oauth2-proxy, Authelia, Pomerium or Cloudflare Access, that
/// signs people in and tells this server who they are (`[proxy_auth]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyAuthConfig {
    pub mode: ProxyAuthMode,
    /// `jwt`: the header holding the token, such as `Cf-Access-Jwt-Assertion`.
    pub jwt_header: Option<String>,
    /// `jwt`: where the proxy publishes the keys that sign its tokens.
    pub jwks_url: Option<String>,
    /// `jwt`: the token's `iss`, exactly.
    pub issuer: Option<String>,
    /// `jwt`: a value of the token's `aud`.
    pub audience: Option<String>,
    /// `headers`: the header naming the user, such as `X-Forwarded-Email`.
    pub user_header: Option<String>,
    /// `headers`: the header the proxy adds with the shared secret.
    pub secret_header: Option<String>,
    /// `headers`: a file holding that secret.
    pub secret_file: Option<PathBuf>,
    /// `headers`: the header listing the user's groups, comma-separated, such as
    /// `X-Forwarded-Groups`, for tag rules (the claim `groups`). In `jwt` mode the token's own
    /// claims are used.
    pub groups_header: Option<String>,
    /// Accept the proxy's email addresses even when nothing says they were verified. Off by
    /// default: anyone who can choose their address behind the proxy could then claim one here.
    #[serde(default)]
    pub trust_email: bool,
    /// With `trust_email`: let such an address reach an administrator's account, through
    /// `bootstrap_admins` or an existing account. Off by default, so that trusting a proxy's
    /// addresses can't hand out administrators.
    #[serde(default)]
    pub allow_unverified_admin: bool,
    /// Someone new whose address is accepted gets a member account. Off by default: an
    /// administrator creates accounts first, or `users.allowed_email_domains` covers them.
    #[serde(default)]
    pub auto_create: bool,
    /// Where "Sign out" leads, such as `https://auth.example.com/logout`. Without it there's no
    /// such button: signing out here alone would only sign you straight back in.
    pub sign_out_url: Option<String>,
}

/// Headers that mean something else to this server or to HTTP.
const RESERVED_HEADERS: [&str; 6] = ["cookie", "host", "content-length", "transfer-encoding", "connection", "x-forwarded-for"];

impl ProxyAuthConfig {
    fn header(what: &str, value: &Option<String>) -> Result<http::HeaderName, String> {
        let raw = value.as_deref().ok_or_else(|| format!("{what} is required in this mode"))?;
        let name = http::HeaderName::from_bytes(raw.trim().as_bytes()).map_err(|_| format!("{what}: '{raw}' is not a header name"))?;
        if RESERVED_HEADERS.contains(&name.as_str()) || name.as_str().starts_with("x-magicpipes-") {
            return Err(format!("{what}: '{raw}' already means something else"));
        }
        Ok(name)
    }

    fn check(&self) -> Result<(), String> {
        let unused = |what: &str, value: bool| if value { Err(format!("{what} doesn't apply in this mode")) } else { Ok(()) };
        match self.mode {
            ProxyAuthMode::Jwt => {
                Self::header("jwt_header", &self.jwt_header)?;
                if !self.jwks_url.as_deref().is_some_and(crate::oidc::allowed_url) {
                    return Err("jwks_url must be an https:// URL".into());
                }
                if self.issuer.as_deref().is_none_or(|i| i.trim().is_empty() || i.len() > 2048) {
                    return Err("issuer is required, at most 2048 characters".into());
                }
                if self.audience.as_deref().is_none_or(|a| a.trim().is_empty() || a.len() > 2048) {
                    return Err("audience is required, at most 2048 characters".into());
                }
                unused("user_header", self.user_header.is_some())?;
                unused("secret_header", self.secret_header.is_some())?;
                unused("secret_file", self.secret_file.is_some())?;
                unused("groups_header", self.groups_header.is_some())?;
            }
            ProxyAuthMode::Headers => {
                let user = Self::header("user_header", &self.user_header)?;
                let secret = Self::header("secret_header", &self.secret_header)?;
                if user == http::header::AUTHORIZATION || secret == http::header::AUTHORIZATION {
                    return Err("user_header and secret_header can't be Authorization, which applications use".into());
                }
                if user == secret {
                    return Err("user_header and secret_header must differ".into());
                }
                if self.groups_header.is_some() {
                    let groups = Self::header("groups_header", &self.groups_header)?;
                    if groups == http::header::AUTHORIZATION || groups == user || groups == secret {
                        return Err("groups_header must differ from user_header, secret_header and Authorization".into());
                    }
                }
                if self.secret_file.is_none() {
                    return Err("secret_file is required in this mode".into());
                }
                unused("jwt_header", self.jwt_header.is_some())?;
                unused("jwks_url", self.jwks_url.is_some())?;
                unused("issuer", self.issuer.is_some())?;
                unused("audience", self.audience.is_some())?;
                // A plain header can't say an address was verified, so nothing would ever match.
                if self.auto_create && !self.trust_email {
                    return Err("auto_create needs trust_email in this mode".into());
                }
            }
        }
        if self.allow_unverified_admin && !self.trust_email {
            return Err("unverified addresses can only reach administrators' accounts behind a proxy whose addresses are trusted".into());
        }
        if self.sign_out_url.as_deref().is_some_and(|u| !crate::oidc::allowed_url(u)) {
            return Err("sign_out_url must be an https:// URL".into());
        }
        Ok(())
    }

    /// The headers that say who someone is, which never reach a tunnel's application. Except
    /// `Authorization`: there, an application's own credentials would be lost.
    pub fn identity_headers(&self) -> Vec<http::HeaderName> {
        [&self.jwt_header, &self.user_header, &self.secret_header, &self.groups_header]
            .into_iter()
            .flatten()
            .filter_map(|h| http::HeaderName::from_bytes(h.trim().as_bytes()).ok())
            .filter(|h| *h != http::header::AUTHORIZATION)
            .collect()
    }
}

/// How a connection to the mail server is protected.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTls {
    /// Upgrade with STARTTLS, and send nothing to a server that doesn't offer it.
    Starttls,
    /// TLS from the first byte.
    Implicit,
    /// None at all, for a relay on this machine or a network you trust.
    None,
}

impl SmtpTls {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starttls => "starttls",
            Self::Implicit => "implicit",
            Self::None => "none",
        }
    }

    pub fn usual_port(self) -> u16 {
        match self {
            Self::Starttls => 587,
            Self::Implicit => 465,
            Self::None => 25,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "starttls" => Some(Self::Starttls),
            "implicit" => Some(Self::Implicit),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Where this server sends email (`[smtp]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    /// Default: 587 with STARTTLS, 465 with implicit TLS, 25 with none.
    pub port: Option<u16>,
    /// Default: `implicit` on port 465, otherwise `starttls`.
    pub tls: Option<SmtpTls>,
    pub username: Option<String>,
    /// A file holding the password that goes with `username`.
    pub password_file: Option<PathBuf>,
    /// Who messages come from, such as `MagicPipes <magicpipes@example.com>`.
    pub from: String,
    /// PEM certificates to trust as well as the public CAs, for a mail server with a private CA.
    pub ca_file: Option<PathBuf>,
}

impl SmtpConfig {
    pub fn tls_mode(&self) -> SmtpTls {
        self.tls.unwrap_or(if self.port == Some(465) { SmtpTls::Implicit } else { SmtpTls::Starttls })
    }

    pub fn port_number(&self) -> u16 {
        self.port.unwrap_or(self.tls_mode().usual_port())
    }

    /// True when mail goes unencrypted to a server that isn't this machine: sign-in links and
    /// invitations then cross the network in clear (SEC-073). Allowed, and said.
    pub fn in_clear_elsewhere(&self) -> bool {
        let host = self.host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
        let here = host == "localhost" || host.ends_with(".localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        self.tls_mode() == SmtpTls::None && !here
    }

    /// The checks every mail server passes, from the configuration file or the Settings page.
    pub fn check(&self) -> Result<(), String> {
        let host = self.host.trim();
        if host.is_empty() || host.len() > 253 || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:_".contains(&b)) {
            return Err(format!("'{host}' is not a host name"));
        }
        if self.port == Some(0) {
            return Err("the port can't be 0".into());
        }
        if self.from.parse::<lettre::message::Mailbox>().is_err() {
            return Err(format!("'{}' is not an address to send from, such as MagicPipes <magicpipes@example.com>", self.from));
        }
        match (&self.username, &self.password_file) {
            (Some(name), Some(_)) => {
                if name.trim().is_empty() || name.len() > 512 || name.chars().any(char::is_control) {
                    return Err("that username can't be used".into());
                }
                if self.tls_mode() == SmtpTls::None {
                    return Err("a password is never sent without encryption, so a username needs STARTTLS or implicit TLS".into());
                }
            }
            (None, None) => {}
            _ => return Err("a username and a password go together".into()),
        }
        Ok(())
    }
}

/// What a sign-in provider speaks.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    #[default]
    Oidc,
    /// GitHub or GitHub Enterprise Server: OAuth 2, not OpenID Connect.
    Github,
}

impl ProviderKind {
    pub fn is_oidc(&self) -> bool {
        *self == Self::Oidc
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Github => "github",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "oidc" => Some(Self::Oidc),
            "github" => Some(Self::Github),
            _ => None,
        }
    }
}

/// One sign-in provider (`[[oidc]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Lowercase letters, digits and dashes; part of the callback URL registered at the provider.
    pub id: String,
    /// `github` for GitHub or a GitHub Enterprise Server, whose `issuer` is its address, such as
    /// `https://github.com`.
    #[serde(default, skip_serializing_if = "ProviderKind::is_oidc")]
    pub kind: ProviderKind,
    /// The button says "Continue with <label>".
    pub label: String,
    /// The provider's issuer URL, exactly as it states it in its discovery document.
    pub issuer: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    /// A first sign-in whose verified email matches an existing user signs in as that user.
    /// Off by default: only for a provider that doesn't let people change or reuse an address.
    #[serde(default)]
    pub link_by_email: bool,
    /// With `trust_email`: let an address the provider didn't verify reach an administrator's
    /// account, through `bootstrap_admins` or `link_by_email`. Off by default, so that trusting a
    /// provider's addresses can't hand out administrators.
    #[serde(default)]
    pub allow_unverified_admin: bool,
    /// Accept this provider's email addresses even when it doesn't say it verified them. Off by
    /// default: anyone who can choose their address there could then claim one here.
    #[serde(default)]
    pub trust_email: bool,
    /// What a sign-in asks for. Empty: `openid email profile`. Add `groups` for a provider that
    /// only sends groups when asked, or `offline_access` for one that only gives a refresh token
    /// then. OpenID Connect providers only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// The sign-in page goes straight to this provider. At most one provider.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_redirect: bool,
    /// Signing out here also signs out at the provider, if it says where (`end_session_endpoint`).
    /// Off by default: that also signs people out of everything else using it. OpenID Connect
    /// providers only.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sign_out: bool,
}

/// What a sign-in asks for when nothing says otherwise.
pub const DEFAULT_SCOPES: [&str; 3] = ["openid", "email", "profile"];
const MAX_SCOPES: usize = 20;
/// Ten years: the most `users.disable_idle_after_days` can be.
const MAX_IDLE_DAYS: u64 = 3650;

/// Scopes as typed (space- or comma-separated), checked: `openid` among them, each a scope token
/// (RFC 6749 3.3). The default comes back empty.
pub fn clean_scopes(raw: &str) -> Result<Vec<String>, String> {
    let mut scopes: Vec<String> = Vec::new();
    for s in raw.split([' ', ',', '\n', '\t']).map(str::trim).filter(|s| !s.is_empty()) {
        if s.len() > 100 || !s.bytes().all(|b| b == 0x21 || (0x23..=0x5b).contains(&b) || (0x5d..=0x7e).contains(&b)) {
            return Err(format!("'{s}' isn't a scope"));
        }
        if !scopes.iter().any(|x| x == s) {
            scopes.push(s.to_string());
        }
    }
    if scopes.len() > MAX_SCOPES {
        return Err(format!("at most {MAX_SCOPES} scopes"));
    }
    if !scopes.iter().any(|s| s == "openid") {
        return Err("the scopes must include openid".into());
    }
    Ok(if scopes == DEFAULT_SCOPES { Vec::new() } else { scopes })
}

impl OidcConfig {
    /// The scopes a sign-in asks for.
    pub fn scopes(&self) -> Vec<String> {
        if self.scopes.is_empty() { DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect() } else { self.scopes.clone() }
    }

    /// The checks every provider passes, from the configuration file or the Settings page.
    pub fn check(&self) -> Result<(), String> {
        if self.id.is_empty() || self.id.len() > 40 || !self.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(format!("the id '{}' may only use lowercase letters, digits and dashes, at most 40", self.id));
        }
        if self.label.trim().is_empty() || self.label.len() > 60 {
            return Err("the label is required, at most 60 characters".into());
        }
        if self.client_id.trim().is_empty() || self.client_id.len() > 512 {
            return Err("the client ID is required, at most 512 characters".into());
        }
        if self.issuer.len() > 2048 || !crate::oidc::allowed_url(&self.issuer) {
            return Err("the issuer must be an https:// URL".into());
        }
        if self.allow_unverified_admin && !self.trust_email {
            return Err("unverified addresses can only reach administrators' accounts on a provider whose addresses are trusted".into());
        }
        if self.kind == ProviderKind::Github && self.trust_email {
            return Err("GitHub says which addresses it verified, so trust_email doesn't apply".into());
        }
        if self.kind == ProviderKind::Github && (!self.scopes.is_empty() || self.sign_out) {
            return Err("GitHub's scopes follow tag rules, and it has no sign-out to send people to, so scopes and sign_out don't apply".into());
        }
        if !self.scopes.is_empty() {
            clean_scopes(&self.scopes.join(" "))?;
        }
        Ok(())
    }
}

/// An address in `bootstrap_admins`, lowercased.
pub fn clean_bootstrap_admin(raw: &str) -> Result<String, String> {
    let e = raw.trim().to_lowercase();
    if e.len() > 254 || !e.contains('@') {
        return Err(format!("'{e}' is not an email address"));
    }
    Ok(e)
}

/// A domain in `allowed_email_domains`, lowercased.
pub fn clean_email_domain(raw: &str) -> Result<String, String> {
    let d = raw.trim().to_lowercase();
    if d.is_empty() || d.len() > 253 || d.contains('@') || d.contains('*') {
        return Err(format!("'{d}' is not a domain"));
    }
    Ok(d)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PublicConfig {
    pub https_listen: SocketAddr,
    /// Plain HTTP: ACME HTTP-01 challenges and redirects to HTTPS.
    pub http_listen: Option<SocketAddr>,
    /// Port shown in public URLs. Defaults to the `https_listen` port (omitted when 443).
    pub url_port: Option<u16>,
    pub max_connections: usize,
    /// Open connections per client address (per /48 for IPv6, `forwarded::network_key`). Trusted
    /// proxies are exempt.
    pub max_connections_per_client: usize,
    pub header_read_timeout_secs: u64,
    /// Time allowed for the local application to start answering a request, counted from the
    /// end of the request body (or from the last chunk of a body still being uploaded).
    pub upstream_response_timeout_secs: u64,
    /// Upgraded (WebSocket) connections are closed after this long without traffic.
    pub websocket_idle_timeout_secs: u64,
    /// Connections from `trusted_proxies` start with a PROXY protocol header (a TCP load
    /// balancer passing TLS through, such as HAProxy with `send-proxy-v2`).
    pub proxy_protocol: bool,
    /// Close a connection after this long with no byte moving in either direction, so stalled
    /// uploads and downloads give their place back. Off by default: an application that holds a
    /// response open without sending anything (long polling, server-sent events) would be cut off.
    pub body_idle_timeout_secs: Option<u64>,
    /// Let applications set cookies for the whole base domain. Off by default: such a cookie goes
    /// to every other tunnel and the management host, so one tunnel could log visitors in to
    /// another as someone else, or lock them out with oversized headers.
    pub allow_cookie_domain: bool,
}

impl Default for PublicConfig {
    fn default() -> Self {
        Self {
            https_listen: "0.0.0.0:443".parse().unwrap(),
            http_listen: Some("0.0.0.0:80".parse().unwrap()),
            url_port: None,
            max_connections: 10_000,
            max_connections_per_client: 64,
            header_read_timeout_secs: 30,
            upstream_response_timeout_secs: 60,
            websocket_idle_timeout_secs: 600,
            proxy_protocol: false,
            body_idle_timeout_secs: None,
            allow_cookie_domain: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagementConfig {
    /// The same address as `public.https_listen` shares that listener: connections asking for
    /// `hostname` (TLS SNI) come here, every other one goes to the tunnels.
    #[serde(default = "default_mgmt_listen")]
    pub listen: SocketAddr,
    /// Hostname of the management UI/API and agent endpoint, e.g. `example.com`.
    pub hostname: String,
    /// Optional externally provisioned certificate for the management hostname.
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// Like `public.proxy_protocol`, for the management listener.
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Open connections, while they are HTTP: an agent's session gives its place back once it has
    /// authenticated and upgraded.
    #[serde(default = "default_mgmt_max_connections")]
    pub max_connections: usize,
    /// Open connections per client address (per /48 for IPv6, `forwarded::network_key`). Trusted
    /// proxies are exempt.
    #[serde(default = "default_mgmt_max_per_client")]
    pub max_connections_per_client: usize,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// Per-hostname certificates from an ACME CA (HTTP-01 challenge on `http_listen`).
    Acme,
    /// A certificate/key pair (typically a wildcard) provisioned externally.
    Files,
    /// A local development CA generated in `data_dir`. Never use in production.
    DevCa,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlsConfig {
    pub mode: TlsMode,
    /// `letsencrypt`, `letsencrypt-staging` or a directory URL.
    pub acme_directory: String,
    pub acme_email: Option<String>,
    /// Extra root certificate (PEM) to trust when talking to the ACME server (e.g. Pebble).
    pub acme_ca_root: Option<PathBuf>,
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// Upper bound for a single certificate order.
    pub issuance_timeout_secs: u64,
    /// After a failed order, don't retry the same hostname for this long (CA rate limits).
    pub failure_backoff_secs: u64,
    /// Your own certificates, for the names they cover, whatever the mode. Last: in TOML a table
    /// can't come before plain values.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<CertFiles>,
    /// Certificate authorities this server issues certificates from, each for one domain, instead
    /// of `mode`: internal names, closed networks.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authorities: Vec<AuthorityConfig>,
    /// ACME DNS-01 through this server's own DNS responder (`tls.mode = "acme"` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns01: Option<Dns01Config>,
}

/// ACME DNS-01, answered by this server: each domain gets one certificate for itself and every name
/// one label under it (`example.com` and `*.example.com`). Its `_acme-challenge` name must lead here:
/// delegated to this server by an NS record, or a CNAME to `<domain>.<zone>` with `zone` delegated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dns01Config {
    pub domains: Vec<String>,
    /// Where the DNS responder listens, UDP and TCP: port 53 for the internet to reach it.
    #[serde(default = "default_dns01_listen")]
    pub listen: SocketAddr,
    /// A zone delegated to this server, for DNS hosts that can't delegate an `_acme-challenge` name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// This server's name in the NS records that delegate to it (default: `management.hostname`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nameserver: Option<String>,
}

fn default_dns01_listen() -> SocketAddr {
    "0.0.0.0:53".parse().unwrap()
}

/// A domain of two labels or more, lowercased: one CA or DNS host can't own a whole top-level domain.
fn clean_domain(raw: &str) -> Option<String> {
    let d = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |l: &str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    (d.len() <= 253 && d.split('.').count() >= 2 && d.split('.').all(label_ok)).then_some(d)
}

/// A certificate authority for `domain` and every name under it. Without `cert_file` and
/// `key_file`, the server makes one that can vouch for nothing else (an X.509 name constraint),
/// in `<data_dir>/authorities/<domain>/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityConfig {
    pub domain: String,
    /// Your own CA's certificate (PEM, with any certificates above it) and private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
}

/// A certificate kept in files, which another tool may renew.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CertFiles {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            mode: TlsMode::Acme,
            acme_directory: "letsencrypt".into(),
            acme_email: None,
            acme_ca_root: None,
            cert_file: None,
            key_file: None,
            issuance_timeout_secs: 120,
            failure_backoff_secs: 300,
            certificates: Vec::new(),
            authorities: Vec::new(),
            dns01: None,
        }
    }
}

impl TlsConfig {
    /// The domain of the authority that issues `host`'s certificate, if one does: the longest
    /// domain that is `host` or a parent of it.
    pub fn authority_for(&self, host: &str) -> Option<&str> {
        self.authorities
            .iter()
            .map(|a| a.domain.as_str())
            .filter(|d| host == *d || host.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')))
            .max_by_key(|d| d.len())
    }

    /// The DNS-01 domain whose certificate (`D` and `*.D`) covers `host`: `host` is `D`, one label
    /// under it, or `*.D` itself.
    pub fn dns01_domain_for(&self, host: &str) -> Option<&str> {
        let parent = host.split_once('.').map(|(_, p)| p);
        self.dns01.as_ref()?.domains.iter().map(String::as_str).find(|d| host == *d || parent == Some(*d))
    }

    fn check_dns01(&mut self, management: &str) -> anyhow::Result<()> {
        let Some(d) = self.dns01.as_mut() else { return Ok(()) };
        if self.mode != TlsMode::Acme {
            bail!("tls.dns01 needs tls.mode = \"acme\"");
        }
        if d.domains.is_empty() {
            bail!("tls.dns01.domains: name at least one domain");
        }
        let mut seen = Vec::new();
        for raw in &d.domains {
            let domain = clean_domain(raw).ok_or_else(|| anyhow::anyhow!("tls.dns01.domains: '{}' is not a domain such as example.com", raw.trim()))?;
            if seen.contains(&domain) {
                bail!("tls.dns01.domains: '{domain}' is listed twice");
            }
            seen.push(domain);
        }
        d.domains = seen;
        if let Some(z) = &d.zone {
            let zone = clean_domain(z).ok_or_else(|| anyhow::anyhow!("tls.dns01.zone: '{}' is not a domain such as acme.example.com", z.trim()))?;
            if let Some(long) = d.domains.iter().find(|dom| dom.len() + 1 + zone.len() > 253) {
                bail!("tls.dns01: {long}.{zone} is longer than a name can be");
            }
            d.zone = Some(zone);
        }
        // Any hostname: `localhost` too, for a server only tried locally.
        let ns = d.nameserver.as_deref().unwrap_or(management);
        let named = clean_domain(ns).or_else(|| clean_domain(&format!("{ns}.x")).map(|n| n.trim_end_matches(".x").to_string()));
        d.nameserver = Some(named.ok_or_else(|| anyhow::anyhow!("tls.dns01.nameserver: '{}' is not a hostname", ns.trim()))?);
        Ok(())
    }

    fn check_authorities(&mut self) -> anyhow::Result<()> {
        for i in 0..self.authorities.len() {
            let a = &mut self.authorities[i];
            a.domain = a.domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let d = a.domain.clone();
            // Two labels at least: a CA for a whole top-level domain could vouch for other people's sites.
            if clean_domain(&d).is_none() {
                bail!("tls.authorities: '{d}' is not a domain such as exhub.internal");
            }
            if a.cert_file.is_some() != a.key_file.is_some() {
                bail!("tls.authorities '{d}': cert_file and key_file must be set together");
            }
            if self.authorities[..i].iter().any(|o| o.domain == d) {
                bail!("tls.authorities: '{d}' is listed twice");
            }
        }
        Ok(())
    }

    pub fn acme_directory_url(&self) -> String {
        match self.acme_directory.as_str() {
            "letsencrypt" => instant_acme::LetsEncrypt::Production.url().to_string(),
            "letsencrypt-staging" => instant_acme::LetsEncrypt::Staging.url().to_string(),
            other => other.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AgentsConfig {
    /// Sessions without a ping for this long are dropped.
    pub session_timeout_secs: u64,
    pub max_tunnels_per_agent: usize,
    /// TCP/UDP ports one agent may hold, so one agent cannot take the whole `[ports] range`.
    pub max_ports_per_agent: usize,
    /// With ACME, new HTTPS hostnames (certificate orders) one agent may add per 24 hours, so
    /// one agent cannot use up the CA's limits for everyone.
    pub max_new_certificates_per_day: usize,
    /// Lifetime of enrollment tokens created by `magicpipesd enroll` / the UI.
    pub enrollment_ttl_secs: u64,
    /// Connections one agent may hold at once (1 to 8): each carries up to 224 streams, and may
    /// have up to 128 MiB of data on its way to the server. An agent asking for more goes on with
    /// these.
    pub max_connections: usize,
    /// Tunnels one agent may add, change or remove per minute: each is a row in the audit log
    /// and a new route table for everyone (SEC-066). Registering a tunnel again as it is, which
    /// is what an agent does when it reconnects, isn't counted, and a removal is counted but
    /// never refused. Unset: 60, or `max_tunnels_per_agent` if that is more, so an agent can
    /// always bring all its tunnels back at once. 0: no limit.
    pub max_registrations_per_minute: Option<u32>,
    /// Days a removed tunnel's name is kept for whoever had it (SEC-007, SEC-012's remainder):
    /// only the same person's machines, or the same service agent, take it again, and a name
    /// that was private comes back only as private. An administrator releases a name sooner.
    /// 0: names are free as soon as their tunnel is removed. At most 365.
    pub name_hold_days: u32,
    /// Names that may be kept at once for one person (across their machines) or one service
    /// agent. At the limit their new tunnels take only names they already hold, so a name is
    /// never dropped early to make room. 0: no limit.
    pub max_held_names: usize,
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            session_timeout_secs: 45,
            max_tunnels_per_agent: 50,
            max_ports_per_agent: 10,
            max_new_certificates_per_day: 20,
            enrollment_ttl_secs: 3600,
            max_connections: 4,
            max_registrations_per_minute: None,
            name_hold_days: 30,
            max_held_names: 1000,
        }
    }
}

/// History and alerts (the Health page).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MonitoringConfig {
    /// Days of 5-minute history kept in the database, 1 to 30. The last 24 hours are also in
    /// memory.
    pub history_days: u32,
    /// The server checks each tunnel's app on its own, through its machine, unless the agent
    /// turned it off for that tunnel (`add --no-check`).
    pub synthetics: bool,
    /// Seconds between two checks of a tunnel, 10 to 3600.
    pub check_interval_secs: u64,
}

impl Default for MonitoringConfig {
    fn default() -> Self {
        Self { history_days: 7, synthetics: true, check_interval_secs: 60 }
    }
}

/// New releases, and moving to one without downtime (`[upgrades]`, README "Upgrades").
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpgradesConfig {
    /// Look for a new release once a day (one request to `source`), and tell administrators.
    pub check: bool,
    /// Where releases are read from: an address holding `release.json` and `release.json.sig`.
    /// Unset: the project's latest GitHub release.
    pub source: Option<String>,
    /// During a handover to a new version, how long the old process lets long connections
    /// (WebSockets, TCP tunnels, terminals) run before closing them, 1 to 3600.
    pub drain_secs: u64,
    /// How long the new process holds a request for a tunnel whose machine was connected to the
    /// old one, while the machine reconnects, 1 to 60.
    pub hold_secs: u64,
}

impl Default for UpgradesConfig {
    fn default() -> Self {
        Self { check: true, source: None, drain_secs: 30, hold_secs: 15 }
    }
}

impl UpgradesConfig {
    pub fn source_url(&self) -> String {
        magicpipes_core::upgrade::source_url(self.source.as_deref())
    }
}

/// User accounts (docs/USERS.md). Administrators create them in the UI or API.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UsersConfig {
    /// How long a UI login lasts.
    pub session_max_age_secs: u64,
    /// How long audit log entries are kept.
    pub audit_retention_days: u64,
    /// May members' machines create public tunnels?
    pub members_can_publish: bool,
    /// Verified emails that get a new administrator account at their first single sign-on.
    pub bootstrap_admins: Vec<String>,
    /// Verified emails in these domains get a new member account at their first single sign-on.
    /// Empty: nobody does.
    pub allowed_email_domains: Vec<String>,
    /// Machines a member may enroll for themself, counting tokens not used yet, since limits per
    /// agent would otherwise multiply with every machine. 0: no limit. Administrators aren't limited.
    pub max_agents_per_user: usize,
    /// Tunnels a member may have across all their machines, since `max_tunnels_per_agent` would
    /// otherwise multiply with every machine (SEC-080). 0: no limit. Administrators aren't
    /// limited, and a service agent has only the limits per agent.
    pub max_tunnels_per_user: usize,
    /// Public TCP/UDP ports a member may hold across all their machines. Unset: a quarter of the
    /// `[ports] range`, or `max_ports_per_agent` if that is more, so one member's machines can't
    /// take the whole range. 0: no limit. Administrators aren't limited.
    pub max_ports_per_user: Option<usize>,
    /// With ACME, new HTTPS hostnames (certificate orders) a member's machines may add per 24
    /// hours, together. 0: no limit. Administrators aren't limited.
    pub max_new_certificates_per_user_per_day: usize,
    /// Single sign-ons being finished with their providers at once (the code exchange). Each
    /// provider may hold an equal share of them, at most half, so providers that stop answering
    /// hold up only their own sign-ins (SEC-081); with more providers than places each holds
    /// one, and that no longer follows.
    pub max_sign_in_exchanges: usize,
    /// How often a single sign-on's session is checked with its provider, through the refresh token
    /// it gave: a refusal ends the session, and an answer updates tag rules. 0: never.
    pub sso_recheck_secs: u64,
    /// Accounts that sign in only through single sign-on are disabled after this many days in
    /// which nothing vouched for them: no sign-in, no re-check their provider answered, no
    /// administrator enabling them. Their next single sign-on enables them again. 0: never.
    pub disable_idle_after_days: u64,
}

impl Default for UsersConfig {
    fn default() -> Self {
        Self {
            session_max_age_secs: 12 * 3600,
            audit_retention_days: 90,
            members_can_publish: true,
            bootstrap_admins: Vec::new(),
            allowed_email_domains: Vec::new(),
            max_agents_per_user: 25,
            max_tunnels_per_user: 100,
            max_ports_per_user: None,
            max_new_certificates_per_user_per_day: 20,
            max_sign_in_exchanges: 16,
            sso_recheck_secs: 3600,
            disable_idle_after_days: 0,
        }
    }
}

/// The SSH gateway: a jump host for `magicpipes add 22 --ssh` tunnels (`[ssh]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    /// Where it listens, e.g. `"0.0.0.0:2222"`.
    pub listen: SocketAddr,
    /// Host in the commands people are shown. Defaults to `management.hostname`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_host: Option<String>,
    /// Port in those commands, if a router or container maps it. Defaults to the one in `listen`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
    /// Connections from `trusted_proxies` start with a PROXY protocol header (v1 or v2).
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Open connections to the gateway.
    #[serde(default = "default_ssh_connections")]
    pub max_connections: usize,
    /// Open connections per client (an address, or a /48 for IPv6: `forwarded::network_key`).
    #[serde(default = "default_ssh_connections_per_client")]
    pub max_connections_per_client: usize,
}

fn default_ssh_connections() -> usize {
    1024
}

fn default_ssh_connections_per_client() -> usize {
    32
}

/// Raw TCP and UDP port tunnels (`magicpipes add 5432 --tcp`). Off unless `range` is set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PortsConfig {
    /// Ports handed out to tunnels, e.g. `"65500-65535"`. Each is used for TCP and for UDP.
    pub range: Option<String>,
    /// Address the port listeners bind to.
    pub bind: IpAddr,
    /// Host shown in `tcp://` and `udp://` URLs. Defaults to `management.hostname`.
    pub public_host: Option<String>,
    /// TCP connections from `trusted_proxies` start with a PROXY protocol header (v1 or v2),
    /// which carries the real client address for allow-lists.
    pub proxy_protocol: bool,
    /// Open TCP connections across all port tunnels.
    pub max_connections: usize,
    /// Of those, what one member's tunnels may hold, across all their machines (a service agent
    /// counts as a member of its own). Unset: a quarter of `max_connections` (SEC-091).
    pub max_connections_per_member: Option<usize>,
    /// Of those, what one client address may hold (an IPv6 /48 counts as one, as on the other
    /// listeners).
    pub max_connections_per_client: usize,
    /// Close a TCP connection after this long with no byte moving in either direction. Off by
    /// default: plenty of protocols keep a quiet connection open on purpose.
    pub tcp_idle_timeout_secs: Option<u64>,
    /// A UDP client is forgotten after this long without datagrams in either direction.
    pub udp_idle_timeout_secs: u64,
    /// UDP clients tracked at once per tunnel; datagrams from further clients are dropped.
    pub udp_max_flows: usize,
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self {
            range: None,
            bind: IpAddr::from([0, 0, 0, 0]),
            public_host: None,
            proxy_protocol: false,
            max_connections: 10_000,
            max_connections_per_member: None,
            max_connections_per_client: 256,
            tcp_idle_timeout_secs: None,
            udp_idle_timeout_secs: 60,
            udp_max_flows: 128,
        }
    }
}

/// An inclusive range of public ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let (a, b) = s.split_once('-').unwrap_or((s, s));
        let num = |v: &str| v.trim().parse::<u16>().ok().filter(|p| *p > 0);
        match (num(a), num(b)) {
            (Some(first), Some(last)) if first <= last => Ok(Self { first, last }),
            _ => bail!("ports.range must look like \"65500-65535\" (ports 1-65535, first <= last)"),
        }
    }

    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }

    pub fn len(&self) -> usize {
        usize::from(self.last - self.first) + 1
    }
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/magicpipes")
}

fn default_mgmt_listen() -> SocketAddr {
    "0.0.0.0:8443".parse().unwrap()
}

fn default_mgmt_max_connections() -> usize {
    1024
}

fn default_mgmt_max_per_client() -> usize {
    64
}

/// An optional timeout in seconds, for which 0 also means off.
pub fn optional_secs(secs: Option<u64>) -> Option<Duration> {
    secs.filter(|s| *s > 0).map(Duration::from_secs)
}

/// Where a configuration file is wrong, and what's wrong, without its text: the `toml` crate's own
/// message quotes the line, which may hold a secret written inline (SEC-079).
fn parse_error(path: &Path, text: &str, e: &toml::de::Error) -> anyhow::Error {
    let message = magicpipes_core::secret::without_quoted_values(e.message().trim_end());
    let Some(at) = e.span().and_then(|span| text.get(..span.start)) else {
        return anyhow::anyhow!("parsing {}: {message}", path.display());
    };
    let line = at.matches('\n').count() + 1;
    let column = at.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    anyhow::anyhow!("parsing {}: line {line}, column {column}: {message}", path.display())
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        let mut cfg: Config = toml::from_str(&text).map_err(|e| parse_error(path, &text, &e))?;
        if cfg.data_dir.is_relative() {
            let base = path.parent().unwrap_or(Path::new("."));
            cfg.data_dir = base.join(&cfg.data_dir);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub(crate) fn validate(&mut self) -> anyhow::Result<()> {
        for e in &mut self.users.bootstrap_admins {
            *e = clean_bootstrap_admin(e).map_err(|m| anyhow::anyhow!("users.bootstrap_admins: {m}"))?;
        }
        for d in &mut self.users.allowed_email_domains {
            *d = clean_email_domain(d).map_err(|m| anyhow::anyhow!("users.allowed_email_domains: {m}"))?;
        }
        for (i, p) in self.oidc.iter().enumerate() {
            p.check().map_err(|m| anyhow::anyhow!("oidc '{}': {m}", p.id))?;
            if self.oidc[..i].iter().any(|o| o.id == p.id) {
                bail!("oidc.id: '{}' is used twice", p.id);
            }
        }
        if self.oidc.iter().filter(|p| p.auto_redirect).count() > 1 {
            bail!("oidc: auto_redirect can be on for one provider at most");
        }
        if self.users.sso_recheck_secs != 0 && !(10..=86_400).contains(&self.users.sso_recheck_secs) {
            bail!("users.sso_recheck_secs must be 0 (never) or between 10 and 86400");
        }
        let idle = self.users.disable_idle_after_days;
        if idle > MAX_IDLE_DAYS {
            bail!("users.disable_idle_after_days must be 0 (never) or at most {MAX_IDLE_DAYS}");
        }
        // Without a re-check, nothing vouches for someone while they stay signed in.
        if idle != 0 && idle * 86_400 <= self.users.session_max_age_secs {
            bail!("users.disable_idle_after_days must be longer than users.session_max_age_secs, or people who stay signed in would be disabled");
        }
        self.base_domain = self.base_domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.management.hostname = self.management.hostname.trim().to_ascii_lowercase();
        if self.base_domain.is_empty() || (!self.base_domain.contains('.') && self.base_domain != "localhost") {
            bail!("base_domain must be a domain such as t.example.com");
        }
        if self.management.cert_file.is_some() != self.management.key_file.is_some() {
            bail!("management.cert_file and management.key_file must be set together");
        }
        if !(1..=30).contains(&self.monitoring.history_days) {
            bail!("monitoring.history_days must be between 1 and 30");
        }
        if !(1..=3600).contains(&self.upgrades.drain_secs) {
            bail!("upgrades.drain_secs must be between 1 and 3600");
        }
        if !(1..=60).contains(&self.upgrades.hold_secs) {
            bail!("upgrades.hold_secs must be between 1 and 60");
        }
        if let Some(src) = &self.upgrades.source
            && !(src.starts_with("https://") || src.starts_with("http://"))
        {
            bail!("upgrades.source must be an http:// or https:// address");
        }
        if !(10..=3600).contains(&self.monitoring.check_interval_secs) {
            bail!("monitoring.check_interval_secs must be between 10 and 3600");
        }
        if !(1..=magicpipes_core::proto::MAX_CONNECTIONS).contains(&self.agents.max_connections) {
            bail!("agents.max_connections must be between 1 and {}", magicpipes_core::proto::MAX_CONNECTIONS);
        }
        if !(2..=256).contains(&self.users.max_sign_in_exchanges) {
            bail!("users.max_sign_in_exchanges must be between 2 and 256");
        }
        if self.agents.name_hold_days > 365 {
            bail!("agents.name_hold_days must be at most 365");
        }
        if self.tls.mode == TlsMode::Files && (self.tls.cert_file.is_none() || self.tls.key_file.is_none()) {
            bail!("tls.mode = \"files\" requires tls.cert_file and tls.key_file");
        }
        self.tls.check_authorities()?;
        let management = self.management.hostname.clone();
        self.tls.check_dns01(&management)?;
        if let Some(d) = self.tls.dns01.as_ref().and_then(|d| d.domains.iter().find(|d| self.tls.authority_for(d).is_some())) {
            bail!("tls.dns01.domains: {d} is under a [[tls.authorities]] domain, which issues its certificates already");
        }
        // Unless authorities or DNS-01 issue the server's own names' certificates.
        let covered = |h: &str| self.tls.authority_for(h).is_some() || self.tls.dns01_domain_for(h).is_some();
        let own_covered = covered(&self.management.hostname) && covered(&format!("name.{}", self.base_domain));
        if self.tls.mode == TlsMode::Acme && self.public.http_listen.is_none() && !own_covered {
            bail!("tls.mode = \"acme\" requires public.http_listen for HTTP-01 challenges");
        }
        if let Some(r) = &self.ports.range {
            PortRange::parse(r)?;
        }
        let trusted = cidr::parse_list(&self.trusted_proxies).map_err(|e| anyhow::anyhow!("trusted_proxies: {e}"))?;
        let proxied = self.public.proxy_protocol || self.management.proxy_protocol || self.ports.proxy_protocol;
        if proxied && trusted.is_empty() {
            bail!("proxy_protocol requires trusted_proxies (the load balancer's addresses)");
        }
        // A PROXY header comes before TLS, so before anyone knows which of the two a connection is for.
        if self.management_shares_public() && self.management.proxy_protocol != self.public.proxy_protocol {
            bail!("management.listen is public.https_listen, so management.proxy_protocol must be the same as public.proxy_protocol");
        }
        if let Some(s) = &self.smtp {
            s.check().map_err(|m| anyhow::anyhow!("smtp: {m}"))?;
        }
        if let Some(p) = &self.proxy_auth {
            p.check().map_err(|m| anyhow::anyhow!("proxy_auth: {m}"))?;
            if p.mode == ProxyAuthMode::Headers {
                if trusted.is_empty() {
                    bail!("proxy_auth: plain headers are only believed from trusted_proxies, so that needs the proxy's address");
                }
                if self.management.proxy_protocol {
                    bail!("proxy_auth: plain headers need to see the proxy's own address, so management.proxy_protocol must be off");
                }
            }
        }
        Ok(())
    }

    /// This configuration as a file `load` reads back.
    pub fn to_toml(&self) -> anyhow::Result<String> {
        toml::to_string_pretty(self).context("writing the configuration as TOML")
    }

    /// This server's own address, for links in email and for `magicpipes login`. Always from here,
    /// never a request's `Host`.
    /// Whether the management host is served on the public HTTPS listener, chosen by TLS SNI,
    /// rather than on a listener of its own.
    pub fn management_shares_public(&self) -> bool {
        self.management.listen == self.public.https_listen
    }

    pub fn management_url(&self) -> String {
        match self.management.listen.port() {
            443 => format!("https://{}", self.management.hostname),
            port => format!("https://{}:{port}", self.management.hostname),
        }
    }

    pub fn trusted_proxies(&self) -> TrustedProxies {
        TrustedProxies::new(cidr::parse_list(&self.trusted_proxies).unwrap_or_default())
    }

    /// The configured port range, or `None` when port tunnels are off.
    pub fn port_range(&self) -> Option<PortRange> {
        self.ports.range.as_deref().and_then(|r| PortRange::parse(r).ok())
    }

    /// Public ports one member may hold across their machines (`users.max_ports_per_user`);
    /// `None`: no limit.
    pub fn max_ports_per_user(&self) -> Option<usize> {
        let max = match self.users.max_ports_per_user {
            Some(n) => n,
            None => self.port_range().map_or(0, |r| (r.len() / 4).max(self.agents.max_ports_per_agent)),
        };
        (max > 0).then_some(max)
    }

    /// Tunnels one agent may add, change or remove per minute
    /// (`agents.max_registrations_per_minute`); `None`: no limit.
    pub fn registrations_per_minute(&self) -> Option<u32> {
        let max = match self.agents.max_registrations_per_minute {
            Some(n) => n,
            None => 60.max(u32::try_from(self.agents.max_tunnels_per_agent).unwrap_or(u32::MAX)),
        };
        (max > 0).then_some(max)
    }

    /// How long a removed tunnel's name is kept for whoever had it (`agents.name_hold_days`), in
    /// seconds; 0: not at all.
    pub fn name_hold_secs(&self) -> i64 {
        i64::from(self.agents.name_hold_days) * 86_400
    }

    /// `tcp://host:port` or `udp://host:port`.
    pub fn port_url(&self, kind: magicpipes_core::proto::Kind, port: u16) -> String {
        let host = self.ports.public_host.as_deref().unwrap_or(&self.management.hostname);
        let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        format!("{kind}://{host}:{port}")
    }

    /// Where people reach the SSH gateway, as `ssh -J` wants it: `host`, or `host:port` unless the
    /// port is 22.
    pub fn ssh_address(&self) -> Option<String> {
        let ssh = self.ssh.as_ref()?;
        let host = ssh.public_host.as_deref().unwrap_or(&self.management.hostname);
        let host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
        Some(match ssh.public_port.unwrap_or(ssh.listen.port()) {
            22 => host,
            port => format!("{host}:{port}"),
        })
    }

    pub fn url_port(&self) -> u16 {
        self.public.url_port.unwrap_or(self.public.https_listen.port())
    }

    pub fn hostname_for(&self, name: &str) -> String {
        format!("{name}.{}", self.base_domain)
    }

    pub fn public_url(&self, hostname: &str) -> String {
        match self.url_port() {
            443 => format!("https://{hostname}"),
            port => format!("https://{hostname}:{port}"),
        }
    }

    pub fn session_timeout(&self) -> Duration {
        Duration::from_secs(self.agents.session_timeout_secs)
    }
}

/// Configuration template printed by `magicpipesd init-config`.
pub const EXAMPLE: &str = include_str!("../../../magicpipesd.example.toml");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns01_covers_a_domain_and_one_label_under_it() {
        let load = |text: &str| {
            let mut c: Config = toml::from_str(&format!("base_domain = \"t.example.com\"\n[management]\nhostname = \"example.com\"\n{text}"))?;
            c.validate().map(|()| c)
        };
        let c = load("[tls.dns01]\ndomains = [\"T.Example.com.\", \"sonasora.com\"]\nzone = \"acme.example.com\"").unwrap();
        let d = c.tls.dns01.as_ref().unwrap();
        assert_eq!((d.domains[0].as_str(), d.nameserver.as_deref(), d.listen.port()), ("t.example.com", Some("example.com"), 53), "the management host answers by default");
        for (host, want) in [("t.example.com", Some("t.example.com")), ("app.t.example.com", Some("t.example.com")), ("*.t.example.com", Some("t.example.com")), ("a.b.t.example.com", None), ("sonasora.com", Some("sonasora.com")), ("example.com", None)] {
            assert_eq!(c.tls.dns01_domain_for(host), want, "{host}");
        }
        for bad in ["domains = []", "domains = [\"com\"]", "domains = [\"a.com\", \"A.com\"]", "domains = [\"*.a.com\"]", "domains = [\"a.com\"]\nzone = \"x\"", "domains = [\"a.com\"]\nnameserver = \"no thing\""] {
            assert!(load(&format!("[tls.dns01]\n{bad}")).is_err(), "{bad}");
        }
        assert!(load("[tls]\nmode = \"dev-ca\"\n[tls.dns01]\ndomains = [\"a.com\"]").is_err(), "DNS-01 is for ACME");
        assert_eq!(load("[tls.dns01]\ndomains = [\"a.com\"]\nnameserver = \"LocalHost\"").unwrap().tls.dns01.unwrap().nameserver.as_deref(), Some("localhost"));
        assert!(load("[[tls.authorities]]\ndomain = \"example.com\"\n[tls.dns01]\ndomains = [\"t.example.com\"]").is_err(), "an authority issues those already");
        // The server's own names by DNS-01: no HTTP-01, so no port 80 needed.
        let mut c: Config = toml::from_str("base_domain = \"mp.example.com\"\n[management]\nhostname = \"mp.example.com\"\n[tls.dns01]\ndomains = [\"mp.example.com\"]").unwrap();
        c.public.http_listen = None;
        assert!(c.validate().is_ok());
    }

    #[test]
    fn authorities_are_for_a_domain_each_and_the_longest_wins() {
        let load = |authorities: &str| {
            let mut c: Config = toml::from_str(&format!("base_domain = \"t.example.com\"\n[management]\nhostname = \"example.com\"\n{authorities}"))?;
            c.validate().map(|()| c)
        };
        let c = load("[[tls.authorities]]\ndomain = \"Exhub.Internal.\"\n[[tls.authorities]]\ndomain = \"lab.exhub.internal\"").unwrap();
        assert_eq!(c.tls.authorities[0].domain, "exhub.internal");
        for (host, want) in [("exhub.internal", Some("exhub.internal")), ("a.exhub.internal", Some("exhub.internal")), ("a.lab.exhub.internal", Some("lab.exhub.internal")), ("lab.exhub.internal", Some("lab.exhub.internal")), ("notexhub.internal", None), ("t.example.com", None)] {
            assert_eq!(c.tls.authority_for(host), want, "{host}");
        }
        for bad in ["domain = \"internal\"", "domain = \"*.exhub.internal\"", "domain = \"ex hub.internal\"", "domain = \"exhub.internal\"\ncert_file = \"/ca.crt\""] {
            assert!(load(&format!("[[tls.authorities]]\n{bad}")).is_err(), "{bad}");
        }
        assert!(load("[[tls.authorities]]\ndomain = \"exhub.internal\"\n[[tls.authorities]]\ndomain = \"EXHUB.internal\"").is_err(), "twice");
        // Without Let's Encrypt, only when authorities issue the server's own names.
        let mut c: Config = toml::from_str("base_domain = \"t.exhub.internal\"\n[management]\nhostname = \"mp.exhub.internal\"\n[[tls.authorities]]\ndomain = \"exhub.internal\"").unwrap();
        c.public.http_listen = None;
        assert!(c.validate().is_ok());
        c.management.hostname = "mp.example.com".into();
        assert!(c.validate().is_err(), "the management host would need Let's Encrypt");
    }

    #[test]
    fn port_ranges() {
        assert_eq!(PortRange::parse("65500-65535").unwrap(), PortRange { first: 65500, last: 65535 });
        assert_eq!(PortRange::parse("7000").unwrap().len(), 1);
        for bad in ["", "0-10", "10-5", "a-b", "1-70000"] {
            assert!(PortRange::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn management_can_share_the_public_listener() {
        let load = |text: &str| {
            let mut c: Config = toml::from_str(&format!("base_domain = \"t.example.com\"\n{text}")).unwrap();
            c.validate().map(|_| c)
        };
        let own = load("[management]\nhostname = \"example.com\"\n").unwrap();
        assert!(!own.management_shares_public(), "by default it has a port of its own");
        assert_eq!(own.management_url(), "https://example.com:8443");

        let shared = "[public]\nhttps_listen = \"0.0.0.0:443\"\n[management]\nhostname = \"example.com\"\nlisten = \"0.0.0.0:443\"\n";
        let c = load(shared).unwrap();
        assert!(c.management_shares_public());
        assert_eq!(c.management_url(), "https://example.com");

        // A PROXY header comes before anyone knows which of the two a connection is for.
        let proxied = |public: bool, mgmt: bool| {
            load(&format!(
                "trusted_proxies = [\"10.0.0.1/32\"]\n[public]\nhttps_listen = \"0.0.0.0:443\"\nproxy_protocol = {public}\n[management]\nhostname = \"example.com\"\nlisten = \"0.0.0.0:443\"\nproxy_protocol = {mgmt}\n"
            ))
        };
        assert!(proxied(true, true).is_ok() && proxied(false, false).is_ok());
        assert!(proxied(true, false).is_err() && proxied(false, true).is_err());
    }

    #[test]
    fn single_sign_on_settings() {
        let load = |extra: &str| {
            let mut c: Config = toml::from_str(&format!("base_domain = \"t.example.com\"\n[management]\nhostname = \"example.com\"\n{extra}")).unwrap();
            c.validate().map(|_| c)
        };
        let provider = |id: &str, issuer: &str| format!("[[oidc]]\nid = \"{id}\"\nlabel = \"L\"\nissuer = \"{issuer}\"\nclient_id = \"c\"\nclient_secret_file = \"/s\"\n");
        let google = provider("google", "https://accounts.google.com");

        // Trusting addresses has to come first; the rest can't be switched on by accident.
        let unverified = |extra: &str| load(&format!("{google}{extra}allow_unverified_admin = true\n"));
        assert!(unverified("").is_err());
        assert!(unverified("trust_email = true\n").is_ok());

        let c = load(&format!("[users]\nbootstrap_admins = [\" Ann@Example.com \"]\nallowed_email_domains = [\"Example.COM\"]\n{google}")).unwrap();
        assert_eq!(c.users.bootstrap_admins, ["ann@example.com"]);
        assert_eq!(c.users.allowed_email_domains, ["example.com"]);
        assert!(!c.oidc[0].link_by_email, "linking by email is off unless asked for");
        assert!(load(&provider("local", "http://127.0.0.1:9000")).is_ok());

        assert!(load(&provider("Has Space", "https://a.example.com")).is_err());
        assert!(load(&provider("x", "http://idp.example.com")).is_err(), "not over plain HTTP");
        assert!(load(&format!("{google}{google}")).is_err(), "the same id twice");
        assert!(load("[users]\nbootstrap_admins = [\"nobody\"]").is_err());
        assert!(load("[users]\nallowed_email_domains = [\"*.example.com\"]").is_err(), "no wildcards");
        assert!(load("[users]\nallowed_email_domains = [\"a@example.com\"]").is_err());
        assert!(!c.oidc[0].trust_email && !c.oidc[0].allow_unverified_admin, "trusting addresses is off unless asked for");
        assert_eq!(c.oidc[0].kind, ProviderKind::Oidc, "as it was before providers had a kind");

        let github = format!("{}kind = \"github\"\n", provider("github", "https://github.com"));
        assert_eq!(load(&github).unwrap().oidc[0].kind, ProviderKind::Github);
        assert!(load(&format!("{github}trust_email = true\n")).is_err(), "it says which it verified");

        // Scopes, going straight to a provider, signing out there, and re-checks.
        assert_eq!(c.oidc[0].scopes(), ["openid", "email", "profile"], "the default");
        let scoped = load(&format!("{google}scopes = [\"openid\", \"groups\", \"offline_access\"]\nauto_redirect = true\nsign_out = true\n")).unwrap();
        assert_eq!((scoped.oidc[0].scopes(), scoped.oidc[0].auto_redirect, scoped.oidc[0].sign_out), (vec!["openid".into(), "groups".into(), "offline_access".into()], true, true));
        assert!(load(&format!("{google}scopes = [\"email\"]\n")).is_err(), "openid is required");
        assert!(load(&format!("{github}scopes = [\"openid\", \"read:org\"]\n")).is_err(), "GitHub's follow rules");
        assert!(load(&format!("{github}sign_out = true\n")).is_err());
        let two = format!("{google}auto_redirect = true\n{}auto_redirect = true\n", provider("other", "https://other.example.com"));
        assert!(load(&two).is_err(), "straight to one provider at most");
        assert_eq!(c.users.sso_recheck_secs, 3600);
        assert!(load("[users]\nsso_recheck_secs = 0").is_ok(), "never");
        assert!(load("[users]\nsso_recheck_secs = 5").is_err());
        assert_eq!(c.users.disable_idle_after_days, 0, "off unless asked for");
        assert_eq!(load("[users]\ndisable_idle_after_days = 90").unwrap().users.disable_idle_after_days, 90);
        assert!(load("[users]\ndisable_idle_after_days = 4000").is_err());
        assert!(load("[users]\ndisable_idle_after_days = 1\nsession_max_age_secs = 86400").is_err(), "outlasted by a session");
        assert!(load("[users]\ndisable_idle_after_days = 2\nsession_max_age_secs = 86400").is_ok());
    }

    #[test]
    fn scopes_are_scope_tokens_with_openid() {
        assert_eq!(clean_scopes("openid email profile").unwrap(), Vec::<String>::new(), "the default is kept as none");
        assert_eq!(clean_scopes(" openid,groups\noffline_access groups ").unwrap(), ["openid", "groups", "offline_access"]);
        assert_eq!(clean_scopes("openid api://abc/read").unwrap(), ["openid", "api://abc/read"]);
        let too_many = format!("openid {}", (0..MAX_SCOPES).map(|i| format!("s{i}")).collect::<Vec<_>>().join(" "));
        for bad in ["", "email", "openid \"quoted\"", "openid back\\slash", &too_many] {
            assert!(clean_scopes(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn authenticating_proxy_settings() {
        let load = |text: &str| {
            let mut c: Config = toml::from_str(&format!("base_domain = \"t.example.com\"\ntrusted_proxies = [\"10.0.0.1/32\"]\n[management]\nhostname = \"example.com\"\n[proxy_auth]\n{text}")).unwrap();
            c.validate().map(|_| c).map_err(|e| e.to_string())
        };
        let jwt = "mode = \"jwt\"\njwt_header = \"Cf-Access-Jwt-Assertion\"\njwks_url = \"https://t.example.com/certs\"\nissuer = \"https://t.example.com\"\naudience = \"a\"\n";
        let plain = "mode = \"headers\"\nuser_header = \"X-Forwarded-Email\"\nsecret_header = \"X-Proxy-Secret\"\nsecret_file = \"/s\"\n";
        let c = load(jwt).unwrap();
        let p = c.proxy_auth.as_ref().unwrap();
        assert!(!p.trust_email && !p.allow_unverified_admin && !p.auto_create, "off unless asked for");
        assert_eq!(p.identity_headers(), ["cf-access-jwt-assertion"]);
        assert_eq!(load(plain).unwrap().proxy_auth.unwrap().identity_headers(), ["x-forwarded-email", "x-proxy-secret"]);

        // oauth2-proxy can hand over the ID token as a bearer token, but that header isn't ours to strip.
        let bearer = jwt.replace("Cf-Access-Jwt-Assertion", "Authorization");
        assert!(load(&bearer).unwrap().proxy_auth.unwrap().identity_headers().is_empty());
        assert!(load(&plain.replace("X-Proxy-Secret", "Authorization")).is_err());

        for broken in [
            jwt.replace("jwks_url = \"https://t.example.com/certs\"\n", ""),
            jwt.replace("https://t.example.com/certs", "http://t.example.com/certs"),
            jwt.replace("audience = \"a\"\n", ""),
            jwt.replace("issuer = \"https://t.example.com\"\n", ""),
            jwt.replace("Cf-Access-Jwt-Assertion", "Cookie"),
            jwt.replace("Cf-Access-Jwt-Assertion", "not a header"),
            format!("{jwt}secret_file = \"/s\"\n"),
            format!("{jwt}allow_unverified_admin = true\n"),
            format!("{jwt}sign_out_url = \"http://auth.example.com/logout\"\n"),
            plain.replace("secret_file = \"/s\"\n", ""),
            plain.replace("X-Proxy-Secret", "X-Forwarded-Email"),
            plain.replace("X-Forwarded-Email", "X-MagicPipes-User"),
            format!("{plain}auto_create = true\n"),
            format!("{plain}issuer = \"x\"\n"),
        ] {
            assert!(load(&broken).is_err(), "{broken}");
        }
        assert!(load(&format!("{plain}trust_email = true\nauto_create = true\n")).is_ok());
        assert!(load(&format!("{jwt}auto_create = true\n")).is_ok(), "a token can say an address was verified");

        // Plain headers need to know the proxy's own address.
        let mut alone: Config = toml::from_str(&format!("base_domain = \"t.example.com\"\n[management]\nhostname = \"example.com\"\n[proxy_auth]\n{plain}")).unwrap();
        assert!(alone.validate().unwrap_err().to_string().contains("trusted_proxies"));
        let mut behind: Config = toml::from_str(&format!("base_domain = \"t.example.com\"\ntrusted_proxies = [\"10.0.0.1/32\"]\n[management]\nhostname = \"example.com\"\nproxy_protocol = true\n[proxy_auth]\n{plain}")).unwrap();
        assert!(behind.validate().unwrap_err().to_string().contains("proxy_protocol"));
    }

    #[test]
    fn a_written_configuration_reads_back_the_same() {
        let full = r#"base_domain = "t.example.com"
data_dir = "/data"
trusted_proxies = ["172.23.0.0/16"]
[public]
https_listen = "0.0.0.0:8443"
url_port = 443
proxy_protocol = true
body_idle_timeout_secs = 90
allow_cookie_domain = true
[management]
listen = "0.0.0.0:443"
hostname = "example.com"
proxy_protocol = true
max_connections = 100
max_connections_per_client = 10
[tls]
mode = "dev-ca"
[ports]
range = "65500-65535"
tcp_idle_timeout_secs = 600
max_connections_per_member = 300
[users]
bootstrap_admins = ["ann@example.com"]
allowed_email_domains = ["example.com"]
max_agents_per_user = 3
[proxy_auth]
mode = "jwt"
jwt_header = "Cf-Access-Jwt-Assertion"
jwks_url = "https://team.example.com/certs"
issuer = "https://team.example.com"
audience = "aud-1"
trust_email = true
auto_create = true
sign_out_url = "https://team.example.com/logout"
[[oidc]]
id = "authentik"
label = "authentik"
issuer = "https://auth.example.com/application/o/mp/"
client_id = "c"
client_secret_file = "/data/oidc-secrets/authentik"
trust_email = true
allow_unverified_admin = true
[[oidc]]
id = "github"
kind = "github"
label = "GitHub"
issuer = "https://github.com"
client_id = "g"
client_secret_file = "/data/oidc-secrets/github"
[smtp]
host = "smtp.example.com"
username = "magicpipes@example.com"
password_file = "/data/smtp-password"
from = "MagicPipes <magicpipes@example.com>"
[[tls.certificates]]
cert_file = "/etc/magicpipes/shop.crt"
key_file = "/etc/magicpipes/shop.key"
[[tls.certificates]]
cert_file = "/data/provided-certs/abc.crt"
key_file = "/data/provided-certs/abc.key"
"#;
        for text in [full, "base_domain = \"t.example.com\"\n[management]\nhostname = \"example.com\"\n"] {
            let mut first: Config = toml::from_str(text).unwrap();
            first.validate().unwrap();
            let written = first.to_toml().unwrap();
            let mut second: Config = toml::from_str(&written).unwrap_or_else(|e| panic!("{e}\n{written}"));
            second.validate().unwrap();
            assert_eq!(second.to_toml().unwrap(), written);
        }
        let mut c: Config = toml::from_str(full).unwrap();
        c.validate().unwrap();
        let written = c.to_toml().unwrap();
        assert_eq!(c.tls.certificates.len(), 2);
        for line in ["kind = \"github\"", "[[tls.certificates]]", "cert_file = \"/data/provided-certs/abc.crt\"", "client_secret_file = \"/data/oidc-secrets/authentik\"", "trust_email = true", "allow_unverified_admin = true", "body_idle_timeout_secs = 90", "allow_cookie_domain = true", "max_connections = 100", "max_connections_per_client = 10", "tcp_idle_timeout_secs = 600", "max_connections_per_member = 300", "max_connections_per_client = 256", "max_agents_per_user = 3", "jwks_url = \"https://team.example.com/certs\"", "auto_create = true", "sign_out_url = \"https://team.example.com/logout\"", "[smtp]", "password_file = \"/data/smtp-password\""] {
            assert!(written.contains(line), "{line} in {written}");
        }
        assert_eq!(written.matches("kind = ").count(), 1, "a provider that speaks OpenID Connect doesn't say so: {written}");
    }

    /// SEC-080, SEC-066's rest: the limits per member and the registration rate when the file
    /// doesn't set them. Ports follow the range (a quarter, or a machine's share if that is
    /// more); the rate is 60 a minute, or a machine's tunnels if that is more; 0 turns each off.
    #[test]
    fn limits_per_member_and_the_registration_rate_have_defaults() {
        let with = |extra: &str| toml::from_str::<Config>(&format!("base_domain = \"t.example.com\"\n[management]\nhostname = \"example.com\"\n{extra}")).unwrap();
        let c = with("");
        assert_eq!((c.users.max_tunnels_per_user, c.users.max_new_certificates_per_user_per_day, c.users.max_sign_in_exchanges), (100, 20, 16));
        assert_eq!((c.max_ports_per_user(), c.registrations_per_minute()), (None, Some(60)), "no port range: nothing to share");
        assert_eq!(with("[ports]\nrange = \"65500-65535\"").max_ports_per_user(), Some(10), "a quarter of 36 is less than a machine's 10");
        assert_eq!(with("[ports]\nrange = \"60000-60999\"").max_ports_per_user(), Some(250));
        assert_eq!(with("[ports]\nrange = \"60000-60007\"\n[agents]\nmax_ports_per_agent = 3").max_ports_per_user(), Some(3));
        assert_eq!(with("[ports]\nrange = \"60000-60999\"\n[users]\nmax_ports_per_user = 40").max_ports_per_user(), Some(40));
        assert_eq!(with("[ports]\nrange = \"60000-60999\"\n[users]\nmax_ports_per_user = 0").max_ports_per_user(), None);
        assert_eq!(with("[agents]\nmax_tunnels_per_agent = 200").registrations_per_minute(), Some(200));
        assert_eq!(with("[agents]\nmax_registrations_per_minute = 30").registrations_per_minute(), Some(30));
        assert_eq!(with("[agents]\nmax_registrations_per_minute = 0").registrations_per_minute(), None);
        let mut few = with("[users]\nmax_sign_in_exchanges = 1");
        assert!(few.validate().unwrap_err().to_string().contains("max_sign_in_exchanges"));
    }

    /// SEC-007, SEC-012's remainder: a removed tunnel's name is kept 30 days unless the file says
    /// otherwise; 0 turns the hold off, and more than a year is a mistake.
    #[test]
    fn a_removed_tunnels_name_is_held_thirty_days_by_default() {
        let with = |extra: &str| toml::from_str::<Config>(&format!("base_domain = \"t.example.com\"\n[management]\nhostname = \"example.com\"\n{extra}")).unwrap();
        let c = with("");
        assert_eq!((c.agents.name_hold_days, c.name_hold_secs(), c.agents.max_held_names), (30, 30 * 86_400, 1000));
        assert_eq!(with("[agents]\nname_hold_days = 0").name_hold_secs(), 0);
        assert!(with("[agents]\nname_hold_days = 366").validate().unwrap_err().to_string().contains("name_hold_days"));
    }

    /// LR-44, ASVS 14.2 / 16.2, CWE-532: an administrator writes a secret inline by mistake (an
    /// OIDC `client_secret`, an SMTP `password`, where the settings take a file), with a syntax
    /// error on that line or the next. What `magicpipesd` prints when it won't start (`main`
    /// returns the error, so the process prints its `Debug` form, chain and all) must not quote the
    /// secret. Cases: an unterminated string on the secret's own line; a bad value on the line
    /// after it; a well-formed file with the secret under a name the settings don't know. Control:
    /// each fails to load, and the message says where.
    #[test]
    fn a_config_error_does_not_quote_a_secret_written_inline() {
        let dir = std::env::temp_dir().join(format!("mp-config-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let secret = "hunter2-Sup3rS3cretClientValue";
        let head = "base_domain = \"t.example.com\"\n[management]\nhostname = \"example.com\"\n";
        let cases = [
            ("an unterminated string", format!("{head}[[oidc]]\nid = \"idp\"\nlabel = \"L\"\nissuer = \"https://idp.example.com\"\nclient_id = \"c\"\nclient_secret = \"{secret}\n")),
            ("a bad value on the next line", format!("{head}[smtp]\nhost = \"mail.example.com\"\npassword = \"{secret}\"\nport = 58 7\n")),
            ("an unknown setting", format!("{head}[[oidc]]\nid = \"idp\"\nlabel = \"L\"\nissuer = \"https://idp.example.com\"\nclient_id = \"c\"\nclient_secret = \"{secret}\"\n")),
        ];
        let mut wrong = Vec::new();
        for (what, text) in cases {
            let path = dir.join("magicpipesd.toml");
            std::fs::write(&path, text).unwrap();
            let e = Config::load(&path).expect_err(what);
            let printed = format!("{e:?}");
            assert!(printed.contains("magicpipesd.toml") && printed.contains("line"), "control: {what}: the message says where: {printed}");
            if printed.contains(secret) {
                wrong.push(format!("{what}:\n{printed}"));
            }
        }
        std::fs::remove_dir_all(&dir).ok();
        assert!(wrong.is_empty(), "the start-up message quotes the secret:\n{}", wrong.join("\n---\n"));
    }

    /// SEC-085, T08-R-3: [`a_config_error_does_not_quote_a_secret_written_inline`] for a secret of
    /// digits written without quotes (`[smtp] password = 83920174`), which serde would name in
    /// backticks in a type error. The server's settings take secrets only from files
    /// (`password_file`, `client_secret_file`, `secret_file`), so such a line is an unknown setting,
    /// whose error names the setting and not its value. Control: the file fails to load, and the
    /// message says where.
    #[test]
    fn a_config_error_does_not_quote_a_secret_written_as_a_number() {
        let dir = std::env::temp_dir().join(format!("mp-config-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("magicpipesd.toml");
        let text = "base_domain = \"t.example.com\"\n[management]\nhostname = \"example.com\"\n[smtp]\nhost = \"mail.example.com\"\npassword = 83920174\n";
        std::fs::write(&path, text).unwrap();
        let e = Config::load(&path).expect_err("a number where a string belongs");
        std::fs::remove_dir_all(&dir).ok();
        let printed = format!("{e:?}");
        assert!(printed.contains("magicpipesd.toml") && printed.contains("line"), "control: the message says where: {printed}");
        assert!(!printed.contains("83920174"), "the start-up message quotes the secret:\n{printed}");
    }
}
