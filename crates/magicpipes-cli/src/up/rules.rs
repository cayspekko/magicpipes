//! What the helper may be asked, and every check it makes before doing any of it.
//!
//! The helper runs as root and takes its requests from the person's own `magicpipes up`, which it
//! treats as hostile: a program running as that person could have taken it over. So the requests
//! are a short fixed list, each field is checked here again whatever the client checked, and these
//! functions only parse and compare: nothing in them can panic on what they're given. The client
//! uses the same checks, so it never asks for something the helper would refuse.
//!
//! One request is one line of JSON, at most [`MAX_LINE`] bytes, and gets one line back:
//!
//! | `op` | fields | what the helper does |
//! |---|---|---|
//! | `hello` | | answers which way it reaches apps: `listen` (it opens their ports), `redirect` (an nftables table) or `names` (Windows: the client opens them itself, and the helper only writes names) |
//! | `add_address` | `address` | adds the address to the loopback interface (macOS; nothing to do on Linux) |
//! | `remove_address` | `address` | removes an address it added |
//! | `listen` | `address`, `port`, `protocol` | opens a listening socket there and passes it back with the answer (`SCM_RIGHTS`) |
//! | `redirects` | `entries`: `address`, `protocol`, `port`, `to` | replaces its nftables table: each app's port (a private website's two) leads to the client's listener at `to` on the same address, and every other port in the range is refused |
//! | `names` | `entries`: `address`, `name` | replaces its marked block in the hosts file; each name one tunnel label under one of the domains it was started with |
//! | `undo` | | removes everything it did |

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4};

use serde::{Deserialize, Serialize};

/// Apps' addresses: `127.77.0.0/16`, never its first or last address.
pub const NETWORK: Ipv4Addr = Ipv4Addr::new(127, 77, 0, 0);
/// The first address given to an app. Those below it are kept for later uses (`127.77.0.1` for a
/// resolver of our own).
pub const FIRST_APP: Ipv4Addr = Ipv4Addr::new(127, 77, 0, 10);
/// Apps at once, and names in the hosts block.
pub const MAX_APPS: usize = 256;
/// Redirects in the table: two per app, since a private website has two ports on its one address
/// (443, and 80 that the client answers with a redirect to `https://`); every other app has one.
pub const MAX_REDIRECTS: usize = 2 * MAX_APPS;
/// The longest request line; a longer one ends the helper, after it has undone everything.
pub const MAX_LINE: usize = 64 * 1024;
/// The lowest port the client listens on itself: below it, only root may.
pub const MIN_OWN_PORT: u16 = 1024;
/// The helper's nftables table, `ip` family.
pub const NFT_TABLE: &str = "magicpipes";
/// The helper's exit status when its standard input isn't the socket it is told things on (`sudo`
/// didn't leave it there), or, on Windows, when the pipe it was given isn't there.
pub const EXIT_NO_SOCKET: i32 = 78;
/// The helper's exit status when it isn't root (on Windows: has no administrator rights).
pub const EXIT_NOT_ROOT: i32 = 77;
/// The helper's exit status for a request line longer than [`MAX_LINE`].
pub const EXIT_TOO_LONG: i32 = 65;
/// The helper's exit status for a bad domain argument, or too many.
pub const EXIT_USAGE: i32 = 64;
/// How the name of the pipe a helper connects to starts (Windows); random letters and digits follow.
#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE_PREFIX: &str = r"\\.\pipe\magicpipes-up-";
/// The most domains approved for one server's names, and given to the helper: a server's private
/// names may be under several (docs/PRIVATE-CLIENT.md, phase 15d).
pub const MAX_DOMAINS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

/// How the helper leads a connection at an app's port to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// It opens a listening socket at the app's address and port and hands it over (macOS, and
    /// Linux without `nft`).
    Listen,
    /// The client listens at the app's address above port 1024, and the helper's nftables table
    /// leads the app's port there (Linux).
    Redirect,
    /// The client listens at the app's address and port itself, which needs no rights there, and
    /// the helper only writes names (Windows).
    Names,
}

/// Whether `name` is a pipe on this computer that `magicpipes up` makes for its helper, and so
/// never a file, a device or another computer's pipe.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn valid_pipe(name: &str) -> bool {
    name.strip_prefix(PIPE_PREFIX).is_some_and(|rest| (16..=64).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

/// A request as it is written on the wire. Addresses are strings, so that parsing them is ours.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    // Empty braces, not unit variants: serde refuses unknown fields only on these.
    Hello {},
    AddAddress { address: String },
    RemoveAddress { address: String },
    Listen { address: String, port: u16, protocol: Protocol },
    Redirects { entries: Vec<RedirectEntry> },
    Names { entries: Vec<NameEntry> },
    Undo {},
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedirectEntry {
    pub address: String,
    pub protocol: Protocol,
    pub port: u16,
    pub to: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NameEntry {
    pub address: String,
    pub name: String,
}

/// The helper's answer to one request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Answer {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// For `hello`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
}

impl Answer {
    pub fn ok() -> Self {
        Self { ok: true, ..Self::default() }
    }

    pub fn refused(why: impl Into<String>) -> Self {
        Self { ok: false, error: Some(why.into()), mode: None }
    }
}

/// One redirect, every number checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirect {
    pub address: Ipv4Addr,
    pub protocol: Protocol,
    pub port: u16,
    pub to: u16,
}

/// A request once every field has been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    Hello,
    AddAddress(Ipv4Addr),
    RemoveAddress(Ipv4Addr),
    Listen(SocketAddrV4, Protocol),
    Redirects(Vec<Redirect>),
    Names(Vec<(Ipv4Addr, String)>),
    Undo,
}

/// Whether `a` may be an app's address: inside `127.77.0.0/16`, and neither its first nor its last.
pub fn is_app_address(a: Ipv4Addr) -> bool {
    let [x, y, c, d] = a.octets();
    let [nx, ny, ..] = NETWORK.octets();
    x == nx && y == ny && !(c == 0 && d == 0) && !(c == 255 && d == 255)
}

/// An app's address as written in a request.
pub fn app_address(text: &str) -> Result<Ipv4Addr, String> {
    let a: Ipv4Addr = text.parse().map_err(|_| format!("{text:?} isn't an IPv4 address"))?;
    if is_app_address(a) { Ok(a) } else { Err(format!("{a} isn't an address in 127.77.0.0/16 that an app may have")) }
}

fn port(p: u16) -> Result<u16, String> {
    if p == 0 { Err("port 0 isn't a port".into()) } else { Ok(p) }
}

/// Whether `d` is a domain names may be made under: two labels at least, each 1 to 63 lowercase
/// letters, digits and hyphens, not starting or ending with a hyphen, at most 200 characters (so
/// that a tunnel's name under it is a valid hostname), and not ending in a number, which would let
/// a name look like an address.
pub fn valid_domain(d: &str) -> bool {
    let labels: Vec<&str> = d.split('.').collect();
    d.len() <= 200 && labels.len() >= 2 && labels.iter().all(|l| dns_label(l)) && labels.last().is_some_and(|l| !l.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `l` is one DNS label as names are made here: 1 to 63 lowercase letters, digits and
/// hyphens, not starting or ending with a hyphen. Not a tunnel name's rule: under a domain someone
/// approved, `www` and a label of 63 characters are names like any other.
pub fn dns_label(l: &str) -> bool {
    !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The longest hostname a name may be (DNS's limit).
pub const MAX_HOSTNAME: usize = 253;

/// Whether `name` is exactly one DNS label directly under `domain`, at most [`MAX_HOSTNAME`]
/// characters in all.
pub fn name_under(name: &str, domain: &str) -> Result<(), String> {
    let refused = || format!("{name:?} isn't one label directly under {domain}");
    let label = name.strip_suffix(domain).and_then(|rest| rest.strip_suffix('.')).ok_or_else(refused)?;
    if name.len() <= MAX_HOSTNAME && dns_label(label) { Ok(()) } else { Err(refused()) }
}

/// Whether `name` is exactly one DNS label directly under one of `domains`.
pub fn name_under_one(name: &str, domains: &[String]) -> Result<(), String> {
    if domains.iter().any(|d| name_under(name, d).is_ok()) {
        return Ok(());
    }
    Err(format!("{name:?} isn't one label directly under {}", domains.join(" or ")))
}

/// The domains a helper may be started with: each one names may be made under, at most
/// [`MAX_DOMAINS`], none twice.
pub fn valid_domains(domains: &[String]) -> bool {
    let unique: HashSet<&str> = domains.iter().map(String::as_str).collect();
    domains.len() <= MAX_DOMAINS && unique.len() == domains.len() && domains.iter().all(|d| valid_domain(d))
}

/// Parses and checks one request line. `domains` are those the helper was started with; names are
/// refused without one.
pub fn check(line: &[u8], domains: &[String]) -> Result<Checked, String> {
    if line.len() > MAX_LINE {
        return Err("the request is too long".into());
    }
    // An object: serde would also read a tagged enum from an array.
    if line.trim_ascii_start().first() != Some(&b'{') {
        return Err("not a request this helper knows".into());
    }
    let request: Request = serde_json::from_slice(line).map_err(|_| "not a request this helper knows".to_string())?;
    Ok(match request {
        Request::Hello {} => Checked::Hello,
        Request::Undo {} => Checked::Undo,
        Request::AddAddress { address } => Checked::AddAddress(app_address(&address)?),
        Request::RemoveAddress { address } => Checked::RemoveAddress(app_address(&address)?),
        Request::Listen { address, port: p, protocol } => Checked::Listen(SocketAddrV4::new(app_address(&address)?, port(p)?), protocol),
        Request::Redirects { entries } => {
            if entries.len() > MAX_REDIRECTS {
                return Err(format!("more than {MAX_REDIRECTS} redirects"));
            }
            let mut seen = HashSet::new();
            let mut out = Vec::with_capacity(entries.len());
            for e in entries {
                let r = Redirect { address: app_address(&e.address)?, protocol: e.protocol, port: port(e.port)?, to: port(e.to)? };
                if r.to < MIN_OWN_PORT {
                    return Err(format!("a redirect leads only to a port the client may open itself, from {MIN_OWN_PORT} up"));
                }
                if !seen.insert((r.address, r.protocol, r.port)) {
                    return Err(format!("{} {}:{} is redirected twice", r.protocol.as_str(), r.address, r.port));
                }
                out.push(r);
            }
            Checked::Redirects(out)
        }
        Request::Names { entries } => {
            if entries.len() > MAX_APPS {
                return Err(format!("more than {MAX_APPS} names"));
            }
            if domains.is_empty() && !entries.is_empty() {
                return Err("this helper was started without a domain, so it writes no names".into());
            }
            let (mut names, mut addresses) = (HashSet::new(), HashSet::new());
            let mut out = Vec::with_capacity(entries.len());
            for e in entries {
                let address = app_address(&e.address)?;
                name_under_one(&e.name, domains)?;
                if !names.insert(e.name.clone()) || !addresses.insert(address) {
                    return Err(format!("{:?} or {address} is named twice", e.name));
                }
                out.push((address, e.name));
            }
            Checked::Names(out)
        }
    })
}

/// The `nft -f` script that replaces the helper's table with `redirects`, in one transaction:
/// creating the table first makes deleting it succeed whether or not it was there. With no
/// redirects it only deletes the table.
///
/// Two chains, both on the `output` hook, so they see only what this computer's own programs send:
///
/// * `to_apps` (nat, priority -100): `ip daddr A tcp dport P dnat to A:T` leads an app's usual
///   port to the client's listener above 1024 on the same address. (Not `redirect`: that is a
///   word of nft's own, and a chain named so is a syntax error.)
/// * `refuse` (filter, priority 0, so after `to_apps`): on addresses in `127.77.0.0/16`, a new
///   connection or datagram to any port but the client's own listeners is refused at once: a TCP
///   connection gets a reset, and sending a UDP datagram fails with "Operation not permitted"
///   (for a sender on this computer the reject is the send's own error). Without it, a program
///   listening on every address, such as the computer's own sshd, would answer at an app's name.
///
/// Every value is a number or an address already checked: nothing from a request is copied in as
/// text.
pub fn nft_script(redirects: &[Redirect]) -> String {
    let mut s = format!("table ip {NFT_TABLE}\ndelete table ip {NFT_TABLE}\n");
    if redirects.is_empty() {
        return s;
    }
    let _ = writeln!(s, "table ip {NFT_TABLE} {{");
    let _ = writeln!(s, "\tchain to_apps {{\n\t\ttype nat hook output priority -100; policy accept;");
    for r in redirects {
        let _ = writeln!(s, "\t\tip daddr {} {} dport {} dnat to {}:{}", r.address, r.protocol.as_str(), r.port, r.address, r.to);
    }
    let _ = writeln!(s, "\t}}");
    let _ = writeln!(s, "\tchain refuse {{\n\t\ttype filter hook output priority 0; policy accept;");
    let _ = writeln!(s, "\t\tip daddr != {NETWORK}/16 accept");
    let _ = writeln!(s, "\t\tct state established,related accept");
    let mut own = HashSet::new();
    for r in redirects {
        if own.insert((r.address, r.protocol, r.to)) {
            let _ = writeln!(s, "\t\tip daddr {} {} dport {} accept", r.address, r.protocol.as_str(), r.to);
        }
    }
    let _ = writeln!(s, "\t\tmeta l4proto tcp reject with tcp reset");
    let _ = writeln!(s, "\t\tmeta l4proto udp reject with icmp type port-unreachable");
    let _ = writeln!(s, "\t}}\n}}");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOMAIN: &str = "t.example.com";

    fn domains() -> Vec<String> {
        vec![DOMAIN.to_string()]
    }

    fn check_json(v: serde_json::Value) -> Result<Checked, String> {
        check(v.to_string().as_bytes(), &domains())
    }

    #[test]
    fn only_addresses_an_app_may_have() {
        for ok in ["127.77.0.10", "127.77.0.1", "127.77.1.0", "127.77.255.254", "127.77.0.255"] {
            assert!(app_address(ok).is_ok(), "{ok}");
        }
        for bad in ["127.77.0.0", "127.77.255.255", "127.0.0.1", "10.0.0.1", "0.0.0.0", "127.78.0.1", "::1", "127.77.0.012", "127.77.0", " 127.77.0.10", "127.77.0.10\n"] {
            assert!(app_address(bad).is_err(), "{bad:?}");
        }
    }

    /// The helper connects only to a pipe on this computer with the name `up` gives its own.
    #[test]
    fn only_a_pipe_of_ups_own_is_the_helpers() {
        let name = format!("{PIPE_PREFIX}{}", "aZ09".repeat(8));
        assert!(valid_pipe(&name) && name.starts_with(r"\\.\pipe\"));
        let other_computer = name.replacen(r"\\.\", r"\\server\", 1);
        let longer = format!("{name}{}", "a".repeat(64));
        let path = format!(r"{name}\..\..\C:\Windows\System32\drivers\etc\hosts");
        for bad in ["", PIPE_PREFIX, r"C:\Windows\System32\drivers\etc\hosts", r"\\.\pipe\magicpipes-0123456789abcdef", &other_computer, &longer, &path, &format!("{name} x"), &format!("{name}\n")] {
            assert!(!valid_pipe(bad), "{bad:?}");
        }
    }

    #[test]
    fn domains_and_names_under_them() {
        for ok in ["t.example.com", "example.com", "a-b.c0"] {
            assert!(valid_domain(ok), "{ok}");
        }
        for bad in ["", "com", "Example.com", "a..b", "-a.com", "a-.com", "a.b.", ".a.b", "1.2.3.4", "a.b\n", "a_b.com", &format!("{}.com", "a".repeat(64)), &format!("{}.com", "a.".repeat(100))] {
            assert!(!valid_domain(bad), "{bad:?}");
        }
        assert!(name_under("db.t.example.com", DOMAIN).is_ok());
        for bad in ["accounts.example.org", "db.example.com", "a.db.t.example.com", "db\n.t.example.com", "db.t.example.com\n", "DB.t.example.com", ".t.example.com", "t.example.com", "dbt.example.com", "-db.t.example.com"] {
            assert!(name_under(bad, DOMAIN).is_err(), "{bad:?}");
        }
        // A label under an approved domain is a DNS label, not a tunnel name: reserved words and
        // 41 to 63 characters are fine; the whole name is at most 253 characters.
        let home = "home.example";
        for ok in ["www.home.example".to_string(), "mail.home.example".into(), format!("{}.home.example", "a".repeat(63))] {
            assert!(name_under(&ok, home).is_ok() && name_under_one(&ok, &[DOMAIN.into(), home.into()]).is_ok(), "{ok}");
        }
        let deep = format!("{}.example", ["b".repeat(63), "c".repeat(63), "d".repeat(60)].join("."));
        assert!(valid_domain(&deep), "a domain names may be made under, made to be long");
        let long = format!("{}.{deep}", "a".repeat(63));
        assert!(long.len() > MAX_HOSTNAME);
        for bad in [format!("{}.home.example", "a".repeat(64)), "-a.home.example".into(), "a-.home.example".into()] {
            assert!(name_under(&bad, home).is_err(), "{bad}");
        }
        assert!(name_under(&long, &deep).is_err(), "over 253 characters");
    }

    /// Every refusal the trial made (docs/PRIVATE-CLIENT.md, "The trial (15-0)"), and more.
    #[test]
    fn the_helper_refuses_what_it_should() {
        use serde_json::json;
        // Addresses outside the range, and listeners on 127.0.0.1 or on every address.
        for address in ["127.0.0.1", "10.0.0.1", "0.0.0.0", "127.77.0.0", "127.77.255.255"] {
            assert!(check_json(json!({ "op": "add_address", "address": address })).is_err(), "{address}");
            assert!(check_json(json!({ "op": "listen", "address": address, "port": 22, "protocol": "tcp" })).is_err(), "{address}");
            assert!(check_json(json!({ "op": "redirects", "entries": [{ "address": address, "protocol": "tcp", "port": 22, "to": 20022 }] })).is_err());
        }
        // Names outside the domain, two labels under it, with a line break, or led outside the range.
        for (address, name) in [
            ("127.77.0.12", "accounts.example.org"),
            ("127.77.0.12", "a.db.t.example.com"),
            ("127.77.0.12", "db\n.t.example.com"),
            ("127.77.0.12", "db.t.example.com\n127.0.0.1 bank.example"),
            ("10.0.0.1", "db.t.example.com"),
            ("127.0.0.1", "db.t.example.com"),
        ] {
            assert!(check_json(json!({ "op": "names", "entries": [{ "address": address, "name": name }] })).is_err(), "{address} {name:?}");
        }
        // Ports and protocols.
        assert!(check_json(json!({ "op": "listen", "address": "127.77.0.12", "port": 0, "protocol": "tcp" })).is_err());
        assert!(check_json(json!({ "op": "listen", "address": "127.77.0.12", "port": 65536, "protocol": "tcp" })).is_err());
        assert!(check_json(json!({ "op": "listen", "address": "127.77.0.12", "port": -1, "protocol": "tcp" })).is_err());
        assert!(check_json(json!({ "op": "listen", "address": "127.77.0.12", "port": 22, "protocol": "sctp" })).is_err());
        assert!(check_json(json!({ "op": "redirects", "entries": [{ "address": "127.77.0.12", "protocol": "tcp", "port": 22, "to": 80 }] })).is_err(), "to a port the client can't open");
        let twice = json!({ "address": "127.77.0.12", "protocol": "tcp", "port": 22, "to": 20022 });
        assert!(check_json(json!({ "op": "redirects", "entries": [twice, twice] })).is_err());
        // An unknown request, an unknown field, not JSON, or not an object.
        for bad in [json!({ "op": "run", "command": "sh" }), json!({ "op": "undo", "and": "more" }), json!({ "op": "add_address", "address": "127.77.0.12", "interface": "en0" }), json!(["undo"]), json!("undo"), json!({})] {
            assert!(check_json(bad.clone()).is_err(), "{bad}");
        }
        assert!(check(b"{\"op\":\"undo\"", &domains()).is_err() && check(b"\xff\xfe", &domains()).is_err());
        assert!(check(&[b' '; MAX_LINE + 1], &domains()).is_err());
        // Too many, names twice, and names without a domain.
        let many: Vec<_> = (0..=MAX_APPS).map(|i| json!({ "address": format!("127.77.1.{}", i % 250 + 1), "name": format!("a{i}.{DOMAIN}") })).collect();
        assert!(check_json(json!({ "op": "names", "entries": many })).is_err());
        let one = json!({ "address": "127.77.0.12", "name": "db.t.example.com" });
        assert!(check_json(json!({ "op": "names", "entries": [one, one] })).is_err());
        assert!(check(json!({ "op": "names", "entries": [one] }).to_string().as_bytes(), &[]).is_err());
        assert_eq!(check(br#"{"op":"names","entries":[]}"#, &[]), Ok(Checked::Names(Vec::new())), "clearing needs no domain");
    }

    #[test]
    fn the_helper_takes_what_it_should() {
        use serde_json::json;
        let a: Ipv4Addr = "127.77.0.12".parse().unwrap();
        assert_eq!(check_json(json!({ "op": "hello" })), Ok(Checked::Hello));
        assert_eq!(check_json(json!({ "op": "undo" })), Ok(Checked::Undo));
        assert_eq!(check_json(json!({ "op": "add_address", "address": "127.77.0.12" })), Ok(Checked::AddAddress(a)));
        assert_eq!(check_json(json!({ "op": "remove_address", "address": "127.77.0.12" })), Ok(Checked::RemoveAddress(a)));
        assert_eq!(check_json(json!({ "op": "listen", "address": "127.77.0.12", "port": 22, "protocol": "udp" })), Ok(Checked::Listen(SocketAddrV4::new(a, 22), Protocol::Udp)));
        let r = check_json(json!({ "op": "redirects", "entries": [{ "address": "127.77.0.12", "protocol": "tcp", "port": 22, "to": 20022 }] }));
        assert_eq!(r, Ok(Checked::Redirects(vec![Redirect { address: a, protocol: Protocol::Tcp, port: 22, to: 20022 }])));
        let n = check_json(json!({ "op": "names", "entries": [{ "address": "127.77.0.12", "name": "db.t.example.com" }] }));
        assert_eq!(n, Ok(Checked::Names(vec![(a, "db.t.example.com".to_string())])));
        // What the client sends is what the helper reads.
        let line = serde_json::to_string(&Request::Listen { address: a.to_string(), port: 5432, protocol: Protocol::Tcp }).unwrap();
        assert_eq!(check(line.as_bytes(), &[]), Ok(Checked::Listen(SocketAddrV4::new(a, 5432), Protocol::Tcp)));
    }

    /// Started with several domains (private names), the helper writes a name under any one of
    /// them, and still nothing else: one label directly under one of them, never above, beside or
    /// two below.
    #[test]
    fn names_under_any_of_the_domains_and_nowhere_else() {
        use serde_json::json;
        let domains: Vec<String> = ["t.example.com", "home.example", "lab.home.example"].map(String::from).to_vec();
        let names = |n: &[&str]| {
            let entries: Vec<_> = n.iter().enumerate().map(|(i, n)| json!({ "address": format!("127.77.0.{}", 10 + i), "name": n })).collect();
            check(json!({ "op": "names", "entries": entries }).to_string().as_bytes(), &domains)
        };
        assert!(names(&["db.t.example.com", "pg.home.example", "nas.lab.home.example"]).is_ok());
        for bad in ["home.example", "a.nas.lab.home.example", "db.example.com", "pg.home.example.evil", "pg.other.example", "pg.home.example\n127.0.0.1 bank.example"] {
            assert!(names(&[bad]).is_err(), "{bad:?}");
        }
        assert!(names(&["db.t.example.com", "db.t.example.com"]).is_err(), "twice");
        assert!(valid_domains(&domains) && valid_domains(&[]));
        let many: Vec<String> = (0..=MAX_DOMAINS).map(|i| format!("d{i}.example")).collect();
        assert!(!valid_domains(&many) && valid_domains(&many[..MAX_DOMAINS]));
        assert!(!valid_domains(&["home.example".into(), "home.example".into()]) && !valid_domains(&["com".into()]) && !valid_domains(&["Home.example".into()]));
    }

    /// A private website has two redirects on its one address (443 and 80), so the table holds two
    /// per app: [`MAX_REDIRECTS`] are taken, one more is refused, and one port twice still is.
    #[test]
    fn two_redirects_per_app_and_no_more() {
        use serde_json::json;
        let entries = |n: usize| -> Vec<serde_json::Value> {
            (0..n)
                .map(|i| {
                    let address = format!("127.77.{}.{}", 1 + i / 2 / 250, 1 + i / 2 % 250);
                    json!({ "address": address, "protocol": "tcp", "port": if i % 2 == 0 { 443 } else { 80 }, "to": 20000 + i })
                })
                .collect()
        };
        match check_json(json!({ "op": "redirects", "entries": entries(MAX_REDIRECTS) })) {
            Ok(Checked::Redirects(r)) => assert_eq!((r.len(), r[0].port, r[1].port, r[0].address), (MAX_REDIRECTS, 443, 80, r[1].address)),
            other => panic!("at the limit: {other:?}"),
        }
        assert!(check_json(json!({ "op": "redirects", "entries": entries(MAX_REDIRECTS + 1) })).is_err(), "one above it");
        let twice = json!({ "address": "127.77.0.12", "protocol": "tcp", "port": 80, "to": 20080 });
        let other = json!({ "address": "127.77.0.12", "protocol": "tcp", "port": 80, "to": 20081 });
        assert!(check_json(json!({ "op": "redirects", "entries": [twice, other] })).is_err(), "port 80 of one address twice");
    }

    #[test]
    fn the_redirect_table_is_rendered_from_numbers() {
        let (a, b) = ("127.77.0.10".parse().unwrap(), "127.77.0.11".parse().unwrap());
        let script = nft_script(&[
            Redirect { address: a, protocol: Protocol::Tcp, port: 22, to: 20022 },
            Redirect { address: b, protocol: Protocol::Udp, port: 53, to: 20053 },
        ]);
        let want = "table ip magicpipes
delete table ip magicpipes
table ip magicpipes {
\tchain to_apps {
\t\ttype nat hook output priority -100; policy accept;
\t\tip daddr 127.77.0.10 tcp dport 22 dnat to 127.77.0.10:20022
\t\tip daddr 127.77.0.11 udp dport 53 dnat to 127.77.0.11:20053
\t}
\tchain refuse {
\t\ttype filter hook output priority 0; policy accept;
\t\tip daddr != 127.77.0.0/16 accept
\t\tct state established,related accept
\t\tip daddr 127.77.0.10 tcp dport 20022 accept
\t\tip daddr 127.77.0.11 udp dport 20053 accept
\t\tmeta l4proto tcp reject with tcp reset
\t\tmeta l4proto udp reject with icmp type port-unreachable
\t}
}
";
        assert_eq!(script, want);
        assert_eq!(nft_script(&[]), "table ip magicpipes\ndelete table ip magicpipes\n", "nothing to redirect: the table goes");
    }
}
