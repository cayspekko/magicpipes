//! The server's list of the apps a person may open (`GET /api/v1/apps` with a connect pass, protocol
//! 15), as `magicpipes up` takes it: input from a server that may be hostile, so every name must be
//! one tunnel label directly under a domain, every port a port, and the list bounded. From protocol
//! 16 each app says its hostname (`host`), which is its name as one label under its own domain: the
//! server's, or a private name's; from an older server, it is its name under the server's domain.
//! From protocol 17 it may offer a private website (kind `http`, at port 443), and name the
//! `[[tls.authorities]]` domain whose certificate authority vouches for it (`authority`).
//! Text from it reaches a terminal only through `shown()`.

use std::collections::HashSet;

use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::Kind;
use serde_json::Value;

use super::rules::{self, MAX_APPS};
use crate::ipc::ErrorInfo;

/// The most of the server's answer that is read: 256 apps with long titles, descriptions and
/// owners' addresses fit several times over.
pub const MAX_LIST_BYTES: usize = 1 << 20;
/// The most of a title kept, in characters (the server allows 40).
const MAX_TITLE: usize = 80;
/// The most of whom the list is for kept, in characters (an email address is at most 254).
pub(crate) const MAX_AS: usize = 254;
/// The most of a name the server sent that a refusal quotes, in characters.
const MAX_QUOTED: usize = 64;
/// The port a private website is opened at: the one its name and certificate are for.
pub const WEBSITE_PORT: u16 = 443;

/// One app `up` can reach (`reach: true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its tunnel's name, unique on the server.
    pub name: String,
    /// Its hostname: one label directly under `domain`.
    pub host: String,
    /// The domain its hostname is under: the server's, or a private name's.
    pub domain: String,
    pub title: Option<String>,
    pub kind: Kind,
    /// The port a client gives it, from the server; none for a Unix socket.
    pub port: Option<u16>,
    pub online: bool,
    /// A private website's certificate is from the server's own authority for this domain, which
    /// this computer must trust for a browser to open it without a warning.
    pub authority: Option<String>,
}

/// The list, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct List {
    /// The domain the apps' names are under.
    pub domain: String,
    /// The apps `up` can reach, at most [`MAX_APPS`] once narrowed.
    pub apps: Vec<Listed>,
    /// How many it left out because this version doesn't know their kind (a newer server's).
    pub unknown: usize,
    /// How many it left out because no name can be given to them here: a private name registered as
    /// a whole domain (`example.com`), or a hostname longer than DNS allows.
    pub unnamed: usize,
    /// Whom the server says the list is for (`as`, its email), cut short; none from an older server.
    pub as_whom: Option<String>,
}

fn refused(why: String) -> ErrorInfo {
    ErrorInfo::new(ErrorCode::Protocol, format!("the server's list of apps was refused: {why}"))
}

/// The server's answer, checked. Websites it doesn't offer (`reach: false`) are left out; anything wrong refuses the
/// whole list, since only a broken or hostile server sends it. `server` is its management URL: an app
/// whose name under the domain is the server's own host is refused, since that name on this computer
/// would cut the agent off from its server.
pub fn parse(v: &Value, server: &str) -> Result<List, ErrorInfo> {
    let domain = v["domain"].as_str().map(|d| d.trim_end_matches('.').to_ascii_lowercase()).unwrap_or_default();
    if !rules::valid_domain(&domain) {
        return Err(refused("it names no domain names can be made under".into()));
    }
    let entries = v["apps"].as_array().ok_or_else(|| refused("it has no apps".into()))?;
    let (mut apps, mut seen, mut hosts, mut unknown, mut unnamed) = (Vec::new(), HashSet::new(), HashSet::new(), 0, 0);
    let server_host = crate::https::parse_server(server).ok().map(|(h, _)| h.trim_end_matches('.').to_ascii_lowercase());
    for e in entries.iter().filter(|e| e["reach"] == true) {
        let name = e["name"].as_str().unwrap_or_default();
        if !magicpipes_core::names::validate(name).is_ok_and(|n| n == name) || rules::name_under(&format!("{name}.{domain}"), &domain).is_err() {
            let quoted: String = name.chars().take(MAX_QUOTED).collect();
            return Err(refused(format!("{:?} isn't a tunnel's name", crate::shown(&quoted))));
        }
        if !seen.insert(name.to_string()) {
            return Err(refused(format!("{name} is in it twice")));
        }
        // Its hostname: from an older server, its name under the server's domain.
        let host = match &e["host"] {
            Value::Null => format!("{name}.{domain}"),
            Value::String(h) => h.clone(),
            _ => return Err(refused(format!("{name}'s hostname isn't text"))),
        };
        // Anything that could make a hosts line, or isn't a hostname at all, refuses the list.
        let quoted = || crate::shown(&host.chars().take(MAX_QUOTED).collect::<String>()).to_string();
        if host.is_empty() || !host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.') {
            return Err(refused(format!("{name}'s hostname, {:?}, isn't a hostname", quoted())));
        }
        let Some((_, app_domain)) = host.split_once('.') else {
            return Err(refused(format!("{name}'s hostname, {:?}, isn't a name under a domain", quoted())));
        };
        // A whole domain (`example.com`), or a name longer than DNS allows: left out, and counted.
        if !rules::valid_domain(app_domain) || host.len() > rules::MAX_HOSTNAME {
            unnamed += 1;
            continue;
        }
        // One DNS label under it, the helper's rule (`www` is fine there; `-db` is no hostname).
        if rules::name_under(&host, app_domain).is_err() {
            return Err(refused(format!("{name}'s hostname, {:?}, isn't a hostname", quoted())));
        }
        if !hosts.insert(host.clone()) {
            return Err(refused(format!("{host} is in it twice")));
        }
        let app_domain = app_domain.to_string();
        if server_host.as_deref() == Some(host.as_str()) {
            return Err(refused(format!("{name} would give this server's own name, {host}, to an app")));
        }
        let Ok(kind) = serde_json::from_value::<Kind>(e["kind"].clone()) else {
            // A kind from a newer server: left out, and said.
            unknown += 1;
            continue;
        };
        let port = match &e["port"] {
            Value::Null => None,
            p => Some(p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0).ok_or_else(|| refused(format!("{name}'s port isn't a port")))?),
        };
        // A private website (protocol 17) is opened at its name and port 443, and nowhere else.
        if kind == Kind::Http && port != Some(WEBSITE_PORT) {
            return Err(refused(format!("{name} is a website, which is at port {WEBSITE_PORT}")));
        }
        // Its authority's domain, said to the person with the address of its certificate: a domain
        // names are made under, nothing else.
        let authority = match &e["authority"] {
            Value::Null => None,
            Value::String(d) if kind == Kind::Http && rules::valid_domain(d) => Some(d.clone()),
            _ => return Err(refused(format!("{name}'s certificate authority isn't a domain"))),
        };
        let title = e["title"].as_str().filter(|t| !t.is_empty() && *t != name).map(|t| t.chars().take(MAX_TITLE).collect());
        let online = e["status"].as_str() != Some("offline");
        apps.push(Listed { name: name.to_string(), host, domain: app_domain, title, kind, port, online, authority });
    }
    let as_whom = v["as"].as_str().filter(|a| !a.is_empty()).map(|a| a.chars().take(MAX_AS).collect());
    Ok(List { domain, apps, unknown, unnamed, as_whom })
}

/// An app as typed: `db`, or its hostname, `db.t.example.com` or `db.home.example`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Typed {
    pub label: String,
    pub domain: Option<String>,
}

/// The names typed, checked before anything happens: a tunnel's name, or its name under a domain.
/// The port and the domain are the server's to say.
pub fn typed(names: &[String]) -> Result<Vec<Typed>, ErrorInfo> {
    if names.len() > MAX_APPS {
        return Err(ErrorInfo::new(ErrorCode::LimitReached, format!("at most {MAX_APPS} apps at once")));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        let t = parse_typed(n)?;
        if !seen.insert((t.label.clone(), t.domain.clone())) {
            return Err(ErrorInfo::new(ErrorCode::InvalidName, format!("{} is named twice", t.label)));
        }
        out.push(t);
    }
    Ok(out)
}

fn parse_typed(typed: &str) -> Result<Typed, ErrorInfo> {
    let bad = |why: &str| ErrorInfo::new(ErrorCode::InvalidName, format!("'{}' {why}", crate::shown(typed)));
    let name = typed.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.contains(':') {
        return Err(bad("has a port: the server says each app's port, so name it alone, such as magicpipes up db"));
    }
    let (label, domain) = match name.split_once('.') {
        // A hostname in full: its label is a DNS label, such as `www` under a private domain.
        Some((label, domain)) if rules::valid_domain(domain) && rules::name_under(&name, domain).is_ok() => {
            return Ok(Typed { label: label.to_string(), domain: Some(domain.to_string()) });
        }
        Some(_) => return Err(bad("isn't an app's name")),
        None => (name, None),
    };
    match magicpipes_core::names::validate(&label) {
        Ok(normal) if normal == label => Ok(Typed { label, domain }),
        _ => Err(bad("isn't an app's name")),
    }
}

/// The apps of `list` this run reaches: those named (a tunnel's name, or a hostname in full), or
/// every one. One the list doesn't have is an error when `strict` (going up); later it's only not
/// there. The same app named twice (by name and by hostname) is reached once.
pub fn narrow(list: &List, names: &[Typed], strict: bool) -> Result<Vec<Listed>, ErrorInfo> {
    let chosen: Vec<Listed> = if names.is_empty() {
        list.apps.clone()
    } else {
        let mut chosen = Vec::with_capacity(names.len());
        for t in names {
            // A hostname typed in full is found by hostname, a bare word by tunnel name.
            let found = match &t.domain {
                Some(d) => list.apps.iter().find(|a| a.host.strip_suffix(d.as_str()).and_then(|h| h.strip_suffix('.')) == Some(t.label.as_str())),
                None => list.apps.iter().find(|a| a.name == t.label),
            };
            match found {
                Some(a) if chosen.iter().any(|c: &Listed| c.name == a.name) => {}
                Some(a) => chosen.push(a.clone()),
                None if strict => {
                    let typed = t.domain.as_deref().map_or_else(|| t.label.clone(), |d| format!("{}.{d}", t.label));
                    // A bare word that is only some app's hostname's first label: say where that is.
                    let near = match &t.domain {
                        None => list.apps.iter().find(|a| a.host.split_once('.').is_some_and(|(l, _)| l == t.label)),
                        Some(_) => list.apps.iter().find(|a| a.name == t.label),
                    };
                    let hint = near.map_or_else(String::new, |a| format!(" (the app {} is at {}: name it {})", a.name, a.host, if t.domain.is_some() { &a.host } else { &a.name }));
                    return Err(ErrorInfo::new(ErrorCode::NotFound, format!("there's no app named {typed} that you may reach with magicpipes up{hint}")));
                }
                None => {}
            }
        }
        chosen
    };
    if chosen.len() > MAX_APPS {
        return Err(ErrorInfo::new(
            ErrorCode::LimitReached,
            format!("you may reach {} apps, and magicpipes up carries at most {MAX_APPS}: name the ones you want, such as magicpipes up db", chosen.len()),
        ));
    }
    Ok(chosen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SERVER: &str = "https://mp.t.example.com:8443";

    fn parse_at(v: &Value) -> Result<List, ErrorInfo> {
        parse(v, SERVER)
    }

    fn app(name: &str, kind: &str, port: Value) -> Value {
        json!({ "name": name, "title": name, "kind": kind, "port": port, "reach": true, "status": "ok" })
    }

    #[test]
    fn the_list_as_a_server_sends_it() {
        let v = json!({ "domain": "T.Example.com.", "apps": [
            app("db", "tcp", json!(5432)),
            { "name": "box", "title": "Build box", "kind": "ssh", "port": 22, "reach": true, "status": "offline" },
            app("sock", "tcp", Value::Null),
            { "name": "wiki", "kind": "http", "reach": false, "url": "https://wiki.t.example.com" },
            app("later", "quic", json!(443)),
            // A private website (protocol 17), with the authority its certificate is from.
            { "name": "notes", "kind": "http", "reach": true, "port": 443, "host": "notes.home.example", "status": "ok", "authority": "home.example" },
        ]});
        let list = parse(&v, SERVER).unwrap();
        assert_eq!(list.domain, "t.example.com");
        assert_eq!(
            list.apps.iter().map(|a| (a.name.as_str(), a.port)).collect::<Vec<_>>(),
            [("db", Some(5432)), ("box", Some(22)), ("sock", None), ("notes", Some(443))]
        );
        assert_eq!((list.apps[3].kind, list.apps[3].host.as_str(), list.apps[3].authority.as_deref()), (Kind::Http, "notes.home.example", Some("home.example")));
        assert_eq!(list.apps[0].authority, None);
        assert_eq!((list.apps[1].title.as_deref(), list.apps[1].online, list.apps[0].title.as_deref()), (Some("Build box"), false, None));
        assert_eq!(list.unknown, 1, "a newer server's kind is left out, not misread");
        assert_eq!(list.as_whom, None, "an older server says nobody");
        let v = json!({ "domain": "t.example.com", "as": format!("ann@{}", "x".repeat(400)), "apps": [] });
        assert_eq!(parse(&v, SERVER).unwrap().as_whom.map(|a| a.chars().count()), Some(MAX_AS));
    }

    /// An app named so that its name under the domain is the server's own host would point the
    /// server's name at this computer, and the agent's next connections at its own listener.
    #[test]
    fn the_servers_own_name_is_never_an_app() {
        let v = json!({ "domain": "t.example.com", "apps": [app("mp", "tcp", json!(5432))] });
        assert!(parse(&v, SERVER).unwrap_err().is(ErrorCode::Protocol));
        assert!(parse(&v, "https://MP.t.example.com.").is_err(), "however the server's address is written");
        assert_eq!(parse(&v, "https://other.example.com").unwrap().apps.len(), 1, "the control: elsewhere it's an app");
    }

    /// What a refusal says is bounded, whatever the server sent.
    #[test]
    fn a_refusal_doesnt_quote_the_server_at_length() {
        for v in [
            json!({ "domain": "t.example.com", "apps": [app("db", "tcp", json!("9".repeat(100 * 1024)))] }),
            json!({ "domain": "t.example.com", "apps": [app(&"a ".repeat(50 * 1024), "tcp", json!(1))] }),
        ] {
            let e = parse(&v, SERVER).unwrap_err();
            assert!(e.message.len() < 1024, "{}", e.message.len());
        }
    }

    /// What a hostile or broken server could send: refused whole.
    #[test]
    fn a_list_that_doesnt_make_sense_is_refused() {
        let with = |domain: Value, apps: Vec<Value>| json!({ "domain": domain, "apps": apps });
        let ok = || app("db", "tcp", json!(5432));
        for (what, v) in [
            ("no domain", with(Value::Null, vec![ok()])),
            ("an address for a domain", with(json!("10.0.0.1"), vec![ok()])),
            ("a top-level domain", with(json!("com"), vec![ok()])),
            ("no list", json!({ "domain": "t.example.com" })),
            ("a name with a dot", with(json!("t.example.com"), vec![app("accounts.example", "tcp", json!(1))])),
            ("a name with a space", with(json!("t.example.com"), vec![app("a b", "tcp", json!(1))])),
            ("an upper-case name", with(json!("t.example.com"), vec![app("DB", "tcp", json!(1))])),
            ("a control character", with(json!("t.example.com"), vec![app("db\u{1b}[2J", "tcp", json!(1))])),
            ("port 0", with(json!("t.example.com"), vec![app("db", "tcp", json!(0))])),
            ("port 65536", with(json!("t.example.com"), vec![app("db", "tcp", json!(65536))])),
            ("a negative port", with(json!("t.example.com"), vec![app("db", "tcp", json!(-1))])),
            ("a port as text", with(json!("t.example.com"), vec![app("db", "tcp", json!("22"))])),
            ("a name twice", with(json!("t.example.com"), vec![ok(), ok()])),
        ] {
            let e = parse(&v, SERVER).err().unwrap_or_else(|| panic!("{what}: accepted"));
            assert!(e.is(ErrorCode::Protocol), "{what}: {e:?}");
        }
        // A private website: at port 443 and nowhere else, at a hostname like every app's, and with
        // an authority that is a domain, or none.
        let site = |port: Value, host: Value, authority: Value| {
            json!({ "domain": "t.example.com", "apps": [{ "name": "wiki", "kind": "http", "reach": true, "port": port, "host": host, "authority": authority }] })
        };
        let fine = parse(&site(json!(443), json!("wiki.home.example"), Value::Null), SERVER).unwrap();
        assert_eq!((fine.apps.len(), fine.apps[0].authority.as_deref()), (1, None));
        for (what, v) in [
            ("no port", site(Value::Null, json!("wiki.home.example"), Value::Null)),
            ("port 80", site(json!(80), json!("wiki.home.example"), Value::Null)),
            ("port 8443", site(json!(8443), json!("wiki.home.example"), Value::Null)),
            ("a hostname that isn't one", site(json!(443), json!("wiki.home.example\n127.0.0.1 bank.example"), Value::Null)),
            ("upper case", site(json!(443), json!("Wiki.home.example"), Value::Null)),
            ("an authority with a line break", site(json!(443), json!("wiki.home.example"), json!("home.example\n"))),
            ("an authority that's an address", site(json!(443), json!("wiki.home.example"), json!("10.0.0.1"))),
            ("an authority that's a top-level domain", site(json!(443), json!("wiki.home.example"), json!("com"))),
            ("an authority that isn't text", site(json!(443), json!("wiki.home.example"), json!(5))),
            ("an authority far too long", site(json!(443), json!("wiki.home.example"), json!(format!("{}.example", "a.".repeat(150))))),
            ("an authority for a port", json!({ "domain": "t.example.com", "apps": [{ "name": "db", "kind": "tcp", "reach": true, "port": 5432, "authority": "home.example" }] })),
        ] {
            let e = parse(&v, SERVER).err().unwrap_or_else(|| panic!("{what}: accepted"));
            assert!(e.is(ErrorCode::Protocol), "{what}: {e:?}");
        }
    }

    /// From protocol 16, each app's hostname: one label under its own domain, not necessarily its
    /// tunnel's name, and any DNS label (`www` too). A whole domain is left out and counted; anything
    /// that isn't a hostname, or a hostname twice, refuses the list.
    #[test]
    fn each_app_at_its_own_hostname() {
        let at = |name: &str, host: Value| json!({ "name": name, "kind": "tcp", "port": 5432, "reach": true, "host": host });
        // A label of 63 characters is a hostname here, though no tunnel name; 254 characters isn't.
        let long = format!("{}.home.example", "a".repeat(63));
        let deep = format!("{}.example", ["b".repeat(63), "c".repeat(63), "d".repeat(60)].join("."));
        let deep = format!("{}.{deep}", "a".repeat(63));
        assert!(deep.len() > 253 && rules::valid_domain(deep.split_once('.').unwrap().1), "{}", deep.len());
        let v = json!({ "domain": "t.example.com", "apps": [
            at("db", json!("db.home.example")),
            at("db2", json!("db.lab.example")),
            at("pc", json!("pc.t.example.com")),
            app("old", "tcp", json!(22)),
            at("nas", json!("nas.lab.home.example")),
            at("example", json!("example.com")),
            at("web", json!("www.home.example")),
            at("long", json!(long)),
            at("deep", json!(deep)),
        ]});
        let list = parse(&v, SERVER).unwrap();
        let hosts: Vec<(&str, &str, &str)> = list.apps.iter().map(|a| (a.name.as_str(), a.host.as_str(), a.domain.as_str())).collect();
        assert_eq!(hosts, [
            ("db", "db.home.example", "home.example"),
            ("db2", "db.lab.example", "lab.example"),
            ("pc", "pc.t.example.com", "t.example.com"),
            ("old", "old.t.example.com", "t.example.com"),
            ("nas", "nas.lab.home.example", "lab.home.example"),
            ("web", "www.home.example", "home.example"),
            ("long", &long, "home.example"),
        ]);
        assert_eq!((list.unnamed, list.domain.as_str()), (2, "t.example.com"), "a whole domain and a name over 253 characters: left out");
        for (what, apps) in [
            ("upper case", vec![at("db", json!("DB.home.example"))]),
            ("a line break", vec![at("db", json!("db.home.example\n127.0.0.1 bank.example"))]),
            ("a space", vec![at("db", json!("db.home example"))]),
            ("no domain", vec![at("db", json!("db"))]),
            ("empty", vec![at("db", json!(""))]),
            ("not text", vec![at("db", json!(5))]),
            ("the server's own name", vec![at("pg", json!("mp.t.example.com"))]),
            ("one host twice", vec![at("db", json!("pg.home.example")), at("pg", json!("pg.home.example"))]),
            ("a hyphen first", vec![at("db", json!("-db.home.example"))]),
            ("a hyphen last", vec![at("db", json!("db-.home.example"))]),
            ("a label of 64", vec![at("db", json!(format!("{}.home.example", "a".repeat(64))))]),
        ] {
            let e = parse(&json!({ "domain": "t.example.com", "apps": apps }), SERVER).err().unwrap_or_else(|| panic!("{what}: accepted"));
            assert!(e.is(ErrorCode::Protocol) && e.message.len() < 1024, "{what}: {e:?}");
        }
        // A hostname typed in full finds its app by hostname, a bare word by tunnel name.
        let names = |n: &[&str]| typed(&n.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        let found = |n: &[&str]| narrow(&list, &names(n), true).map(|l| l.iter().map(|a| a.name.clone()).collect::<Vec<_>>());
        assert_eq!(found(&["db.home.example", "db.lab.example"]).unwrap(), ["db", "db2"], "two hostnames with one first label");
        assert_eq!(found(&["db2"]).unwrap(), ["db2"]);
        assert_eq!(found(&["www.home.example"]).unwrap(), ["web"], "a reserved word is a label like any other");
        assert_eq!(found(&["db", "db.home.example"]).unwrap(), ["db"], "the same app twice: once");
        let e = found(&["db.t.example.com"]).unwrap_err();
        assert!(e.is(ErrorCode::NotFound) && e.message.contains("db.home.example"), "{e:?}");
        let list = parse(&json!({ "domain": "t.example.com", "apps": [at("db2", json!("pg.home.example"))] }), SERVER).unwrap();
        let e = narrow(&list, &names(&["pg"]), true).unwrap_err();
        assert!(e.is(ErrorCode::NotFound) && e.message.contains("the app db2 is at pg.home.example: name it db2"), "{e:?}");
        assert!(narrow(&list, &names(&["pg.lab.example"]), false).unwrap().is_empty());
    }

    #[test]
    fn titles_are_kept_short() {
        let v = json!({ "domain": "t.example.com", "apps": [{ "name": "db", "title": "x".repeat(500), "kind": "tcp", "reach": true }] });
        assert_eq!(parse(&v, SERVER).unwrap().apps[0].title.as_ref().map(|t| t.chars().count()), Some(MAX_TITLE));
    }

    #[test]
    fn names_as_typed() {
        let t = |label: &str, domain: Option<&str>| Typed { label: label.into(), domain: domain.map(str::to_string) };
        assert_eq!(typed(&["db".into(), " PC.T.Example.com. ".into()]).unwrap(), [t("db", None), t("pc", Some("t.example.com"))]);
        for bad in ["", "db:5432", "db.t.example.com:22", ":22", "a b", "db.com", "db/x", "-db", "www", "db.1.2.3", "a.b..c"] {
            assert!(typed(&[bad.into()]).is_err(), "{bad:?}");
        }
        assert!(typed(&["db".into(), "DB".into()]).unwrap_err().message.contains("twice"));
        assert!(typed(&vec!["db".to_string(); MAX_APPS + 1]).unwrap_err().is(ErrorCode::LimitReached));
    }

    #[test]
    fn names_only_narrow_the_list() {
        let list = parse_at(&json!({ "domain": "t.example.com", "apps": [app("db", "tcp", json!(5432)), app("pc", "rdp", json!(3389))] })).unwrap();
        assert_eq!(narrow(&list, &[], true).unwrap().len(), 2, "nothing typed: every app");
        let names = typed(&["pc.t.example.com".into()]).unwrap();
        assert_eq!(narrow(&list, &names, true).unwrap().iter().map(|a| a.name.as_str()).collect::<Vec<_>>(), ["pc"]);
        let e = narrow(&list, &typed(&["nas".into()]).unwrap(), true).unwrap_err();
        assert!(e.is(ErrorCode::NotFound), "{e:?}");
        assert!(narrow(&list, &typed(&["nas".into()]).unwrap(), false).unwrap().is_empty(), "later, only not there");
        let e = narrow(&list, &typed(&["db.u.example.com".into()]).unwrap(), true).unwrap_err();
        assert!(e.is(ErrorCode::NotFound) && e.message.contains("the app db is at db.t.example.com"), "{e:?}");
        assert_eq!(list.apps[0].host, "db.t.example.com", "from an older server: its name under the server's domain");
        let many: Vec<Value> = (0..=MAX_APPS).map(|i| app(&format!("a{i}"), "tcp", json!(1000 + i))).collect();
        let big = parse_at(&json!({ "domain": "t.example.com", "apps": many })).unwrap();
        assert!(narrow(&big, &[], true).unwrap_err().is(ErrorCode::LimitReached), "more than 256: refused, not cut");
        assert_eq!(narrow(&big, &typed(&["a3".into()]).unwrap(), true).unwrap().len(), 1, "unless narrowed");
    }
}
