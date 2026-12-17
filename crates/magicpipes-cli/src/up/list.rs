//! The server's list of the apps a person may open (`GET /api/v1/apps` with a connect pass, protocol
//! 15), as `magicpipes up` takes it: input from a server that may be hostile, so every name must be
//! one tunnel label directly under the server's domain, every port a port, and the list bounded.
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

/// One app `up` can reach (`reach: true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its tunnel's name: one label, the first of its name under the domain.
    pub name: String,
    pub title: Option<String>,
    pub kind: Kind,
    /// The port a client gives it, from the server; none for a Unix socket.
    pub port: Option<u16>,
    pub online: bool,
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
    /// Whom the server says the list is for (`as`, its email), cut short; none from an older server.
    pub as_whom: Option<String>,
}

fn refused(why: String) -> ErrorInfo {
    ErrorInfo::new(ErrorCode::Protocol, format!("the server's list of apps was refused: {why}"))
}

/// The server's answer, checked. Websites (`reach: false`) are left out; anything wrong refuses the
/// whole list, since only a broken or hostile server sends it. `server` is its management URL: an app
/// whose name under the domain is the server's own host is refused, since that name on this computer
/// would cut the agent off from its server.
pub fn parse(v: &Value, server: &str) -> Result<List, ErrorInfo> {
    let domain = v["domain"].as_str().map(|d| d.trim_end_matches('.').to_ascii_lowercase()).unwrap_or_default();
    if !rules::valid_domain(&domain) {
        return Err(refused("it names no domain names can be made under".into()));
    }
    let entries = v["apps"].as_array().ok_or_else(|| refused("it has no apps".into()))?;
    let (mut apps, mut seen, mut unknown) = (Vec::new(), HashSet::new(), 0);
    let server_host = crate::https::parse_server(server).ok().map(|(h, _)| h.trim_end_matches('.').to_ascii_lowercase());
    for e in entries.iter().filter(|e| e["reach"] == true) {
        let name = e["name"].as_str().unwrap_or_default();
        if !magicpipes_core::names::validate(name).is_ok_and(|n| n == name) || rules::name_under(&format!("{name}.{domain}"), &domain).is_err() {
            let quoted: String = name.chars().take(MAX_QUOTED).collect();
            return Err(refused(format!("{:?} isn't a tunnel's name", crate::shown(&quoted))));
        }
        if server_host.as_deref() == Some(format!("{name}.{domain}").as_str()) {
            return Err(refused(format!("{name} would give this server's own name, {name}.{domain}, to an app")));
        }
        if !seen.insert(name.to_string()) {
            return Err(refused(format!("{name} is in it twice")));
        }
        let Ok(kind) = serde_json::from_value::<Kind>(e["kind"].clone()) else {
            // A kind from a newer server: left out, and said.
            unknown += 1;
            continue;
        };
        if kind == Kind::Http {
            return Err(refused(format!("it says the website {name} can be reached like a port")));
        }
        let port = match &e["port"] {
            Value::Null => None,
            p => Some(p.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0).ok_or_else(|| refused(format!("{name}'s port isn't a port")))?),
        };
        let title = e["title"].as_str().filter(|t| !t.is_empty() && *t != name).map(|t| t.chars().take(MAX_TITLE).collect());
        let online = e["status"].as_str() != Some("offline");
        apps.push(Listed { name: name.to_string(), title, kind, port, online });
    }
    let as_whom = v["as"].as_str().filter(|a| !a.is_empty()).map(|a| a.chars().take(MAX_AS).collect());
    Ok(List { domain, apps, unknown, as_whom })
}

/// An app as typed: `db`, or `db.t.example.com` under the server's domain.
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
    let mut labels = HashSet::new();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        let t = parse_typed(n)?;
        if !labels.insert(t.label.clone()) {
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
        Some((label, domain)) if rules::valid_domain(domain) => (label.to_string(), Some(domain.to_string())),
        Some(_) => return Err(bad("isn't an app's name")),
        None => (name, None),
    };
    match magicpipes_core::names::validate(&label) {
        Ok(normal) if normal == label => Ok(Typed { label, domain }),
        _ => Err(bad("isn't an app's name")),
    }
}

/// The apps of `list` this run reaches: those named, or every one. A name the list doesn't have,
/// or has under another domain, is an error when `strict` (going up); later it's only not there.
pub fn narrow(list: &List, names: &[Typed], strict: bool) -> Result<Vec<Listed>, ErrorInfo> {
    let chosen: Vec<Listed> = if names.is_empty() {
        list.apps.clone()
    } else {
        let mut chosen = Vec::with_capacity(names.len());
        for t in names {
            if let Some(d) = t.domain.as_deref().filter(|d| *d != list.domain) {
                if strict {
                    return Err(ErrorInfo::new(ErrorCode::InvalidName, format!("{}.{d} isn't under {}, where this server's apps are", t.label, list.domain)));
                }
                continue;
            }
            match list.apps.iter().find(|a| a.name == t.label) {
                Some(a) => chosen.push(a.clone()),
                None if strict => {
                    return Err(ErrorInfo::new(ErrorCode::NotFound, format!("there's no app named {} that you may reach with magicpipes up", t.label)));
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
        ]});
        let list = parse(&v, SERVER).unwrap();
        assert_eq!(list.domain, "t.example.com");
        assert_eq!(list.apps.iter().map(|a| (a.name.as_str(), a.port)).collect::<Vec<_>>(), [("db", Some(5432)), ("box", Some(22)), ("sock", None)]);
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
            ("a website to reach", with(json!("t.example.com"), vec![app("db", "http", json!(80))])),
            ("a name twice", with(json!("t.example.com"), vec![ok(), ok()])),
        ] {
            let e = parse(&v, SERVER).err().unwrap_or_else(|| panic!("{what}: accepted"));
            assert!(e.is(ErrorCode::Protocol), "{what}: {e:?}");
        }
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
        assert!(narrow(&list, &typed(&["db.u.example.com".into()]).unwrap(), true).unwrap_err().is(ErrorCode::InvalidName));
        let many: Vec<Value> = (0..=MAX_APPS).map(|i| app(&format!("a{i}"), "tcp", json!(1000 + i))).collect();
        let big = parse_at(&json!({ "domain": "t.example.com", "apps": many })).unwrap();
        assert!(narrow(&big, &[], true).unwrap_err().is(ErrorCode::LimitReached), "more than 256: refused, not cut");
        assert_eq!(narrow(&big, &typed(&["a3".into()]).unwrap(), true).unwrap().len(), 1, "unless narrowed");
    }
}
