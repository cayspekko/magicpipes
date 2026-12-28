//! Registry unit tests: ownership between agents, quotas and what each principal can see.

use std::sync::Arc;
use std::time::Duration;

use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::{EnrollRequest, RegisterTunnel};
use magicpipes_core::secret;
use tokio_util::sync::CancellationToken;

use super::ControlPlane;
use crate::authz::Principal;
use crate::certs::CertManager;
use crate::config::Config;
use crate::data::{DataPlane, ProxySettings};
use crate::store::Store;

pub(crate) struct Fixture {
    pub(crate) cp: Arc<ControlPlane>,
    pub(crate) data: Arc<DataPlane>,
    dir: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if !self.dir.as_os_str().is_empty() {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }
}

impl Fixture {
    /// Stops this control plane, as a restart would, and keeps its data directory.
    pub(crate) fn stop(mut self) -> std::path::PathBuf {
        std::mem::take(&mut self.dir)
    }
}

pub(crate) fn fixture() -> Fixture {
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    fixture_in(dir, "")
}

/// A control plane over the database in `dir`, with extra configuration appended.
pub(crate) fn fixture_in(dir: std::path::PathBuf, extra: &str) -> Fixture {
    fixture_with(dir, "mgmt.example.test", extra)
}

/// As [`fixture_in`], with the management host at `management`.
fn fixture_with(dir: std::path::PathBuf, management: &str, extra: &str) -> Fixture {
    fixture_tls(dir, management, "mode = \"dev-ca\"", extra)
}

/// As [`fixture_with`], with `tls` as the `[tls]` section.
fn fixture_tls(dir: std::path::PathBuf, management: &str, tls: &str, extra: &str) -> Fixture {
    let cfg: Config = toml::from_str(&format!(
        r#"
base_domain = "t.example.test"
data_dir = '{}'
[management]
hostname = "{management}"
[tls]
{tls}
[agents]
max_tunnels_per_agent = 2
{extra}
"#,
        dir.display()
    ))
    .unwrap();
    let cfg = Arc::new(cfg);
    let store = Store::open(&dir.join("db.sqlite")).unwrap();
    let certs = CertManager::new(&cfg.tls, &cfg.data_dir, &[&cfg.base_domain, &cfg.management.hostname]).unwrap();
    let data = DataPlane::new(ProxySettings::from_config(&cfg, crate::tunnel_auth::Signer::for_tests()), CancellationToken::new());
    let cp = ControlPlane::new(cfg, store, certs, data.clone()).unwrap();
    Fixture { cp, data, dir }
}

impl Fixture {
    pub(crate) fn agent(&self, name: &str) -> String {
        let token = self.cp.create_enrollment(&Principal::AdminToken, Default::default()).unwrap();
        let req = EnrollRequest { enrollment_token: token, agent_name: name.into() };
        self.cp.enroll(&req).unwrap().agent_id
    }
}

fn http(name: &str) -> RegisterTunnel {
    RegisterTunnel {
        id: None,
        name: Some(name.into()),
        target: "http://127.0.0.1:3000".into(),
        kind: Default::default(),
        remote_port: None,
        allow: vec![],
        visibility: None,
        tags: vec![],
        hostname: None,
        checks: None,
        check_path: None,
        cross_site: None,
    }
}

/// Administrators read the metrics, nobody else; the hard parts of a line are escaped.
#[tokio::test]
async fn only_administrators_read_the_metrics() {
    let f = fixture();
    let a = f.agent("a \"quoted\" machine");
    let t = f.cp.register(&a, None, &http("app")).unwrap();
    let member = Principal::User { id: "us_x".into(), role: crate::authz::Role::Member, tags: vec![] };
    assert!(f.cp.metrics(&member).is_none() && f.cp.metrics(&Principal::Anonymous).is_none());
    let text = f.cp.metrics(&Principal::AdminToken).unwrap();
    for want in [
        format!("magicpipes_build_info{{version=\"{}\"}} 1", magicpipes_core::VERSION),
        format!("magicpipes_agent_up{{agent_id=\"{a}\",agent=\"a \\\"quoted\\\" machine\"}} 0"),
        "magicpipes_tunnel_up{tunnel=\"app\"} 0".to_string(),
        "magicpipes_tunnel_failures_total{tunnel=\"app\",cause=\"local_unreachable\"} 0".to_string(),
        "magicpipes_tunnel_response_seconds_bucket{tunnel=\"app\",le=\"0.001\"} 0".to_string(),
        "magicpipes_tunnel_response_seconds_bucket{tunnel=\"app\",le=\"+Inf\"} 0".to_string(),
        format!("magicpipes_certificate_ready{{hostname=\"{}\"}}", t.hostname),
        "# TYPE magicpipes_tunnel_response_seconds histogram".to_string(),
    ] {
        assert!(text.contains(&want), "{want} missing from:\n{text}");
    }
    // Nothing connected: no connection counts and no round trips.
    assert!(!text.contains("magicpipes_agent_ping_seconds{") && !text.contains("magicpipes_agent_connections{"), "{text}");
}

/// The Health page and the history on tunnel and machine pages show only what `who` manages.
#[tokio::test]
async fn history_is_for_those_who_manage_it() {
    use crate::control::history::Period;
    let f = fixture();
    let a = f.agent("a");
    let t = f.cp.register(&a, None, &http("app")).unwrap();
    f.cp.sample();
    let admin = Principal::AdminToken;
    let member = Principal::User { id: "us_x".into(), role: crate::authz::Role::Member, tags: vec![] };
    let seen = f.cp.health(&admin, Period::Minutes15);
    assert_eq!((seen.tunnels.len(), seen.machines.len()), (1, 1));
    assert_eq!(seen.tunnels[0].recent.points.len(), crate::control::history::FINE_SLOTS);
    assert!(seen.since.is_some(), "the server just started");
    let theirs = f.cp.health(&member, Period::Hours24);
    assert!(theirs.tunnels.is_empty() && theirs.machines.is_empty() && theirs.certificates.is_empty());
    assert!(f.cp.tunnel_history(&admin, &t.id, Period::Hours24).is_some() && f.cp.tunnel_history(&member, &t.id, Period::Minutes15).is_none());
    assert!(f.cp.agent_history(&admin, &a, Period::Minutes15).is_some() && f.cp.agent_history(&member, &a, Period::Minutes15).is_none());
    assert!(f.cp.agent_history(&admin, "ag_nobody", Period::Minutes15).is_none(), "an unknown machine is not found");
}

/// The server checks a tunnel unless its agent said not to; a reconnect, which says nothing,
/// changes nothing; and the path a check requests can't smuggle anything into the request.
#[tokio::test]
async fn checks_are_on_unless_turned_off_and_their_path_is_plain() {
    let f = fixture();
    let a = f.agent("a");
    let t = f.cp.register(&a, None, &http("app")).unwrap();
    let seen = |f: &Fixture| f.cp.tunnel(&Principal::AdminToken, &t.id).map(|v| (v.checks, v.check_path));
    assert_eq!(seen(&f), Some((true, Some("/".into()))));
    f.cp.register(&a, None, &RegisterTunnel { checks: Some(false), check_path: Some("/health".into()), ..http("app") }).unwrap();
    f.cp.register(&a, None, &RegisterTunnel { id: Some(t.id.clone()), ..http("app") }).unwrap();
    assert_eq!(seen(&f), Some((false, Some("/health".into()))), "a reconnect keeps them");
    for bad in ["health".to_string(), "/a b".into(), "/a\r\nX-Evil: 1".into(), format!("/{}", "a".repeat(200))] {
        let e = f.cp.register(&a, None, &RegisterTunnel { check_path: Some(bad.clone()), ..http("app") }).unwrap_err();
        assert!(e.is(ErrorCode::InvalidRequest), "{bad:?}");
    }
    let dir = f.stop();
    let again = fixture_in(dir, "");
    assert_eq!(seen(&again), Some((false, Some("/health".into()))), "kept in the database");
}

/// A changed target retires the tunnel's pooled connections; nothing else does.
#[tokio::test]
async fn a_tunnels_version_follows_its_own_settings() {
    let f = fixture();
    let a = f.agent("a");
    let t = f.cp.register(&a, None, &http("app")).unwrap();
    let version = || f.data.lookup(&t.hostname).unwrap().version;
    let before = version();
    f.cp.register(&a, None, &http("app")).unwrap();
    f.cp.register(&a, None, &http("other")).unwrap();
    assert_eq!(version(), before, "the same settings, and another tunnel's");
    f.cp.register(&a, None, &RegisterTunnel { target: "http://127.0.0.1:3001".into(), ..http("app") }).unwrap();
    assert_ne!(version(), before, "a new target");
}

#[tokio::test]
async fn agents_cannot_touch_each_others_tunnels() {
    let f = fixture();
    let (a, b) = (f.agent("a"), f.agent("b"));
    let t = f.cp.register(&a, None, &http("app")).unwrap();
    assert!(t.created);

    // Re-registering is idempotent for the owner and refused for anyone else.
    assert!(!f.cp.register(&a, None, &http("app")).unwrap().created);
    assert!(f.cp.register(&b, None, &http("app")).unwrap_err().is(ErrorCode::NameTaken));
    let by_id = RegisterTunnel { id: Some(t.id.clone()), ..http("app") };
    assert!(f.cp.register(&b, None, &by_id).unwrap_err().is(ErrorCode::NotFound));
    assert!(f.cp.check(&b, None, &t.id).await.unwrap_err().is(ErrorCode::NotFound));
    let cert = f.cp.cert_status(&b, &t.hostname, Duration::ZERO).await;
    assert!(cert.unwrap_err().is(ErrorCode::NotFound));

    // Another agent's unregister is a silent no-op; the owner's removes the route.
    f.cp.unregister(&b, None, &t.id).unwrap();
    assert!(f.data.lookup(&t.hostname).is_some());
    f.cp.unregister(&a, None, &t.id).unwrap();
    assert!(f.data.lookup(&t.hostname).is_none());
}

#[tokio::test]
async fn management_follows_authorize() {
    let f = fixture();
    let (a, b) = (f.agent("a"), f.agent("b"));
    let ta = f.cp.register(&a, None, &http("one")).unwrap();
    f.cp.register(&b, None, &http("two")).unwrap();
    let (pa, pb) = (Principal::Agent(a.clone()), Principal::Agent(b.clone()));

    // Each agent sees only its own tunnels and itself; an administrator sees everything.
    let names = |who: &Principal| f.cp.tunnels(who).into_iter().map(|t| t.name).collect::<Vec<_>>();
    assert_eq!(names(&pa), ["one"]);
    assert_eq!(names(&pb), ["two"]);
    assert_eq!(names(&Principal::AdminToken).len(), 2);
    assert!(names(&Principal::Anonymous).is_empty());
    assert_eq!(f.cp.agents(&pa).len(), 1);
    assert_eq!(f.cp.agents(&Principal::AdminToken).len(), 2);
    assert!(f.cp.tunnel(&pb, "one").is_none());
    assert!(f.cp.status(&Principal::Anonymous).is_none());
    assert!(f.cp.status(&Principal::AdminToken).is_some());
    assert!(f.cp.create_enrollment(&pa, Default::default()).unwrap_err().is(ErrorCode::Forbidden));

    // Deleting and revoking need Manage; refusals look like "not found".
    assert!(!f.cp.delete_tunnel(&pb, &ta.id).unwrap());
    assert!(!f.cp.revoke_agent(&pb, &a).unwrap());
    assert!(f.cp.delete_tunnel(&Principal::AdminToken, &ta.id).unwrap());
    assert!(f.data.lookup(&ta.hostname).is_none());
    assert!(f.cp.revoke_agent(&Principal::AdminToken, &b).unwrap());
    assert!(names(&Principal::AdminToken).is_empty());
}

#[tokio::test]
async fn routes_carry_their_access_policy() {
    let f = fixture();
    let a = f.agent("a");
    let t = f.cp.register(&a, None, &http("pub")).unwrap();
    let route = f.data.lookup(&t.hostname).unwrap();
    assert_eq!(route.access.authz.agent_id, a);
    assert!(route.access.authz.public);
    assert!(route.access.admits(&Principal::Anonymous, "203.0.113.9".parse().unwrap()));
}

#[tokio::test]
async fn per_agent_tunnel_quota() {
    let f = fixture();
    let (a, b) = (f.agent("a"), f.agent("b"));
    f.cp.register(&a, None, &http("q1")).unwrap();
    f.cp.register(&a, None, &http("q2")).unwrap();
    assert!(f.cp.register(&a, None, &http("q3")).unwrap_err().is(ErrorCode::LimitReached));
    // One agent's quota doesn't affect another.
    f.cp.register(&b, None, &http("q4")).unwrap();
}

#[tokio::test]
async fn personal_tags_and_access() {
    use magicpipes_core::proto::Visibility;

    use crate::authz::{self, Action, Resource, Role};
    use crate::control::EnrollmentOptions;
    let f = fixture();
    let admin = Principal::AdminToken;
    let s = |l: &[&str]| l.iter().map(|t| t.to_string()).collect::<Vec<_>>();
    f.cp.create_tag(&admin, "dev", "", true).unwrap();
    f.cp.create_tag(&admin, "prod", "", false).unwrap();
    assert!(f.cp.create_tag(&admin, "Not Valid!", "", true).unwrap_err().is(ErrorCode::InvalidRequest));
    assert!(f.cp.create_tag(&admin, "user:mallory", "", true).unwrap_err().is(ErrorCode::InvalidRequest), "user: is for personal tags");

    // Every account gets a personal tag that nobody else can hold, and that can't be turned off
    // or deleted. Its name says nothing about the person; the UI shows them instead.
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (pa, pb) = (ann.personal_tag.clone().unwrap(), bob.personal_tag.clone().unwrap());
    assert!(pa.starts_with("user:") && !pa.contains("ann") && ann.tags.is_empty(), "{pa}");
    assert!(f.cp.tags(&admin).iter().all(|t| !t.name.starts_with("user:")), "the registry lists only ordinary tags");
    assert!(f.cp.set_user_tags(&admin, &ann.id, &s(&["team:qa"])).unwrap_err().is(ErrorCode::TagUnknown));
    assert!(f.cp.set_user_tags(&admin, &ann.id, std::slice::from_ref(&pb)).unwrap_err().is(ErrorCode::Forbidden));
    assert!(!f.cp.delete_tag(&admin, &pa).unwrap() && !f.cp.set_tag_access(&admin, &pa, false).unwrap());
    f.cp.set_user_tags(&admin, &ann.id, &s(&["dev", "prod"])).unwrap();
    let ann_now = f.cp.user(&admin, &ann.id).unwrap();
    assert_eq!((ann_now.tags, ann_now.personal_tag), (s(&["dev", "prod"]), Some(pa.clone())));
    assert_eq!(f.cp.people(&admin)[&pa], "ann@example.com");
    let ann_sees = f.cp.people(&Principal::User { id: ann.id.clone(), role: Role::Member, tags: vec![] });
    assert_eq!((ann_sees.get(&pa).map(String::as_str), ann_sees.get(&pb)), (Some("you"), None), "members don't learn others' emails");
    let who = |id: &str| Principal::User { id: id.into(), role: Role::Member, tags: f.cp.users(&admin).into_iter().find(|u| u.id == id).map(|u| {
        let mut t = u.tags;
        t.extend(u.personal_tag);
        t.sort();
        t
    }).unwrap() };
    assert!(f.cp.set_user_tags(&who(&ann.id), &ann.id, &s(&["dev"])).unwrap_err().is(ErrorCode::Forbidden), "no self-assignment");

    // Members enroll only their own machines, which publish with their tags.
    let tagged = EnrollmentOptions { tags: s(&["dev"]), ..Default::default() };
    assert!(f.cp.create_enrollment(&who(&ann.id), tagged.clone()).unwrap_err().is(ErrorCode::InvalidRequest));
    let other = EnrollmentOptions { owner_user_id: Some(bob.id.clone()), ..Default::default() };
    assert!(f.cp.create_enrollment(&who(&ann.id), other).unwrap_err().is(ErrorCode::Forbidden));
    let for_ann = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), tags: s(&["dev"]), ..Default::default() };
    assert!(f.cp.create_enrollment(&admin, for_ann).unwrap_err().is(ErrorCode::InvalidRequest), "personal machines have no tags of their own");
    let token = f.cp.create_enrollment(&who(&ann.id), Default::default()).unwrap();
    let laptop = f.cp.enroll(&EnrollRequest { enrollment_token: token, agent_name: "laptop".into() }).unwrap().agent_id;
    let view = |id: &str| f.cp.agents(&admin).into_iter().find(|a| a.id == id).unwrap();
    let v = view(&laptop);
    assert_eq!((v.owner_user_id.as_deref(), v.tags.clone(), v.default_private), (Some(ann.id.as_str()), s(&["dev", "prod", &pa]), true));
    assert!(f.cp.set_agent_tags(&admin, &laptop, &s(&["dev"])).unwrap_err().is(ErrorCode::InvalidRequest));

    // A tunnel carries its owner's personal tag plus the tags asked for, from the owner's own.
    let private = |name: &str, tags: &[&str]| RegisterTunnel { visibility: Some(Visibility::Private), tags: s(tags), ..http(name) };
    let app = f.cp.register(&laptop, None, &private("app", &["dev"])).unwrap();
    assert_eq!((app.tags.clone(), app.owner_tag.clone()), (s(&["dev", &pa]), Some(pa.clone())));
    assert!(f.cp.register(&laptop, None, &private("x", &["ops"])).unwrap_err().is(ErrorCode::TagUnknown));
    f.cp.create_tag(&admin, "ops", "", true).unwrap();
    assert!(f.cp.register(&laptop, None, &private("x", &["ops"])).unwrap_err().is(ErrorCode::Forbidden), "ann doesn't hold ops");
    let lbl = f.cp.register(&laptop, None, &private("lbl", &["prod"])).unwrap();
    let access = |host: &str| f.data.lookup(host).unwrap().access.authz.access.clone();
    assert_eq!(access(&lbl.hostname), std::slice::from_ref(&pa), "a tag that doesn't grant access is only a label");
    assert_eq!(lbl.access, std::slice::from_ref(&pa));
    let may = |id: &str, host: &str| authz::authorize(&who(id), Action::Connect, Resource::Tunnel(&f.data.lookup(host).unwrap().access.authz));
    assert!(may(&ann.id, &app.hostname) && may(&ann.id, &lbl.hostname), "the owner gets in through the personal tag");
    assert!(!may(&bob.id, &app.hostname));
    f.cp.set_user_tags(&admin, &bob.id, &s(&["dev"])).unwrap();
    assert!(may(&bob.id, &app.hostname) && !may(&bob.id, &lbl.hostname));
    // Someone's personal tag on a tunnel shares it with that one person.
    let mut shared = s(&["prod", &pa, &pb]);
    shared.sort();
    assert_eq!(f.cp.register(&laptop, None, &private("lbl", &["prod", &pb])).unwrap().tags, shared);
    assert!(may(&bob.id, &lbl.hostname));
    // Access is the tag's setting, applied at once.
    f.cp.set_tag_access(&admin, "prod", true).unwrap();
    assert_eq!(access(&lbl.hostname), shared);
    f.cp.set_tag_access(&admin, "dev", false).unwrap();
    assert_eq!(access(&app.hostname), std::slice::from_ref(&pa));
    assert!(!may(&bob.id, &app.hostname));
    // Re-registering without a visibility keeps the tags.
    assert_eq!(f.cp.register(&laptop, None, &http("app")).unwrap().tags, s(&["dev", &pa]));
    // Removing a tag from the owner doesn't unshare what she published (the tunnel keeps it),
    // but every registration that names tags is checked against what she holds now.
    f.cp.set_tag_access(&admin, "dev", true).unwrap();
    f.cp.set_user_tags(&admin, &ann.id, &s(&["prod"])).unwrap();
    assert_eq!(access(&app.hostname), s(&["dev", &pa]));
    assert!(may(&bob.id, &app.hostname));
    assert!(f.cp.register(&laptop, None, &private("app", &["dev"])).unwrap_err().is(ErrorCode::Forbidden), "no longer hers to give");
    assert_eq!(f.cp.register(&laptop, None, &private("app", &[])).unwrap().tags, std::slice::from_ref(&pa), "naming tags replaces them");
    f.cp.set_user_tags(&admin, &ann.id, &s(&["dev", "prod"])).unwrap();

    // A service agent has tags of its own, set by administrators; untagged, nobody gets in.
    let service = f.agent("ci");
    assert!(f.cp.set_agent_tags(&who(&ann.id), &service, &s(&["dev"])).unwrap_err().is(ErrorCode::NotFound), "not ann's agent");
    assert!(f.cp.register(&service, None, &private("svc", &["dev"])).unwrap_err().is(ErrorCode::Forbidden));
    f.cp.set_agent_tags(&admin, &service, &s(&["dev"])).unwrap();
    let svc = f.cp.register(&service, None, &private("svc", &["dev"])).unwrap();
    assert_eq!(svc.tags, s(&["dev"]));
    let bare = f.cp.register(&service, None, &private("bare", &[])).unwrap();
    assert!(access(&bare.hostname).is_empty(), "no tag, no access: not even for an administrator");

    // Deleting a tag removes it everywhere.
    f.cp.delete_tag(&admin, "dev").unwrap();
    assert!(view(&service).tags.is_empty());
    assert_eq!(f.cp.tunnel(&admin, "svc").unwrap().tags, Vec::<String>::new());

    // A disabled owner's agents can't connect and serve nothing.
    assert!(f.data.lookup(&app.hostname).is_some());
    f.cp.update_user(&admin, &ann.id, None, Some(true)).unwrap();
    assert!(f.data.lookup(&app.hostname).is_none());
    let (handle, _) = magicpipes_core::mux::spawn(tokio::io::duplex(1024).0, magicpipes_core::mux::Mode::Server);
    assert_eq!(f.cp.attach_session(&laptop, handle, "127.0.0.1:1".parse().unwrap(), 2, None), super::Attached::Revoked);
}

#[tokio::test]
async fn tag_changes_keep_other_edits() {
    use magicpipes_core::proto::Visibility;

    use crate::authz::Role;
    let f = fixture();
    let admin = Principal::AdminToken;
    for t in ["team:dev", "team:ops", "env:prod"] {
        f.cp.create_tag(&admin, t, "", true).unwrap();
    }
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let s = |l: &[&str]| l.iter().map(|t| t.to_string()).collect::<Vec<_>>();

    // Two administrators editing from the same page: each change keeps the other's.
    f.cp.set_user_tags(&admin, &ann.id, &s(&["team:dev"])).unwrap();
    f.cp.change_user_tags(&admin, &ann.id, &s(&["team:ops"]), &[]).unwrap();
    assert_eq!(f.cp.change_user_tags(&admin, &ann.id, &s(&["env:prod"]), &s(&["team:dev"])).unwrap(), s(&["env:prod", "team:ops"]));
    assert!(f.cp.change_user_tags(&admin, &ann.id, &s(&["team:qa"]), &[]).unwrap_err().is(ErrorCode::TagUnknown));
    let pa = ann.personal_tag.clone().unwrap();
    assert_eq!(f.cp.change_user_tags(&admin, &ann.id, &[], std::slice::from_ref(&pa)).unwrap(), s(&["env:prod", "team:ops"]));
    assert_eq!(f.cp.user(&admin, &ann.id).unwrap().personal_tag, Some(pa.clone()), "removing the personal tag does nothing");
    let who = Principal::User { id: ann.id.clone(), role: Role::Member, tags: s(&["team:ops", &pa]) };
    assert!(f.cp.change_user_tags(&who, &ann.id, &s(&["team:dev"]), &[]).unwrap_err().is(ErrorCode::Forbidden));

    // Service agents: administrators add and remove.
    let ci = f.agent("ci");
    f.cp.change_agent_tags(&admin, &ci, &s(&["team:dev", "team:ops"]), &[]).unwrap();
    let private = |name: &str, tags: &[&str]| RegisterTunnel { visibility: Some(Visibility::Private), tags: s(tags), ..http(name) };
    let t = f.cp.register(&ci, None, &private("dev", &["team:dev"])).unwrap();
    f.cp.register(&ci, None, &private("both", &["team:dev", "team:ops"])).unwrap();
    let web = f.agent("web");
    f.cp.change_agent_tags(&admin, &web, &s(&["team:ops"]), &[]).unwrap();
    f.cp.register(&web, None, &RegisterTunnel { visibility: Some(Visibility::Public), ..http("public") }).unwrap();
    let reach = f.cp.private_reach(&admin);
    assert_eq!((reach.by_tag.get("team:dev"), reach.by_tag.get("team:ops")), (Some(&2), Some(&1)), "public tunnels don't count");
    assert_eq!(reach.by_agent[&ci].get("team:dev"), Some(&2));
    assert!(f.cp.private_reach(&who).by_tag.is_empty(), "members count only their own tunnels");

    // A tunnel's tags are what was stored: removing one from the agent changes what new
    // tunnels may carry, not existing ones.
    f.cp.change_agent_tags(&admin, &ci, &[], &s(&["team:dev"])).unwrap();
    assert_eq!(f.data.lookup(&t.hostname).unwrap().access.authz.access, ["team:dev"]);
    assert!(f.cp.change_agent_tags(&who, &ci, &[], &s(&["team:ops"])).unwrap_err().is(ErrorCode::NotFound), "not ann's agent");
}

#[tokio::test]
async fn registration_respects_the_enrollment() {
    use magicpipes_core::proto::{Kind, Visibility};

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture();
    let admin = Principal::AdminToken;
    // Enrolled before the server had users: its tunnels stay public by default.
    let ci = f.agent("ci");
    f.cp.create_tag(&admin, "team:dev", "", true).unwrap();
    f.cp.create_tag(&admin, "team:ops", "", true).unwrap();
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    f.cp.set_user_tags(&admin, &ann.id, &["team:dev".into()]).unwrap();
    // An administrator enrolls ann's machine: ann owns it, so its tunnels carry her tag.
    let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), allow_public: Some(false), ..Default::default() };
    let token = f.cp.create_enrollment(&admin, opts).unwrap();
    let laptop = f.cp.enroll(&EnrollRequest { enrollment_token: token, agent_name: "laptop".into() }).unwrap().agent_id;
    let with = |name: &str, v: Option<Visibility>, tags: &[&str]| RegisterTunnel { visibility: v, tags: tags.iter().map(|s| s.to_string()).collect(), ..http(name) };

    // An agent that sends no visibility gets its enrollment's default: private, for its owner.
    let pa = ann.personal_tag.clone().unwrap();
    let t = f.cp.register(&laptop, None, &http("old")).unwrap();
    assert_eq!((t.visibility, t.tags.clone()), (Some(Visibility::Private), vec![pa.clone()]));
    let route = f.data.lookup(&t.hostname).unwrap();
    assert!(!route.access.authz.public);
    assert_eq!(route.access.authz.access, std::slice::from_ref(&pa), "no tags asked for: the owner only, by their tag");
    // ...and re-registering without one keeps the tunnel as it is.
    f.cp.register(&laptop, None, &with("old", Some(Visibility::Private), &["team:dev"])).unwrap();
    assert_eq!(f.cp.register(&laptop, None, &http("old")).unwrap().tags, ["team:dev".to_string(), pa.clone()]);

    assert!(f.cp.register(&laptop, None, &with("pub", Some(Visibility::Public), &[])).unwrap_err().is(ErrorCode::PublicNotAllowed));
    assert!(f.cp.register(&laptop, None, &with("ops", Some(Visibility::Private), &["team:ops"])).unwrap_err().is(ErrorCode::Forbidden));
    assert!(f.cp.register(&laptop, None, &with("qa", Some(Visibility::Private), &["team:qa"])).unwrap_err().is(ErrorCode::TagUnknown));
    // A port tunnel follows the default too. Private, it needs no port, nor a port range: people
    // reach it with `magicpipes up`, at its name and its target's port.
    let t = f.cp.register(&laptop, None, &RegisterTunnel { kind: Kind::Tcp, ..with("db", None, &[]) }).unwrap();
    assert_eq!((t.visibility, t.public_port, t.public_url.clone()), (Some(Visibility::Private), None, format!("{}:3000", t.hostname)));
    let public = RegisterTunnel { visibility: Some(Visibility::Public), tags: vec!["team:dev".into()], ..http("site") };
    assert!(f.cp.register(&ci, None, &public).unwrap_err().is(ErrorCode::InvalidRequest), "tags apply only to private tunnels");

    // The service agent from before users keeps making public tunnels; new ones default to private.
    let t = f.cp.register(&ci, None, &http("site")).unwrap();
    assert_eq!(t.visibility, Some(Visibility::Public));
    assert!(f.data.lookup(&t.hostname).unwrap().access.authz.public);
    let later = f.agent("later");
    assert_eq!(f.cp.register(&later, None, &http("site2")).unwrap().visibility, Some(Visibility::Private));

    // An agent from before private tunnels can't check one; it is told to upgrade, and gets
    // neither a private tunnel it would time out on nor a public one.
    let old = f.agent("old");
    let (handle, _) = magicpipes_core::mux::spawn(tokio::io::duplex(1024).0, magicpipes_core::mux::Mode::Server);
    assert!(matches!(f.cp.attach_session(&old, handle, "127.0.0.1:1".parse().unwrap(), 2, None), super::Attached::Yes(_)));
    assert!(f.cp.register(&old, None, &http("legacy")).unwrap_err().is(ErrorCode::AgentOutdated));
}

#[tokio::test]
async fn deleting_a_tag_closes_tunnels_shared_with_it() {
    use magicpipes_core::proto::Visibility;

    use crate::control::EnrollmentOptions;
    let f = fixture();
    let admin = Principal::AdminToken;
    for t in ["team:dev", "team:secret"] {
        f.cp.create_tag(&admin, t, "", true).unwrap();
    }
    let opts = EnrollmentOptions { tags: vec!["team:dev".into(), "team:secret".into()], ..Default::default() };
    let token = f.cp.create_enrollment(&admin, opts).unwrap();
    let agent = f.cp.enroll(&EnrollRequest { enrollment_token: token, agent_name: "box".into() }).unwrap().agent_id;
    let req = RegisterTunnel { visibility: Some(Visibility::Private), tags: vec!["team:secret".into()], ..http("db") };
    let t = f.cp.register(&agent, None, &req).unwrap();
    let access = || f.data.lookup(&t.hostname).unwrap().access.authz.access.clone();
    assert_eq!(access(), ["team:secret"]);
    assert!(f.cp.delete_tag(&admin, "team:secret").unwrap());
    assert!(access().is_empty(), "nobody, not every tag of the agent");
    // A new tag with the old name grants nothing until someone puts it on the tunnel again.
    f.cp.create_tag(&admin, "team:secret", "", true).unwrap();
    assert!(access().is_empty());
}

#[tokio::test]
async fn custom_hostnames_are_assigned_by_administrators() {
    use magicpipes_core::proto::{Kind, Visibility};

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture();
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let laptop_of = |id: &str| EnrollmentOptions { owner_user_id: Some(id.to_string()), ..Default::default() };
    let enroll = |opts| f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id;
    let (anns, bobs, ci) = (enroll(laptop_of(&ann.id)), enroll(laptop_of(&bob.id)), f.agent("ci"));
    let as_member = |u: &crate::control::UserView| Principal::User { id: u.id.clone(), role: Role::Member, tags: vec![] };

    // Only administrators register, for one user or one service agent, and only real hostnames.
    let shop = "shop.app.t.example.test";
    assert!(f.cp.create_hostname(&as_member(&ann), shop, Some(&ann.id), None, false).unwrap_err().is(ErrorCode::Forbidden));
    assert!(f.cp.create_hostname(&admin, "app.t.example.test", Some(&ann.id), None, false).unwrap_err().is(ErrorCode::InvalidRequest), "a tunnel name");
    assert!(f.cp.create_hostname(&admin, shop, None, None, false).unwrap_err().is(ErrorCode::InvalidRequest));
    assert!(f.cp.create_hostname(&admin, shop, None, Some(&anns), false).unwrap_err().is(ErrorCode::InvalidRequest), "a personal machine: assign its owner");
    let view = f.cp.create_hostname(&admin, "Shop.App.T.Example.Test.", Some(&ann.id), None, false).unwrap();
    assert_eq!((view.hostname.as_str(), view.owner_email.as_deref(), view.tunnel.as_deref()), (shop, Some("ann@example.com"), None));
    assert!(f.cp.create_hostname(&admin, shop, Some(&bob.id), None, false).unwrap_err().is(ErrorCode::InvalidRequest), "registered already");
    f.cp.create_hostname(&admin, "api.app.t.example.test", None, Some(&ci), false).unwrap();
    assert_eq!(f.cp.hostnames(&as_member(&ann)).len(), 1, "members see their own");
    assert_eq!(f.cp.hostnames(&admin).len(), 2);

    // Only the machines it is assigned to serve it; the name comes from its first label.
    let on = |host: &str| RegisterTunnel { hostname: Some(host.into()), visibility: Some(Visibility::Public), ..http("x") };
    let named = |host: &str| RegisterTunnel { name: None, ..on(host) };
    assert!(f.cp.register(&bobs, None, &named(shop)).unwrap_err().is(ErrorCode::NotFound), "not bob's");
    assert!(f.cp.register(&ci, None, &named(shop)).unwrap_err().is(ErrorCode::NotFound));
    assert!(f.cp.register(&anns, None, &named("other.app.t.example.test")).unwrap_err().is(ErrorCode::NotFound), "not registered");
    let t = f.cp.register(&anns, None, &named(shop)).unwrap();
    assert_eq!((t.hostname.as_str(), t.name.as_str(), t.created), (shop, "shop", true));
    assert_eq!(t.public_url, format!("https://{shop}"));
    assert!(f.data.lookup(shop).is_some() && f.data.lookup("shop.t.example.test").is_none(), "routed at the custom hostname only");
    assert!(!f.cp.register(&anns, None, &named(shop)).unwrap().created, "adding it again is idempotent");
    let moved = RegisterTunnel { id: Some(t.id.clone()), ..named("api.app.t.example.test") };
    assert!(f.cp.register(&anns, None, &moved).unwrap_err().is(ErrorCode::NotFound), "and it can't move to a hostname that isn't hers");
    assert!(f.cp.register(&ci, None, &RegisterTunnel { kind: Kind::Tcp, ..named("api.app.t.example.test") }).unwrap_err().is(ErrorCode::InvalidRequest));
    let api = f.cp.register(&ci, None, &named("api.app.t.example.test")).unwrap();
    assert_eq!(f.cp.hostnames(&admin).iter().find(|h| h.hostname == shop).unwrap().tunnel.as_deref(), Some("shop"));

    // Removing the registration deletes its tunnel.
    assert!(f.cp.delete_hostname(&admin, "api.app.t.example.test").unwrap());
    assert!(f.data.lookup(&api.hostname).is_none() && f.cp.tunnel(&admin, &api.id).is_none());
    assert!(f.cp.held_names(&admin).unwrap().0.iter().any(|h| h.hostname == api.hostname && h.holder_agent_id.as_deref() == Some(ci.as_str())), "its name is kept for its agent");
    assert!(!f.cp.delete_hostname(&admin, "api.app.t.example.test").unwrap());
    assert!(f.cp.delete_hostname(&as_member(&ann), shop).unwrap_err().is(ErrorCode::Forbidden));
}

#[tokio::test]
async fn a_wildcard_lets_its_owner_use_each_name_under_it() {
    use magicpipes_core::proto::Visibility;

    use crate::authz::Role;
    use crate::certs::CertStatus;
    use crate::control::EnrollmentOptions;
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fixture_in(dir, "[[tls.authorities]]\ndomain = \"exhub.internal\"");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let laptop_of = |id: &str| EnrollmentOptions { owner_user_id: Some(id.to_string()), ..Default::default() };
    let enroll = |opts| f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id;
    let (anns, bobs) = (enroll(laptop_of(&ann.id)), enroll(laptop_of(&bob.id)));
    let on = |host: &str| RegisterTunnel { name: None, hostname: Some(host.into()), visibility: Some(Visibility::Public), ..http("x") };

    let view = f.cp.create_hostname(&admin, "*.Exhub.Internal", Some(&ann.id), None, false).unwrap();
    assert_eq!((view.hostname.as_str(), view.authority.as_deref(), view.tls), ("*.exhub.internal", Some("exhub.internal"), "ready"));

    // Any name one label under it, for her machines only, each with its own certificate from the
    // authority (the server's mode is dev-ca, whose CA couldn't issue it).
    let t = f.cp.register(&anns, None, &on("Tunnel.Exhub.Internal")).unwrap();
    assert_eq!((t.hostname.as_str(), t.name.as_str()), ("tunnel.exhub.internal", "tunnel"));
    assert!(f.data.lookup("tunnel.exhub.internal").is_some());
    assert_eq!(f.cp.certs.wait("tunnel.exhub.internal", Duration::from_secs(10)).await, CertStatus::Ready);
    assert!(f.cp.register(&bobs, None, &on("bob.exhub.internal")).unwrap_err().is(ErrorCode::NotFound), "not bob's");
    assert!(f.cp.register(&anns, None, &on("a.b.exhub.internal")).unwrap_err().is(ErrorCode::NotFound), "one label down only");
    assert!(f.cp.register(&anns, None, &on("*.exhub.internal")).unwrap_err().is(ErrorCode::InvalidRequest), "never the wildcard itself");
    f.cp.register(&anns, None, &on("wiki.exhub.internal")).unwrap();
    let listed = f.cp.hostnames(&admin);
    assert_eq!((listed[0].tunnels.as_slice(), listed[0].tunnel.as_deref()), (["tunnel".to_string(), "wiki".to_string()].as_slice(), None));

    // An exact registration under it wins, but can't take a name one of her tunnels has.
    assert!(f.cp.create_hostname(&admin, "wiki.exhub.internal", Some(&bob.id), None, false).unwrap_err().is(ErrorCode::InvalidRequest));
    f.cp.create_hostname(&admin, "shop.exhub.internal", Some(&bob.id), None, false).unwrap();
    assert!(f.cp.register(&anns, None, &on("shop.exhub.internal")).unwrap_err().is(ErrorCode::NotFound));
    let shop = f.cp.register(&bobs, None, &on("shop.exhub.internal")).unwrap();

    // Removing the wildcard removes the tunnels under it, and not those registered on their own.
    assert!(f.cp.delete_hostname(&admin, "*.exhub.internal").unwrap());
    assert!(f.data.lookup("tunnel.exhub.internal").is_none() && f.data.lookup("wiki.exhub.internal").is_none());
    assert!(f.data.lookup("shop.exhub.internal").is_some() && f.cp.tunnel(&admin, &shop.id).is_some());
    assert_eq!(f.cp.hostnames(&admin).len(), 1);
}

/// A private registration (phase 15d-1) takes private port, SSH and desktop tunnels, named as a
/// website on a hostname is, and never a public port (websites on it, step 15d-2, are
/// `private_websites_are_reached_only_through_up`); a public one takes websites only. Nothing on it is routed by hostname or given a certificate, and its SSH and desktop
/// tunnels are reached only through `magicpipes up`: not the gateway, a browser terminal or a browser
/// desktop. A hostname is served by one tunnel of any kind, and removing the registration removes
/// its tunnels whatever their kind.
#[tokio::test]
async fn a_private_name_takes_what_up_reaches_and_nothing_public() {
    use magicpipes_core::proto::{Kind, Visibility};

    use crate::authz::Role;
    use crate::certs::CertStatus;
    use crate::control::EnrollmentOptions;
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    // An authority that would issue for the private names at once, if anything ordered them.
    let f = fixture_in(dir, "[[tls.authorities]]\ndomain = \"home.example\"");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let laptop_of = |id: &str| EnrollmentOptions { owner_user_id: Some(id.to_string()), ..Default::default() };
    let enroll = |opts| f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id;
    let (anns, anns_pc, bobs) = (enroll(laptop_of(&ann.id)), enroll(laptop_of(&ann.id)), enroll(laptop_of(&bob.id)));

    // Registered private, under any domain (no certificate is needed), and said so.
    let view = f.cp.create_hostname(&admin, "*.Home.Example", Some(&ann.id), None, true).unwrap();
    assert_eq!((view.hostname.as_str(), view.private, view.tls, view.authority.as_deref()), ("*.home.example", true, "none", None));
    f.cp.create_hostname(&admin, "nas.lab.example", Some(&ann.id), None, true).unwrap();
    f.cp.create_hostname(&admin, "shop.app.t.example.test", Some(&ann.id), None, false).unwrap();
    let json = serde_json::to_value(f.cp.hostnames(&admin)).unwrap();
    let private_of = |h: &str| json.as_array().unwrap().iter().find(|v| v["hostname"] == h).map(|v| v.get("private").cloned());
    assert_eq!((private_of("*.home.example"), private_of("shop.app.t.example.test")), (Some(Some(serde_json::json!(true))), Some(None)), "a public one says nothing");

    let port = |kind: Kind, host: &str| RegisterTunnel { name: None, kind, target: "tcp://127.0.0.1:5432".into(), hostname: Some(host.into()), ..http("x") };
    // Not hers, and not registered: "not found", as for a website.
    assert!(f.cp.register(&bobs, None, &port(Kind::Tcp, "db.home.example")).unwrap_err().is(ErrorCode::NotFound));
    assert!(f.cp.register(&anns, None, &port(Kind::Tcp, "db.other.example")).unwrap_err().is(ErrorCode::NotFound));
    // A public port, or a port on a public name, is refused.
    for public in [
        RegisterTunnel { visibility: Some(Visibility::Public), ..port(Kind::Tcp, "db.home.example") },
        RegisterTunnel { remote_port: Some(21000), ..port(Kind::Tcp, "db.home.example") },
        RegisterTunnel { allow: vec!["10.0.0.0/8".into()], ..port(Kind::Udp, "db.home.example") },
        port(Kind::Tcp, "shop.app.t.example.test"),
    ] {
        assert!(f.cp.register(&anns, None, &public).unwrap_err().is(ErrorCode::InvalidRequest), "{public:?}");
    }

    // Private without being asked, at its hostname, and reached through `up` only.
    let db = f.cp.register(&anns, None, &port(Kind::Tcp, "DB.home.example")).unwrap();
    assert_eq!((db.name.as_str(), db.hostname.as_str(), db.visibility, db.public_port), ("db", "db.home.example", Some(Visibility::Private), None));
    assert_eq!(db.public_url, "db.home.example:5432", "where `up` puts it");
    let dns = f.cp.register(&anns, None, &RegisterTunnel { target: "udp://127.0.0.1:53".into(), ..port(Kind::Udp, "nas.lab.example") }).unwrap();
    assert_eq!((dns.name.as_str(), dns.hostname.as_str()), ("nas", "nas.lab.example"));
    let pc = f.cp.register(&anns_pc, None, &RegisterTunnel { target: "127.0.0.1:3389".into(), ..port(Kind::Rdp, "pc.home.example") }).unwrap();
    assert_eq!(pc.visibility, Some(Visibility::Private));
    assert!(!f.cp.register(&anns, None, &port(Kind::Tcp, "db.home.example")).unwrap().created, "adding it again finds it");
    // Nothing on a private name is routed by hostname, and no certificate is ordered for it. The
    // control: a public name the same authority issues for has its certificate by now.
    f.cp.create_hostname(&admin, "www.home.example", Some(&bob.id), None, false).unwrap();
    assert_eq!(f.cp.certs.wait("www.home.example", Duration::from_secs(10)).await, CertStatus::Ready);
    for h in ["db.home.example", "nas.lab.example", "pc.home.example"] {
        assert!(f.data.lookup(h).is_none() && f.cp.certs.resolver().lookup(h).is_none(), "{h}");
    }
    // One tunnel per hostname, of any kind; and its name is taken.
    assert!(f.cp.register(&anns_pc, None, &RegisterTunnel { target: "127.0.0.1:5900".into(), ..port(Kind::Vnc, "db.home.example") }).is_err());
    assert!(f.cp.register(&anns_pc, None, &RegisterTunnel { name: Some("db".into()), ..http("x") }).unwrap_err().is(ErrorCode::NameTaken));
    // A public exact name can't be registered over a port's private one.
    assert!(f.cp.create_hostname(&admin, "db.home.example", Some(&ann.id), None, false).unwrap_err().is(ErrorCode::InvalidRequest));
    let apps = f.cp.apps(&Principal::User { id: ann.id.clone(), role: Role::Member, tags: ann.personal_tag.clone().into_iter().collect() });
    let db_app = apps.iter().find(|a| a.name == "db").unwrap();
    assert_eq!((db_app.hostname.as_str(), db_app.command.as_deref(), db_app.reach), ("db.home.example", Some("db.home.example:5432"), true));

    // Removing the wildcard removes its port and desktop tunnels, not the exact name's.
    assert!(f.cp.delete_hostname(&admin, "*.home.example").unwrap());
    assert!(f.cp.tunnel(&admin, &db.id).is_none() && f.cp.tunnel(&admin, &pc.id).is_none());
    assert!(f.cp.tunnel(&admin, &dns.id).is_some());
    assert!(f.cp.delete_hostname(&admin, "nas.lab.example").unwrap());
    assert!(f.cp.tunnel(&admin, &dns.id).is_none());
}

/// Step 15d-2: a website on a private name, or one whose machine asks for `client_only`, is reached
/// only through `magicpipes up`. It is told so, routed by hostname and by name for the connect upgrade
/// with the flag the public listener answers to, given its certificate only there, offered to `up`
/// from protocol 17, and has no sign-in. Asked of a port, of a public hostname or by an older agent it
/// is refused with the reason, and a registration never takes it away.
#[tokio::test]
async fn private_websites_are_reached_only_through_up() {
    use magicpipes_core::mux::{self, Mode};
    use magicpipes_core::proto::{Kind, Visibility};

    use super::registry::TunnelSignIn;
    use crate::authz::Role;
    use crate::certs::CertStatus;
    use crate::control::EnrollmentOptions;
    // An authority for the private names: the development CA vouches only for the server's own.
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fixture_in(dir, "[[tls.authorities]]\ndomain = \"home.example\"");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let machine = || {
        let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
        f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id
    };
    let (anns, second, third) = (machine(), machine(), machine());
    f.cp.create_hostname(&admin, "*.home.example", Some(&ann.id), None, true).unwrap();
    f.cp.create_hostname(&admin, "shop.app.t.example.test", Some(&ann.id), None, false).unwrap();
    let site = |host: Option<&str>, visibility: Option<Visibility>| RegisterTunnel { name: None, hostname: host.map(str::to_string), visibility, ..http("notes") };

    // (a) On a private name: whatever was asked, except public, which is refused with the reason.
    assert!(f.cp.register(&anns, None, &site(Some("wiki.home.example"), Some(Visibility::Public))).unwrap_err().is(ErrorCode::InvalidRequest));
    let wiki = f.cp.register(&anns, None, &site(Some("wiki.home.example"), None)).unwrap();
    assert_eq!((wiki.name.as_str(), wiki.visibility, wiki.public_url.as_str()), ("wiki", Some(Visibility::ClientOnly), "https://wiki.home.example"));
    let again = f.cp.register(&anns, None, &RegisterTunnel { id: Some(wiki.id.clone()), ..site(Some("wiki.home.example"), Some(Visibility::Private)) }).unwrap();
    assert_eq!((again.created, again.visibility), (false, Some(Visibility::ClientOnly)), "asked private, it stays more closed");
    // Published by hostname and by name, flagged, and its certificate only for `up`.
    let route = f.data.lookup("wiki.home.example").expect("routed by hostname");
    assert!(route.up_only);
    let table = f.data.table();
    let (kind, by_name) = table.by_connect.get("wiki").expect("and by name for the connect upgrade");
    assert!(*kind == Kind::Http && Arc::ptr_eq(by_name, &route));
    assert_eq!(f.cp.certs.wait("wiki.home.example", Duration::from_secs(10)).await, CertStatus::Ready);
    let resolver = f.cp.certs.resolver();
    assert!(resolver.lookup("wiki.home.example").is_none(), "the public listener's handshake is a name nobody has");
    assert!(resolver.lookup_through_up("wiki.home.example").is_some());
    // No sign-in from the management host, as for a name nobody has.
    let user = Principal::User { id: ann.id.clone(), role: Role::Member, tags: ann.personal_tag.clone().into_iter().collect() };
    assert!(matches!(f.cp.tunnel_sign_in(&user, "wiki.home.example", "nonce"), TunnelSignIn::NotFound));
    assert!(matches!(f.cp.tunnel_sign_in(&user, "nobody.home.example", "nonce"), TunnelSignIn::NotFound));
    // Offered to `up` at 443.
    let apps = f.cp.apps(&user);
    let app = apps.iter().find(|a| a.name == "wiki").unwrap();
    assert_eq!((app.reach, app.port, app.command.as_deref(), app.url.as_deref()), (true, Some(443), Some("https://wiki.home.example"), None));
    // Never opened up by a registration.
    let opened = f.cp.register(&anns, None, &RegisterTunnel { id: Some(wiki.id.clone()), ..site(Some("wiki.home.example"), Some(Visibility::Public)) });
    assert!(opened.unwrap_err().is(ErrorCode::InvalidRequest));

    // (b) Asked for by the machine, under the base domain.
    let notes = f.cp.register(&second, None, &RegisterTunnel { name: Some("notes".into()), ..site(None, Some(Visibility::ClientOnly)) }).unwrap();
    assert_eq!((notes.hostname.as_str(), notes.visibility), ("notes.t.example.test", Some(Visibility::ClientOnly)));
    assert!(f.data.lookup("notes.t.example.test").is_some_and(|r| r.up_only) && f.data.table().by_connect.contains_key("notes"));
    let kept = f.cp.register(&second, None, &RegisterTunnel { id: Some(notes.id.clone()), ..site(None, None) }).unwrap();
    assert_eq!(kept.visibility, Some(Visibility::ClientOnly), "asked nothing, it keeps its level");
    for open in [Visibility::Private, Visibility::Public] {
        let e = f.cp.register(&second, None, &RegisterTunnel { id: Some(notes.id.clone()), ..site(None, Some(open)) }).unwrap_err();
        assert!(e.is(ErrorCode::PublicNotAllowed), "{open:?}: {e:?}");
    }
    // A website asked nothing stays as it was: signed in to from anywhere, in no connect list.
    let plain = f.cp.register(&second, None, &RegisterTunnel { name: Some("plain".into()), ..site(None, Some(Visibility::Private)) }).unwrap();
    assert_eq!(plain.visibility, Some(Visibility::Private));
    assert!(!f.data.lookup("plain.t.example.test").unwrap().up_only && !f.data.table().by_connect.contains_key("plain"));
    // Refused with the reason: under a public registration, and for anything but a website.
    let e = f.cp.register(&third, None, &site(Some("shop.app.t.example.test"), Some(Visibility::ClientOnly))).unwrap_err();
    assert!(e.is(ErrorCode::InvalidRequest) && e.message.contains("public DNS"), "{e:?}");
    let port = RegisterTunnel { kind: Kind::Tcp, target: "tcp://127.0.0.1:5432".into(), ..site(None, Some(Visibility::ClientOnly)) };
    assert!(f.cp.register(&third, None, &port).unwrap_err().is(ErrorCode::InvalidRequest));

    // Changed by name, without its hostname, it is where it is: its tags change and it stays reached
    // only through `up`; `--public` is still refused.
    f.cp.create_tag(&admin, "team:b", "", true).unwrap();
    f.cp.set_user_tags(&admin, &ann.id, &["team:b".to_string()]).unwrap();
    let by_name = |visibility, tags: &[&str]| RegisterTunnel { name: Some("wiki".into()), tags: tags.iter().map(|t| t.to_string()).collect(), ..site(None, Some(visibility)) };
    let retagged = f.cp.register(&anns, None, &by_name(Visibility::Private, &["team:b"])).unwrap();
    assert_eq!((retagged.id.as_str(), retagged.created, retagged.visibility), (wiki.id.as_str(), false, Some(Visibility::ClientOnly)));
    assert!(retagged.tags.contains(&"team:b".to_string()) && f.data.lookup("wiki.home.example").is_some_and(|r| r.up_only), "{retagged:?}");
    let e = f.cp.register(&anns, None, &by_name(Visibility::Public, &[])).unwrap_err();
    assert!(e.is(ErrorCode::InvalidRequest) && e.message.contains("private hostname"), "{e:?}");
    // An exact registration over it under the wildcard: public is refused, saying why; private keeps
    // it as it is.
    let e = f.cp.create_hostname(&admin, "wiki.home.example", Some(&ann.id), None, false).unwrap_err();
    assert!(e.is(ErrorCode::InvalidRequest) && e.message.contains("reached only through magicpipes up"), "{e:?}");
    f.cp.create_hostname(&admin, "wiki.home.example", Some(&ann.id), None, true).unwrap();
    assert!(f.data.lookup("wiki.home.example").is_some_and(|r| r.up_only) && f.cp.tunnel(&admin, &wiki.id).is_some());

    // An agent before protocol 17 is never sent the word: not for a new website, nor an existing one.
    let (x, y) = tokio::io::duplex(1 << 16);
    let (handle, _) = mux::spawn(x, Mode::Server);
    let _peer = mux::spawn(y, Mode::Client);
    f.cp.attach_session(&anns, handle, "127.0.0.1:1".parse().unwrap(), 16, None);
    let e = f.cp.register(&anns, None, &RegisterTunnel { id: Some(wiki.id.clone()), ..site(Some("wiki.home.example"), None) }).unwrap_err();
    assert!(e.is(ErrorCode::AgentOutdated), "{e:?}");
    assert!(f.cp.register(&anns, None, &site(Some("blog.home.example"), None)).unwrap_err().is(ErrorCode::AgentOutdated));
}

/// Step 15d-2, on the data path, with no clock: a request on a connection through `up` counts against
/// the reaching computer's share of the agent's streams (the address `connect` found), so with that
/// share used up it is refused at once; on the public listener the same website answers as a name
/// nobody has and takes nothing from the agent; and on the inner connection another host, a person
/// without access and a pass from before "sign out everywhere" get what a name nobody has gets.
#[tokio::test]
async fn an_inner_request_counts_against_the_computer_that_reached_it() {
    use std::net::{IpAddr, SocketAddr};

    use http_body_util::BodyExt;
    use magicpipes_core::mux::{self, MAX_DATA_STREAMS_PER_CLIENT, Mode};
    use magicpipes_core::proto::Visibility;

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    use crate::data::connect::{Person, Through};
    use crate::listen::{ConnInfo, ConnLimits};
    let f = fixture();
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
    let anns = f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id;
    let notes = f.cp.register(&anns, None, &RegisterTunnel { visibility: Some(Visibility::ClientOnly), ..http("notes") }).unwrap();
    let (x, y) = tokio::io::duplex(1 << 16);
    let (handle, _) = mux::spawn(x, Mode::Server);
    let _agent = mux::spawn(y, Mode::Client);
    f.cp.attach_session(&anns, handle, "127.0.0.1:1".parse().unwrap(), magicpipes_core::proto::PROTOCOL_VERSION, None);
    let route = f.data.lookup(&notes.hostname).unwrap();
    let session = route.agent.as_ref().unwrap().pick().unwrap().clone();
    let (reaching, elsewhere): (IpAddr, IpAddr) = ("10.0.0.9".parse().unwrap(), "10.0.0.10".parse().unwrap());
    // The reaching computer's share, used up.
    let held: Vec<_> = (0..MAX_DATA_STREAMS_PER_CLIENT).map(|_| session.client_use(reaching).unwrap()).collect();
    assert!(session.client_use(reaching).is_none() && session.client_use(elsewhere).is_some());

    let now = magicpipes_core::unix_now();
    let person = |id: &str, issued_at: i64| Person { user_id: id.into(), issued_at, expires_at: now + 3600 };
    // One request on a connection, as the public listener (`through: None`, at the name asked for)
    // or through `up` (at the website's) serves it.
    let ask = async |through: Option<Through>, host: &str| {
        let sni = if through.is_some() { notes.hostname.clone() } else { host.to_string() };
        let conn = Arc::new(ConnInfo {
            peer: SocketAddr::new(elsewhere, 4433),
            sni: Some(sni),
            limits: Arc::new(ConnLimits::holding(())),
            through: through.map(Arc::new),
        });
        let dp = f.data.clone();
        let (client, server) = tokio::io::duplex(1 << 16);
        let svc = hyper::service::service_fn(move |req| crate::data::proxy::handle(dp.clone(), conn.clone(), req));
        tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(server), svc));
        let (mut sender, c) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(client)).await.unwrap();
        tokio::spawn(c);
        let req = http::Request::get("/").header(http::header::HOST, host).body(http_body_util::Empty::<bytes::Bytes>::new()).unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let code = resp.headers().get(magicpipes_core::proto::ERROR_HEADER).map(|v| v.to_str().unwrap().to_string());
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (code, body)
    };
    let through = |p: Person| Some(Through { person: p, tunnel_id: notes.id.clone(), client: reaching });
    let streams = session.data_streams();

    // Through `up`, Ann: refused for the reaching computer's share, not the connection's address.
    assert_eq!(ask(through(person(&ann.id, now)), &notes.hostname).await.0.as_deref(), Some("agent_busy"));
    // On the public listener: a name nobody has, and nothing asked of the agent.
    let nobody = ask(None, "nobody.t.example.test").await;
    assert_eq!(nobody.0.as_deref(), Some("tunnel_not_found"));
    assert_eq!(ask(None, &notes.hostname).await, nobody);
    // Through `up`: Bob has no tag that lets him in, and Ann's pass from before signing out everywhere.
    let unknown_inside = ask(through(person(&ann.id, now)), "nobody.t.example.test").await;
    assert_eq!(unknown_inside.0.as_deref(), Some("misdirected_request"), "never another host on it");
    assert_eq!(ask(through(person(&bob.id, now)), &notes.hostname).await, nobody);
    let ann_now = Principal::User { id: ann.id.clone(), role: Role::Member, tags: ann.personal_tag.clone().into_iter().collect() };
    f.cp.logout_everywhere(&ann_now).unwrap();
    assert_eq!(ask(through(person(&ann.id, now - 5)), &notes.hostname).await, nobody);
    assert_eq!(session.data_streams(), streams, "nothing was opened on the agent's session");
    drop(held);
}

/// Rule 4 of step 15d-2: a website on a private name needs a certificate the server can present
/// without a public check. Nothing is ordered for it on demand.
#[tokio::test]
async fn a_private_website_needs_a_certificate_without_a_public_check() {
    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    // ACME, at an address nothing answers: nothing here leaves this computer. The development CA
    // vouches only for the server's own names, so it is no source for a private one.
    let acme = "mode = \"acme\"\nacme_directory = \"https://127.0.0.1:9/directory\"";
    let authority = "[[tls.authorities]]\ndomain = \"home.example\"";
    for (tls, ok) in [(acme.to_string(), false), (format!("{acme}\n{authority}"), true), ("mode = \"dev-ca\"".into(), false), (format!("mode = \"dev-ca\"\n{authority}"), true)] {
        let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let f = fixture_tls(dir, "mgmt.example.test", &tls, "");
        let admin = Principal::AdminToken;
        let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
        let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
        let anns = f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id;
        f.cp.create_hostname(&admin, "*.home.example", Some(&ann.id), None, true).unwrap();
        let got = f.cp.register(&anns, None, &RegisterTunnel { name: None, hostname: Some("wiki.home.example".into()), ..http("x") });
        match got {
            Ok(t) => assert!(ok, "accepted without a certificate source: {t:?}"),
            Err(e) => assert!(!ok && e.is(ErrorCode::Unsupported) && e.message.contains("[tls.dns01]"), "{e:?}"),
        }
        // A port on it needs no certificate either way.
        let port = RegisterTunnel { name: None, kind: magicpipes_core::proto::Kind::Tcp, target: "tcp://127.0.0.1:5432".into(), hostname: Some("db.home.example".into()), ..http("x") };
        f.cp.register(&anns, None, &port).unwrap();
    }
}

/// Review of step 15d-2: a name on a private registration is never sent to a public CA, whatever asks
/// for its certificate. A website there covered by a brought certificate, once that is removed, gets
/// a failed status with the reason and no order or order slot, through `refresh` and the periodic
/// `ensure` too; the same name on a public registration orders.
#[tokio::test]
async fn a_private_name_is_never_ordered_from_a_public_ca() {
    use crate::authz::Role;
    use crate::certs::CertStatus;
    use crate::control::EnrollmentOptions;
    // ACME, at an address nothing answers. The test runs on one thread, so an order started by a
    // call shows (`ordering`) before it can fail.
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fixture_tls(dir, "mgmt.example.test", "mode = \"acme\"\nacme_directory = \"https://127.0.0.1:9/directory\"", "");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
    let anns = f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id;
    f.cp.create_hostname(&admin, "*.home.example", Some(&ann.id), None, true).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["*.home.example".to_string()]).unwrap();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(90);
    let Ok(brought) = f.cp.certs.add_provided(&params.self_signed(&key).unwrap().pem(), &key.serialize_pem()) else { panic!("refused") };
    let wiki = RegisterTunnel { name: None, hostname: Some("wiki.home.example".into()), ..http("x") };
    f.cp.register(&anns, None, &wiki).unwrap();
    assert_eq!(f.cp.certs.ordering("wiki.home.example"), (false, 2));

    assert!(f.cp.certs.remove_provided(&brought.id).unwrap());
    f.cp.refresh();
    f.cp.ensure_certificates();
    f.cp.certs.ensure("wiki.home.example");
    f.cp.register(&anns, None, &wiki).unwrap();
    tokio::task::yield_now().await;
    assert_eq!(f.cp.certs.ordering("wiki.home.example"), (false, 2), "no order, and no slot taken");
    match f.cp.certs.status("wiki.home.example") {
        CertStatus::Failed(m) => assert!(m.contains("private name") && m.contains("[tls.dns01]"), "{m}"),
        other => panic!("{other:?}"),
    }

    // The same name, registered public once the private one is gone: ordered.
    assert!(f.cp.delete_hostname(&admin, "*.home.example").unwrap());
    f.cp.create_hostname(&admin, "wiki.home.example", Some(&ann.id), None, false).unwrap();
    assert!(f.cp.certs.ordering("wiki.home.example").0, "a public name is ordered");
}

/// Review of step 15d-2, with no clock: a long-lived connection (a response body, an upgraded
/// connection) goes on only on the side the website is reached from now. One opened on a public
/// listener ends when the website turns reached only through `up`, and one through `up` is admitted
/// only while it is.
#[tokio::test]
async fn a_connection_ends_when_its_side_no_longer_reaches_the_website() {
    use magicpipes_core::proto::Visibility;

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture();
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
    let anns = f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id;
    let notes = f.cp.register(&anns, None, &RegisterTunnel { visibility: Some(Visibility::Private), ..http("notes") }).unwrap();
    let (now, client) = (magicpipes_core::unix_now(), "10.0.0.9".parse().unwrap());
    let admitted = |through| f.data.still_admitted(&notes.hostname, Some((&ann.id, now)), client, through);
    assert!(admitted(false) && !admitted(true), "signed in to from anywhere");
    let narrowed = RegisterTunnel { id: Some(notes.id.clone()), visibility: Some(Visibility::ClientOnly), ..http("notes") };
    assert_eq!(f.cp.register(&anns, None, &narrowed).unwrap().visibility, Some(Visibility::ClientOnly));
    assert!(!admitted(false) && admitted(true), "reached only through up");
}

/// Review of step 15d-2: a website reached only through `magicpipes up` has nothing to check from
/// outside. A probe's report for it is not kept and opens no alert (an older probe still sends one),
/// a result kept from before it turned so is dropped, and the tunnel JSON says `"up_only": true`
/// so a newer probe skips it. A protected website's report is still kept and alerts after two.
#[tokio::test]
async fn a_website_reached_only_through_up_is_not_checked_from_outside() {
    use magicpipes_core::proto::Visibility;

    use super::alerts::Rule;
    use super::outside::ProbeResult;
    let f = fixture();
    let admin = Principal::AdminToken;
    let a = f.agent("a");
    let notes = f.cp.register(&a, None, &RegisterTunnel { visibility: Some(Visibility::Private), ..http("notes") }).unwrap();
    let wiki = f.cp.register(&a, None, &RegisterTunnel { visibility: Some(Visibility::ClientOnly), ..http("wiki") }).unwrap();
    let json = |id: &str| serde_json::to_value(f.cp.tunnel(&admin, id).unwrap()).unwrap();
    assert_eq!((json(&wiki.id).get("up_only").cloned(), json(&notes.id).get("up_only")), (Some(serde_json::json!(true)), None), "only when true");
    let failed = |id: &str| ProbeResult { tunnel: id.to_string(), ok: false, said: "no DNS".into() };
    let outside_alerts = || f.cp.alerts(&admin).into_iter().filter(|a| a.rule == Rule::OutsideFailing).map(|a| a.subject).collect::<Vec<_>>();
    for _ in 0..2 {
        assert_eq!(f.cp.report_outside(&admin, vec![failed(&notes.id), failed(&wiki.id)]).unwrap(), 1, "the protected one only");
    }
    // An alert opens after `OPEN_AFTER` samples that find it, and closes after `CLOSE_AFTER` that don't.
    let now = magicpipes_core::unix_now();
    for i in 0..super::alerts::OPEN_AFTER {
        f.cp.judge(now + i64::from(i));
    }
    assert!(f.cp.outside_result(&wiki.id).is_none());
    assert_eq!(outside_alerts(), vec![format!("tunnel:{}", notes.id)]);

    // Turned reached only through `up`: what was kept goes, and so does the alert.
    let narrowed = RegisterTunnel { id: Some(notes.id.clone()), visibility: Some(Visibility::ClientOnly), ..http("notes") };
    f.cp.register(&a, None, &narrowed).unwrap();
    f.cp.judge(now + 10);
    assert!(f.cp.outside_result(&notes.id).is_none(), "dropped at the next sample");
    for i in 1..super::alerts::CLOSE_AFTER {
        f.cp.judge(now + 10 + i64::from(i));
    }
    assert!(outside_alerts().is_empty());
}

/// A tunnel's name is one per server, and a private name's first label needn't be: `db.home.example`
/// and `db.work.example` both exist, named as a website on a hostname is (`--name`, else the first
/// label when free, else a made-up name). An SSH machine and a desktop on a private name are reached
/// only through `magicpipes up`: published where only the connect upgrade looks, shown at their name
/// and usual port, and refused by browser terminals and desktops as a name nobody has.
#[tokio::test]
async fn private_names_share_first_labels_and_answer_only_up() {
    use magicpipes_core::proto::Kind;

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture_in(fixture().stop(), "[ssh]\nlisten = \"127.0.0.1:0\"");
    // Browser terminals are on, as where the gateway runs: without their authority no name gets one.
    f.data.set_ssh_ca(magicpipes_core::sshcert::new_key("test").unwrap());
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    // Her machines (the fixture lets each have two tunnels).
    let machine = || {
        let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
        f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id
    };
    let (anns, second, third, fourth) = (machine(), machine(), machine(), machine());
    for w in ["*.home.example", "*.work.example"] {
        f.cp.create_hostname(&admin, w, Some(&ann.id), None, true).unwrap();
    }
    let on = |kind: Kind, host: &str, name: Option<&str>| RegisterTunnel { name: name.map(str::to_string), kind, target: "tcp://127.0.0.1:5432".into(), hostname: Some(host.into()), ..http("x") };
    let home = f.cp.register(&anns, None, &on(Kind::Tcp, "db.home.example", None)).unwrap();
    let work = f.cp.register(&anns, None, &on(Kind::Tcp, "db.work.example", None)).unwrap();
    assert_eq!(home.name, "db");
    assert!(work.name != "db" && work.hostname == "db.work.example" && work.public_url == "db.work.example:5432", "{work:?}");
    let named = f.cp.register(&second, None, &on(Kind::Tcp, "pg.work.example", Some("orders"))).unwrap();
    assert_eq!((named.name.as_str(), named.hostname.as_str()), ("orders", "pg.work.example"), "--name is kept");
    let shell = f.cp.register(&second, None, &RegisterTunnel { target: "127.0.0.1:22".into(), ..on(Kind::Ssh, "box.home.example", Some("shell")) }).unwrap();
    let pc = f.cp.register(&third, None, &RegisterTunnel { target: "127.0.0.1:3389".into(), ..on(Kind::Rdp, "pc.work.example", None) }).unwrap();
    assert_eq!((shell.public_url.as_str(), pc.public_url.as_str()), ("box.home.example:22", "pc.work.example:3389"), "no ssh -J, no browser desktop");

    // Published where only the connect upgrade looks: not where the gateway and browser
    // terminals look, and marked for browser desktops.
    let table = f.data.table();
    assert!(!table.by_ssh.contains_key("shell"), "the gateway's jump, its list and browser terminals read by_ssh");
    assert!(matches!(table.by_connect.get("shell"), Some((Kind::Ssh, r)) if r.up_only));
    assert!(matches!(table.by_connect.get("pc"), Some((Kind::Rdp, r)) if r.up_only));
    assert!(matches!(table.by_connect.get("db"), Some((Kind::Tcp, r)) if r.up_only));
    // The control: an SSH machine and a desktop under the base domain are where they always were.
    let gw = f.cp.register(&third, None, &RegisterTunnel { name: Some("gw-box".into()), kind: Kind::Ssh, target: "127.0.0.1:22".into(), ..http("x") }).unwrap();
    let desk = f.cp.register(&fourth, None, &RegisterTunnel { name: Some("desk".into()), kind: Kind::Rdp, target: "127.0.0.1:3389".into(), ..http("x") }).unwrap();
    let table = f.data.table();
    assert!(table.by_ssh.contains_key("gw-box") && matches!(table.by_connect.get("desk"), Some((_, r)) if !r.up_only));
    assert!(gw.public_url.starts_with("ssh -J ") && desk.public_url.ends_with("/desktop/desk"), "{gw:?} {desk:?}");

    // Browser terminals and desktops: as for a name nobody has.
    let her = Principal::User { id: ann.id.clone(), role: Role::Member, tags: ann.personal_tag.clone().into_iter().collect() };
    assert!(f.cp.desktop(&her, "desk").is_some(), "the control");
    assert!(f.cp.terminal(&her, "gw-box").is_some(), "the control: a protected machine has a terminal");
    assert_eq!((f.cp.terminal(&her, "shell").is_none(), f.cp.terminal(&her, "ghost").is_none()), (true, true));
    assert_eq!((f.cp.desktop(&her, "pc").is_none(), f.cp.desktop(&her, "ghost").is_none()), (true, true));
    // Apps: an address to copy, nothing to open.
    let apps = f.cp.apps(&her);
    let app = |n: &str| apps.iter().find(|a| a.name == n).unwrap();
    assert_eq!((app("shell").url.as_deref(), app("shell").command.as_deref()), (None, Some("box.home.example:22")));
    assert_eq!((app("pc").url.as_deref(), app("pc").command.as_deref()), (None, Some("pc.work.example:3389")));
    assert!(app("desk").url.is_some());
    // The tunnel views say so too.
    let views = f.cp.tunnels(&her);
    let view = |n: &str| views.iter().find(|t| t.name == n).unwrap();
    assert!(view("shell").up_only && view("pc").up_only && !view("desk").up_only && !view("gw-box").up_only);
}

/// Protocol 18: an SSH machine or a desktop under the server's own domain whose machine asks for it
/// is reached only through `magicpipes up`, as one on a private name is. It is told so in the word
/// a website is, published where only the connect upgrade looks, refused by the gateway's table and
/// by browser terminals and desktops as a name nobody has, never opened again in place, and never
/// given to an agent that doesn't know it. A port is never marked.
#[tokio::test]
async fn a_machine_kept_private_answers_only_up() {
    use magicpipes_core::mux::{self, Mode};
    use magicpipes_core::proto::{Kind, Visibility};

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture_in(fixture().stop(), "[ssh]\nlisten = \"127.0.0.1:0\"");
    // Browser terminals are on, as where the gateway runs: without their authority no name gets one.
    f.data.set_ssh_ca(magicpipes_core::sshcert::new_key("test").unwrap());
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let machine = || {
        let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
        f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id
    };
    let (first, second, third, fourth) = (machine(), machine(), machine(), machine());
    let of = |kind: Kind, name: &str, level: Option<Visibility>| {
        let target = match kind {
            Kind::Ssh => "127.0.0.1:22",
            Kind::Rdp => "127.0.0.1:3389",
            _ => "127.0.0.1:5900",
        };
        RegisterTunnel { name: Some(name.into()), kind, target: target.into(), visibility: level, ..http("x") }
    };
    let private = Some(Visibility::ClientOnly);

    // Asked for when it is made: told so, and shown where `up` puts it, not as `ssh -J` or a page.
    let shell = f.cp.register(&first, None, &of(Kind::Ssh, "shell", private)).unwrap();
    let pc = f.cp.register(&first, None, &of(Kind::Rdp, "pc", private)).unwrap();
    let pi = f.cp.register(&second, None, &of(Kind::Vnc, "pi", private)).unwrap();
    for (t, at) in [(&shell, "shell.t.example.test:22"), (&pc, "pc.t.example.test:3389"), (&pi, "pi.t.example.test:5900")] {
        assert_eq!((t.visibility, t.public_url.as_str(), t.created), (Some(Visibility::ClientOnly), at, true), "{t:?}");
    }
    // The controls: protected ones, where they always were.
    let gw = f.cp.register(&second, None, &of(Kind::Ssh, "gw-box", None)).unwrap();
    let desk = f.cp.register(&third, None, &of(Kind::Rdp, "desk", Some(Visibility::Private))).unwrap();
    assert_eq!((gw.visibility, desk.visibility), (Some(Visibility::Private), Some(Visibility::Private)));
    assert!(gw.public_url.starts_with("ssh -J ") && desk.public_url.ends_with("/desktop/desk"), "{gw:?} {desk:?}");

    let table = f.data.table();
    assert!(!table.by_ssh.contains_key("shell") && table.by_ssh.contains_key("gw-box"), "the gateway's jump, its list and browser terminals read by_ssh");
    assert!(matches!(table.by_connect.get("shell"), Some((Kind::Ssh, r)) if r.up_only));
    assert!(matches!(table.by_connect.get("pc"), Some((Kind::Rdp, r)) if r.up_only));
    assert!(matches!(table.by_connect.get("pi"), Some((Kind::Vnc, r)) if r.up_only));
    assert!(matches!(table.by_connect.get("desk"), Some((Kind::Rdp, r)) if !r.up_only));

    // Browser terminals and desktops: as for a name nobody has.
    let her = Principal::User { id: ann.id.clone(), role: Role::Member, tags: ann.personal_tag.clone().into_iter().collect() };
    assert!(f.cp.desktop(&her, "desk").is_some(), "the control");
    assert!(f.cp.terminal(&her, "gw-box").is_some(), "the control: a protected machine has a terminal");
    assert_eq!((f.cp.terminal(&her, "shell").is_none(), f.cp.terminal(&her, "ghost").is_none()), (true, true));
    assert_eq!((f.cp.desktop(&her, "pc").is_none(), f.cp.desktop(&her, "pi").is_none(), f.cp.desktop(&her, "ghost").is_none()), (true, true, true));
    // Apps and the tunnel views: an address to copy, nothing to open, and the word private.
    let apps = f.cp.apps(&her);
    let app = |n: &str| apps.iter().find(|a| a.name == n).unwrap();
    assert_eq!((app("shell").url.as_deref(), app("shell").command.as_deref(), app("shell").level, app("shell").reach), (None, Some("shell.t.example.test:22"), "private", true));
    assert_eq!((app("pi").url.as_deref(), app("pi").command.as_deref(), app("pi").level), (None, Some("pi.t.example.test:5900"), "private"));
    // The controls: a jump command, or a terminal where the CA is on, and a page to open.
    assert!(app("gw-box").level == "protected" && app("gw-box").command.as_deref().is_none_or(|c| c.starts_with("ssh -J ")));
    assert!(app("desk").url.is_some() && app("desk").level == "protected");
    let views = f.cp.tunnels(&her);
    let view = |n: &str| views.iter().find(|t| t.name == n).unwrap();
    assert!(view("shell").up_only && view("pc").up_only && view("pi").up_only && !view("desk").up_only && !view("gw-box").up_only);
    assert_eq!((view("shell").level, view("gw-box").level), ("private", "protected"));

    // Asked nothing, or with other tags, it keeps its level; asked to be behind the gateway again,
    // it is refused: never opened wider in place.
    let again = f.cp.register(&first, None, &RegisterTunnel { id: Some(shell.id.clone()), ..of(Kind::Ssh, "shell", None) }).unwrap();
    assert_eq!((again.created, again.visibility), (false, Some(Visibility::ClientOnly)));
    let e = f.cp.register(&first, None, &RegisterTunnel { id: Some(shell.id.clone()), ..of(Kind::Ssh, "shell", Some(Visibility::Private)) }).unwrap_err();
    assert!(e.is(ErrorCode::PublicNotAllowed) && e.message.contains("remove it first") && e.message.contains("SSH gateway"), "{e:?}");
    assert!(!f.data.table().by_ssh.contains_key("shell"), "and it stayed where it was");
    assert!(f.cp.register(&first, None, &RegisterTunnel { id: Some(pc.id.clone()), ..of(Kind::Rdp, "pc", Some(Visibility::Public)) }).is_err(), "never public");

    // A protected one is narrowed in place: out of the gateway's table and the browser at once.
    let narrowed = f.cp.register(&second, None, &RegisterTunnel { id: Some(gw.id.clone()), ..of(Kind::Ssh, "gw-box", private) }).unwrap();
    assert_eq!((narrowed.id.as_str(), narrowed.created, narrowed.visibility), (gw.id.as_str(), false, Some(Visibility::ClientOnly)));
    let table = f.data.table();
    assert!(!table.by_ssh.contains_key("gw-box") && matches!(table.by_connect.get("gw-box"), Some((Kind::Ssh, r)) if r.up_only));
    assert!(f.cp.terminal(&her, "gw-box").is_none());
    let narrowed = f.cp.register(&third, None, &RegisterTunnel { id: Some(desk.id.clone()), ..of(Kind::Rdp, "desk", private) }).unwrap();
    assert_eq!(narrowed.visibility, Some(Visibility::ClientOnly));
    assert!(f.cp.desktop(&her, "desk").is_none() && matches!(f.data.table().by_connect.get("desk"), Some((Kind::Rdp, r)) if r.up_only));

    // A port is never marked: one without a public port is reached so already.
    let port = RegisterTunnel { name: Some("db".into()), kind: Kind::Tcp, target: "tcp://127.0.0.1:5432".into(), visibility: private, ..http("x") };
    let e = f.cp.register(&fourth, None, &port).unwrap_err();
    assert!(e.is(ErrorCode::InvalidRequest) && e.message.contains("no public port"), "{e:?}");

    // The mark is kept across a restart, and the tunnel with it.
    let f = fixture_in(f.stop(), "[ssh]\nlisten = \"127.0.0.1:0\"");
    let table = f.data.table();
    assert!(!table.by_ssh.contains_key("shell") && !table.by_ssh.contains_key("gw-box"));
    assert!(matches!(table.by_connect.get("shell"), Some((Kind::Ssh, r)) if r.up_only) && matches!(table.by_connect.get("pi"), Some((Kind::Vnc, r)) if r.up_only));

    // An agent before protocol 18 is never given one: not a new one, nor one it had.
    let (x, y) = tokio::io::duplex(1 << 16);
    let (handle, _) = mux::spawn(x, Mode::Server);
    let _peer = mux::spawn(y, Mode::Client);
    f.cp.attach_session(&fourth, handle, "127.0.0.1:1".parse().unwrap(), 17, None);
    let e = f.cp.register(&fourth, None, &of(Kind::Ssh, "late", private)).unwrap_err();
    assert!(e.is(ErrorCode::AgentOutdated) && e.message.contains("SSH machine"), "{e:?}");
    let (x, y) = tokio::io::duplex(1 << 16);
    let (handle, _) = mux::spawn(x, Mode::Server);
    let _peer2 = mux::spawn(y, Mode::Client);
    f.cp.attach_session(&second, handle, "127.0.0.1:1".parse().unwrap(), 17, None);
    let e = f.cp.register(&second, None, &RegisterTunnel { id: Some(pi.id.clone()), ..of(Kind::Vnc, "pi", None) }).unwrap_err();
    assert!(e.is(ErrorCode::AgentOutdated) && e.message.contains("desktop"), "{e:?}");
    // One that isn't marked, it is given as before.
    assert!(f.cp.register(&fourth, None, &of(Kind::Ssh, "plain", None)).is_ok());

    // A server with no gateway takes an SSH machine kept to `up`, which never passes through one,
    // and no other: not a protected one, and not the private one opened to a gateway it lacks.
    let f = fixture();
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
    let hers = f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id;
    for protected in [None, Some(Visibility::Private)] {
        let e = f.cp.register(&hers, None, &of(Kind::Ssh, "gw-box", protected)).unwrap_err();
        assert!(e.is(ErrorCode::SshDisabled) && e.message.contains("--private"), "{e:?}");
    }
    let shell = f.cp.register(&hers, None, &of(Kind::Ssh, "shell", private)).unwrap();
    assert_eq!((shell.visibility, shell.public_url.as_str()), (Some(Visibility::ClientOnly), "shell.t.example.test:22"));
    assert!(matches!(f.data.table().by_connect.get("shell"), Some((Kind::Ssh, r)) if r.up_only) && f.data.table().by_ssh.is_empty());
    assert!(f.cp.register(&hers, None, &RegisterTunnel { id: Some(shell.id.clone()), ..of(Kind::Ssh, "shell", None) }).is_ok(), "asked nothing, it stays");
    let e = f.cp.register(&hers, None, &RegisterTunnel { id: Some(shell.id.clone()), ..of(Kind::Ssh, "shell", Some(Visibility::Private)) }).unwrap_err();
    assert!(e.is(ErrorCode::PublicNotAllowed), "{e:?}");
}

#[tokio::test]
async fn ports_outside_the_range_stay_closed() {
    use magicpipes_core::proto::Kind;
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let ports = format!("[ports]\nrange = \"{port}-{port}\"\nbind = \"127.0.0.1\"");
    let f = fixture_in(fixture().stop(), &ports);
    let agent = f.agent("db");
    f.cp.register(&agent, None, &public_port("db")).unwrap();
    assert!(f.data.lookup_port(Kind::Tcp, port).is_some());
    // The operator turns raw ports off and restarts: the port is not opened again.
    let f = fixture_in(f.stop(), "");
    assert!(f.data.lookup_port(Kind::Tcp, port).is_none());
}

#[tokio::test]
async fn a_taken_port_names_its_tunnel_only_to_its_own_agent() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let f = fixture_in(fixture().stop(), &format!("[ports]\nrange = \"{port}-{port}\"\nbind = \"127.0.0.1\""));
    let (a, b) = (f.agent("a"), f.agent("b"));
    let at = |name: &str| RegisterTunnel { remote_port: Some(port), ..public_port(name) };
    f.cp.register(&a, None, &at("secret-db")).unwrap();
    let theirs = f.cp.register(&b, None, &at("mine")).unwrap_err();
    assert!(theirs.is(ErrorCode::PortUnavailable) && !theirs.message.contains("secret-db"), "{theirs:?}");
    let own = f.cp.register(&a, None, &at("second")).unwrap_err();
    assert!(own.is(ErrorCode::PortUnavailable) && own.message.contains("'secret-db'"), "{own:?}");
}

/// A TCP tunnel open to anyone, as an agent asks for one with `--allow-any`.
fn public_port(name: &str) -> RegisterTunnel {
    use magicpipes_core::proto::{Kind, Visibility};
    RegisterTunnel { kind: Kind::Tcp, target: "tcp://127.0.0.1:5432".into(), visibility: Some(Visibility::Public), ..http(name) }
}

/// Waits until a closed port listener's task has let go of its socket.
async fn let_go(port: u16) {
    for _ in 0..200 {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_private_port_tunnel_has_no_port() {
    use magicpipes_core::proto::{Kind, Visibility};
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let f = fixture_in(fixture().stop(), &format!("[ports]\nrange = \"{port}-{port}\"\nbind = \"127.0.0.1\""));
    // Before the server has users, a machine's tunnels are public by default.
    let agent = f.agent("svc");
    let open = f.cp.register(&agent, None, &public_port("db")).unwrap();
    assert_eq!(open.public_port, Some(port));
    // Made private, it gives its port back, and the port closes.
    let private = |name: &str| RegisterTunnel { visibility: Some(Visibility::Private), ..public_port(name) };
    let closed = f.cp.register(&agent, None, &private("db")).unwrap();
    assert_eq!((closed.id.as_str(), closed.public_port, closed.public_url.clone()), (open.id.as_str(), None, format!("{}:5432", closed.hostname)));
    assert!(f.data.lookup_port(Kind::Tcp, port).is_none());
    // A registration can't make it public again: the machine removes it and adds it anew.
    let_go(port).await;
    assert!(f.cp.register(&agent, None, &public_port("db")).unwrap_err().is(ErrorCode::PublicNotAllowed));
    assert!(f.data.lookup_port(Kind::Tcp, port).is_none());
    // The range's one port is free for another tunnel.
    let other = f.cp.register(&agent, None, &public_port("db1")).unwrap();
    assert_eq!(other.public_port, Some(port));
    f.cp.unregister(&agent, None, &other.id).unwrap();
    let_go(port).await;

    // Nothing that applies to a public port goes with a private one.
    let with_port = RegisterTunnel { remote_port: Some(port), ..private("db2") };
    assert!(f.cp.register(&agent, None, &with_port).unwrap_err().is(ErrorCode::InvalidRequest));
    let with_list = RegisterTunnel { allow: vec!["10.0.0.0/8".into()], ..private("db3") };
    assert!(f.cp.register(&agent, None, &with_list).unwrap_err().is(ErrorCode::InvalidRequest));
    // A current agent without --allow-cidr, --allow-any or --private: public by default, so it's
    // asked which. An allow-list alone means public.
    let nothing = RegisterTunnel { visibility: None, ..public_port("db4") };
    assert!(f.cp.register(&agent, None, &nothing).unwrap_err().is(ErrorCode::InvalidRequest));
    let listed = RegisterTunnel { allow: vec!["10.0.0.0/8".into()], ..nothing.clone() };
    assert_eq!(f.cp.register(&agent, None, &listed).unwrap().visibility, Some(Visibility::Public));

    // An agent from before private ports: no visibility means public, as it always did, and it
    // can't have a private one.
    let old = f.agent("old");
    let (handle, _) = magicpipes_core::mux::spawn(tokio::io::duplex(1024).0, magicpipes_core::mux::Mode::Server);
    assert!(matches!(f.cp.attach_session(&old, handle, "127.0.0.1:1".parse().unwrap(), 5, None), super::Attached::Yes(_)));
    f.cp.unregister(&agent, None, &f.cp.register(&agent, None, &listed).unwrap().id).unwrap();
    let_go(port).await;
    assert_eq!(f.cp.register(&old, None, &RegisterTunnel { visibility: None, ..public_port("legacy") }).unwrap().visibility, Some(Visibility::Public));
    assert!(f.cp.register(&old, None, &private("legacy2")).unwrap_err().is(ErrorCode::AgentOutdated));
}

#[tokio::test]
async fn members_can_publish_applies_to_enrolled_machines() {
    use magicpipes_core::proto::Visibility;

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture();
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), allow_public: Some(true), ..Default::default() };
    let token = f.cp.create_enrollment(&admin, opts).unwrap();
    let laptop = f.cp.enroll(&EnrollRequest { enrollment_token: token, agent_name: "laptop".into() }).unwrap().agent_id;
    let public = |name: &str| RegisterTunnel { visibility: Some(Visibility::Public), ..http(name) };
    f.cp.register(&laptop, None, &public("before")).unwrap();
    // The administrator turns public tunnels off for members and restarts the server.
    let f = fixture_in(f.stop(), "[users]\nmembers_can_publish = false");
    assert!(f.cp.register(&laptop, None, &public("after")).unwrap_err().is(ErrorCode::PublicNotAllowed));
    let private = RegisterTunnel { visibility: Some(Visibility::Private), ..http("after") };
    assert_eq!(f.cp.register(&laptop, None, &private).unwrap().visibility, Some(Visibility::Private));
}

#[tokio::test]
async fn only_http_tunnels_ask_for_certificates() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let ports = format!("[ports]\nrange = \"{port}-{port}\"\nbind = \"127.0.0.1\"");
    let f = fixture_in(fixture().stop(), &ports);
    let agent = f.agent("a");
    let web = f.cp.register(&agent, None, &http("web")).unwrap();
    assert!(f.cp.cert_status(&agent, &web.hostname, Duration::ZERO).await.is_ok());
    // Asking about a port tunnel's hostname would order a certificate past the daily limit.
    let db = f.cp.register(&agent, None, &public_port("db")).unwrap();
    assert!(f.cp.cert_status(&agent, &db.hostname, Duration::ZERO).await.unwrap_err().is(ErrorCode::NotFound));
}

#[tokio::test]
async fn a_changed_role_takes_effect_at_once() {
    use magicpipes_core::proto::Visibility;

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fixture_in(dir, "[users]\nmembers_can_publish = false");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Admin, Some("correct horse battery")).await.unwrap();
    let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), allow_public: Some(true), ..Default::default() };
    let token = f.cp.create_enrollment(&admin, opts).unwrap();
    let laptop = f.cp.enroll(&EnrollRequest { enrollment_token: token, agent_name: "laptop".into() }).unwrap().agent_id;
    let public = |name: &str| RegisterTunnel { visibility: Some(Visibility::Public), ..http(name) };
    f.cp.register(&laptop, None, &public("before")).unwrap();
    f.cp.update_user(&admin, &ann.id, Some(Role::Member), None).unwrap();
    assert!(f.cp.register(&laptop, None, &public("after")).unwrap_err().is(ErrorCode::PublicNotAllowed));
    f.cp.update_user(&admin, &ann.id, Some(Role::Admin), None).unwrap();
    assert!(f.cp.register(&laptop, None, &public("after")).is_ok());
}

#[tokio::test]
async fn api_tokens_end_when_an_account_is_taken_back() {
    use crate::authz::Role;
    let f = fixture();
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let as_ann = Principal::User { id: ann.id.clone(), role: Role::Member, tags: Vec::new() };
    let as_bob = Principal::User { id: bob.id.clone(), role: Role::Member, tags: Vec::new() };
    let works = |t: &str| f.cp.bearer(t).is_some();

    let (_, one) = f.cp.create_token(&as_ann, "one", None).unwrap();
    let (_, two) = f.cp.create_token(&as_ann, "two", None).unwrap();
    assert!(works(&one) && works(&two));

    // Someone else's account looks like one that doesn't exist.
    assert!(f.cp.revoke_tokens(&as_bob, &ann.id).unwrap_err().is(ErrorCode::NotFound));
    assert!(f.cp.revoke_tokens(&admin, "us_nobody").unwrap_err().is(ErrorCode::NotFound));
    assert!(works(&one));

    // An administrator can revoke them, and so can their owner.
    assert_eq!(f.cp.revoke_tokens(&admin, &ann.id).unwrap(), 2);
    assert!(!works(&one) && !works(&two));
    let (_, three) = f.cp.create_token(&as_ann, "three", None).unwrap();
    assert_eq!(f.cp.revoke_tokens(&as_ann, &ann.id).unwrap(), 1);
    assert!(!works(&three));

    // A password reset takes them too, and leaves other people's alone.
    let (_, four) = f.cp.create_token(&as_ann, "four", None).unwrap();
    let (_, bobs) = f.cp.create_token(&as_bob, "bobs", None).unwrap();
    f.cp.reset_password(&admin, &ann.id).await.unwrap();
    assert!(!works(&four) && works(&bobs));
}

/// SEC-032's 6a (decided after the audit). A connect pass traded for an API token lasts 8 hours,
/// and never past the token's own expiry; it names the token's person and nobody else. A token
/// that has expired, a wrong secret under a real token's id and the admin token get none. The
/// control: the token that never expires gets the whole 8 hours.
#[tokio::test]
async fn an_api_tokens_connect_pass_lasts_eight_hours_and_never_past_its_token() {
    use crate::authz::Role;
    let f = fixture();
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let as_ann = Principal::User { id: ann.id.clone(), role: Role::Member, tags: Vec::new() };
    let (_, token) = f.cp.create_token(&as_ann, "script", None).unwrap();
    let id = token.split_once('.').unwrap().0.to_string();
    let eight_hours = 8 * 3600;

    let now = magicpipes_core::unix_now();
    let (pass, expires_at) = f.cp.connect_pass_for_token(&as_ann, &token).unwrap();
    assert!((now + eight_hours..=now + eight_hours + 5).contains(&expires_at), "8 hours: {}", expires_at - now);
    let person = f.cp.data_plane().connect_person(&pass).expect("the pass is Ann's");
    assert_eq!((person.user_id.as_str(), person.expires_at), (ann.id.as_str(), expires_at));
    // The apps list takes it as Ann, the way a connection does; a cookie or a made-up pass is nobody.
    assert!(matches!(f.cp.pass_principal(&pass), Some(Principal::User { id, .. }) if id == ann.id));
    assert_eq!(f.cp.data_plane().email_of(&ann.id), Some(ann.email.clone()), "whom the list is for");
    assert!(f.cp.pass_principal(&format!("{pass}x")).is_none() && f.cp.pass_principal(&token).is_none());

    // The token ends in ten minutes: so does its pass.
    let db = rusqlite::Connection::open(f.dir.join("db.sqlite")).unwrap();
    let ends = |at: i64| assert_eq!(db.execute("UPDATE api_tokens SET expires_at = ?1 WHERE id = ?2", rusqlite::params![at, id]).unwrap(), 1);
    let now = magicpipes_core::unix_now();
    ends(now + 600);
    let (pass, expires_at) = f.cp.connect_pass_for_token(&as_ann, &token).unwrap();
    assert!((now + 595..=now + 600).contains(&expires_at), "no later than the token: {}", expires_at - now);
    assert_eq!(f.cp.data_plane().connect_person(&pass).map(|p| p.expires_at), Some(expires_at));

    // Nothing for a wrong secret, an expired token, or the admin token.
    assert_eq!(f.cp.connect_pass_for_token(&as_ann, &format!("{id}.not-the-secret")).unwrap_err().code, "unauthenticated");
    ends(magicpipes_core::unix_now() - 1);
    assert_eq!(f.cp.connect_pass_for_token(&as_ann, &token).unwrap_err().code, "unauthenticated");
    assert_eq!(f.cp.connect_pass_for_token(&admin, "anything").unwrap_err().code, "forbidden");
}

/// SEC-009 (decided after the audit). A password reset deletes the enrollment tokens of the account
/// that nobody used yet: the ones that would make a machine of theirs (an administrator's for them
/// included) and the ones they made. Tokens already used, other people's and an administrator's
/// own stay, and so do the account's machines and SSH keys, which `left_after_reset` lists for an
/// administrator and for nobody else. An administrator deletes one of the keys; a member can't.
#[tokio::test]
async fn a_password_reset_deletes_unused_enrollment_tokens_and_lists_what_stays() {
    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture();
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let as_ann = Principal::User { id: ann.id.clone(), role: Role::Member, tags: Vec::new() };
    let as_bob = Principal::User { id: bob.id.clone(), role: Role::Member, tags: Vec::new() };
    let enroll = |token: &str, name: &str| f.cp.enroll(&EnrollRequest { enrollment_token: token.into(), agent_name: name.into() });

    let used = f.cp.create_enrollment(&as_ann, EnrollmentOptions::default()).unwrap();
    let laptop = enroll(&used, "laptop").unwrap().agent_id;
    let kept = f.cp.create_enrollment(&as_ann, EnrollmentOptions::default()).unwrap();
    let for_ann = f.cp.create_enrollment(&admin, EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() }).unwrap();
    let bobs = f.cp.create_enrollment(&as_bob, EnrollmentOptions::default()).unwrap();
    let service = f.cp.create_enrollment(&admin, EnrollmentOptions::default()).unwrap();
    let key = f.cp.add_ssh_key(&as_ann, "laptop key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl laptop").unwrap();

    let reset = f.cp.reset_password(&admin, &ann.id).await.unwrap();
    assert_eq!(reset.enrollment_tokens_deleted, 2, "hers and the one made for her");
    assert!(enroll(&kept, "later").is_err(), "a token she made and nobody used still enrolls");
    assert!(enroll(&for_ann, "later").is_err(), "a token made for a machine of hers still enrolls");
    assert!(enroll(&bobs, "bobs").is_ok(), "the control: Bob's token is his");
    assert!(enroll(&service, "ci").is_ok(), "the control: a service agent's token is nobody's");

    let left = f.cp.left_after_reset(&admin, &ann.id).unwrap();
    assert_eq!(left.machines.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(), [laptop.as_str()], "her machine stays, and only hers is listed");
    assert_eq!(left.ssh_keys.iter().map(|k| k.id.as_str()).collect::<Vec<_>>(), [key.id.as_str()]);
    assert!(!left.machines[0].created_at.is_empty() && !left.ssh_keys[0].created_at.is_empty(), "each says when it was added");
    assert!(f.cp.left_after_reset(&admin, "us_nobody").unwrap_err().is(ErrorCode::NotFound));
    assert!(f.cp.left_after_reset(&as_bob, &ann.id).is_err(), "a member reads another's list");
    assert!(f.cp.left_after_reset(&as_ann, &ann.id).is_err(), "the list is an administrator's");

    assert!(f.cp.delete_ssh_key_of(&as_bob, &ann.id, &key.id).is_err(), "a member deletes another's key");
    assert!(!f.cp.delete_ssh_key_of(&admin, &bob.id, &key.id).unwrap(), "a key is deleted only as its owner's");
    assert!(f.cp.delete_ssh_key_of(&admin, &ann.id, &key.id).unwrap());
    assert!(f.cp.left_after_reset(&admin, &ann.id).unwrap().ssh_keys.is_empty());
    assert!(!f.cp.delete_ssh_key_of(&admin, &ann.id, &key.id).unwrap(), "already gone");
}

/// SEC-007, SEC-012's remainder (decided after the audit). A removed tunnel's name is kept for
/// whoever had it, however it was removed: by its machine, by an administrator, or with the
/// machine when that is revoked. For a person's tunnel that is the person, so another machine of
/// theirs takes the name again and nobody else's does; for a service agent's it is the agent, so
/// once that is revoked nobody takes it. A name that was private comes back only as private,
/// from any of the person's machines. The controls: the holder's own request succeeds.
#[tokio::test]
async fn a_removed_tunnels_name_is_kept_for_whoever_had_it() {
    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    use magicpipes_core::proto::Visibility::{Private, Public};
    let f = fixture_in(fixture().stop(), "max_registrations_per_minute = 0");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let machine_of = |owner: &str, name: &str| {
        let opts = EnrollmentOptions { owner_user_id: Some(owner.to_string()), allow_public: Some(true), ..Default::default() };
        f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: name.into() }).unwrap().agent_id
    };
    let (a1, a2, b1) = (machine_of(&ann.id, "a1"), machine_of(&ann.id, "a2"), machine_of(&bob.id, "b1"));
    let (ci, ci2) = (f.agent("ci"), f.agent("ci2"));
    let with = |name: &str, v| RegisterTunnel { visibility: Some(v), ..http(name) };
    let refused = |agent: &str, name: &str, v| f.cp.register(agent, None, &with(name, v)).unwrap_err();

    // Removed by its machine.
    let wiki = f.cp.register(&a1, None, &with("wiki", Private)).unwrap();
    f.cp.unregister(&a1, None, &wiki.id).unwrap();
    for (other, v) in [(&b1, Private), (&b1, Public), (&ci, Public)] {
        let e = refused(other, "wiki", v);
        assert!(e.is(ErrorCode::NameTaken) && !e.message.contains("ann") && !e.message.contains(&a1), "someone else's machine asked for it: {e:?}");
    }
    for machine in [&a1, &a2] {
        assert!(refused(machine, "wiki", Public).is(ErrorCode::PublicNotAllowed), "her private name as a public tunnel");
    }
    let wiki = f.cp.register(&a2, None, &with("wiki", Private)).expect("the control: her other machine takes it again as private");
    assert!(f.cp.held_names(&admin).unwrap().0.is_empty(), "a name in use again isn't held");

    // Removed by an administrator.
    assert!(f.cp.delete_tunnel(&admin, &wiki.id).unwrap());
    assert!(refused(&b1, "wiki", Private).is(ErrorCode::NameTaken));
    assert!(refused(&a1, "wiki", Public).is(ErrorCode::PublicNotAllowed));

    // Removed with its machine: a person's stays theirs, a service agent's is nobody's.
    f.cp.register(&a1, None, &with("notes", Public)).unwrap();
    f.cp.register(&ci, None, &with("deploy", Public)).unwrap();
    assert!(f.cp.revoke_agent(&admin, &a1).unwrap() && f.cp.revoke_agent(&admin, &ci).unwrap());
    assert!(refused(&b1, "notes", Public).is(ErrorCode::NameTaken));
    assert!(refused(&ci2, "deploy", Public).is(ErrorCode::NameTaken), "another service agent");
    assert!(refused(&a2, "deploy", Public).is(ErrorCode::NameTaken));
    f.cp.register(&a2, None, &with("notes", Public)).expect("the control: the name of her revoked machine's tunnel is still hers");

    // What an administrator sees, and releases.
    let (held, total) = f.cp.held_names(&admin).unwrap();
    let row = |name: &str| held.iter().find(|h| h.name == name).unwrap_or_else(|| panic!("{name} isn't listed: {held:?}"));
    assert_eq!(total, 2, "{held:?}");
    assert_eq!((row("wiki").holder_email.as_deref(), row("wiki").was_private), (Some("ann@example.com"), true));
    assert_eq!((row("deploy").holder_agent_id.as_deref(), row("deploy").holder_agent_name.as_deref(), row("deploy").was_private), (Some(ci.as_str()), None, false), "kept for a machine that is gone");
    let as_bob = Principal::User { id: bob.id.clone(), role: Role::Member, tags: Vec::new() };
    assert!(f.cp.held_names(&as_bob).is_err() && f.cp.release_name(&as_bob, "deploy").is_err(), "a member reads or releases them");
    assert_eq!(f.cp.held_names_count(&as_bob), 0);
    assert!(f.cp.release_name(&admin, "deploy").unwrap() && !f.cp.release_name(&admin, "deploy").unwrap());
    f.cp.register(&ci2, None, &with("deploy", Public)).expect("the control: released, anyone takes it");
    assert!(f.cp.release_name(&admin, "wiki").unwrap());
    f.cp.register(&b1, None, &with("wiki", Public)).expect("the control: released, it may be someone else's and public");
}

/// A person or a service agent has at most `[agents] max_held_names` names kept. At the limit a
/// new tunnel of theirs takes only a name they already hold, so no hold is dropped early to make
/// room (which would free a name before its time for whoever churns names); other people are not
/// affected, and with `name_hold_days = 0` nothing is kept at all.
#[tokio::test]
async fn names_kept_for_one_holder_have_a_limit_and_the_hold_can_be_turned_off() {
    use magicpipes_core::proto::Visibility::{Private, Public};
    let with = |name: &str, v| RegisterTunnel { visibility: Some(v), ..http(name) };
    let f = fixture_in(fixture().stop(), "max_held_names = 2\nmax_registrations_per_minute = 0");
    let (ci, other) = (f.agent("ci"), f.agent("other"));
    for name in ["one", "two"] {
        let t = f.cp.register(&ci, None, &with(name, Public)).unwrap();
        f.cp.unregister(&ci, None, &t.id).unwrap();
    }
    let e = f.cp.register(&ci, None, &with("three", Public)).unwrap_err();
    assert!(e.is(ErrorCode::LimitReached) && e.message.contains("2 tunnel names"), "a third name while two are kept: {e:?}");
    f.cp.register(&other, None, &with("three", Public)).expect("the control: someone else's new name");
    let one = f.cp.register(&ci, None, &with("one", Public)).expect("a name it already holds");
    f.cp.register(&ci, None, &with("four", Public)).expect("room for a new name once one is in use again");
    f.cp.unregister(&ci, None, &one.id).unwrap();
    assert_eq!(f.cp.held_names(&Principal::AdminToken).unwrap().1, 2, "removing a tunnel always works, and its name is kept");

    let f = fixture_in(fixture().stop(), "name_hold_days = 0\nmax_registrations_per_minute = 0");
    let (ci, other) = (f.agent("ci"), f.agent("other"));
    let wiki = f.cp.register(&ci, None, &with("wiki", Private)).unwrap();
    let e = f.cp.register(&ci, None, &RegisterTunnel { id: Some(wiki.id.clone()), ..with("wiki", Public) }).unwrap_err();
    assert!(e.is(ErrorCode::PublicNotAllowed) && e.message.contains("remove it first") && !e.message.contains("administrator"), "{e:?}");
    f.cp.unregister(&ci, None, &wiki.id).unwrap();
    assert_eq!(f.cp.held_names(&Principal::AdminToken).unwrap().1, 0);
    f.cp.register(&other, None, &with("wiki", Public)).expect("with no hold a removed name is free at once, as before");
}

#[tokio::test]
async fn members_have_a_limited_number_of_machines() {
    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fixture_in(dir, "[users]\nmax_agents_per_user = 2");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let as_ann = Principal::User { id: ann.id.clone(), role: Role::Member, tags: Vec::new() };
    let enroll = |token: String| f.cp.enroll(&EnrollRequest { enrollment_token: token, agent_name: "m".into() }).unwrap().agent_id;

    // A machine and a token not used yet both count.
    let laptop = enroll(f.cp.create_enrollment(&as_ann, Default::default()).unwrap());
    let unused = f.cp.create_enrollment(&as_ann, Default::default()).unwrap();
    assert!(f.cp.create_enrollment(&as_ann, Default::default()).unwrap_err().is(ErrorCode::LimitReached));

    // Using the token changes nothing, and revoking a machine makes room.
    enroll(unused);
    assert!(f.cp.create_enrollment(&as_ann, Default::default()).unwrap_err().is(ErrorCode::LimitReached));
    assert!(f.cp.revoke_agent(&admin, &laptop).unwrap());
    assert!(f.cp.create_enrollment(&as_ann, Default::default()).is_ok());

    // An administrator isn't held to it, for themself or on someone's behalf.
    let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
    assert!(f.cp.create_enrollment(&admin, opts).is_ok());
}

/// Passing the live check needs a certificate from a public CA, which tests don't have, so this
/// starts where that check ends: e2e covers the check, and TLS with a CA of its own.
#[tokio::test]
async fn the_mail_servers_password_stays_in_a_private_file() {
    use crate::config::SmtpTls;
    use crate::store::SmtpRow;

    let f = fixture();
    let admin = Principal::AdminToken;
    let path = f.dir.join("smtp-password");
    let secret = "a secret password";
    assert!(!f.cp.mail_on() && f.cp.smtp_settings(&admin).unwrap().is_none());
    let row = SmtpRow { host: "smtp.example.com".into(), port: 587, tls: SmtpTls::Starttls, username: Some("mp@example.com".into()), from: "MagicPipes <mp@example.com>".into() };

    let member = Principal::User { id: "us_x".into(), role: crate::authz::Role::Member, tags: vec![] };
    assert!(f.cp.smtp_settings(&member).is_err() && f.cp.delete_smtp(&member).is_err());

    f.cp.save_smtp(&admin, &row, secret).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{secret}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(f.cp.mail_on(), "in effect at once");
    let view = f.cp.smtp_settings(&admin).unwrap().unwrap();
    assert_eq!(view.config.password_file.as_deref(), Some(path.as_path()));
    assert!(view.available && !view.from_file);

    // Nothing but that file holds it: not the generated configuration, nor the database.
    let generated = f.cp.generated_config(&admin).unwrap();
    assert!(generated.contains("[smtp]") && generated.contains("smtp-password") && !generated.contains(secret), "{generated}");
    let database = std::fs::read(f.dir.join("db.sqlite")).unwrap();
    assert!(!database.windows(secret.len()).any(|w| w == secret.as_bytes()));

    // Saving other changes keeps it.
    f.cp.save_smtp(&admin, &SmtpRow { port: 2525, ..row.clone() }, "").unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{secret}\n"));
    assert_eq!(f.cp.smtp_settings(&admin).unwrap().unwrap().config.port, Some(2525));

    // If it goes missing, email stops rather than signing in without it, and the page can say so.
    std::fs::remove_file(&path).unwrap();
    f.cp.save_smtp(&admin, &row, "").unwrap();
    let view = f.cp.smtp_settings(&admin).unwrap().unwrap();
    assert!(!view.available && !f.cp.mail_on());
    let e = f.cp.invite(&admin, "a@example.com", "", crate::authz::Role::Member, &[]).await.unwrap_err();
    assert_eq!(e.code, "mail_not_configured");

    // Without a username, nothing signs in, and nothing is kept for it.
    f.cp.save_smtp(&admin, &row, secret).unwrap();
    let no_login = SmtpRow { username: None, tls: SmtpTls::None, port: 25, ..row.clone() };
    f.cp.save_smtp(&admin, &no_login, "").unwrap();
    assert!(!path.exists());
    assert_eq!(f.cp.smtp_settings(&admin).unwrap().unwrap().config.password_file, None);

    f.cp.save_smtp(&admin, &row, secret).unwrap();
    assert!(f.cp.delete_smtp(&admin).unwrap() && !path.exists() && !f.cp.mail_on());
    assert!(!f.cp.delete_smtp(&admin).unwrap());
}

/// An agent's connections from one run stay together, up to the limit; another run's, or an agent's
/// from before protocol 9, replace them; and losing one leaves the agent online on the others.
#[tokio::test]
async fn an_agents_connections_stay_together_up_to_a_limit() {
    use magicpipes_core::mux::{self, Mode};
    use super::Attached;
    let f = fixture();
    let max = f.cp.cfg.agents.max_connections;
    let a = f.agent("multi");
    let t = f.cp.register(&a, None, &http("multi")).unwrap();
    let mut peers = Vec::new();
    let mut connect = |instance: Option<&str>| {
        let (x, y) = tokio::io::duplex(1 << 16);
        let (handle, _) = mux::spawn(x, Mode::Server);
        peers.push(mux::spawn(y, Mode::Client));
        let attached = f.cp.attach_session(&a, handle.clone(), "127.0.0.1:1".parse().unwrap(), 9, instance.map(str::to_string));
        (handle, attached)
    };
    let connections = || f.cp.agents(&Principal::AdminToken).into_iter().find(|v| v.id == a).unwrap().connections;
    let online = || f.data.lookup(&t.hostname).unwrap().agent.as_ref().is_some_and(|l| l.is_online());
    const RUN: &str = "run-one-aaaaaaaaaaaa";

    let mut lanes = Vec::new();
    for _ in 0..max {
        let (handle, attached) = connect(Some(RUN));
        let Attached::Yes(conn_id) = attached else { panic!("{attached:?}") };
        lanes.push((handle, conn_id));
    }
    assert_eq!(connections(), max);
    assert!(!f.cp.has_room(&a, Some(RUN)), "the run is full");
    assert!(f.cp.has_room(&a, Some("run-two-bbbbbbbbbbbb")) && f.cp.has_room(&a, None), "another run would replace it");
    assert_eq!(connect(Some(RUN)).1, Attached::Full);
    assert!(lanes.iter().all(|(h, _)| !h.is_closed()), "a refused connection closes none of the others");

    // Losing one of them leaves the agent online on the rest.
    let (first, conn_id) = lanes.remove(0);
    first.close();
    f.cp.detach_session(&a, conn_id);
    assert_eq!(connections(), max - 1);
    assert!(online());
    assert!(f.cp.has_room(&a, Some(RUN)), "and its place is free again");

    // A restarted agent's connection replaces the old run's.
    let (second_run, attached) = connect(Some("run-two-bbbbbbbbbbbb"));
    assert!(matches!(attached, Attached::Yes(_)));
    assert!(lanes.iter().all(|(h, _)| h.is_closed()), "the old run's connections are closed");
    assert_eq!(connections(), 1);
    // So does a connection from an agent before protocol 9, which sends no instance.
    let (_legacy, attached) = connect(None);
    assert!(matches!(attached, Attached::Yes(_)));
    assert!(second_run.is_closed());
    assert_eq!(connections(), 1);
    assert!(online());
}

/// With replicas on, another run of an agent serves beside the others instead of replacing them.
/// Each tunnel's streams go to the runs that registered it, there's a limit on runs, and turning
/// replicas off leaves only the newest.
#[tokio::test]
async fn replicas_serve_side_by_side_each_what_it_registered() {
    use magicpipes_core::mux::{self, Mode};
    use super::{Attached, MAX_RUNS};
    let f = fixture();
    let a = f.agent("gateway");
    let admin = Principal::AdminToken;
    let mut peers = Vec::new();
    let mut connect = |instance: &str| {
        let (x, y) = tokio::io::duplex(1 << 16);
        let (handle, _) = mux::spawn(x, Mode::Server);
        peers.push(mux::spawn(y, Mode::Client));
        let attached = f.cp.attach_session(&a, handle.clone(), "127.0.0.1:1".parse().unwrap(), 9, Some(instance.to_string()));
        (handle, attached)
    };
    let attached = |(h, at): (mux::MuxHandle, Attached)| match at {
        Attached::Yes(conn) => (h, conn),
        other => panic!("{other:?}"),
    };
    let runs = || f.cp.agents(&admin).into_iter().find(|v| v.id == a).unwrap().runs;
    let online = |host: &str| f.data.lookup(host).unwrap().agent.as_ref().is_some_and(|l| l.is_online());

    // Off, as it always was: a new run replaces the one before.
    let (first, _) = attached(connect("run-one-aaaaaaaaaaaa"));
    let (second, conn2) = attached(connect("run-two-bbbbbbbbbbbb"));
    assert!(first.is_closed() && runs() == 1);

    // On: the next run serves beside it, and each gets what it registered.
    assert!(!f.cp.set_agent_replicas(&Principal::Anonymous, &a, true).unwrap(), "only someone who manages it");
    assert!(f.cp.set_agent_replicas(&admin, &a, true).unwrap());
    let one = f.cp.register(&a, Some(conn2), &http("one")).unwrap();
    let (third, conn3) = attached(connect("run-three-cccccccccc"));
    assert!(!second.is_closed() && runs() == 2);
    let two = f.cp.register(&a, Some(conn3), &http("two")).unwrap();
    second.close();
    assert!(!online(&one.hostname), "only the second run serves the first tunnel");
    assert!(online(&two.hostname));
    // Once the third registers it too, it takes its share.
    f.cp.register(&a, Some(conn3), &RegisterTunnel { id: Some(one.id.clone()), ..http("one") }).unwrap();
    assert!(online(&one.hostname));
    f.cp.detach_session(&a, conn2);
    assert_eq!(runs(), 1);

    // So many runs at most.
    let mut more = Vec::new();
    for i in 1..MAX_RUNS {
        more.push(attached(connect(&format!("run-more-{i:012}"))));
    }
    assert_eq!(runs(), MAX_RUNS);
    assert!(!f.cp.has_room(&a, Some("run-too-many-dddddd")));
    assert_eq!(connect("run-too-many-dddddd").1, Attached::Full);

    // Off again: the newest stays, and the next run replaces it.
    assert!(f.cp.set_agent_replicas(&admin, &a, false).unwrap());
    assert_eq!(runs(), 1);
    assert!(third.is_closed() && more[..more.len() - 1].iter().all(|(h, _)| h.is_closed()));
    assert!(!more[more.len() - 1].0.is_closed());
    let (_last, _) = attached(connect("run-last-eeeeeeeeeeee"));
    assert!(more[more.len() - 1].0.is_closed() && runs() == 1);
}

/// An agent with one run registers its tunnels again after every reconnect. That changes nothing,
/// so it publishes nothing: after a server restart every agent does it, and publishing each time
/// would rebuild the whole table once per tunnel.
#[tokio::test]
async fn registering_again_with_one_run_publishes_nothing() {
    use magicpipes_core::mux::{self, Mode};
    let f = fixture();
    let a = f.agent("laptop");
    let (x, y) = tokio::io::duplex(1 << 16);
    let (handle, _) = mux::spawn(x, Mode::Server);
    let _peer = mux::spawn(y, Mode::Client);
    let super::Attached::Yes(conn) = f.cp.attach_session(&a, handle, "127.0.0.1:1".parse().unwrap(), 11, Some("run-one-aaaaaaaaaaaa".into())) else {
        panic!("attached")
    };
    let t = f.cp.register(&a, Some(conn), &http("app")).unwrap();
    let before = f.data.lookup(&t.hostname).unwrap();
    f.cp.register(&a, Some(conn), &RegisterTunnel { id: Some(t.id.clone()), ..http("app") }).unwrap();
    assert!(Arc::ptr_eq(&before, &f.data.lookup(&t.hostname).unwrap()), "the same table");
}

/// Accounts for single sign-on only: none where nothing would open one, and a password is taken
/// away only where a single sign-on still reaches its owner.
#[tokio::test]
async fn accounts_for_single_sign_on_only() {
    use crate::authz::Role;
    let f = fixture();
    let admin = Principal::AdminToken;
    assert!(f.cp.sign_ons_that_link().is_empty());
    assert!(f.cp.create_sso_only_user(&admin, "ann@example.com", "", Role::Member).unwrap_err().is(ErrorCode::InvalidRequest), "nobody could sign in to it");
    let (pat, _) = f.cp.create_user(&admin, "pat@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    assert!(f.cp.remove_password(&admin, &pat.id).unwrap_err().is(ErrorCode::InvalidRequest), "it would lock them out");

    let dir = f.stop();
    let secret = dir.join("google-secret");
    std::fs::write(&secret, "s\n").unwrap();
    let provider = |link: bool, id: &str, label: &str| {
        format!("[[oidc]]\nid = \"{id}\"\nlabel = \"{label}\"\nissuer = \"https://{id}.example.test\"\nclient_id = \"c\"\nclient_secret_file = '{}'\nlink_by_email = {link}\n", secret.display())
    };
    let f = fixture_in(dir, &format!("{}{}", provider(true, "google", "Google"), provider(false, "gh", "GitHub")));
    assert_eq!(f.cp.sign_ons_that_link(), vec!["Google".to_string()], "only providers that link accounts by address");
    let ann = f.cp.create_sso_only_user(&admin, "Ann@Example.com", "Ann", Role::Member).unwrap();
    assert_eq!((ann.email.as_str(), ann.has_password, ann.has_single_sign_on, ann.must_change_password), ("ann@example.com", false, false, false));
    assert!(ann.personal_tag.is_some());
    assert!(f.cp.create_sso_only_user(&admin, "ann@example.com", "", Role::Member).unwrap_err().is(ErrorCode::EmailTaken));
    let member = Principal::User { id: pat.id.clone(), role: Role::Member, tags: vec![] };
    assert!(f.cp.create_sso_only_user(&member, "bob@example.com", "", Role::Member).is_err(), "administrators only");
    assert!(f.cp.remove_password(&member, &pat.id).is_err(), "administrators only");

    // Now Google would reach Pat, so the password can go.
    assert_eq!(f.cp.sign_ons_of(&f.cp.user(&admin, &pat.id).unwrap()), vec!["Google".to_string()]);
    let pat = f.cp.remove_password(&admin, &pat.id).unwrap();
    assert!(!pat.has_password && !pat.must_change_password);
    assert!(f.cp.remove_password(&admin, &pat.id).unwrap_err().is(ErrorCode::NotFound), "nothing left to remove");
    assert!(f.cp.remove_password(&admin, "us_nobody").unwrap_err().is(ErrorCode::NotFound));
    let audit = f.cp.audit_entries(&admin, 50).unwrap();
    assert!(audit.iter().any(|a| a.action == "user.password_remove" && a.resource == pat.id));
    assert!(audit.iter().any(|a| a.action == "user.create" && a.detail.ends_with("single sign-on")));
}

/// The tags a sign-in's claims give through tag rules are in the audit log when they change, as a
/// direct assignment's are (SEC-004).
#[tokio::test]
async fn tags_a_sign_in_gets_through_rules_are_in_the_audit_log() {
    use crate::authz::Role;
    let dir = fixture().stop();
    let secret = dir.join("idp-secret");
    std::fs::write(&secret, "s\n").unwrap();
    let issuer = "https://idp.example.test";
    let provider = format!("[[oidc]]\nid = \"idp\"\nlabel = \"IdP\"\nissuer = \"{issuer}\"\nclient_id = \"c\"\nclient_secret_file = '{}'\n", secret.display());
    let f = fixture_in(dir, &provider);
    let admin = Principal::AdminToken;
    f.cp.create_tag(&admin, "team:eng", "", true).unwrap();
    f.cp.create_tag_rule(&admin, issuer, "groups", "eng", "team:eng").unwrap();
    let (pat, _) = f.cp.create_user(&admin, "pat@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let claims: crate::oidc::Claims = [("groups".to_string(), vec!["eng".to_string()])].into_iter().collect();
    let entries = || f.cp.audit_entries(&admin, 50).unwrap().into_iter().filter(|a| a.action == "user.rule_tags" && a.resource == pat.id).count();
    f.cp.match_tag_rules(issuer, &pat.id, &claims);
    let audit = f.cp.audit_entries(&admin, 50).unwrap();
    assert!(audit.iter().any(|a| a.action == "user.rule_tags" && a.resource == pat.id && a.detail == format!("{issuer}: team:eng")), "{audit:?}");
    // The same match again changes nothing, and says nothing.
    f.cp.match_tag_rules(issuer, &pat.id, &claims);
    assert_eq!(entries(), 1);
    f.cp.match_tag_rules(issuer, &pat.id, &crate::oidc::Claims::default());
    assert_eq!(entries(), 2, "losing them is in the log too");
}

/// LR-01, ISO-I8. The audit entry for tags a sign-in's claims gave through a rule says where they
/// came from in its actor, as every other change says who made it: not `anonymous`, which reads as
/// a change nobody signed in to make. (The source is in the detail today; the actor is what the
/// audit page and the API filter on.) The control: the entry is written.
#[tokio::test]
async fn tags_a_rule_gives_are_logged_with_their_source_as_the_actor() {
    use crate::authz::Role;
    let dir = fixture().stop();
    let secret = dir.join("idp-secret");
    std::fs::write(&secret, "s\n").unwrap();
    let issuer = "https://idp.example.test";
    let provider = format!("[[oidc]]\nid = \"idp\"\nlabel = \"IdP\"\nissuer = \"{issuer}\"\nclient_id = \"c\"\nclient_secret_file = '{}'\n", secret.display());
    let f = fixture_in(dir, &provider);
    let admin = Principal::AdminToken;
    f.cp.create_tag(&admin, "team:eng", "", true).unwrap();
    f.cp.create_tag_rule(&admin, issuer, "groups", "eng", "team:eng").unwrap();
    let (pat, _) = f.cp.create_user(&admin, "pat@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let claims: crate::oidc::Claims = [("groups".to_string(), vec!["eng".to_string()])].into_iter().collect();
    f.cp.match_tag_rules(issuer, &pat.id, &claims);
    let audit = f.cp.audit_entries(&admin, 50).unwrap();
    let entry = audit.iter().find(|a| a.action == "user.rule_tags" && a.resource == pat.id).expect("the control: the entry is written");
    assert_ne!(entry.actor, "anonymous", "{entry:?}");
}

/// Names that pass for the product's sign-in are refused to new tunnels (SEC-005); a tunnel that
/// held one before the upgrade keeps it, through a reconnect and a re-add by name.
#[tokio::test]
async fn sign_in_names_are_refused_to_new_tunnels_only() {
    use magicpipes_core::proto::{Kind, Visibility};
    let f = fixture();
    let a = f.agent("a");
    for name in ["login", "auth", "sign-in", "sso", "accounts", "id", "oauth"] {
        assert!(f.cp.register(&a, None, &http(name)).unwrap_err().is(ErrorCode::InvalidName), "{name}");
    }
    // One registered by an earlier version.
    let row = crate::store::TunnelRow {
        id: secret::new_id("tn"),
        name: "login".into(),
        hostname: "login.t.example.test".into(),
        agent_id: a.clone(),
        target: "http://127.0.0.1:3000".into(),
        created_at: magicpipes_core::unix_now(),
        kind: Kind::Http,
        public_port: None,
        allow: vec![],
        visibility: Visibility::Public,
        tags: vec![],
        checks: true,
        check_path: "/".into(),
        cross_site: false,
        title: None,
        description: None,
        client_only: false,
    };
    f.cp.store.insert_tunnel(&row).unwrap();
    let f = fixture_in(f.stop(), "");
    let again = f.cp.register(&a, None, &RegisterTunnel { id: Some(row.id.clone()), ..http("login") }).unwrap();
    assert_eq!((again.id.as_str(), again.created), (row.id.as_str(), false));
    assert_eq!(f.cp.register(&a, None, &http("login")).unwrap().id, row.id, "a re-add by name");
    assert!(f.data.lookup("login.t.example.test").is_some());
    // Once removed, it can't come back.
    f.cp.unregister(&a, None, &row.id).unwrap();
    assert!(f.cp.register(&a, None, &http("login")).unwrap_err().is(ErrorCode::InvalidName));
}

/// SEC-008, ISO-C2, S5. A registration of an existing public port never widens who may connect: an
/// empty allow-list (a reconnect that sends none, or a copy of the machine's token) keeps the
/// stored one, as a new port refuses to open to everyone without `--allow-any`. The control: the
/// list applies before.
#[tokio::test]
async fn a_registration_never_empties_a_ports_allow_list() {
    use magicpipes_core::proto::{Kind, Visibility};
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let f = fixture_in(fixture().stop(), &format!("[ports]\nrange = \"{port}-{port}\"\nbind = \"127.0.0.1\""));
    let a = f.agent("db");
    let listed = RegisterTunnel { allow: vec!["10.0.0.0/8".into()], ..public_port("db") };
    let t = f.cp.register(&a, None, &listed).unwrap();
    let (outside, inside) = ("203.0.113.9".parse().unwrap(), "10.1.2.3".parse().unwrap());
    let route = f.data.lookup_port(Kind::Tcp, port).unwrap();
    assert!(!route.access.allows_network(outside) && route.access.allows_network(inside), "the control: the list applies");
    let mut opened = Vec::new();
    for (what, visibility) in [("without a visibility (a reconnect)", None), ("as public", Some(Visibility::Public))] {
        let again = RegisterTunnel { id: Some(t.id.clone()), allow: vec![], visibility, ..public_port("db") };
        let r = f.cp.register(&a, None, &again);
        let route = f.data.lookup_port(Kind::Tcp, port).unwrap();
        if route.access.allows_network(outside) {
            opened.push(format!("{what}: {r:?}"));
        }
        // Back to the list for the next case.
        f.cp.register(&a, None, &RegisterTunnel { id: Some(t.id.clone()), ..listed.clone() }).unwrap();
    }
    assert!(opened.is_empty(), "a registration with an empty allow-list opened port {port} to everyone: {opened:?}");
}

/// SEC-008 (T02-R-2), ISO-C2, S5. A registration of an existing public port never widens who may
/// connect in place: not with a list that names everyone (`0.0.0.0/0` and `::/0`, or two halves),
/// nor with any list wider than the stored one. Each case names an address the new list would let
/// in and the stored one doesn't. The control: a narrower list is taken, and the stored list
/// applies before.
#[tokio::test]
async fn a_registration_never_widens_a_ports_allow_list() {
    use magicpipes_core::proto::{Kind, Visibility};
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let f = fixture_in(fixture().stop(), &format!("[ports]\nrange = \"{port}-{port}\"\nbind = \"127.0.0.1\""));
    let a = f.agent("db");
    let listed = RegisterTunnel { allow: vec!["10.0.0.0/8".into()], ..public_port("db") };
    let t = f.cp.register(&a, None, &listed).unwrap();
    let allows = |ip: &str| f.data.lookup_port(Kind::Tcp, port).unwrap().access.allows_network(ip.parse().unwrap());
    assert!(!allows("203.0.113.9") && allows("10.1.2.3"), "the control: the list applies");
    let narrower = f.cp.register(&a, None, &RegisterTunnel { id: Some(t.id.clone()), allow: vec!["10.1.0.0/16".into()], ..public_port("db") });
    assert!(narrower.is_ok() && !allows("10.2.0.1") && allows("10.1.2.3"), "the control: a narrower list is taken: {narrower:?}");
    f.cp.register(&a, None, &RegisterTunnel { id: Some(t.id.clone()), ..listed.clone() }).unwrap();
    let cases: [(&[&str], &str); 5] = [
        (&["0.0.0.0/0", "::/0"], "203.0.113.9"),
        (&["0.0.0.0/0"], "203.0.113.9"),
        (&["0.0.0.0/1", "128.0.0.0/1"], "203.0.113.9"),
        (&["10.0.0.0/7"], "11.0.0.1"),
        (&["10.0.0.0/8", "203.0.113.0/24"], "203.0.113.9"),
    ];
    let mut opened = Vec::new();
    for (allow, probe) in cases {
        for visibility in [None, Some(Visibility::Public)] {
            let again = RegisterTunnel { id: Some(t.id.clone()), allow: allow.iter().map(|s| s.to_string()).collect(), visibility, ..public_port("db") };
            let r = f.cp.register(&a, None, &again);
            if allows(probe) {
                opened.push(format!("{allow:?} ({visibility:?}) lets {probe} in: {:?}", r.map(|t| t.id)));
            }
            f.cp.register(&a, None, &RegisterTunnel { id: Some(t.id.clone()), ..listed.clone() }).unwrap();
            assert!(!allows("203.0.113.9") && !allows("11.0.0.1"), "back to the stored list");
        }
    }
    assert!(opened.is_empty(), "a registration widened port {port}'s allow-list in place:\n{}", opened.join("\n"));
}

/// SEC-010, `CLAUDE.md` "Fail closed". When the directory can't be reloaded after a change to
/// someone's tags, the change either reports the failure or takes effect anyway: never "saved"
/// while the server goes on admitting the person with the tag that was taken away. The control: the
/// tag counts before.
#[tokio::test]
async fn a_failed_directory_reload_keeps_no_revoked_access() {
    use crate::authz::Role;
    let f = fixture();
    let admin = Principal::AdminToken;
    f.cp.create_tag(&admin, "dev", "", true).unwrap();
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    f.cp.set_user_tags(&admin, &ann.id, &["dev".to_string()]).unwrap();
    let login = match f.cp.login_password("ann@example.com", "correct horse battery").await {
        Ok(super::SignedIn::Session(l)) => l,
        _ => panic!("Ann signs in"),
    };
    let tags = |f: &Fixture| match f.cp.session(&login.cookie).map(|s| s.who) {
        Some(Principal::User { tags, .. }) => tags,
        other => panic!("not Ann: {other:?}"),
    };
    assert!(tags(&f).contains(&"dev".to_string()), "the control: Ann holds dev");
    // From now on the database takes writes, but a whole read of the directory fails.
    let db = rusqlite::Connection::open(f.dir.join("db.sqlite")).unwrap();
    db.execute_batch("ALTER TABLE hostnames RENAME TO hostnames_unreadable").unwrap();
    let removed = f.cp.set_user_tags(&admin, &ann.id, &[]);
    let now = tags(&f);
    assert!(
        removed.is_err() || !now.contains(&"dev".to_string()),
        "taking dev from Ann answered {removed:?}, and her session still holds {now:?}"
    );
}

/// LR-10, SEC-010's edge, ISO-Q6. Since SEC-010 a failed reload of the directory denies every
/// private tunnel, so no value a member, a machine or a provider chooses may make
/// `Directory::load` fail: display names and subjects with markup, quotes, separators, NUL and
/// right-to-left marks, the longest names, a machine name of control characters, claim values that
/// match a rule. After each, the directory reloads and Ann still holds her tag. The control: she
/// holds it before.
#[tokio::test]
async fn no_value_a_member_or_provider_chooses_stops_the_directory_loading() {
    use crate::authz::Role;
    let dir = fixture().stop();
    let secret_file = dir.join("idp-secret");
    std::fs::write(&secret_file, "s\n").unwrap();
    let issuer = "https://idp.example.test";
    let provider = format!("[[oidc]]\nid = \"idp\"\nlabel = \"IdP\"\nissuer = \"{issuer}\"\nclient_id = \"c\"\nclient_secret_file = '{}'\n", secret_file.display());
    let f = fixture_in(dir, &provider);
    let admin = Principal::AdminToken;
    f.cp.create_tag(&admin, "dev", "", true).unwrap();
    f.cp.create_tag(&admin, "team:eng", "", true).unwrap();
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    f.cp.set_user_tags(&admin, &ann.id, &["dev".to_string()]).unwrap();
    let holds = |f: &Fixture| {
        let st = f.cp.state.lock().unwrap();
        !st.dir.stale() && st.dir.user_tags(&ann.id).contains(&"dev".to_string())
    };
    assert!(holds(&f), "the control: Ann holds dev");
    let hostile = [
        "<script>alert(1)</script>".to_string(),
        "a~b~c;d=e\"f'g\\h".to_string(),
        "nul\0inside".to_string(),
        "\u{202e}gnp.exe\u{200b}\u{feff}".to_string(),
        "x".repeat(10_000),
        "é".repeat(5_000),
        String::new(),
    ];
    let mut wrong = Vec::new();
    for (i, v) in hostile.iter().enumerate() {
        // A display name an administrator types, or a provider gives (`name`), and a provider's subject.
        let r = f.cp.create_user(&admin, &format!("p{i}@example.com"), v, Role::Member, Some("correct horse battery")).await;
        let s = f.cp.store.create_sso_user(&format!("s{i}@example.com"), v, Role::Member, issuer, &format!("{v}{i}"));
        // A machine's name, as `magicpipes login --name` sends it.
        let token = f.cp.create_enrollment(&admin, Default::default()).unwrap();
        let e = f.cp.enroll(&EnrollRequest { enrollment_token: token, agent_name: v.clone() });
        f.cp.refresh();
        if !holds(&f) {
            wrong.push(format!("{:?}: user {:?}, sso {:?}, machine {:?}", v.chars().take(40).collect::<String>(), r.map(|u| u.0.id), s.map(|u| u.is_some()), e.map(|e| e.agent_id)));
        }
    }
    // Claims a provider sends, matched by a rule.
    f.cp.create_tag_rule(&admin, issuer, "groups", "eng", "team:eng").unwrap();
    let claims: crate::oidc::Claims = [("groups".to_string(), hostile.iter().cloned().chain(["eng".to_string()]).collect())].into_iter().collect();
    f.cp.match_tag_rules(issuer, &ann.id, &claims);
    f.cp.refresh();
    let st = f.cp.state.lock().unwrap();
    if st.dir.stale() || !st.dir.rule_tags(&ann.id).contains(&"team:eng".to_string()) {
        wrong.push("claims matched by a rule".into());
    }
    drop(st);
    assert!(wrong.is_empty(), "the directory stopped loading after:\n{}", wrong.join("\n"));
}

/// SEC-011, S2. The management host's first label is no tunnel's name: with the management host at
/// `mp.example.test` and tunnels under `t.example.test`, `mp.t.example.test` would pass for it.
/// (`mgmt` and a few others are reserved anyway; `mp` isn't.) The control: a name beside it.
#[tokio::test]
async fn the_management_hosts_label_is_not_a_tunnel_name() {
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fixture_with(dir, "mp.example.test", "");
    let a = f.agent("a");
    f.cp.register(&a, None, &http("mp2")).unwrap();
    let r = f.cp.register(&a, None, &http("mp"));
    assert!(matches!(&r, Err(e) if e.is(ErrorCode::InvalidName)), "a member's machine got {r:?}");
}

/// SEC-024's remainder, ISO-I8, ASVS V16. Accepting an invitation through a provider is in the audit
/// log as done by the person it made, as the other steps of a sign-in through a provider are since
/// T03 (`user.link`, `user.create`, `user.rule_tags`): not `anonymous`, which reads as a change
/// nobody signed in to make. The control: the entry is written and names the provider.
#[tokio::test]
async fn an_invitation_accepted_through_a_provider_is_logged_as_its_person() {
    use crate::authz::Role;
    let dir = fixture().stop();
    let secret_file = dir.join("idp-secret");
    std::fs::write(&secret_file, "s\n").unwrap();
    let provider = format!(
        "[[oidc]]\nid = \"idp\"\nlabel = \"IdP\"\nissuer = \"https://idp.example.test\"\nclient_id = \"c\"\nclient_secret_file = '{}'\n",
        secret_file.display()
    );
    let f = fixture_in(dir, &provider);
    let code = "mpi_an-invitation-code-for-pat";
    let new = crate::store::NewInvitation {
        token_hash: &secret::sha256_hex(code),
        email: "pat@example.com",
        display_name: "Pat",
        role: Role::Member,
        tags: &[],
        created_by: "admin-token",
        ttl_secs: 3600,
    };
    f.cp.store.create_invitation(&new).unwrap();
    let provider = f.cp.oidc_provider("idp").expect("the provider");
    let source = super::oidc::Source::from(&*provider);
    let person = crate::oidc::Person {
        subject: "pat-sub".into(),
        verified_email: Some("pat@example.com".into()),
        vouched_for: true,
        name: "Pat".into(),
        claims: Default::default(),
    };
    let user = f.cp.accept_invitation_with(&secret::sha256_hex(code), &source, &person).expect("the invitation is accepted");
    let audit = f.cp.audit_entries(&Principal::AdminToken, 50).unwrap();
    let entry = audit.iter().find(|a| a.action == "invitation.accept").expect("the control: the entry is written");
    assert!(entry.detail.contains("oidc:idp"), "the control: {entry:?}");
    assert_eq!(entry.actor, user.id, "{entry:?}");
}

/// SEC-039, ISO-I6, `CLAUDE.md` "Fail closed". Removing a provider ends the sessions it gave, and
/// a Remove that failed half-way can be repeated: here the first Remove got as far as the row (as
/// it does before ending the sessions) and stopped, and the administrator removes it again. The
/// second Remove ends what the provider vouched for. The control: the session worked before, and a
/// provider removed in one go ends its sessions.
#[tokio::test]
async fn removing_a_provider_again_ends_what_a_failed_removal_left() {
    use crate::authz::Role;
    use crate::config::ProviderKind;
    use crate::store::OidcProviderRow;
    let f = fixture();
    let admin = Principal::AdminToken;
    let mut ended_in_one_go = None;
    for (id, issuer, half_way) in [("one", "https://one.example.test", false), ("idp", "https://idp.example.test", true)] {
        let row = OidcProviderRow {
            id: id.into(),
            kind: ProviderKind::Oidc,
            label: id.into(),
            issuer: issuer.into(),
            client_id: "c".into(),
            link_by_email: false,
            trust_email: false,
            allow_unverified_admin: false,
            scopes: Vec::new(),
            auto_redirect: false,
            sign_out: false,
        };
        assert!(f.cp.store.create_oidc_provider(&row).unwrap());
        let (pat, _) = f.cp.create_user(&admin, &format!("pat-{id}@example.com"), "", Role::Member, Some("correct horse battery")).await.unwrap();
        let (cookie, _) = f.cp.store.create_session(Some(&pat.id), 3600).unwrap();
        f.cp.store.set_session_source(&cookie, issuer, None, false).unwrap();
        assert!(f.cp.store.session(&cookie).unwrap().is_some(), "the control: the session through {id} works");
        if half_way {
            // The first Remove: the row went, then the step that ends the sessions failed.
            assert!(f.cp.store.delete_oidc_provider(id).unwrap());
        }
        let answer = f.cp.delete_oidc_provider(&admin, id);
        let left = f.cp.store.session(&cookie).unwrap().is_some();
        if half_way {
            assert!(!left, "the second Remove ({answer:?}) left the session the removed provider gave");
        } else {
            assert_eq!(answer, Ok(true));
            ended_in_one_go = Some(!left);
        }
    }
    assert_eq!(ended_in_one_go, Some(true), "the control: a Remove in one go ends the provider's sessions");
}

/// SEC-037, ISO-C3, `CLAUDE.md` "One access rule". A GitHub rule made before any sign-in binds to
/// whichever organization of that name signs in first (SEC-031's fix). When that is the wrong one
/// (`acme` with id 2, a name its rightful owner gave up), the rightful organization (id 1) no
/// longer matches, and an administrator has to be able to see why: what the rules list (the Tags
/// page and `GET /api/v1/tag-rules` show this view) says of the rule names the ids it is bound to.
/// The controls: the binding happened as SEC-031 documents (id 2 got the tag, id 1 didn't).
/// Unbinding isn't tested: there is no call for it yet (the fix adds one).
#[tokio::test]
async fn the_rules_list_says_which_organization_a_github_rule_is_bound_to() {
    use crate::authz::Role;
    let dir = fixture().stop();
    let secret_file = dir.join("gh-secret");
    std::fs::write(&secret_file, "s\n").unwrap();
    let provider = format!(
        "[[oidc]]\nid = \"github\"\nkind = \"github\"\nlabel = \"GitHub\"\nissuer = \"https://github.com\"\nclient_id = \"g\"\nclient_secret_file = '{}'\n",
        secret_file.display()
    );
    let f = fixture_in(dir, &provider);
    let admin = Principal::AdminToken;
    f.cp.create_tag(&admin, "eng", "", true).unwrap();
    let rule = f.cp.create_tag_rule(&admin, "https://github.com", crate::github::ORG, "acme", "eng").expect("a rule for acme");
    let claims = |org: &str| -> crate::oidc::Claims { [(crate::github::ORG.to_string(), vec![org.to_string()])].into_iter().collect() };
    let (thief, _) = f.cp.create_user(&admin, "thief@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (member, _) = f.cp.create_user(&admin, "member@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    f.cp.match_tag_rules("https://github.com", &thief.id, &claims("acme#2"));
    f.cp.match_tag_rules("https://github.com", &member.id, &claims("acme#1"));
    let views = f.cp.tag_rules(&admin).unwrap();
    let view = views.iter().find(|v| v.id == rule.id).expect("the rule");
    assert_eq!((view.holders, view.only_through), (1, 1), "the control: the first organization to sign in got the tag, the second didn't: {view:?}");
    let shown = serde_json::to_value(view).unwrap();
    let bound: Vec<String> = shown.as_object().unwrap().iter().filter(|(k, _)| k.contains("bound") || k.contains("binding")).map(|(k, v)| format!("{k}={v}")).collect();
    assert!(bound.iter().any(|b| b.contains('2')), "the rules list says nothing of what the rule is bound to: {shown}");
}

/// SEC-037. An administrator undoes a GitHub rule's binding to the wrong organization: whoever
/// matched it as bound loses its tag at once, the unbinding is in the audit log, and the next
/// sign-in binds it again, to the rightful organization here, after which the other doesn't match.
/// A member can't unbind, and an unknown rule is "not found".
#[tokio::test]
async fn unbinding_a_github_rule_lets_the_next_sign_in_bind_it() {
    use crate::authz::Role;
    let dir = fixture().stop();
    let secret_file = dir.join("gh-secret");
    std::fs::write(&secret_file, "s\n").unwrap();
    let provider = format!(
        "[[oidc]]\nid = \"github\"\nkind = \"github\"\nlabel = \"GitHub\"\nissuer = \"https://github.com\"\nclient_id = \"g\"\nclient_secret_file = '{}'\n",
        secret_file.display()
    );
    let f = fixture_in(dir, &provider);
    let admin = Principal::AdminToken;
    f.cp.create_tag(&admin, "eng", "", true).unwrap();
    let rule = f.cp.create_tag_rule(&admin, "https://github.com", crate::github::ORG, "acme", "eng").expect("a rule for acme");
    let claims = |org: &str| -> crate::oidc::Claims { [(crate::github::ORG.to_string(), vec![org.to_string()])].into_iter().collect() };
    let (thief, _) = f.cp.create_user(&admin, "thief@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (member, _) = f.cp.create_user(&admin, "member@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let view = |f: &Fixture| f.cp.tag_rules(&admin).unwrap().into_iter().find(|v| v.id == rule.id).expect("the rule");
    f.cp.match_tag_rules("https://github.com", &thief.id, &claims("acme#2"));
    assert_eq!((view(&f).bound_ids.as_deref(), view(&f).holders), (Some("2"), 1), "the control: the thief's organization bound it");

    let them = Principal::User { id: member.id.clone(), role: Role::Member, tags: vec![] };
    assert!(f.cp.unbind_tag_rule(&them, &rule.id).is_err(), "a member can't unbind a rule");
    assert_eq!(f.cp.unbind_tag_rule(&admin, "tr_nothing"), Ok(false), "an unknown rule");
    assert_eq!(f.cp.unbind_tag_rule(&admin, &rule.id), Ok(true));
    let after = view(&f);
    assert_eq!((after.bound_ids.as_deref(), after.holders), (None, 0), "unbound, and the thief no longer holds eng through it");
    let audit = f.cp.audit_entries(&admin, 50).unwrap();
    assert!(audit.iter().any(|a| a.action == "tag_rule.unbind" && a.resource == rule.id && a.detail.contains('2')), "{audit:?}");
    assert_eq!(f.cp.unbind_tag_rule(&admin, &rule.id), Ok(true), "unbinding again changes nothing");
    assert_eq!(f.cp.audit_entries(&admin, 50).unwrap().iter().filter(|a| a.action == "tag_rule.unbind").count(), 1);

    f.cp.match_tag_rules("https://github.com", &member.id, &claims("acme#1"));
    f.cp.match_tag_rules("https://github.com", &thief.id, &claims("acme#2"));
    let rebound = view(&f);
    assert_eq!((rebound.bound_ids.as_deref(), rebound.holders), (Some("1"), 1), "the rightful organization bound it, and the other no longer matches");
}

/// A control plane that starts with providers saved on the Settings page (`(id, issuer)`), each with
/// its client secret, and `extra` configuration.
pub(crate) fn with_saved_providers(providers: &[(&str, &str)], extra: &str) -> Fixture {
    use crate::config::ProviderKind;
    use crate::store::OidcProviderRow;
    let f = fixture();
    let secrets = f.dir.join("oidc-secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    for (id, issuer) in providers {
        let row = OidcProviderRow {
            id: id.to_string(),
            kind: ProviderKind::Oidc,
            label: id.to_string(),
            issuer: issuer.to_string(),
            client_id: "c".into(),
            link_by_email: true,
            trust_email: false,
            allow_unverified_admin: false,
            scopes: Vec::new(),
            auto_redirect: false,
            sign_out: false,
        };
        assert!(f.cp.store.create_oidc_provider(&row).unwrap());
        let path = secrets.join(id);
        std::fs::write(&path, "s\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    fixture_in(f.stop(), extra)
}

/// LR-23, SEC-039's neighbor, `CLAUDE.md` "Fail closed". When the settings can't be reloaded after
/// a provider's row is deleted, the provider must not stay on offer in memory: not after the failed
/// Remove, and not after the administrator removes it again once the database works (a second
/// Remove finds no row, so it reloads nothing). The controls: both providers are on offer at
/// first, a Remove with a working reload takes one off at once, and the failed one says so.
#[tokio::test]
async fn a_removed_provider_is_not_left_on_offer_when_the_settings_reload_fails() {
    let f = with_saved_providers(&[("one", "https://one.example.test"), ("idp", "https://idp.example.test")], "");
    let admin = Principal::AdminToken;
    assert!(f.cp.oidc_provider("one").is_some() && f.cp.oidc_provider("idp").is_some(), "the control: both are on offer");
    assert_eq!(f.cp.delete_oidc_provider(&admin, "one"), Ok(true));
    assert!(f.cp.oidc_provider("one").is_none(), "the control: a provider removed with a working reload goes at once");
    // From now on the database takes writes, but reading the sign-in rules (part of the reload) fails.
    let db = rusqlite::Connection::open(f.dir.join("db.sqlite")).unwrap();
    db.execute_batch("ALTER TABLE sign_in_rules RENAME TO sign_in_rules_unreadable").unwrap();
    let failed = f.cp.delete_oidc_provider(&admin, "idp");
    assert!(failed.is_err(), "the control: the reload failed and the Remove says so: {failed:?}");
    assert!(!f.cp.store.has_provider("https://idp.example.test", &[]).unwrap(), "the control: the row is gone");
    let after_failure = f.cp.oidc_provider("idp").is_some();
    db.execute_batch("ALTER TABLE sign_in_rules_unreadable RENAME TO sign_in_rules").unwrap();
    let again = f.cp.delete_oidc_provider(&admin, "idp");
    let after_retry = f.cp.oidc_provider("idp").is_some();
    assert!(
        !after_failure && !after_retry,
        "the removed provider is still on offer: after the failed Remove {after_failure}; after removing it again ({again:?}) {after_retry}"
    );
}

/// L29, ISO-Q3. Each change one agent makes to its tunnels rebuilds the whole route table once
/// (`publish`, under the registry lock), and an unchanged registration none
/// (`registering_again_with_one_run_publishes_nothing`). How often is limited since the audit
/// (`[agents] max_registrations_per_minute`, `a_machines_registrations_have_a_rate`); this turns the
/// rate off and pins that a churn of register and unregister from one agent publishes once per
/// change, with 200 other tunnels in the table, and prints what it costs (not asserted).
#[tokio::test]
async fn one_agents_registration_churn_publishes_once_per_change() {
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fixture_in(dir, "max_registrations_per_minute = 0");
    for i in 0..100 {
        let other = f.agent(&format!("other-{i}"));
        for j in 0..2 {
            f.cp.register(&other, None, &http(&format!("o{i}-{j}"))).unwrap();
        }
    }
    let steady = f.agent("steady");
    let steady = f.cp.register(&steady, None, &http("steady")).unwrap();
    let mallory = f.agent("mallory");
    let mut last = f.data.lookup(&steady.hostname).unwrap();
    let mut published = || {
        let now = f.data.lookup(&steady.hostname).unwrap();
        let new = !Arc::ptr_eq(&last, &now);
        last = now;
        usize::from(new)
    };
    let cycles = 100;
    let started = std::time::Instant::now();
    let mut publishes = 0;
    for _ in 0..cycles {
        let t = f.cp.register(&mallory, None, &http("churn")).unwrap();
        publishes += published();
        f.cp.unregister(&mallory, None, &t.id).unwrap();
        publishes += published();
    }
    let per_cycle = started.elapsed() / cycles as u32;
    let started = std::time::Instant::now();
    for _ in 0..cycles {
        f.cp.publish(&f.cp.state.lock().unwrap());
    }
    let per_publish = started.elapsed() / cycles as u32;
    eprintln!("L29: {} tunnels; a register and unregister: {per_cycle:?}; one publish alone: {per_publish:?}", f.cp.state.lock().unwrap().tunnels.len());
    assert_eq!(publishes, 2 * cycles, "one publish per change");
}

/// L34, ISO-Q6. Panics unwind, so a panic while the registry's lock is held poisons it. Later
/// registrations, from this agent or any other, have to keep getting an answer, not panic in turn:
/// otherwise one panic stops every agent's registrations, every management page that reads the
/// registry and every publish until a restart. The control: a registration works before.
#[tokio::test]
#[ignore = "SEC candidate T06-35: a panic under a std lock that is .lock().unwrap()ed makes every later caller panic"]
async fn a_panic_under_the_registry_lock_does_not_stop_every_registration() {
    let f = fixture();
    let a = f.agent("laptop");
    f.cp.register(&a, None, &http("before")).expect("the control");
    let cp = f.cp.clone();
    let poisoned = std::thread::spawn(move || {
        let _st = cp.state.lock().unwrap();
        panic!("a deliberate panic while holding the registry's lock");
    })
    .join();
    assert!(poisoned.is_err() && f.cp.state.is_poisoned(), "the control: the lock is poisoned");
    let later = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.cp.register(&a, None, &http("after")).is_ok()));
    assert!(later.is_ok(), "after one panic under the registry's lock, every later registration panics");
}

/// SEC-066, ISO-Q3: what one machine writes to the audit log can't push out what others wrote.
/// An administrator's entry, then one agent's register and unregister churn through the real
/// registry (500 cycles, with the rate limit of SEC-066's rest turned off), then, to reach `MAX_AUDIT_ROWS` (100,000;
/// a constant, so no test-sized limit without product code) in seconds, the same agent's rows
/// copied in one transaction; then the hourly `prune`. Control: the entry is there before.
#[tokio::test]
async fn one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log() {
    use crate::authz::Role;
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fixture_in(dir.clone(), "max_registrations_per_minute = 0");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let kept = || f.cp.store.audit_entries(1_000_000).unwrap().iter().any(|a| a.action == "user.create" && a.resource == ann.id);
    assert!(kept(), "control: the administrator's entry is there");

    let mallory = f.agent("mallory");
    for _ in 0..500 {
        let t = f.cp.register(&mallory, None, &http("churn")).unwrap();
        f.cp.unregister(&mallory, None, &t.id).unwrap();
    }
    let theirs: Vec<_> = f.cp.store.audit_entries(1_000_000).unwrap().into_iter().filter(|a| a.action.starts_with("tunnel.")).collect();
    assert_eq!(theirs.len(), 1_000, "one row for each registration and each removal");

    let mut db = rusqlite::Connection::open(dir.join("db.sqlite")).unwrap();
    let tx = db.transaction().unwrap();
    {
        let mut insert = tx.prepare("INSERT INTO audit_log (at, org_id, actor, action, resource, detail) SELECT at, org_id, actor, action, resource, detail FROM audit_log WHERE action LIKE 'tunnel.%' ORDER BY id LIMIT 1000").unwrap();
        for _ in 0..100 {
            insert.execute([]).unwrap();
        }
    }
    tx.commit().unwrap();
    drop(db);
    assert!(kept(), "control: still there before the prune");

    f.cp.prune();
    assert!(kept(), "one machine's registrations pushed the administrator's entry out of the audit log");
}

/// SEC-070's rest, T07-R-5, ISO-Q3, ASVS 16.4.2: the entry that says connection reports were lost
/// (`audit.dropped`) outlasts a flood of failed sign-ins, which anyone can cause. It is written,
/// then 100,001 `login.failed` rows as `anonymous` (copied in one transaction, as failed sign-ins
/// from many addresses would write them over minutes), then the hourly `prune`. Controls: the entry
/// is there before the prune, and the prune did trim the failed sign-ins.
#[tokio::test]
async fn the_record_of_lost_reports_outlasts_a_flood_of_failed_sign_ins() {
    let dir = std::env::temp_dir().join(format!("mp-control-{}", secret::random_string(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let f = fixture_in(dir.clone(), "");
    let client: std::net::IpAddr = "203.0.113.5".parse().unwrap();
    // Three more than the queue holds (`REPORT_QUEUE`, 256); nothing takes them off it here.
    for i in 0..256 + 3 {
        f.data.report(crate::data::ssh::Report::Connect { user_id: format!("us_{i}"), tunnel_id: "tn_x".into(), client });
    }
    f.cp.write_down_dropped_reports();
    let kept = || f.cp.store.audit_entries(1_000_000).unwrap().iter().any(|a| a.action == "audit.dropped" && a.detail == "3 connection reports not recorded");
    assert!(kept(), "control: the loss is written down");

    let mut db = rusqlite::Connection::open(dir.join("db.sqlite")).unwrap();
    let tx = db.transaction().unwrap();
    tx.execute(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100001)
         INSERT INTO audit_log (at, org_id, actor, action, resource, detail)
         SELECT strftime('%s', 'now'), 'org_default', 'anonymous', 'login.failed', 'eve' || i || '@example.com', 'wrong password' FROM n",
        [],
    )
    .unwrap();
    tx.commit().unwrap();
    drop(db);
    let failed = || f.cp.store.audit_entries(1_000_000).unwrap().iter().filter(|a| a.action == "login.failed").count();
    assert_eq!(failed(), 100_001);
    assert!(kept(), "control: still there before the prune");

    f.cp.prune();
    assert!(failed() < 100_001, "control: the prune trimmed the failed sign-ins");
    assert!(kept(), "a flood of failed sign-ins pushed the record of lost connection reports out of the audit log");
}

/// SEC-080, ISO-Q3: a member's tunnels are counted across their machines. With
/// `max_tunnels_per_user = 3` (and 2 per machine, the fixture's), Ann's two machines hold three
/// tunnels and her fourth is refused, on either machine and on a third; registering one she has
/// again still works, and removing one makes room. Bob's machine, an administrator's two machines
/// and a service agent aren't held to Ann's count or, the last two, to any count per member.
#[tokio::test]
async fn a_members_tunnels_are_counted_across_their_machines() {
    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture_in(fixture().stop(), "[users]\nmax_tunnels_per_user = 3");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (bob, _) = f.cp.create_user(&admin, "bob@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let (root, _) = f.cp.create_user(&admin, "root@example.com", "", Role::Admin, Some("correct horse battery")).await.unwrap();
    let machine_of = |owner: &str, name: &str| {
        let opts = EnrollmentOptions { owner_user_id: Some(owner.to_string()), ..Default::default() };
        f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: name.into() }).unwrap().agent_id
    };
    let (a1, a2, a3) = (machine_of(&ann.id, "a1"), machine_of(&ann.id, "a2"), machine_of(&ann.id, "a3"));
    let first = f.cp.register(&a1, None, &http("ann-1")).unwrap();
    f.cp.register(&a1, None, &http("ann-2")).unwrap();
    f.cp.register(&a2, None, &http("ann-3")).unwrap();
    for (machine, what) in [(&a2, "her second machine"), (&a3, "a third machine")] {
        let e = f.cp.register(machine, None, &http("ann-4")).unwrap_err();
        assert!(e.is(ErrorCode::LimitReached) && e.message.contains("at most 3 tunnels"), "a fourth tunnel on {what}: {e:?}");
    }
    f.cp.register(&a1, None, &RegisterTunnel { id: Some(first.id.clone()), ..http("ann-1") }).expect("one she has, registered again");
    f.cp.register(&machine_of(&bob.id, "b1"), None, &http("bob-1")).expect("another member's machine");
    let (r1, r2) = (machine_of(&root.id, "r1"), machine_of(&root.id, "r2"));
    for (machine, name) in [(&r1, "root-1"), (&r1, "root-2"), (&r2, "root-3"), (&r2, "root-4")] {
        f.cp.register(machine, None, &http(name)).expect("an administrator's machines aren't limited per member");
    }
    let (ci1, ci2) = (f.agent("ci1"), f.agent("ci2"));
    for (machine, name) in [(&ci1, "ci-1"), (&ci1, "ci-2"), (&ci2, "ci-3"), (&ci2, "ci-4")] {
        f.cp.register(machine, None, &http(name)).expect("service agents have the limits per agent only");
    }
    f.cp.unregister(&a1, None, &first.id).unwrap();
    f.cp.register(&a3, None, &http("ann-4")).expect("room again once she removed one");
}

/// SEC-066's rest, ISO-Q3: a machine adds, changes or removes at most
/// `max_registrations_per_minute` tunnels a minute (4 here), each of which is an audit row and a
/// new route table for everyone. The fifth is refused with `rate_limited` and writes nothing;
/// registering a tunnel again as it is, which a reconnecting agent does, is never counted or
/// refused; a removal is never refused; another machine isn't affected; the allowance comes back
/// with time. The control: the first four are accepted and audited.
#[tokio::test]
async fn a_machines_registrations_have_a_rate() {
    let f = fixture_in(fixture().stop(), "max_registrations_per_minute = 4");
    let (m, other) = (f.agent("mallory"), f.agent("other"));
    let rows = || f.cp.store.audit_entries(1_000_000).unwrap().into_iter().filter(|a| a.action.starts_with("tunnel.")).count();
    let kept = f.cp.register(&m, None, &http("kept")).unwrap();
    let churn = f.cp.register(&m, None, &http("churn")).unwrap();
    f.cp.unregister(&m, None, &churn.id).unwrap();
    f.cp.register(&m, None, &RegisterTunnel { target: "http://127.0.0.1:4000".into(), ..http("kept") }).expect("the fourth: a change");
    assert_eq!(rows(), 4, "the control: two added, one removed, one changed");
    let again = RegisterTunnel { id: Some(kept.id.clone()), target: "http://127.0.0.1:4000".into(), ..http("kept") };
    for _ in 0..50 {
        f.cp.register(&m, None, &again).expect("a tunnel registered again as it is");
    }
    let fifth = f.cp.register(&m, None, &http("churn")).unwrap_err();
    assert!(fifth.is(ErrorCode::RateLimited), "{fifth:?}");
    let changed = f.cp.register(&m, None, &RegisterTunnel { target: "http://127.0.0.1:5000".into(), ..again.clone() }).unwrap_err();
    assert!(changed.is(ErrorCode::RateLimited), "{changed:?}");
    assert_eq!(rows(), 4, "what was refused wrote nothing");
    f.cp.register(&other, None, &http("theirs")).expect("another machine has its own allowance");
    f.cp.unregister(&m, None, &kept.id).expect("a removal is never refused");
    assert!(f.data.lookup(&kept.hostname).is_none(), "the tunnel is gone");
    // A quarter of a minute later one more fits (4 a minute); set back rather than waited for.
    f.cp.state.lock().unwrap().registrations.get_mut(&m).unwrap().at -= Duration::from_secs(16);
    f.cp.register(&m, None, &http("later")).expect("the allowance comes back");
    assert!(f.cp.register(&m, None, &http("later-2")).unwrap_err().is(ErrorCode::RateLimited));
}

/// C7 of docs/test-plans/private-machines.md: a TCP or UDP tunnel that asks to be reached only
/// through `magicpipes up` is refused as an invalid request: new, with a public port asked for,
/// or over one that exists. Nothing is registered, and one that exists stays as it was. (A private
/// port is reached so already; `a_machine_kept_private_answers_only_up` asks it of a new TCP
/// tunnel only.)
#[tokio::test]
async fn c7_a_port_is_never_marked_reached_only_through_up() {
    use magicpipes_core::proto::{Kind, Visibility};
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let f = fixture_in(fixture().stop(), &format!("[ports]\nrange = \"{port}-{port}\"\nbind = \"127.0.0.1\""));
    let agent = f.agent("svc");
    let of = |kind: Kind, name: &str, level: Visibility| {
        let target = if kind == Kind::Udp { "udp://127.0.0.1:5353" } else { "tcp://127.0.0.1:5432" };
        RegisterTunnel { name: Some(name.into()), kind, target: target.into(), visibility: Some(level), ..http("x") }
    };
    let shown = |name: &str| f.cp.tunnels(&Principal::AdminToken).into_iter().find(|t| t.name == name).map(|t| (t.id, t.visibility, t.level, t.up_only, t.public_url, t.public_port));
    for kind in [Kind::Tcp, Kind::Udp] {
        let asked = of(kind, "db", Visibility::ClientOnly);
        for req in [asked.clone(), RegisterTunnel { remote_port: Some(port), ..asked.clone() }, RegisterTunnel { allow: vec!["10.0.0.0/8".into()], ..asked.clone() }] {
            let e = f.cp.register(&agent, None, &req).unwrap_err();
            assert!(e.is(ErrorCode::InvalidRequest) && e.message.contains("magicpipes up"), "{kind}: {e:?}");
        }
        assert!(f.cp.tunnels(&Principal::AdminToken).is_empty() && f.data.table().by_connect.is_empty(), "{kind}: nothing was registered");
        assert!(f.data.lookup_port(kind, port).is_none(), "{kind}: and no port opened");

        // Over a private one: refused, and it stays what it was, which `up` reaches already.
        let private = f.cp.register(&agent, None, &of(kind, "db", Visibility::Private)).unwrap();
        assert_eq!((private.visibility, private.public_port), (Some(Visibility::Private), None), "{private:?}");
        let before = shown("db");
        assert!(matches!(&before, Some((_, Visibility::Private, "private", ..))), "{before:?}");
        let e = f.cp.register(&agent, None, &RegisterTunnel { id: Some(private.id.clone()), ..asked.clone() }).unwrap_err();
        assert!(e.is(ErrorCode::InvalidRequest), "{kind}, over a private one: {e:?}");
        assert_eq!(shown("db"), before, "{kind}: it stayed as it was");
        assert!(matches!(f.data.table().by_connect.get("db"), Some((k, _)) if *k == kind), "{kind}: and where `up` finds it");

        // Over an open one: refused, and its port stays open.
        let open = f.cp.register(&agent, None, &of(kind, "open", Visibility::Public)).unwrap();
        assert_eq!((open.visibility, open.public_port), (Some(Visibility::Public), Some(port)), "{open:?}");
        let before = shown("open");
        let e = f.cp.register(&agent, None, &RegisterTunnel { id: Some(open.id.clone()), ..of(kind, "open", Visibility::ClientOnly) }).unwrap_err();
        assert!(e.is(ErrorCode::InvalidRequest), "{kind}, over an open one: {e:?}");
        assert_eq!(shown("open"), before, "{kind}: it stayed as it was");
        assert!(f.data.lookup_port(kind, port).is_some(), "{kind}: its port is still open");

        for id in [&private.id, &open.id] {
            f.cp.unregister(&agent, None, id).unwrap();
        }
        let_go(port).await;
    }
}

/// D4 of docs/test-plans/private-machines.md: a database from before this change holds protected
/// SSH machines and desktops with no mark on them (`client_only` at its default, where every
/// release before left it for these kinds; the change adds no migration). A server of this build
/// that opens it keeps them protected: in the gateway's table, with their browser terminal and
/// desktop, shown with their `ssh -J` command and their page, and answered to their agents, of this
/// version or an earlier one, in the word they always were.
#[tokio::test]
async fn d4_machines_in_a_database_from_before_stay_protected() {
    use magicpipes_core::mux::{self, Mode};
    use magicpipes_core::proto::{Kind, Visibility};

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    const GATEWAY: &str = "[ssh]\nlisten = \"127.0.0.1:0\"";
    let f = fixture_in(fixture().stop(), GATEWAY);
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let machine = || {
        let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
        f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id
    };
    let (first, second) = (machine(), machine());
    let of = |kind: Kind, name: &str, level: Option<Visibility>| {
        let target = match kind {
            Kind::Ssh => "127.0.0.1:22",
            Kind::Rdp => "127.0.0.1:3389",
            _ => "127.0.0.1:5900",
        };
        RegisterTunnel { name: Some(name.into()), kind, target: target.into(), visibility: level, ..http("x") }
    };
    // As an agent of any release before asked for them: saying nothing, or `private`.
    let gw = f.cp.register(&first, None, &of(Kind::Ssh, "gw-box", None)).unwrap();
    let desk = f.cp.register(&first, None, &of(Kind::Rdp, "desk", Some(Visibility::Private))).unwrap();
    let pi = f.cp.register(&second, None, &of(Kind::Vnc, "pi", None)).unwrap();
    let dir = f.stop();

    // What the database holds is what those releases wrote: `private`, and no mark.
    let db = rusqlite::Connection::open(dir.join("db.sqlite")).unwrap();
    let kept: Vec<(String, String, String, i64)> = db
        .prepare("SELECT name, kind, visibility, client_only FROM tunnels ORDER BY name")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let row = |name: &str, kind: &str| (name.to_string(), kind.to_string(), "private".to_string(), 0);
    assert_eq!(kept, [row("desk", "rdp"), row("gw-box", "ssh"), row("pi", "vnc")]);
    drop(db);

    let f = fixture_in(dir.clone(), GATEWAY);
    // The certificate authority browser terminals sign in with, loaded as the server loads it at
    // its start (the fixture starts no gateway).
    f.data.set_ssh_ca(crate::data::ssh::load_key(&dir, "ssh-user-ca", "magicpipes user CA").unwrap());
    let her = Principal::User { id: ann.id.clone(), role: Role::Member, tags: ann.personal_tag.clone().into_iter().collect() };
    let protected = |f: &Fixture, when: &str| {
        // The gateway's jump, its list and browser terminals read `by_ssh`; browser desktops read
        // `by_connect`, and refuse what is marked there.
        let table = f.data.table();
        assert!(table.by_ssh.get("gw-box").is_some_and(|r| !r.up_only), "{when}: the gateway's table has the SSH machine");
        assert!(!table.by_connect.contains_key("gw-box"), "{when}: and it is not among those only `up` reaches");
        assert!(matches!(table.by_connect.get("desk"), Some((Kind::Rdp, r)) if !r.up_only), "{when}");
        assert!(matches!(table.by_connect.get("pi"), Some((Kind::Vnc, r)) if !r.up_only), "{when}");
        assert!(f.data.ssh_ca_public().is_some() && f.cp.terminal(&her, "gw-box").is_some(), "{when}: its browser terminal");
        assert!(f.cp.desktop(&her, "desk").is_some() && f.cp.desktop(&her, "pi").is_some(), "{when}: their browser desktops");
        let views = f.cp.tunnels(&her);
        for name in ["gw-box", "desk", "pi"] {
            let view = views.iter().find(|t| t.name == name).unwrap();
            assert_eq!((view.level, view.up_only, view.visibility), ("protected", false, Visibility::Private), "{when}: {name}");
        }
        let view = |n: &str| views.iter().find(|t| t.name == n).unwrap();
        assert!(view("gw-box").public_url.starts_with("ssh -J ") && view("desk").public_url.ends_with("/desktop/desk") && view("pi").public_url.ends_with("/desktop/pi"), "{when}");
        let apps = f.cp.apps(&her);
        let app = |n: &str| apps.iter().find(|a| a.name == n).unwrap();
        assert!(app("desk").url.as_deref().is_some_and(|u| u.ends_with("/desktop/desk")) && app("pi").url.is_some(), "{when}: a page to open");
        assert!((app("gw-box").level, app("desk").level, app("pi").level) == ("protected", "protected", "protected"), "{when}");
    };
    protected(&f, "opened by this build");

    // Their agents come back and register them again, asking nothing, as agents do: one of this
    // version, and one still at 17. Each is answered `private`, with what it had.
    let (x, y) = tokio::io::duplex(1 << 16);
    let (handle, _) = mux::spawn(x, Mode::Server);
    let _peer = mux::spawn(y, Mode::Client);
    assert!(matches!(f.cp.attach_session(&second, handle, "127.0.0.1:1".parse().unwrap(), 17, None), super::Attached::Yes(_)));
    for (agent, t, kind) in [(&first, &gw, Kind::Ssh), (&first, &desk, Kind::Rdp), (&second, &pi, Kind::Vnc)] {
        let again = f.cp.register(agent, None, &RegisterTunnel { id: Some(t.id.clone()), ..of(kind, &t.name, None) }).unwrap();
        assert_eq!((again.id.as_str(), again.created, again.visibility, again.public_url.as_str()), (t.id.as_str(), false, Some(Visibility::Private), t.public_url.as_str()), "{again:?}");
    }
    protected(&f, "registered again");
}

/// E2 of docs/test-plans/private-machines.md: an agent before protocol 18 doesn't know a machine
/// kept to `magicpipes up`, so it gets none: not a new SSH machine or desktop it asks for in that
/// word, and not one marked so that it registers again, whatever it asks of the level. Each
/// refusal is `agent_outdated` (asking for it protected again is refused as it is for any agent),
/// and the tunnel is never handed to it as a protected one: it stays out of the gateway's table
/// and away from the browser. (`a_machine_kept_private_answers_only_up` asks this of a new SSH
/// machine and of a VNC desktop registered again asking nothing.)
#[tokio::test]
async fn e2_an_agent_before_18_is_never_handed_a_machine_kept_to_up() {
    use magicpipes_core::mux::{self, Mode};
    use magicpipes_core::proto::{Kind, Visibility};

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture_in(fixture().stop(), "[ssh]\nlisten = \"127.0.0.1:0\"");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let machine = || {
        let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
        f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id
    };
    let (first, second, third) = (machine(), machine(), machine());
    let of = |kind: Kind, name: &str, level: Option<Visibility>| {
        let target = match kind {
            Kind::Ssh => "127.0.0.1:22",
            Kind::Rdp => "127.0.0.1:3389",
            _ => "127.0.0.1:5900",
        };
        RegisterTunnel { name: Some(name.into()), kind, target: target.into(), visibility: level, ..http("x") }
    };
    let private = Some(Visibility::ClientOnly);
    let her = Principal::User { id: ann.id.clone(), role: Role::Member, tags: ann.personal_tag.clone().into_iter().collect() };
    // Browser terminals are on, as on a server whose gateway runs (the fixture starts none).
    f.data.set_ssh_ca(crate::data::ssh::load_key(&f.dir, "ssh-user-ca", "magicpipes user CA").unwrap());
    // Made by agents of this version.
    let shell = f.cp.register(&first, None, &of(Kind::Ssh, "shell", private)).unwrap();
    let pc = f.cp.register(&first, None, &of(Kind::Rdp, "pc", private)).unwrap();
    let pi = f.cp.register(&second, None, &of(Kind::Vnc, "pi", private)).unwrap();
    // Then the machines run an earlier release: 17, and 16.
    let mut peers = Vec::new();
    for (agent, protocol) in [(&first, 17), (&second, 16), (&third, 17)] {
        let (x, y) = tokio::io::duplex(1 << 16);
        let (handle, _) = mux::spawn(x, Mode::Server);
        peers.push(mux::spawn(y, Mode::Client));
        assert!(matches!(f.cp.attach_session(agent, handle, "127.0.0.1:1".parse().unwrap(), protocol, None), super::Attached::Yes(_)));
    }

    // A new one, asked for in the word.
    for (kind, name, what) in [(Kind::Ssh, "late", "SSH machine"), (Kind::Rdp, "late-pc", "desktop"), (Kind::Vnc, "late-pi", "desktop")] {
        let e = f.cp.register(&third, None, &of(kind, name, private)).unwrap_err();
        assert!(e.is(ErrorCode::AgentOutdated) && e.message.contains(what), "{name}: {e:?}");
        let table = f.data.table();
        assert!(!table.by_connect.contains_key(name) && !table.by_ssh.contains_key(name), "{name}: nothing was registered");
    }
    assert_eq!(f.cp.tunnels(&admin).len(), 3, "nothing was registered");

    // One it had. Asked nothing is what an agent sends when it connects again.
    for (agent, t, kind) in [(&first, &shell, Kind::Ssh), (&first, &pc, Kind::Rdp), (&second, &pi, Kind::Vnc)] {
        for level in [None, private] {
            let e = f.cp.register(agent, None, &RegisterTunnel { id: Some(t.id.clone()), ..of(kind, &t.name, level) }).unwrap_err();
            assert!(e.is(ErrorCode::AgentOutdated), "{} again, asking {level:?}: {e:?}", t.name);
        }
        // Asked for as the protected one an older agent takes it for: no more than any agent gets.
        let e = f.cp.register(agent, None, &RegisterTunnel { id: Some(t.id.clone()), ..of(kind, &t.name, Some(Visibility::Private)) }).unwrap_err();
        assert!(e.is(ErrorCode::AgentOutdated) || (e.is(ErrorCode::PublicNotAllowed) && e.message.contains("remove it first")), "{} again, asking for protected: {e:?}", t.name);

        // It is where it was: nothing for the gateway or a browser, and still marked.
        let table = f.data.table();
        assert!(!table.by_ssh.contains_key(&t.name), "{}: not in the gateway's table", t.name);
        assert!(matches!(table.by_connect.get(&t.name), Some((k, r)) if *k == kind && r.up_only), "{}: still only for `up`", t.name);
        assert!(f.cp.terminal(&her, &t.name).is_none() && f.cp.desktop(&her, &t.name).is_none(), "{}: no browser terminal or desktop", t.name);
        let views = f.cp.tunnels(&her);
        let view = views.iter().find(|v| v.id == t.id).unwrap();
        assert_eq!((view.level, view.up_only, view.public_url.as_str()), ("private", true, t.public_url.as_str()), "{}", t.name);
        assert!(f.cp.state.lock().unwrap().tunnels.get(&t.id).is_some_and(|kept| kept.row.client_only), "{}: the mark is kept", t.name);
    }

    // The control: what isn't marked, an agent at 17 gets as it always did.
    let plain = f.cp.register(&third, None, &of(Kind::Ssh, "plain", None)).unwrap();
    assert_eq!(plain.visibility, Some(Visibility::Private));
    assert!(plain.public_url.starts_with("ssh -J ") && f.data.table().by_ssh.contains_key("plain"), "{plain:?}");
    assert!(f.cp.terminal(&her, "plain").is_some(), "and it has its browser terminal");
    drop(peers);
}

/// E5 of docs/test-plans/private-machines.md: an SSH machine and a desktop at a private hostname,
/// the way to keep one to `magicpipes up` that existed before. Unchanged: private through its
/// name, with no mark, never in the gateway's table or the browser, and answered to its agent as
/// `private`, the word agents at 16 and 17 read, whether the agent is at 16, at 17 or at this
/// version, and whether it asked for `private` or nothing.
/// (`private_names_share_first_labels_and_answer_only_up` checks where they are published, not
/// the word they are answered in.)
#[tokio::test]
async fn e5_a_machine_on_a_private_name_is_answered_private_as_before() {
    use magicpipes_core::mux::{self, Mode};
    use magicpipes_core::proto::{Kind, Visibility};

    use crate::authz::Role;
    use crate::control::EnrollmentOptions;
    let f = fixture_in(fixture().stop(), "[ssh]\nlisten = \"127.0.0.1:0\"");
    let admin = Principal::AdminToken;
    let (ann, _) = f.cp.create_user(&admin, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
    let machine = || {
        let opts = EnrollmentOptions { owner_user_id: Some(ann.id.clone()), ..Default::default() };
        f.cp.enroll(&EnrollRequest { enrollment_token: f.cp.create_enrollment(&admin, opts).unwrap(), agent_name: "m".into() }).unwrap().agent_id
    };
    f.cp.create_hostname(&admin, "*.home.example", Some(&ann.id), None, true).unwrap();
    let her = Principal::User { id: ann.id.clone(), role: Role::Member, tags: ann.personal_tag.clone().into_iter().collect() };
    // Browser terminals are on, as on a server whose gateway runs (the fixture starts none).
    f.data.set_ssh_ca(crate::data::ssh::load_key(&f.dir, "ssh-user-ca", "magicpipes user CA").unwrap());
    let mut peers = Vec::new();
    for (protocol, desktop, usual) in [(None, Kind::Rdp, 3389), (Some(17), Kind::Vnc, 5900), (Some(16), Kind::Rdp, 3389)] {
        let agent = machine();
        let said = protocol.map_or("this version".to_string(), |p: u32| format!("protocol {p}"));
        if let Some(protocol) = protocol {
            let (x, y) = tokio::io::duplex(1 << 16);
            let (handle, _) = mux::spawn(x, Mode::Server);
            peers.push(mux::spawn(y, Mode::Client));
            assert!(matches!(f.cp.attach_session(&agent, handle, "127.0.0.1:1".parse().unwrap(), protocol, None), super::Attached::Yes(_)));
        }
        let label = protocol.unwrap_or(0);
        // The SSH machine says nothing of its level; the desktop asks for `private`, as
        // `--private --hostname` does.
        for (kind, name, port, asked) in [(Kind::Ssh, format!("box{label}"), 22, None), (desktop, format!("pc{label}"), usual, Some(Visibility::Private))] {
            let host = format!("{name}.home.example");
            let req = RegisterTunnel { name: None, kind, target: format!("127.0.0.1:{port}"), hostname: Some(host.clone()), visibility: asked, ..http("x") };
            let t = f.cp.register(&agent, None, &req).unwrap();
            assert_eq!((t.name.as_str(), t.hostname.as_str(), t.created), (name.as_str(), host.as_str(), true), "{said}: {t:?}");
            assert_eq!((t.visibility, t.public_url.clone()), (Some(Visibility::Private), format!("{host}:{port}")), "{said}: answered in the word every agent reads, with no ssh -J and no page");
            // Registered again, as when its agent connects again: the same answer.
            let again = f.cp.register(&agent, None, &RegisterTunnel { id: Some(t.id.clone()), visibility: None, ..req.clone() }).unwrap();
            assert_eq!((again.created, again.visibility, again.public_url.as_str()), (false, Some(Visibility::Private), t.public_url.as_str()), "{said}: {again:?}");
            // Where it always was: only where `up` looks, through its name, with no mark.
            let table = f.data.table();
            assert!(!table.by_ssh.contains_key(&name), "{said}: {name} is not in the gateway's table");
            assert!(matches!(table.by_connect.get(&name), Some((k, r)) if *k == kind && r.up_only), "{said}: {name} is only for `up`");
            assert!(f.cp.terminal(&her, &name).is_none() && f.cp.desktop(&her, &name).is_none(), "{said}: {name} has no browser terminal or desktop");
            assert!(f.cp.state.lock().unwrap().tunnels.get(&t.id).is_some_and(|kept| !kept.row.client_only && kept.row.visibility == Visibility::Private), "{said}: {name} is stored private, unmarked");
            let views = f.cp.tunnels(&her);
            let view = views.iter().find(|v| v.id == t.id).unwrap();
            assert_eq!((view.level, view.up_only, view.visibility), ("private", true, Visibility::Private), "{said}: {name}");
        }
    }
    // The control: under the server's own domain, a machine that asks nothing is behind the gateway
    // and in the browser, so what keeps the ones above out is their name.
    let agent = machine();
    let gw = f.cp.register(&agent, None, &RegisterTunnel { name: Some("gw-box".into()), kind: Kind::Ssh, target: "127.0.0.1:22".into(), ..http("x") }).unwrap();
    assert!(gw.public_url.starts_with("ssh -J ") && f.data.table().by_ssh.contains_key("gw-box") && f.cp.terminal(&her, "gw-box").is_some(), "{gw:?}");
    drop(peers);
}
