//! Apps: everything a signed-in person may open, as tiles, and how a tunnel looks there
//! (docs/ROADMAP.md, "Apps").

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Deserialize;

use super::extract::{Posted, UiUser};
use super::html::{esc, form_alert, invalid};
use super::icons::OPENS_ELSEWHERE;
use super::ui::{Done, done, first_steps, not_there, page};
use super::AppState;
use crate::control::apps::{AppStatus, AppView, Category, Glyph, MAX_DESCRIPTION, MAX_TITLE};

/// The most tiles a page shows before offering the rest.
const PAGE: usize = 200;
/// Below this many apps a search box is more than the page needs.
const SEARCH_FROM: usize = 10;
/// The longest search, in characters.
const MAX_SEARCH: usize = 100;

/// Tiles, filters and the generic icons: Lucide's 24-unit grid, round caps and the UI's 1.5 stroke,
/// shown at 28px on a tile tinted with the accent (`--tile`: the accent reaches 4.6:1 on it in
/// light, 5.1:1 in dark). A tile is one link; trouble is said in words.
pub(super) const STYLE: &str = r#".apps-bar{display:flex;flex-wrap:wrap;align-items:center;gap:12px 16px;margin:30px 0 18px}
.apps-bar form{flex:1 1 240px;max-width:340px}.apps-bar input[type=search]{padding:10px 14px}
.kinds{display:flex;flex-wrap:wrap;gap:6px}.kinds .btn[aria-current]{border-color:var(--ink);color:var(--ink)}
.kinds .n{color:var(--muted);font-variant-numeric:tabular-nums}
.apps{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(184px,1fr));gap:12px}
.apps>li{min-width:0}
.app{position:relative;display:flex;flex-direction:column;gap:14px;height:100%;padding:16px 16px 15px;background:var(--surface);border:1px solid var(--line);border-radius:14px;color:var(--ink);text-decoration:none;transition:border-color .15s,background .15s}
a.app:hover{border-color:var(--line-2);background:var(--hover);color:var(--ink)}
a.app:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.app .go{position:absolute;top:13px;right:13px;line-height:0;color:var(--muted)}a.app:hover .go{color:var(--accent)}
.tile{width:48px;height:48px;flex:none;border-radius:10px;display:grid;place-items:center;background:var(--tile);color:var(--accent)}
.tile svg{width:28px;height:28px;fill:none;stroke:currentColor;stroke-width:1.5;stroke-linecap:round;stroke-linejoin:round}
.tile .cut{stroke:var(--tile)}
.app .t{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden;font-weight:500;line-height:1.3;overflow-wrap:anywhere}
.app .d{display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden;margin-top:3px;font-size:12.5px;line-height:1.4;color:var(--muted);overflow-wrap:anywhere}
.app .d.full{display:block}
.app .end{margin-top:auto}.app .status{font-size:12.5px}.app.off .tile{opacity:.5}
.app .cmd{display:flex;align-items:center;gap:6px;min-width:0;margin-top:auto}
.app .cmd code{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11.5px;padding:5px 8px;border-radius:6px;background:var(--bg);border:1px solid var(--line)}
.app .cmd code.at{display:flex}.app .cmd code.at .h{min-width:0;overflow:hidden;text-overflow:ellipsis}.app .cmd code.at .p{flex:none}
.copy-sm{flex:none;display:inline-grid;place-items:center;width:28px;height:28px;padding:0;border-radius:6px;border:1px solid var(--line-2);background:var(--surface);color:var(--muted);cursor:pointer}
.copy-sm:hover,.copy-sm:focus-visible{color:var(--ink);border-color:var(--ink)}.copy-sm.done{color:var(--ok);border-color:var(--ok)}
.copy-sm svg{width:13px;height:13px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.appearance{display:grid;grid-template-columns:minmax(0,1fr) 200px;gap:28px;align-items:start}
.appearance .k{font-size:12.5px;color:var(--muted);margin:0 0 8px}
@media (max-width:640px){.apps{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.app{padding:14px 12px 13px;gap:12px}.tile{width:44px;height:44px}.app .go{top:11px;right:11px}.appearance{grid-template-columns:1fr}}
"#;

macro_rules! glyph {
    ($paths:literal) => {
        concat!(r#"<svg viewBox="0 0 24 24" aria-hidden="true">"#, $paths, "</svg>")
    };
}

/// Lucide's key, small in the corner of the SSH terminal, with a stroke in the tile's colour
/// under it so it stands clear of the window.
macro_rules! key {
    () => {
        concat!(
            r#"<g transform="translate(12.2 10.6) scale(.5)">"#,
            r#"<path class="cut" stroke-width="7" d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/>"#,
            r#"<path stroke-width="3" d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/>"#,
            r#"<circle cx="16.5" cy="7.5" r="1" fill="currentColor" stroke-width="2"/></g>"#
        )
    };
}

/// The generic icon for a kind of app, and what it says to a screen reader.
pub(super) fn glyph(g: Glyph) -> (&'static str, &'static str) {
    match g {
        Glyph::Web => (glyph!(r#"<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M10 4v4"/><path d="M2 8h20"/><path d="M6 4v4"/>"#), "Web app"),
        Glyph::Files => (
            glyph!(
                r#"<path d="m6 14 1.5-2.9A2 2 0 0 1 9.24 10H20a2 2 0 0 1 1.94 2.5l-1.54 6a2 2 0 0 1-1.95 1.5H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H18a2 2 0 0 1 2 2v2"/>"#
            ),
            "Files",
        ),
        Glyph::Terminal => (glyph!(r#"<rect width="18" height="18" x="3" y="3" rx="2"/><path d="m7 9 3 3-3 3"/><path d="M12 15h5"/>"#), "Web terminal"),
        Glyph::Ssh => (glyph!(r#"<rect width="18" height="15" x="2" y="3" rx="2"/><path d="m6 8 2.5 2.5L6 13"/><path d="M10.5 13H13"/>"#), "SSH terminal"),
        Glyph::Rdp => (
            glyph!(r#"<rect width="20" height="14" x="2" y="3" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/><rect width="9" height="6.5" x="5.5" y="6" rx="1"/><path d="M5.5 8.2h9"/><path d="M16.5 10.5h2"/><path d="M16.5 13h2"/>"#),
            "Remote desktop (RDP)",
        ),
        Glyph::Vnc => (
            glyph!(r#"<rect width="20" height="14" x="2" y="3" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/><path d="M8.8 6.6l7.2 3-3.2 1.1-1.2 3.3z"/>"#),
            "Remote desktop (VNC)",
        ),
        Glyph::Tcp => (glyph!(r#"<path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/>"#), "TCP port"),
        Glyph::Udp => (
            glyph!(
                r#"<path d="M4.9 19.1C1 15.2 1 8.8 4.9 4.9"/><path d="M7.8 16.2c-2.3-2.3-2.3-6.1 0-8.5"/><circle cx="12" cy="12" r="2"/><path d="M16.2 7.8c2.3 2.3 2.3 6.1 0 8.5"/><path d="M19.1 4.9C23 8.8 23 15.1 19.1 19"/>"#
            ),
            "UDP port",
        ),
        Glyph::Database => (glyph!(r#"<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5V19A9 3 0 0 0 21 19V5"/><path d="M3 12A9 3 0 0 0 21 12"/>"#), "Database"),
    }
}

/// The SSH terminal's key goes on top of its window; the others are one drawing.
fn tile_icon(g: Glyph) -> String {
    let (svg, _) = glyph(g);
    match g {
        Glyph::Ssh => svg.replace("</svg>", concat!(key!(), "</svg>")),
        _ => svg.to_string(),
    }
}

fn category_label(c: Category) -> &'static str {
    match c {
        Category::Web => "Web",
        Category::Desktop => "Desktops",
        Category::Terminal => "Terminals",
        Category::Files => "Files",
        Category::Port => "Ports",
    }
}

/// The line under a tile's title when it has no description: what it is, and for a web app where.
fn what_it_is(a: &AppView) -> String {
    match (a.glyph, &a.url) {
        (Glyph::Web | Glyph::Files, Some(url)) => esc(url.strip_prefix("https://").unwrap_or(url)),
        (Glyph::Terminal, _) => "Web terminal".into(),
        (Glyph::Ssh, _) => "SSH terminal".into(),
        (Glyph::Rdp, _) => "Remote desktop · RDP".into(),
        (Glyph::Vnc, _) => "Remote desktop · VNC".into(),
        (Glyph::Database, _) => "Database · TCP port".into(),
        (Glyph::Tcp, _) => "TCP port".into(),
        (Glyph::Udp, _) => "UDP port".into(),
        (Glyph::Web | Glyph::Files, None) => String::new(),
    }
}

/// One tile.
pub(super) fn tile(a: &AppView) -> String {
    let (_, kind) = glyph(a.glyph);
    let sub = match (&a.description, a.needs_link) {
        (_, true) if a.mine => "Needs its full link: run <code>magicpipes list</code> on its machine".to_string(),
        (_, true) => match &a.owner_email {
            Some(owner) => format!("Needs its full link: ask {}", esc(owner)),
            None => "Needs its full link from whoever shared it".to_string(),
        },
        (Some(d), false) => esc(d),
        (None, false) => what_it_is(a),
    };
    let status = match a.status {
        AppStatus::Ok => String::new(),
        AppStatus::Offline => r#"<span class="end"><span class="status">Offline</span></span>"#.into(),
        AppStatus::AppUnreachable => r#"<span class="end"><span class="status warn">Can't reach app</span></span>"#.into(),
        AppStatus::PortClosed => r#"<span class="end"><span class="status bad">Port isn't open</span></span>"#.into(),
    };
    // A command the tile cuts short shows whole on hover; the copy button copies all of it. An
    // address keeps its port in view, the host giving way: the port is the part nobody can guess.
    let command = match a.command.as_deref() {
        Some(c) => match c.rsplit_once(':').filter(|(h, p)| a.reach && !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
            Some((host, port)) => format!(
                r#"<span class="cmd"><code class="at" data-copy="{all}" title="{all}"><span class="h">{host}</span><span class="p">:{port}</span></code></span>"#,
                all = esc(c),
                host = esc(host),
                port = esc(port)
            ),
            None => format!(r#"<span class="cmd"><code data-copy="{0}" title="{0}">{0}</code></span>"#, esc(c)),
        },
        None => String::new(),
    };
    // How to open a writable terminal is the one thing its tile is for, so it's never cut short.
    let full = if a.needs_link { " full" } else { "" };
    let inner = format!(
        r#"<span class="tile">{icon}</span><span><span class="sr">{kind}: </span><span class="t" title="{title}">{title}</span><span class="d{full}">{sub}</span></span>{status}{command}"#,
        icon = tile_icon(a.glyph),
        title = esc(&a.title),
    );
    let off = if a.status == AppStatus::Offline { " off" } else { "" };
    match &a.url {
        Some(url) => format!(
            r#"<li><a class="app{off}" href="{url}" target="_blank" rel="noopener noreferrer">{inner}<span class="go">{OPENS_ELSEWHERE}<span class="sr"> (opens in a new tab)</span></span></a></li>"#,
            url = esc(url)
        ),
        None => format!(r#"<li><div class="app{off}">{inner}</div></li>"#),
    }
}

#[derive(Deserialize, Default)]
pub struct AppsQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    show: String,
    #[serde(default)]
    all: String,
}

/// Which apps a filter keeps.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Show {
    All,
    Category(Category),
    Mine,
}

impl Show {
    fn parse(s: &str) -> Show {
        match s {
            "mine" => Show::Mine,
            s => Category::parse(s).map_or(Show::All, Show::Category),
        }
    }

    fn param(self) -> &'static str {
        match self {
            Show::All => "",
            Show::Category(c) => c.as_str(),
            Show::Mine => "mine",
        }
    }

    fn keeps(self, a: &AppView) -> bool {
        match self {
            Show::All => true,
            Show::Category(c) => a.category == c,
            Show::Mine => a.mine,
        }
    }
}

/// The address of Apps with a search and a filter.
fn href(q: &str, show: Show, all: bool) -> String {
    let mut params = Vec::new();
    if !q.is_empty() {
        params.push(format!("q={}", magicpipes_core::url::encode(q)));
    }
    if show != Show::All {
        params.push(format!("show={}", show.param()));
    }
    if all {
        params.push("all=1".into());
    }
    if params.is_empty() { "/".into() } else { format!("/?{}", params.join("&")) }
}

fn matches(a: &AppView, q: &str) -> bool {
    let q = q.to_lowercase();
    [Some(&a.title), Some(&a.name), a.description.as_ref()].into_iter().flatten().any(|s| s.to_lowercase().contains(&q))
}

/// Apps: the landing page.
pub async fn index(user: UiUser, State(app): State<AppState>, Query(query): Query<AppsQuery>) -> Response {
    let apps = app.control.apps(&user.who);
    let q: String = query.q.trim().chars().take(MAX_SEARCH).collect();
    let show = Show::parse(&query.show);
    let lede = r#"<p class="lede">Everything you can open, from every machine you have access to.</p>"#;
    if apps.is_empty() {
        let next = if app.control.agents(&user.who).is_empty() && app.control.tunnels(&user.who).is_empty() {
            first_steps(&app, &user)
        } else {
            r#"<p class="note">Your own tunnels are under <a href="/tunnels">Tunnels</a>, and appear here once they can be opened.</p>"#.to_string()
        };
        let body = format!(
            r#"<h1>Apps</h1>{lede}<div class="card spaced"><div class="empty"><p>Nothing to open yet. Apps appear here when one of your machines publishes one, or an administrator gives you a tag that opens some.</p></div></div>{next}"#
        );
        return page("Apps", Some(&user), &body);
    }

    // The filters: each kind the list has, and Mine when only some are yours.
    let searched: Vec<&AppView> = apps.iter().filter(|a| q.is_empty() || matches(a, &q)).collect();
    let mut chips: Vec<(Show, &str, usize)> = Category::ALL
        .into_iter()
        .map(|c| (Show::Category(c), category_label(c), searched.iter().filter(|a| a.category == c).count()))
        .filter(|(_, _, n)| *n > 0)
        .collect();
    let mine = searched.iter().filter(|a| a.mine).count();
    if mine > 0 && mine < searched.len() {
        chips.push((Show::Mine, "Mine", mine));
    }
    let filters = if chips.len() > 1 || show != Show::All {
        let mut links = vec![(Show::All, "All", searched.len())];
        links.extend(chips);
        let links: String = links
            .iter()
            .map(|(s, label, n)| {
                let current = if *s == show { r#" aria-current="true""# } else { "" };
                format!(r#"<a class="btn small" href="{}"{current}>{label} <span class="n">{n}</span></a>"#, esc(&href(&q, *s, false)))
            })
            .collect();
        format!(r#"<nav class="kinds" aria-label="Show">{links}</nav>"#)
    } else {
        String::new()
    };
    let search = if apps.len() >= SEARCH_FROM || !q.is_empty() {
        let keep = if show == Show::All { String::new() } else { format!(r#"<input type="hidden" name="show" value="{}">"#, show.param()) };
        format!(
            r#"<form role="search" method="get" action="/">{keep}<input type="search" name="q" value="{q}" placeholder="Search apps" aria-label="Search apps" maxlength="{MAX_SEARCH}"></form>"#,
            q = esc(&q)
        )
    } else {
        String::new()
    };
    let bar = if search.is_empty() && filters.is_empty() { String::new() } else { format!(r#"<div class="apps-bar">{search}{filters}</div>"#) };

    let shown: Vec<&AppView> = searched.iter().copied().filter(|a| show.keeps(a)).collect();
    let all = query.all == "1";
    let limit = if all { shown.len() } else { PAGE.min(shown.len()) };
    let tiles: String = shown[..limit].iter().map(|a| tile(a)).collect();
    let list = if shown.is_empty() {
        let what = if q.is_empty() { "No apps of that kind.".to_string() } else { format!("No apps match “{}”.", esc(&q)) };
        format!(r#"<div class="card"><div class="empty"><p>{what} <a href="/">Show all apps</a></p></div></div>"#)
    } else {
        format!(r#"<ul class="apps">{tiles}</ul>"#)
    };
    let rest = if limit < shown.len() {
        format!(
            r#"<p class="note">Showing {limit} of {total}. <a href="{}">Show all {total}</a>, or search to narrow them down.</p>"#,
            esc(&href(&q, show, true)),
            total = shown.len()
        )
    } else {
        String::new()
    };
    // Said once, where an address on the page needs it: those work while `up` runs.
    // (A port, and a machine kept private: its address is all there is to it.)
    let private = magicpipes_core::level::Level::Private.as_str();
    let via = if shown[..limit].iter().any(|a| a.reach && a.command.is_some() && (a.kind.has_port() || (a.kind.is_machine() && a.level == private))) {
        r#"<p class="note below-section">Addresses work while <code>magicpipes up</code> runs on your computer.</p>"#
    } else {
        ""
    };
    let body = format!(r#"<h1>Apps</h1>{lede}{bar}{spacer}{via}{list}{rest}"#, spacer = if bar.is_empty() { r#"<div class="spaced"></div>"# } else { "" });
    page("Apps", Some(&user), &body)
}

/// What someone typed into the "How it looks in Apps" form, to show it again with the reason it
/// wasn't saved.
pub(super) struct Attempt<'a> {
    pub title: &'a str,
    pub description: &'a str,
    pub error: &'a str,
}

/// The tunnel page's "How it looks in Apps": its title and description, and the tile they make.
pub(super) fn appearance_card(app: &AppState, user: &UiUser, tunnel_id: &str, attempt: Option<&Attempt<'_>>) -> String {
    let Some(preview) = app.control.app_preview(&user.who, tunnel_id) else { return String::new() };
    let (title, description) = match attempt {
        Some(a) => (a.title.to_string(), a.description.to_string()),
        None => (if preview.title == preview.name { String::new() } else { preview.title.clone() }, preview.description.clone().unwrap_or_default()),
    };
    let error = attempt.map(|a| a.error);
    let invalid = |field: &str| invalid(error.is_some_and(|e| e.contains(field)));
    format!(
        r#"<div class="section" id="appearance"><h2>How it looks in Apps</h2></div>
<div class="card form appearance"><form method="post" action="/tunnels/{id}/appearance">{alert}{csrf}
<label for="app-title">Title</label><input id="app-title" name="title" value="{title}" maxlength="{MAX_TITLE}" placeholder="{name}"{title_invalid}>
<label for="app-description">Description</label><input id="app-description" name="description" value="{description}" maxlength="{MAX_DESCRIPTION}"{description_invalid}>
<p class="note">Without a title, Apps shows its name. A description is one line under it, up to {MAX_DESCRIPTION} characters.</p>
<button class="btn primary">Save</button></form>
<div><p class="k">In Apps, for people who may open it</p><ul class="apps">{tile}</ul></div></div>"#,
        id = esc(tunnel_id),
        alert = form_alert(error.map(sentence).as_deref()),
        csrf = user.csrf_field(),
        title = esc(&title),
        name = esc(&preview.name),
        description = esc(&description),
        title_invalid = invalid("title"),
        description_invalid = invalid("description"),
        tile = tile(&preview),
    )
}

/// The control plane's reason, as a sentence on a page.
fn sentence(reason: &str) -> String {
    let mut chars = reason.chars();
    let mut s: String = chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default();
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

#[derive(Deserialize)]
pub struct AppearanceForm {
    #[serde(default)]
    title: String,
    #[serde(default)]
    description: String,
}

pub async fn save_appearance(State(app): State<AppState>, Path(id): Path<String>, Posted(user, f): Posted<AppearanceForm>) -> Response {
    match app.control.set_tunnel_appearance(&user.who, &id, Some(&f.title), Some(&f.description)) {
        Ok(true) => done(&format!("/tunnels/{id}"), Done::AppearanceSaved),
        Ok(false) => not_there(&user, "/tunnels", "Tunnels", "There is no tunnel with that id. It may have been deleted."),
        Err(e) => {
            let attempt = Attempt { title: &f.title, description: &f.description, error: &e.message };
            let resp = super::ui::tunnel_page(&app, &user, &id, &super::health::PeriodQuery::default(), Some(&attempt));
            (StatusCode::BAD_REQUEST, resp).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_read_as_sentences() {
        assert_eq!(sentence("a title is at most 40 characters"), "A title is at most 40 characters.");
        assert_eq!(sentence("Already one."), "Already one.");
        assert_eq!(sentence(""), ".");
    }

    #[test]
    fn filters_keep_their_search_in_the_address() {
        assert_eq!(href("", Show::All, false), "/");
        assert_eq!(href("grafana dash", Show::Category(Category::Web), false), "/?q=grafana%20dash&show=web");
        assert_eq!(href("", Show::Mine, true), "/?show=mine&all=1");
        assert!(Show::parse("nonsense") == Show::All && Show::parse("desktop") == Show::Category(Category::Desktop));
    }
}
