//! The Health page, and the history sections of the tunnel and machine pages.

use axum::extract::{Query, State};
use axum::response::Response;
use serde::Deserialize;

use super::chart::{Chart, Plot, nice_max, period_words, periods, slot_words, spark};
use super::extract::UiUser;
use super::html::{Number, Text, badge, count, esc, table, when};
use super::ui::page;
use super::AppState;
use crate::control::alerts::{AlertView, Severity};
use crate::control::checks::{CheckResult, Outcome};
use crate::control::outside::OutsideResult;
use crate::control::health::{CertificateHealth, HealthView, MachineHealth, TunnelHealth};
use crate::control::history::{Period, Presence, Series, Traffic};
use crate::store::AlertEmail;

/// Rows a list on the Health page shows: those in trouble first, then the busiest.
const ROWS: usize = 50;

#[derive(Deserialize, Default)]
pub struct PeriodQuery {
    period: Option<String>,
}

impl PeriodQuery {
    pub fn period(&self, app: &AppState) -> Period {
        Period::parse(self.period.as_deref(), app.control.config().monitoring.history_days)
    }
}

pub async fn health(user: UiUser, State(app): State<AppState>, Query(q): Query<PeriodQuery>) -> Response {
    let period = q.period(&app);
    let h = app.control.health(&user.who, period);
    // Someone who could get these by email, and doesn't, is told where.
    let by_email = user.user.is_some() && app.control.mail_on() && app.control.alert_email(&user.who) == AlertEmail::Off;
    page("Health", Some(&user), &body(&h, by_email))
}

fn body(h: &HealthView, by_email: bool) -> String {
    let words = period_words(h.period);
    let mut tunnels: Vec<&TunnelHealth> = h.tunnels.iter().collect();
    tunnels.sort_by_cached_key(|t| {
        let total = t.recent.total();
        let checks_failing = t.check.as_ref().map_or(0, |c| c.failures);
        (std::cmp::Reverse((checks_failing, total.failed(), total.refused, total.requests)), t.tunnel.name.clone())
    });
    let mut machines: Vec<&MachineHealth> = h.machines.iter().collect();
    machines.sort_by_cached_key(|m| (m.agent.connected || m.agent.tunnels == 0, std::cmp::Reverse(m.recent.total().reconnects), m.agent.name.clone()));

    let tunnel_rows: String = tunnels.iter().take(ROWS).map(|t| tunnel_row(t, h.now)).collect();
    let machine_rows: String = machines.iter().take(ROWS).map(|m| machine_row(m, h.now)).collect();
    let more = |shown: usize, all: usize, what: &str, list: &str| {
        if all > shown {
            format!(r#"<p class="note">{shown} of {all} {what}, those in trouble and the busiest first. <a href="{list}">See them all</a>.</p>"#)
        } else {
            String::new()
        }
    };
    let since = h
        .since
        .map(|at| format!(r#"<p class="note">The server started {} ago, and nothing is known from before then.</p>"#, ago(h.now - at)))
        .unwrap_or_default();
    let certificates = if h.certificates.is_empty() {
        String::new()
    } else {
        let rows: String = h.certificates.iter().map(|c| certificate_row(c, h.now)).collect();
        format!(
            r#"<div class="section" id="certificates"><h2>Certificates<span class="count">{}</span></h2></div><p class="note below-section">Only those in trouble, or expiring within 14 days.</p>{}"#,
            h.certificates.len(),
            table(&[Text("Hostname"), Text("State"), Text("Expires")], &rows, "")
        )
    };
    // With nothing yet, the lists only say where to start.
    let nothing = h.tunnels.is_empty() && h.machines.is_empty();
    let note = |text: String| if nothing { String::new() } else { format!(r#"<p class="note below-section">{text}</p>"#) };
    format!(
        r#"<h1>Health</h1>{line}
{alerts}
{periods}{since}
<div class="section" id="tunnels"><h2>Tunnels<span class="count">{n_tunnels}</span></h2></div>
{tunnels_note}
{tunnel_table}{more_tunnels}
<div class="section" id="machines"><h2>Machines<span class="count">{n_machines}</span></h2></div>
{machines_note}
{machine_table}{more_machines}
{certificates}"#,
        line = health_line(h),
        alerts = alerts_section(h, by_email),
        periods = if nothing { String::new() } else { format!(r#"<div class="spaced">{}</div>"#, periods("/health", h.period, h.history_days)) },
        since = if nothing { String::new() } else { since },
        tunnels_note = note(format!("What the server saw in {words}.")),
        machines_note = note("Round trips are timed every 15 seconds behind each connection's traffic, and a reconnect is a connection made again after one was lost or the agent restarted.".into()),
        n_tunnels = h.tunnels.len(),
        n_machines = h.machines.len(),
        tunnel_table = table(
            &[Text("Tunnel"), Number("Requests"), Number("Couldn't reach app"), Number("Response time"), Text("Status")],
            &tunnel_rows,
            "No tunnels yet. Run <code>magicpipes add 8080</code> on one of your machines."
        ),
        more_tunnels = more(ROWS, h.tunnels.len(), "tunnels", "/"),
        machine_table = table(
            &[Text("Machine"), Text("Status"), Number("Connections"), Number("Round trip"), Number("Reconnects")],
            &machine_rows,
            r#"No machines yet. <a href="/machines">Add one</a>."#
        ),
        more_machines = more(ROWS, h.machines.len(), "machines", "/machines"),
    )
}

/// Open alerts, then those closed in the last 24 hours, folded away.
fn alerts_section(h: &HealthView, by_email: bool) -> String {
    let open = if h.alerts.is_empty() {
        String::new()
    } else {
        let rows: String = h.alerts.iter().map(|a| alert_row(a, h.now)).collect();
        let email = if by_email { r#" <a href="/account#alerts">Get them by email</a>."# } else { "" };
        format!(
            r#"<div class="section" id="alerts"><h2>Alerts<span class="count">{}</span></h2></div><p class="note below-section">An alert opens once a problem shows on two samples in a row, 10 seconds apart, and closes after three fine ones.{email}</p>{}"#,
            h.alerts.len(),
            table(&[Text("Alert"), Text("About"), Text("Severity"), Text("Open for")], &rows, "")
        )
    };
    let closed = if h.closed.is_empty() {
        String::new()
    } else {
        let rows: String = h.closed.iter().map(|a| alert_row(a, h.now)).collect();
        format!(
            r#"<details class="more wide"><summary>{} in the last 24 hours</summary><div>{}</div></details>"#,
            count(h.closed.len(), "alert closed", "alerts closed"),
            table(&[Text("Alert"), Text("About"), Text("Severity"), Text("Was open")], &rows, "")
        )
    };
    format!("{open}{closed}")
}

pub(super) fn severity_tone(s: Severity) -> &'static str {
    match s {
        Severity::Bad => "bad",
        Severity::Warn => "warn",
    }
}

fn alert_row(a: &AlertView, now: i64) -> String {
    let about = match &a.href {
        Some(href) => format!(r#"<a class="name" href="{}">{}</a>"#, esc(href), esc(&a.name)),
        None => format!(r#"<span class="name">{}</span>"#, esc(&a.name)),
    };
    let kind = match a.subject.split(':').next() {
        Some("machine") => "machine",
        Some("tunnel") => "tunnel",
        Some("certificate") => "certificate",
        _ => "this server",
    };
    let lasted = match a.closed_at {
        Some(at) => format!(r#"{}<span class="sub">closed {} ago</span>"#, ago(at - a.opened_at), ago(now - at)),
        None => format!(r#"{}<span class="sub">since {}</span>"#, ago(now - a.opened_at), when(&magicpipes_core::rfc3339(a.opened_at))),
    };
    format!(
        r#"<tr><td class="wrap"><span class="status {tone}">{title}</span><span class="why">{detail}</span></td><td>{about}<span class="sub">{kind}</span></td><td>{severity}</td><td>{lasted}</td></tr>"#,
        // A closed alert's dot is quiet: it's history, not a problem now.
        tone = if a.closed_at.is_some() { "" } else { severity_tone(a.severity) },
        title = esc(a.rule.title()),
        detail = esc(&a.detail),
        severity = if a.severity == Severity::Bad { "serious" } else { "warning" },
    )
}

/// What a tunnel's or machine's page says first: its open alerts.
pub(super) fn notices(alerts: &[AlertView]) -> String {
    if alerts.is_empty() {
        return String::new();
    }
    let items: String = alerts
        .iter()
        .map(|a| {
            format!(
                r#"<div class="notice {tone}"><span class="status {tone}">{title}</span>{detail}</div>"#,
                tone = severity_tone(a.severity),
                title = esc(a.rule.title()),
                detail = esc(&a.detail),
            )
        })
        .collect();
    format!(r#"<div class="notices">{items}</div>"#)
}

/// The page's first line: what's wrong, or that nothing is.
fn health_line(h: &HealthView) -> String {
    if !h.alerts.is_empty() {
        let tone = if h.alerts.iter().any(|a| a.severity == Severity::Bad) { "bad" } else { "warn" };
        let mut items: Vec<String> = h.alerts.iter().take(3).map(|a| format!("{}: {}", esc(&a.name), esc(&a.rule.title().to_lowercase()))).collect();
        if h.alerts.len() > 3 {
            items.push(format!("{} more", h.alerts.len() - 3));
        }
        let what = if h.alerts.len() == 1 { "open alert" } else { "open alerts" };
        return format!(r##"<p class="health"><span class="status {tone}"><span><a href="#alerts">{} {what}</a>: {}</span></span></p>"##, h.alerts.len(), items.join(" · "));
    }
    if h.tunnels.is_empty() && h.machines.is_empty() {
        return String::new();
    }
    let offline = h.machines.iter().filter(|m| !m.agent.connected && m.agent.tunnels > 0).count();
    let app_down = h.tunnels.iter().filter(|t| {
        let total = t.recent.total();
        total.unreachable + total.timed_out > 0
    });
    let app_down = app_down.count();
    let busy = h.tunnels.iter().filter(|t| t.recent.total().refused > 0).count();
    let certs = |state: &str| h.certificates.iter().filter(|c| c.state == state).count();
    let words = period_words(h.period);
    // What's true now is said plainly; what was counted says over when.
    let mut bad = Vec::new();
    if offline > 0 {
        bad.push(format!(r##"<a href="#machines">{} offline</a>"##, count(offline, "machine", "machines")));
    }
    if app_down > 0 {
        let what = if app_down == 1 { "tunnel couldn't reach its app" } else { "tunnels couldn't reach their app" };
        bad.push(format!(r##"<a href="#tunnels">{app_down} {what} in {words}</a>"##));
    }
    if certs("failed") > 0 {
        bad.push(format!(r##"<a href="#certificates">{} failed</a>"##, count(certs("failed"), "certificate", "certificates")));
    }
    let mut warn = Vec::new();
    if busy > 0 {
        let what = if busy == 1 { "tunnel turned requests away" } else { "tunnels turned requests away" };
        warn.push(format!(r##"<a href="#tunnels">{busy} {what} in {words}</a>"##));
    }
    if certs("ready") > 0 {
        warn.push(format!(r##"<a href="#certificates">{} expiring within 14 days</a>"##, count(certs("ready"), "certificate", "certificates")));
    }
    if certs("pending") > 0 {
        warn.push(format!(r##"<a href="#certificates">{} being ordered</a>"##, count(certs("pending"), "certificate", "certificates")));
    }
    let (tone, text) = match (bad.is_empty(), warn.is_empty()) {
        (false, _) => ("bad", [bad, warn].concat().join(" · ")),
        (true, false) => ("warn", format!("{}; everything else is working", warn.join(" · "))),
        (true, true) => ("ok", format!("Everything is working: no failures in {words}")),
    };
    format!(r#"<p class="health"><span class="status {tone}"><span>{text}</span></span></p>"#)
}

fn tunnel_row(t: &TunnelHealth, now: i64) -> String {
    let total = t.recent.total();
    let requests: Vec<f64> = t.recent.points.iter().map(|p| p.requests as f64).collect();
    let max = nice_max(requests.iter().cloned().fold(0.0, f64::max));
    let causes = causes(&total);
    format!(
        r#"<tr><td><a class="name" href="/tunnels/{id}">{name}</a><span class="sub">{machine}</span></td><td class="num">{requests}{spark}</td><td class="num">{failed}{causes}</td><td class="num">{time}</td><td>{status}{check}</td></tr>"#,
        id = esc(&t.tunnel.id),
        name = esc(&t.tunnel.name),
        machine = esc(&t.machine),
        requests = thousands(total.requests),
        spark = if total.requests > 0 { spark(&Plot::Columns { values: requests, max, bad: false }) } else { String::new() },
        failed = thousands(total.failed()),
        causes = if causes.is_empty() { String::new() } else { format!(r#"<span class="sub">{}</span>"#, esc(&causes)) },
        time = response_time(&total),
        status = badge(t.tunnel.status),
        // A check that passed gets no word; one that failed, or none at all, does.
        check = match (&t.check, t.tunnel.checks) {
            (_, false) => r#"<span class="sub">not checked</span>"#.to_string(),
            (Some(c), _) if c.outcome == Outcome::Failed => format!(r#"<span class="sub">check failed {} ago</span>"#, ago(now - c.at)),
            _ => String::new(),
        },
    )
}

/// What a tunnel's page says about the server's checks of it.
pub(super) fn check_field(t: &crate::control::TunnelView, check: Option<&CheckResult>, server_checks: bool, now: i64) -> String {
    let path = t.check_path.as_deref().map(|p| format!(" for <code>{}</code>", esc(p))).unwrap_or_default();
    if !server_checks {
        return "This server doesn't check tunnels.".to_string();
    }
    if !t.checks {
        return r#"Off.<p class="note">To turn checks on, run the same <code>magicpipes add</code> on that machine without <code>--no-check</code>.</p>"#.to_string();
    }
    match check {
        None => format!("Not checked yet{path}; the first check comes shortly."),
        Some(c) => match c.outcome {
            Outcome::Passed => format!(
                r#"<span class="status ok">passed</span> {} ago, in {} ms<span class="sub wrap">{}</span>"#,
                ago(now - c.at),
                c.took_ms,
                esc(&c.said)
            ),
            Outcome::Failed => format!(
                r#"<span class="status bad">failed</span> {} ago{}<span class="sub wrap">{}</span>"#,
                ago(now - c.at),
                if c.failures > 1 { format!(", {} times in a row", c.failures) } else { String::new() },
                esc(&c.said)
            ),
            Outcome::Skipped => "Not checked: its machine is offline.".to_string(),
        },
    }
}

/// What a tunnel's page says about `magicpipes probe`'s checks of its public address: `None` for
/// a tunnel the probe doesn't check (one without an address of its own, or with checks off).
pub(super) fn outside_field(t: &crate::control::TunnelView, last: Option<&OutsideResult>, now: i64) -> Option<String> {
    // Reached only through `up`, its address answers nobody outside, on purpose.
    if !t.checks || t.up_only || !(t.kind.is_http() || (t.kind.has_port() && t.kind != magicpipes_core::proto::Kind::Udp && t.public_port.is_some())) {
        return None;
    }
    Some(match last {
        None => "Not checked. To check its address from outside this server's network, run <code>magicpipes probe</code> there with an API token.".to_string(),
        Some(r) if r.ok => format!(r#"<span class="status ok">passed</span> {} ago<span class="sub wrap">{}</span>"#, ago(now - r.at), esc(&r.said)),
        Some(r) => format!(
            r#"<span class="status bad">failed</span> {} ago{}<span class="sub wrap">{}</span>"#,
            ago(now - r.at),
            if r.failures > 1 { format!(", {} times in a row", r.failures) } else { String::new() },
            esc(&r.said)
        ),
    })
}

/// Why requests failed, and those turned away: `app down 3 · too slow 1 · busy 2`.
fn causes(t: &Traffic) -> String {
    let parts = [(t.unreachable, "app down"), (t.timed_out, "too slow"), (t.offline, "machine offline"), (t.refused, "turned away, busy")];
    parts.iter().filter(|(n, _)| *n > 0).map(|(n, what)| format!("{what} {}", thousands(*n))).collect::<Vec<_>>().join(" · ")
}

/// The median, with the 95th percentile under it.
fn response_time(t: &Traffic) -> String {
    match (t.quantile(0.5), t.quantile(0.95)) {
        (Some(median), Some(p95)) => format!(r#"{}<span class="sub">95% {}</span>"#, micros(median), within(p95)),
        _ => r#"<span class="when">none</span>"#.to_string(),
    }
}

fn machine_row(m: &MachineHealth, now: i64) -> String {
    let a = &m.agent;
    let total = m.recent.total();
    let owner = a.owner_email.as_deref().map_or_else(|| "service agent".to_string(), esc);
    let state = match (a.connected, a.connected_since, a.last_seen) {
        (true, _, _) if a.runs > 1 => format!(r#"<span class="sub">{} replicas</span>"#, a.runs),
        (true, Some(at), _) => format!(r#"<span class="sub">for {}</span>"#, ago(now - at)),
        (false, _, Some(at)) => format!(r#"<span class="sub">last seen {} ago</span>"#, ago(now - at)),
        _ => String::new(),
    };
    let trips = round_trips(&m.recent);
    let latest = trips.iter().rev().flatten().next().copied();
    let round_trip = match latest {
        Some(ms) if a.connected => {
            let max = nice_max(trips.iter().flatten().cloned().fold(0.0, f64::max));
            format!("{}{}", millis(ms), spark(&Plot::Line { values: trips, max }))
        }
        _ => r#"<span class="when">none</span>"#.to_string(),
    };
    format!(
        r#"<tr><td><a class="name" href="/machines/{id}">{name}</a><span class="sub">{owner}</span></td><td>{status}{state}</td><td class="num">{connections}</td><td class="num">{round_trip}</td><td class="num">{reconnects}</td></tr>"#,
        id = esc(&a.id),
        name = esc(&a.name),
        status = badge(if a.connected { "connected" } else { "disconnected" }),
        connections = a.connections,
        reconnects = total.reconnects,
    )
}

fn certificate_row(c: &CertificateHealth, now: i64) -> String {
    let state = match c.state {
        "ready" => r#"<span class="status warn">expiring</span>"#.to_string(),
        s => badge(s),
    };
    let error = c.error.as_deref().map(|e| format!(r#"<span class="sub wrap">{}</span>"#, esc(e))).unwrap_or_default();
    let expires = match c.not_after {
        Some(at) if at > now => format!(r#"in {}<span class="sub">{}</span>"#, ago(at - now), when(&magicpipes_core::rfc3339(at))),
        Some(at) => format!(r#"expired {} ago"#, ago(now - at)),
        None => r#"<span class="when">unknown</span>"#.to_string(),
    };
    format!(
        r#"<tr><td><a class="name" href="/tunnels/{id}">{host}</a><span class="sub">{tunnel}</span></td><td class="wrap">{state}{error}</td><td>{expires}</td></tr>"#,
        id = esc(&c.tunnel_id),
        host = esc(&c.hostname),
        tunnel = esc(&c.tunnel),
    )
}

/// A tunnel's history on its page: what it carried, what failed and how fast the app answered.
pub(super) fn traffic_section(href: &str, series: &Series<Traffic>, http: bool, history_days: u32) -> String {
    let p = series.period;
    let total = series.total();
    let noun = if http { "request" } else { "connection" };
    let nouns = if http { "requests" } else { "connections" };
    let title = if http { "Requests" } else { "Connections" };
    let requests: Vec<f64> = series.points.iter().map(|t| t.requests as f64).collect();
    let peak = requests.iter().cloned().fold(0.0, f64::max);
    let max = nice_max(peak);
    let carried = Chart {
        title,
        summary: format!(
            "{} in all, at most {} in {}. {} to the app, {} back.",
            count_of(total.requests, noun, nouns),
            thousands(peak as u64),
            slot_words(p),
            bytes(total.bytes_in),
            bytes(total.bytes_out)
        ),
        period: p,
        last_slot_at: series.last_slot_at,
        plot: Plot::Columns { values: requests, max, bad: false },
        top: thousands(max as u64),
        column: title,
        rows: series.points.iter().map(|t| (t.requests > 0).then(|| thousands(t.requests))).collect(),
    };
    let failed = if total.failed() == 0 {
        let busy = if total.refused > 0 { format!(" {} turned away, busy.", thousands(total.refused)) } else { String::new() };
        format!(r#"<div class="card chart"><h3>Couldn't reach app</h3><p class="sum">None in {}.{busy}</p></div>"#, period_words(p))
    } else {
        let values: Vec<f64> = series.points.iter().map(|t| t.failed() as f64).collect();
        let max = nice_max(values.iter().cloned().fold(0.0, f64::max));
        Chart {
            title: "Couldn't reach app",
            summary: format!("{} in all: {}.", thousands(total.failed()), causes(&total)),
            period: p,
            last_slot_at: series.last_slot_at,
            plot: Plot::Columns { values, max, bad: true },
            top: thousands(max as u64),
            column: "Couldn't reach app",
            rows: series.points.iter().map(|t| (t.failed() > 0).then(|| format!("{} ({})", thousands(t.failed()), causes(t)))).collect(),
        }
        .render()
    };
    let p95: Vec<Option<f64>> = series.points.iter().map(|t| t.quantile(0.95).map(|q| q.map_or(30_000.0, |us| us as f64 / 1000.0))).collect();
    let timing = if p95.iter().all(Option::is_none) {
        format!(r#"<div class="card chart"><h3>Response time</h3><p class="sum">Nothing answered in {}.</p></div>"#, period_words(p))
    } else {
        let max = nice_max(p95.iter().flatten().cloned().fold(0.0, f64::max));
        let what = if http { "the response's headers" } else { "the machine's go-ahead" };
        Chart {
            title: "Response time, 95th percentile",
            summary: format!(
                "Time to {what}: half {}, 95% {}.",
                total.quantile(0.5).map(within).unwrap_or_default(),
                total.quantile(0.95).map(within).unwrap_or_default()
            ),
            period: p,
            last_slot_at: series.last_slot_at,
            plot: Plot::Line { values: p95.clone(), max },
            top: millis(max),
            column: "95% of answers",
            rows: series.points.iter().map(|t| t.quantile(0.95).map(within)).collect(),
        }
        .render()
    };
    format!(
        r#"<div class="section"><h2>Traffic</h2></div>{periods}{since}<div class="charts">{carried}{failed}{timing}</div>"#,
        periods = periods(href, p, history_days),
        since = since_note(series),
        carried = carried.render(),
    )
}

/// A machine's history on its page: its round trips and connections.
pub(super) fn presence_section(href: &str, series: &Series<Presence>, history_days: u32) -> String {
    let p = series.period;
    let total = series.total();
    let trips = round_trips(series);
    let round_trip = if trips.iter().all(Option::is_none) {
        format!(r#"<div class="card chart"><h3>Round trip</h3><p class="sum">None timed in {}.</p></div>"#, period_words(p))
    } else {
        let highest = trips.iter().flatten().cloned().fold(0.0, f64::max);
        let max = nice_max(highest);
        Chart {
            title: "Round trip",
            summary: format!("Average {}, highest {}, over its connections.", millis(f64::from(total.round_trip) / 1000.0), millis(highest)),
            period: p,
            last_slot_at: series.last_slot_at,
            plot: Plot::Line { values: trips.clone(), max },
            top: millis(max),
            column: "Round trip",
            rows: trips.iter().map(|t| t.map(millis)).collect(),
        }
        .render()
    };
    let offline_secs = i64::from(total.samples.saturating_sub(total.online)) * crate::control::history::SAMPLE_SECS;
    let values: Vec<f64> = series.points.iter().map(|s| f64::from(s.connections)).collect();
    let max = nice_max(values.iter().cloned().fold(0.0, f64::max));
    let presence = match (total.samples, offline_secs) {
        (0, _) => "Nothing known yet.".to_string(),
        (_, 0) => "Connected the whole time".to_string(),
        _ if total.online == 0 => match series.since {
            Some(_) => "Not connected since history starts".to_string(),
            None => format!("Not connected in {}", period_words(p)),
        },
        (_, s) => format!("Offline for about {}", ago(s)),
    };
    let reconnects = match total.reconnects {
        0 => ".".to_string(),
        n => format!(", reconnected {}.", count(usize::try_from(n).unwrap_or(usize::MAX), "time", "times")),
    };
    let connections = Chart {
        title: "Connections",
        summary: format!("{presence}{reconnects}"),
        period: p,
        last_slot_at: series.last_slot_at,
        plot: Plot::Columns { values, max, bad: false },
        top: thousands(max as u64),
        column: "Connections",
        rows: series
            .points
            .iter()
            .map(|s| (s.samples > 0).then(|| if s.online == 0 { "offline".to_string() } else { s.connections.to_string() }))
            .collect(),
    };
    format!(
        r#"<div class="section"><h2>Connection</h2></div>{periods}{since}<div class="charts">{round_trip}{connections}</div>"#,
        periods = periods(href, p, history_days),
        since = since_note(series),
        connections = connections.render(),
    )
}

fn since_note<T>(series: &Series<T>) -> String {
    series
        .since
        .map(|at| format!(r#"<p class="note below-section">History starts when the server does, {}.</p>"#, esc(&magicpipes_core::rfc3339(at).replace('T', " ").replace('Z', " UTC"))))
        .unwrap_or_default()
}

/// Each slot's round trip in milliseconds, `None` where none was timed.
fn round_trips(series: &Series<Presence>) -> Vec<Option<f64>> {
    series.points.iter().map(|s| (s.round_trip > 0).then(|| f64::from(s.round_trip) / 1000.0)).collect()
}

/// `1,204`.
pub(super) fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn count_of(n: u64, one: &str, many: &str) -> String {
    format!("{} {}", thousands(n), if n == 1 { one } else { many })
}

/// A time from the buckets: `None` is past the last one. Within the first (up to 1 ms) nothing
/// more precise is known.
fn micros(us: Option<u64>) -> String {
    match us {
        Some(us) if us < 1000 => "under 1 ms".to_string(),
        Some(us) => millis(us as f64 / 1000.0),
        None => "over 30 s".to_string(),
    }
}

/// A share of answers came `within 12 ms`, `under 1 ms` or `over 30 s`.
fn within(us: Option<u64>) -> String {
    match us {
        Some(us) if us >= 1000 => format!("within {}", micros(Some(us))),
        _ => micros(us),
    }
}

/// `0.4 ms`, `12 ms`, `1.5 s`.
fn millis(ms: f64) -> String {
    if ms < 10.0 {
        format!("{ms:.1} ms")
    } else if ms < 1000.0 {
        format!("{ms:.0} ms")
    } else {
        format!("{:.1} s", ms / 1000.0)
    }
}

/// `512 B`, `3.4 MB`.
fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut unit = 0;
    while v >= 1000.0 && unit < UNITS.len() - 1 {
        v /= 1000.0;
        unit += 1;
    }
    if unit == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS[unit]) }
}

/// A length of time, roughly: `40 seconds`, `3 minutes`, `5 hours`, `2 days`.
pub(super) fn ago(secs: i64) -> String {
    let secs = secs.max(0);
    let (n, one, many) = match secs {
        0..60 => (secs, "second", "seconds"),
        60..3_600 => (secs / 60, "minute", "minutes"),
        3_600..86_400 => (secs / 3_600, "hour", "hours"),
        _ => (secs / 86_400, "day", "days"),
    };
    count(usize::try_from(n).unwrap_or(usize::MAX), one, many)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A website reached only through `magicpipes up` has no "From outside" row: nobody outside
    /// reaches it, on purpose. A protected one has it, checked or not.
    #[tokio::test]
    async fn only_what_is_reached_from_outside_is_checked_from_outside() {
        use magicpipes_core::proto::{RegisterTunnel, Visibility};
        let f = crate::control::tests::fixture();
        let a = f.agent("a");
        let site = |name: &str, visibility| RegisterTunnel {
            id: None,
            name: Some(name.into()),
            target: "http://127.0.0.1:3000".into(),
            kind: Default::default(),
            remote_port: None,
            allow: vec![],
            visibility: Some(visibility),
            tags: vec![],
            hostname: None,
            checks: None,
            check_path: None,
            cross_site: None,
        };
        let view = |name: &str, visibility| {
            let id = f.cp.register(&a, None, &site(name, visibility)).unwrap().id;
            f.cp.tunnel(&crate::authz::Principal::AdminToken, &id).unwrap()
        };
        assert!(outside_field(&view("notes", Visibility::Private), None, 0).is_some_and(|f| f.contains("magicpipes probe")));
        assert_eq!(outside_field(&view("wiki", Visibility::ClientOnly), None, 0), None);
    }

    #[test]
    fn numbers_read_well() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1_000), "1,000");
        assert_eq!(thousands(1_234_567), "1,234,567");
        assert_eq!(millis(0.42), "0.4 ms");
        assert_eq!(millis(12.4), "12 ms");
        assert_eq!(millis(1_520.0), "1.5 s");
        assert_eq!(micros(None), "over 30 s");
        assert_eq!(micros(Some(500)), "under 1 ms");
        assert_eq!(micros(Some(1_000)), "1.0 ms");
        assert_eq!(within(Some(12_000)), "within 12 ms");
        assert_eq!(within(Some(10)), "under 1 ms");
        assert_eq!(within(None), "over 30 s");
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(3_400_000), "3.4 MB");
        assert_eq!(ago(59), "59 seconds");
        assert_eq!(ago(61), "1 minute");
        assert_eq!(ago(7_200), "2 hours");
        assert_eq!(ago(90_000), "1 day");
    }

    #[test]
    fn causes_name_each_one_that_happened() {
        let t = Traffic { unreachable: 3, timed_out: 1, refused: 1_200, ..Default::default() };
        assert_eq!(causes(&t), "app down 3 · too slow 1 · turned away, busy 1,200");
        assert_eq!(causes(&Traffic::default()), "");
    }
}
