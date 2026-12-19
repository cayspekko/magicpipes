// The route x principal matrix (docs/security/ISOLATION.md, ISO-C4): every route the management
// router declares, with the status each kind of caller gets. `trust.rs`
// (`every_route_answers_each_principal_as_the_matrix_says`) sends every row as every principal of
// the cast; a unit test beside the router (`mgmt::tests::every_route_has_a_row_in_the_matrix`)
// fails when a route is added without a row here, or a row names a route that is gone.
//
// This file is also `include!`d by that unit test, so it holds plain data and `//` comments only.
//
// `expect` is the status for [nobody, Alice, Mallory, an administrator]:
// * nobody: no credential, or one that isn't for this entry point (an agent token or connect pass
//   at the API, a tunnel cookie or a disabled user's session at a page, an expired API token);
// * Alice: her session on a page, her API token on the API: she owns the row's object;
// * Mallory: the same for Mallory, who owns nothing the row names;
// * an administrator: Root's session on a page, the admin token on the API.
// `0`: not sent as that caller, because it would change what later rows need (the row's `note`
// says which test covers it). Pages' forms are posted without their CSRF token, so a signed-in
// caller gets 403 there before anything changes; `a_refusal_about_another_members_object_reads_as_not_found`
// and `members_cannot_give_themselves_what_only_administrators_give` post them with it.
//
// Placeholders in `path`: {tunnel} Alice's private HTTP tunnel id, {name} its name, {agent} her
// machine's id, {user} her user id, {host} its hostname, {nobody} an id nobody has.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// A page: credentials are the session cookie.
    Ui,
    /// The JSON API: credentials are a bearer token.
    Api,
    /// Either (`/metrics`).
    Both,
    /// Nobody's credentials matter.
    Open,
}

#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub method: &'static str,
    /// As the router declares it.
    pub pattern: &'static str,
    /// What is requested.
    pub path: &'static str,
    pub side: Side,
    /// Whose object the path names: `alice`, `nobody` or `-`.
    pub owner: &'static str,
    /// [nobody, Alice, Mallory, administrator]
    pub expect: [u16; 4],
    /// A JSON body (API) or form (pages) to send.
    pub body: &'static str,
    pub note: &'static str,
}

const fn r(method: &'static str, pattern: &'static str, path: &'static str, side: Side, owner: &'static str, expect: [u16; 4], body: &'static str) -> Row {
    Row { method, pattern, path, side, owner, expect, body, note: "" }
}

const fn n(row: Row, note: &'static str) -> Row {
    Row { note, ..row }
}

use Side::{Api, Both, Open, Ui};

// Pages: signed out -> sign in; member on an administrator's page -> their account page.
const PAGE: [u16; 4] = [303, 200, 200, 200];
const ADMIN_PAGE: [u16; 4] = [303, 303, 303, 200];
// A form posted without its token.
const FORM: [u16; 4] = [303, 403, 403, 403];
const API: [u16; 4] = [401, 200, 200, 200];
const ADMIN_API: [u16; 4] = [401, 403, 403, 200];

pub const ROUTES: &[Row] = &[
    r("GET", "/favicon.svg", "/favicon.svg", Open, "-", [200; 4], ""),
    r("GET", "/favicon.ico", "/favicon.ico", Open, "-", [200; 4], ""),
    r("GET", "/apple-touch-icon.png", "/apple-touch-icon.png", Open, "-", [200; 4], ""),
    r("GET", "/", "/", Ui, "-", PAGE, ""),
    r("GET", "/tunnels", "/tunnels", Ui, "-", PAGE, ""),
    r("GET", "/login", "/login", Open, "-", [200; 4], ""),
    r("POST", "/login", "/login", Open, "-", [401; 4], "nothing=1"),
    n(r("GET", "/login/email", "/login/email", Open, "-", [303; 4], ""), "this server sends no mail"),
    n(r("POST", "/login/email", "/login/email", Open, "-", [303; 4], "nothing=1"), "this server sends no mail"),
    r("GET", "/login/link", "/login/link", Open, "-", [200; 4], ""),
    r("POST", "/login/link", "/login/link", Open, "-", [401; 4], "nothing=1"),
    r("GET", "/login/code", "/login/code", Open, "-", [303; 4], ""),
    r("POST", "/login/code", "/login/code", Open, "-", [401; 4], "nothing=1"),
    r("GET", "/invite", "/invite", Open, "-", [200; 4], ""),
    r("POST", "/invite", "/invite", Open, "-", [401; 4], "nothing=1"),
    r("POST", "/invite/accept", "/invite/accept", Open, "-", [401; 4], "nothing=1"),
    r("POST", "/invite/provider/{id}", "/invite/provider/{nobody}", Open, "nobody", [401; 4], "nothing=1"),
    r("POST", "/logout", "/logout", Ui, "-", FORM, "next=/"),
    r("GET", "/signed-out", "/signed-out", Open, "-", [200; 4], ""),
    r("GET", "/machines", "/machines", Ui, "-", PAGE, ""),
    r("GET", "/machines/{id}", "/machines/{agent}", Ui, "alice", [303, 200, 404, 200], ""),
    r("GET", "/health", "/health", Ui, "-", PAGE, ""),
    r("GET", "/tunnels/released", "/tunnels/released", Ui, "-", ADMIN_PAGE, ""),
    r("POST", "/tunnels/released", "/tunnels/released", Ui, "-", FORM, "name=wiki"),
    r("GET", "/tunnels/{id}", "/tunnels/{tunnel}", Ui, "alice", [303, 200, 404, 200], ""),
    r("POST", "/tunnels/{id}/delete", "/tunnels/{tunnel}/delete", Ui, "alice", FORM, ""),
    r("POST", "/tunnels/{id}/appearance", "/tunnels/{tunnel}/appearance", Ui, "alice", FORM, "title=Wiki&description="),
    r("POST", "/tunnels/{id}/host-key/forget", "/tunnels/{tunnel}/host-key/forget", Ui, "alice", FORM, ""),
    r("GET", "/terminal/{name}", "/terminal/{name}", Ui, "alice", [303, 404, 404, 404], ""),
    n(r("GET", "/terminal/{name}/ws", "/terminal/{name}/ws", Ui, "alice", [303, 403, 403, 403], ""), "a WebSocket from another origin is refused before the name is looked up"),
    r("GET", "/desktop/{name}", "/desktop/{name}", Ui, "alice", [303, 404, 404, 404], ""),
    n(r("GET", "/desktop/{name}/ws", "/desktop/{name}/ws", Ui, "alice", [303, 403, 403, 403], ""), "a WebSocket from another origin is refused before the name is looked up"),
    r("GET", "/assets/desktop/{version}/{file}", "/assets/desktop/0/nothing.js", Open, "-", [404; 4], ""),
    r("GET", "/assets/vnc/{version}/{*path}", "/assets/vnc/0/nothing.js", Open, "-", [404; 4], ""),
    r("GET", "/assets/terminal/{file}", "/assets/terminal/nothing.js", Open, "-", [404; 4], ""),
    r("POST", "/agents/{id}/revoke", "/agents/{agent}/revoke", Ui, "alice", FORM, ""),
    r("POST", "/agents/{id}/replicas", "/agents/{agent}/replicas", Ui, "alice", FORM, "on=true"),
    r("POST", "/agents/{id}/upgrade", "/agents/{agent}/upgrade", Ui, "alice", FORM, ""),
    r("GET", "/agents/{id}/tags", "/agents/{agent}/tags", Ui, "alice", [303, 200, 404, 200], ""),
    r("POST", "/agents/{id}/tags", "/agents/{agent}/tags", Ui, "alice", FORM, "tag=team:a"),
    r("GET", "/tags", "/tags", Ui, "-", ADMIN_PAGE, ""),
    r("POST", "/tags", "/tags", Ui, "-", FORM, "name=matrix"),
    r("POST", "/tags/delete", "/tags/delete", Ui, "-", FORM, "name=team:a"),
    r("POST", "/tags/access", "/tags/access", Ui, "-", FORM, "name=team:a"),
    r("POST", "/tags/rules", "/tags/rules", Ui, "-", FORM, ""),
    r("POST", "/tags/rules/{id}/delete", "/tags/rules/{nobody}/delete", Ui, "nobody", FORM, ""),
    r("POST", "/tags/rules/{id}/unbind", "/tags/rules/{nobody}/unbind", Ui, "nobody", FORM, ""),
    r("GET", "/hostnames", "/hostnames", Ui, "-", ADMIN_PAGE, ""),
    r("POST", "/hostnames", "/hostnames", Ui, "-", FORM, "hostname=x.app.t.test"),
    r("POST", "/hostnames/delete", "/hostnames/delete", Ui, "-", FORM, "hostname=x.app.t.test"),
    r("POST", "/enrollments", "/enrollments", Ui, "-", FORM, ""),
    r("GET", "/password", "/password", Ui, "-", PAGE, ""),
    r("POST", "/password", "/password", Ui, "-", FORM, ""),
    r("GET", "/account", "/account", Ui, "-", PAGE, ""),
    r("GET", "/account/codes", "/account/codes", Ui, "-", PAGE, ""),
    r("POST", "/account/codes", "/account/codes", Ui, "-", FORM, ""),
    r("POST", "/account/codes/recovery", "/account/codes/recovery", Ui, "-", FORM, ""),
    r("POST", "/account/codes/off", "/account/codes/off", Ui, "-", FORM, ""),
    r("POST", "/account/tokens", "/account/tokens", Ui, "-", FORM, "name=matrix"),
    r("POST", "/account/tokens/{id}/delete", "/account/tokens/{nobody}/delete", Ui, "nobody", FORM, ""),
    r("POST", "/account/logout-everywhere", "/account/logout-everywhere", Ui, "-", FORM, ""),
    r("POST", "/account/ssh-keys", "/account/ssh-keys", Ui, "-", FORM, ""),
    r("POST", "/account/ssh-keys/{id}/delete", "/account/ssh-keys/{nobody}/delete", Ui, "nobody", FORM, ""),
    r("POST", "/account/address", "/account/address", Ui, "-", FORM, ""),
    r("POST", "/account/alerts", "/account/alerts", Ui, "-", FORM, ""),
    r("GET", "/account/address/confirm", "/account/address/confirm", Ui, "-", PAGE, ""),
    r("POST", "/account/address/confirm", "/account/address/confirm", Ui, "-", FORM, ""),
    r("GET", "/users", "/users", Ui, "-", ADMIN_PAGE, ""),
    r("POST", "/users", "/users", Ui, "-", FORM, ""),
    r("POST", "/invitations/{id}/resend", "/invitations/{nobody}/resend", Ui, "nobody", FORM, ""),
    r("POST", "/invitations/{id}/revoke", "/invitations/{nobody}/revoke", Ui, "nobody", FORM, ""),
    r("POST", "/users/{id}", "/users/{user}", Ui, "alice", FORM, "action=disable"),
    r("GET", "/users/{id}/tags", "/users/{user}/tags", Ui, "alice", ADMIN_PAGE, ""),
    r("POST", "/users/{id}/tags", "/users/{user}/tags", Ui, "alice", FORM, "tag=team:b"),
    r("GET", "/users/{id}/access", "/users/{user}/access", Ui, "alice", ADMIN_PAGE, ""),
    r("POST", "/users/{id}/access", "/users/{user}/access", Ui, "alice", FORM, "ssh_key={nobody}"),
    r("GET", "/audit", "/audit", Ui, "-", ADMIN_PAGE, ""),
    r("GET", "/settings", "/settings", Ui, "-", ADMIN_PAGE, ""),
    r("GET", "/settings/export", "/settings/export", Ui, "-", ADMIN_PAGE, ""),
    r("GET", "/settings/upgrade", "/settings/upgrade", Ui, "-", ADMIN_PAGE, ""),
    r("POST", "/settings/upgrade", "/settings/upgrade", Ui, "-", FORM, ""),
    r("POST", "/settings/sign-in", "/settings/sign-in", Ui, "-", FORM, ""),
    n(r("GET", "/settings/providers/new", "/settings/providers/new", Ui, "-", [303, 303, 303, 303], ""), "without ?kind= an administrator goes back to /settings"),
    r("POST", "/settings/providers/new", "/settings/providers/new", Ui, "-", FORM, ""),
    r("GET", "/settings/providers/{id}", "/settings/providers/{nobody}", Ui, "nobody", [303, 303, 303, 303], ""),
    r("POST", "/settings/providers/{id}", "/settings/providers/{nobody}", Ui, "nobody", FORM, ""),
    r("POST", "/settings/providers/{id}/delete", "/settings/providers/{nobody}/delete", Ui, "nobody", FORM, ""),
    r("GET", "/settings/email", "/settings/email", Ui, "-", ADMIN_PAGE, ""),
    r("POST", "/settings/email", "/settings/email", Ui, "-", FORM, ""),
    r("POST", "/settings/email/delete", "/settings/email/delete", Ui, "-", FORM, ""),
    r("POST", "/settings/email/test", "/settings/email/test", Ui, "-", FORM, ""),
    r("POST", "/settings/webhooks", "/settings/webhooks", Ui, "-", FORM, ""),
    r("GET", "/settings/webhooks/new", "/settings/webhooks/new", Ui, "-", ADMIN_PAGE, ""),
    r("POST", "/settings/webhooks/{id}/delete", "/settings/webhooks/{nobody}/delete", Ui, "nobody", FORM, ""),
    r("POST", "/settings/webhooks/{id}/test", "/settings/webhooks/{nobody}/test", Ui, "nobody", FORM, ""),
    r("GET", "/settings/certificates/new", "/settings/certificates/new", Ui, "-", ADMIN_PAGE, ""),
    r("POST", "/settings/certificates/new", "/settings/certificates/new", Ui, "-", FORM, ""),
    r("POST", "/settings/certificates/{id}/delete", "/settings/certificates/{nobody}/delete", Ui, "nobody", FORM, ""),
    r("GET", "/ca/{file}", "/ca/nothing.crt", Ui, "-", [303, 404, 404, 404], ""),
    n(r("GET", "/cli", "/cli", Ui, "-", [303, 404, 404, 404], ""), "no sign-in waits for that code"),
    r("POST", "/cli", "/cli", Ui, "-", FORM, ""),
    n(r("GET", "/auth/tunnel", "/auth/tunnel?host={host}&state=matrixstate0123456789abcdef&return=/", Ui, "alice", [303, 303, 403, 403], ""), "ISO-I8: an administrator's role admits him to no private tunnel"),
    r("GET", "/auth/oidc/{id}", "/auth/oidc/{nobody}", Open, "nobody", [404; 4], ""),
    r("GET", "/auth/oidc/{id}/callback", "/auth/oidc/{nobody}/callback", Open, "nobody", [404; 4], ""),
    r("GET", "/ui.js", "/ui.js", Open, "-", [200; 4], ""),
    r("GET", "/healthz", "/healthz", Open, "-", [200; 4], ""),
    r("GET", "/metrics", "/metrics", Both, "-", ADMIN_API, ""),
    r("GET", "/api/v1/status", "/api/v1/status", Api, "-", ADMIN_API, ""),
    r("GET", "/api/v1/tunnels", "/api/v1/tunnels", Api, "-", API, ""),
    r("GET", "/api/v1/shared", "/api/v1/shared", Api, "-", API, ""),
    n(r("GET", "/api/v1/apps", "/api/v1/apps", Api, "-", API, ""), "a connect pass counts here too, as its person; trust.rs checks Alice's"),
    r("GET", "/api/v1/tunnels/{id}", "/api/v1/tunnels/{tunnel}", Api, "alice", [401, 200, 404, 200], ""),
    n(r("PATCH", "/api/v1/tunnels/{id}", "/api/v1/tunnels/{tunnel}", Api, "alice", [401, 200, 404, 200], "{}"), "an empty change: the title and description stay as they are"),
    r("DELETE", "/api/v1/tunnels/{id}", "/api/v1/tunnels/{nobody}", Api, "nobody", [401, 404, 404, 404], ""),
    r("POST", "/api/v1/probes", "/api/v1/probes", Api, "-", API, r#"{"results":[]}"#),
    r("GET", "/api/v1/agents", "/api/v1/agents", Api, "-", API, ""),
    r("DELETE", "/api/v1/agents/{id}", "/api/v1/agents/{nobody}", Api, "nobody", [401, 404, 404, 404], ""),
    r("PATCH", "/api/v1/agents/{id}", "/api/v1/agents/{nobody}", Api, "nobody", [401, 404, 404, 404], "{}"),
    r("POST", "/api/v1/agents/{id}/upgrade", "/api/v1/agents/{nobody}/upgrade", Api, "nobody", [401, 404, 404, 404], ""),
    r("GET", "/api/v1/server/upgrade", "/api/v1/server/upgrade", Api, "-", ADMIN_API, ""),
    n(r("POST", "/api/v1/server/upgrade", "/api/v1/server/upgrade", Api, "-", [401, 403, 403, 0], ""), "not sent as an administrator: it would upgrade the server"),
    r("GET", "/api/v1/tags", "/api/v1/tags", Api, "-", ADMIN_API, ""),
    r("POST", "/api/v1/tags", "/api/v1/tags", Api, "-", [401, 403, 403, 201], r#"{"name":"matrix"}"#),
    r("DELETE", "/api/v1/tags/{name}", "/api/v1/tags/{nobody}", Api, "nobody", [401, 403, 403, 404], ""),
    r("PATCH", "/api/v1/tags/{name}", "/api/v1/tags/{nobody}", Api, "nobody", [401, 403, 403, 404], r#"{"access":true}"#),
    r("GET", "/api/v1/tag-rules", "/api/v1/tag-rules", Api, "-", ADMIN_API, ""),
    r("POST", "/api/v1/tag-rules", "/api/v1/tag-rules", Api, "-", [401, 403, 403, 400], r#"{"source":"nobody","claim":"x","value":"y","tag":"team:a"}"#),
    r("DELETE", "/api/v1/tag-rules/{id}", "/api/v1/tag-rules/{nobody}", Api, "nobody", [401, 403, 403, 404], ""),
    r("DELETE", "/api/v1/tag-rules/{id}/binding", "/api/v1/tag-rules/{nobody}/binding", Api, "nobody", [401, 403, 403, 404], ""),
    r("GET", "/api/v1/hostnames", "/api/v1/hostnames", Api, "-", API, ""),
    r("POST", "/api/v1/hostnames", "/api/v1/hostnames", Api, "-", [401, 403, 403, 201], r#"{"hostname":"matrix.app.t.test","owner_user_id":"{user}"}"#),
    r("DELETE", "/api/v1/hostnames/{hostname}", "/api/v1/hostnames/{nobody}", Api, "nobody", [401, 403, 403, 404], ""),
    r("GET", "/api/v1/held-names", "/api/v1/held-names", Api, "-", ADMIN_API, ""),
    r("DELETE", "/api/v1/held-names/{name}", "/api/v1/held-names/{nobody}", Api, "nobody", [401, 403, 403, 404], ""),
    r("POST", "/api/v1/enrollments", "/api/v1/enrollments", Api, "-", [401, 201, 201, 201], "{}"),
    r("GET", "/api/v1/me", "/api/v1/me", Api, "-", API, ""),
    r("GET", "/api/v1/users", "/api/v1/users", Api, "-", API, ""),
    r("POST", "/api/v1/users", "/api/v1/users", Api, "-", [401, 403, 403, 201], r#"{"email":"matrix@example.com","password":"correct horse battery"}"#),
    r("GET", "/api/v1/users/{id}", "/api/v1/users/{user}", Api, "alice", [401, 200, 404, 200], ""),
    r("PATCH", "/api/v1/users/{id}", "/api/v1/users/{nobody}", Api, "nobody", [401, 404, 404, 404], "{}"),
    r("POST", "/api/v1/users/{id}/password", "/api/v1/users/{nobody}/password", Api, "nobody", [401, 403, 403, 404], ""),
    r("DELETE", "/api/v1/users/{id}/password", "/api/v1/users/{nobody}/password", Api, "nobody", [401, 403, 403, 404], ""),
    r("DELETE", "/api/v1/users/{id}/tokens", "/api/v1/users/{nobody}/tokens", Api, "nobody", [401, 404, 404, 404], ""),
    r("GET", "/api/v1/users/{id}/access", "/api/v1/users/{user}/access", Api, "alice", [401, 403, 403, 200], ""),
    r("DELETE", "/api/v1/users/{id}/ssh-keys/{key}", "/api/v1/users/{user}/ssh-keys/{nobody}", Api, "alice", [401, 403, 403, 404], ""),
    r("GET", "/api/v1/invitations", "/api/v1/invitations", Api, "-", ADMIN_API, ""),
    r("POST", "/api/v1/invitations", "/api/v1/invitations", Api, "-", [401, 403, 403, 409], r#"{"email":"matrix-invite@example.com"}"#),
    r("DELETE", "/api/v1/invitations/{id}", "/api/v1/invitations/{nobody}", Api, "nobody", [401, 403, 403, 404], ""),
    r("POST", "/api/v1/invitations/{id}/resend", "/api/v1/invitations/{nobody}/resend", Api, "nobody", [401, 403, 403, 404], ""),
    r("GET", "/api/v1/tokens", "/api/v1/tokens", Api, "-", API, ""),
    r("POST", "/api/v1/tokens", "/api/v1/tokens", Api, "-", [401, 201, 201, 400], r#"{"name":"matrix"}"#),
    r("DELETE", "/api/v1/tokens/{id}", "/api/v1/tokens/{nobody}", Api, "nobody", [401, 404, 404, 404], ""),
    r("GET", "/api/v1/ssh-keys", "/api/v1/ssh-keys", Api, "-", API, ""),
    r("POST", "/api/v1/ssh-keys", "/api/v1/ssh-keys", Api, "-", [401, 400, 400, 400], r#"{"public_key":"not a key"}"#),
    r("DELETE", "/api/v1/ssh-keys/{id}", "/api/v1/ssh-keys/{nobody}", Api, "nobody", [401, 404, 404, 404], ""),
    n(r("GET", "/api/v1/ssh-ca", "/api/v1/ssh-ca", Api, "-", [401, 409, 409, 409], ""), "this server has no SSH gateway"),
    r("GET", "/api/v1/authorities", "/api/v1/authorities", Api, "-", API, ""),
    r("GET", "/api/v1/audit", "/api/v1/audit", Api, "-", ADMIN_API, ""),
    r("POST", "/api/v1/enroll", "/api/v1/enroll", Open, "-", [401; 4], r#"{"enrollment_token":"nothing","agent_name":"matrix"}"#),
    r("POST", "/api/v1/device", "/api/v1/device", Open, "-", [201; 4], r#"{"agent_name":"matrix"}"#),
    r("POST", "/api/v1/device/poll", "/api/v1/device/poll", Open, "-", [200; 4], r#"{"device_code":"nothing"}"#),
    r("POST", "/api/v1/passes", "/api/v1/passes", Api, "-", [401, 201, 201, 403], ""),
    r("POST", "/api/v1/passes/device", "/api/v1/passes/device", Open, "-", [201; 4], r#"{"machine":"matrix"}"#),
    n(r("GET", "/api/v1/connect/{name}", "/api/v1/connect/{name}", Open, "alice", [401; 4], ""), "only a connect pass counts here; trust.rs checks Alice's"),
    n(r("GET", "/api/v1/agent/connect", "/api/v1/agent/connect", Open, "-", [400; 4], ""), "without Upgrade; hostile agents test the upgrade itself"),
];
