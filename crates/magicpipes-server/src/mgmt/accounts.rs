//! UI pages for accounts: changing your password, your API tokens and sessions, user
//! administration and invitations, tags, custom hostnames and the audit log.

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::StatusCode;
use magicpipes_core::url;
use serde::Deserialize;

use super::AppState;
use super::extract::{AdminPosted, AdminUser, Fields, NoFields, Posted, UiUser};
use super::html::{Actions, Number, Text, alert, back, badge, chips, count, esc, form_alert, invalid, menu_post, one_of, row_menu, table, title_of, when};
use super::picker::{self, Holder, Submitted};
use super::icons::OPENS_ELSEWHERE;
use super::ui::{Done, done, done_url, failed, logged_in_to, not_there, outcome, page, server_url};
use crate::authz::{Principal, Role};
use crate::control::rules::TagRuleView;
use crate::control::{HostnameView, InvitationView, MIN_PASSWORD_CHARS, Purpose, StillTheirs, TagView, TunnelSignIn, UserView};
use crate::store::ANY_SOURCE;
use crate::tunnel_auth::safe_path;

/// A page that shows a secret once, with a way back. `more`: HTML to follow it.
pub(super) fn shown_once(user: &UiUser, title: &str, lede: &str, secret: &str, more: &str, to: &str) -> Response {
    let body = format!(
        r#"{back}<div class="eyebrow spaced">Shown once</div><h1>{title}</h1>
<p class="lede">{lede}</p><pre class="term">{secret}</pre>{more}"#,
        back = back(to, "Back"),
        title = esc(title),
        lede = esc(lede),
        secret = esc(secret),
    );
    page(title, Some(user), &body)
}

/// Someone's new password with everything else they need, ready to send.
fn invitation(app: &AppState, email: &str, password: &str) -> String {
    let message = format!(
        "Your MagicPipes account is ready.\n\nSign in at {}\nEmail: {email}\nPassword: {password}\n\nYou'll choose your own password when you sign in.",
        server_url(app)
    );
    format!(r#"<p class="note spaced">Or send them all of it:</p><pre class="term">{}</pre>"#, esc(&message))
}

// ---- password --------------------------------------------------------------------------------

fn password_page(user: &UiUser, error: Option<&str>, next: Option<&str>) -> Response {
    let next = safe_path(next).map(|n| format!(r#"<input type="hidden" name="next" value="{}">"#, esc(n))).unwrap_or_default();
    let forced = user.user.as_ref().is_some_and(|u| u.must_change_password);
    let lede = if forced {
        "An administrator set your password. Choose your own to continue."
    } else {
        "Changing your password signs you out everywhere else."
    };
    let body = format!(
        r#"<div class="auth"><div class="eyebrow">Account</div><h1>Change <em>password</em></h1><p class="lede">{lede}</p>
<div class="card">{err}<form method="post" action="/password">{csrf}{next}
<label for="c">Current password</label><input id="c" type="password" name="current" autocomplete="current-password" required autofocus>
<label for="n">New password</label><input id="n" type="password" name="new" autocomplete="new-password" minlength="{min}" required>
<label for="r">Repeat the new password</label><input id="r" type="password" name="repeat" autocomplete="new-password" minlength="{min}" required>
<button class="btn primary block">Change password</button></form></div>
<p class="note">At least {min} characters. A long phrase is easier to remember than a short jumble.</p></div>"#,
        lede = esc(lede),
        err = alert(error),
        csrf = user.csrf_field(),
        min = MIN_PASSWORD_CHARS,
    );
    page("Change password", Some(user), &body)
}

#[derive(Deserialize)]
pub struct NextQuery {
    next: Option<String>,
}

pub async fn password_form(user: UiUser, axum::extract::Query(q): axum::extract::Query<NextQuery>) -> Response {
    if user.user.is_none() {
        return Redirect::to("/account").into_response();
    }
    password_page(&user, None, q.next.as_deref())
}

#[derive(Deserialize)]
pub struct PasswordForm {
    current: String,
    new: String,
    repeat: String,
    next: Option<String>,
}

pub async fn change_password(State(app): State<AppState>, Posted(user, f): Posted<PasswordForm>) -> Response {
    let next = f.next.as_deref();
    if f.new != f.repeat {
        return (StatusCode::BAD_REQUEST, password_page(&user, Some("The new passwords don't match."), next)).into_response();
    }
    // Someone made to choose a password was on their way somewhere else.
    let forced = user.user.as_ref().is_some_and(|u| u.must_change_password);
    let landing = done_url(if forced { "/" } else { "/account" }, Done::PasswordChanged);
    match app.control.change_password(&user.who, &f.current, &f.new).await {
        Ok(login) => logged_in_to(&app, login, next, &landing),
        Err(e) => (StatusCode::BAD_REQUEST, password_page(&user, Some(&e.message), next)).into_response(),
    }
}

// ---- your account ----------------------------------------------------------------------------

const BAD_EXPIRY: &str = "The expiry must be a whole number of days, or empty for a token that never expires.";

pub(super) fn account_page(user: &UiUser, app: &AppState, attempt: Option<(&TokenForm, &str)>, key_attempt: Option<(&str, &str, &str)>) -> Response {
    let Some(me) = &user.user else {
        let body = r#"<div class="eyebrow">Account</div><h1>Admin <em>token</em></h1>
<p class="lede">You are signed in with an admin token, which has no account of its own. Keep it for emergencies, and use an account of your own day to day.</p>
<a class="btn primary spaced" href="/users#add">Create your account</a>"#;
        return page("Account", Some(user), body);
    };
    let mut rows = String::new();
    for t in app.control.tokens(&user.who) {
        rows.push_str(&format!(
            r#"<tr><td><span class="name">{name}</span><code class="sub">{id}</code></td><td>{created}</td><td>{used}</td><td>{expires}</td><td class="num"><form method="post" action="/account/tokens/{id}/delete" data-confirm="Delete the API token {name}? Anything using it stops working.">{csrf}<button class="btn danger small" aria-label="Delete {name}">Delete</button></form></td></tr>"#,
            name = esc(&t.name),
            id = esc(&t.id),
            created = when(&t.created_at),
            used = t.last_used_at.as_deref().map(when).unwrap_or_else(|| "never".into()),
            expires = t.expires_at.as_deref().map(when).unwrap_or_else(|| "never".into()),
            csrf = user.csrf_field(),
        ));
    }
    let error = attempt.map(|(_, m)| m);
    let bad_expiry = error == Some(BAD_EXPIRY);
    let body = format!(
        r#"<div class="eyebrow">Account</div><h1>{name}</h1><p class="lede">{email} · {role}</p>
{password}{codes}{confirm}
{alerts}
{ssh_keys}
<div class="section"><h2>API tokens</h2></div>
{list}
<div class="card form spaced">{form_error}<form method="post" action="/account/tokens">{csrf}
<label for="tn">Name</label><input id="tn" name="name" maxlength="64" placeholder="ci-deploy" value="{typed_name}"{name_invalid} required>
<label for="te">Expires after (days, empty = never)</label><input id="te" name="expires_in_days" inputmode="numeric" pattern="[0-9]*" value="{typed_days}"{days_invalid}>
<button class="btn primary">Create API token</button></form>
<p class="note">Use it as <code>Authorization: Bearer &lt;token&gt;</code>. It acts as you, with your current role.</p></div>
{sign_out_everywhere}"#,
        confirm = super::email::confirm_panel(app, user),
        codes = super::codes::panel(user, app, me),
        alerts = super::notify::account_section(user, app),
        ssh_keys = super::ssh::section(user, app, key_attempt),
        name = esc(if me.display_name.is_empty() { &me.email } else { &me.display_name }),
        email = esc(&me.email),
        role = me.role.as_str(),
        list = table(&[Text("Token"), Text("Created"), Text("Last used"), Text("Expires"), Actions], &rows, "No API tokens yet. Create one below for scripts and CI."),
        csrf = user.csrf_field(),
        form_error = form_alert(error),
        typed_name = esc(attempt.map_or("", |(f, _)| &f.name)),
        typed_days = esc(attempt.map_or("", |(f, _)| &f.expires_in_days)),
        name_invalid = invalid(error.is_some() && !bad_expiry),
        days_invalid = invalid(bad_expiry),
        // At the proxy, signing out everywhere is the proxy's to do: here it would only sign back in.
        sign_out_everywhere = if user.through_proxy() {
            String::new()
        } else {
            format!(
                r#"<div class="card panel danger spaced"><div><h2>Sign out everywhere</h2><p>Ends every browser session of this account, this one included. API tokens keep working.</p></div>
<form method="post" action="/account/logout-everywhere">{}<button class="btn danger">Sign out everywhere</button></form></div>"#,
                user.csrf_field()
            )
        },
        // Someone who only signs in with single sign-on has no password to change.
        password = if me.has_password && !user.through_proxy() {
            r#"<div class="card panel spaced"><div><h2>Password</h2><p>Changing it signs you out on other devices.</p></div><a class="btn" href="/password">Change password</a></div>"#
        } else {
            ""
        },
    );
    page(&title_of("Account", error.is_some() || key_attempt.is_some()), Some(user), &body)
}

pub async fn account(user: UiUser, State(app): State<AppState>) -> Response {
    account_page(&user, &app, None, None)
}

#[derive(Deserialize)]
pub struct TokenForm {
    name: String,
    #[serde(default)]
    expires_in_days: String,
}

pub async fn create_token(State(app): State<AppState>, Posted(user, f): Posted<TokenForm>) -> Response {
    let refused = |message: &str| (StatusCode::BAD_REQUEST, account_page(&user, &app, Some((&f, message)), None)).into_response();
    let days = match f.expires_in_days.trim() {
        "" => None,
        days => match days.parse::<u32>() {
            Ok(d) if d > 0 => Some(d),
            // Never a token that lasts forever because of a typo.
            _ => return refused(BAD_EXPIRY),
        },
    };
    match app.control.create_token(&user.who, &f.name, days) {
        Ok((t, secret)) => shown_once(
            &user,
            &format!("API token “{}”", t.name),
            "Copy it now: it is not shown again. Send it as Authorization: Bearer <token>.",
            &secret,
            "",
            "/account",
        ),
        Err(e) => refused(&e.message),
    }
}

pub async fn delete_token(State(app): State<AppState>, Path(id): Path<String>, Posted(user, _): Posted<NoFields>) -> Response {
    outcome(&user, app.control.delete_token(&user.who, &id), "/account", "Account", Done::TokenDeleted, "That API token is already gone.")
}

pub async fn logout_everywhere(State(app): State<AppState>, Posted(user, _): Posted<NoFields>) -> Response {
    match app.control.logout_everywhere(&user.who) {
        Ok(()) => Redirect::to("/login").into_response(),
        Err(e) => failed(&user, StatusCode::INTERNAL_SERVER_ERROR, "/account", "Account", &e.message),
    }
}

// ---- users -----------------------------------------------------------------------------------

/// Who invitations have gone to, for as long as they can be used or sent again. Nothing when there
/// are none.
fn invitations_section(user: &UiUser, invitations: &[InvitationView], users: &[UserView]) -> String {
    if invitations.is_empty() {
        return String::new();
    }
    let rows: String = invitations
        .iter()
        .map(|i| {
            let by = users.iter().find(|u| u.id == i.invited_by).map_or("an administrator", |u| u.email.as_str());
            let name = if i.display_name.is_empty() { String::new() } else { format!("{} · ", esc(&i.display_name)) };
            let url = |action: &str| format!("/invitations/{}/{action}", i.id);
            let menu = row_menu(&i.email, &[
                menu_post(&url("resend"), &user.csrf_field(), &[], "Send again", false, None),
                "<hr>".into(),
                menu_post(&url("revoke"), &user.csrf_field(), &[], "Revoke", true, Some(&format!("Revoke the invitation for {}? Its link stops working.", i.email))),
            ]);
            let state = if i.expired { r#"<span class="status bad">expired</span>"#.to_string() } else { when(&i.expires_at) };
            format!(
                r#"<tr><td class="wrap"><span class="name">{email}</span><span class="sub">{name}from {by}</span></td><td>{role}</td><td><div class="tagcell"><span class="tagchips">{tags}</span></div></td><td>{state}</td><td class="num">{menu}</td></tr>"#,
                email = esc(&i.email),
                by = esc(by),
                role = i.role.as_str(),
                tags = chips(&i.tags),
            )
        })
        .collect();
    format!(
        r#"<div class="section"><h2>Invitations<span class="count">{n}</span></h2></div>
{list}"#,
        n = invitations.len(),
        list = table(&[Text("Invited"), Text("Role"), Text("Tags"), Text("Expires"), Actions], &rows, ""),
    )
}

/// `error`: about the list. `attempt`: the form that came back, and why.
fn users_page(user: &UiUser, app: &AppState, error: Option<&str>, attempt: Option<(&Submitted, &str)>) -> Response {
    let users = app.control.users(&user.who);
    let reach = app.control.private_reach(&user.who);
    let invitations = app.control.invitations(&user.who).unwrap_or_default();
    // Behind an authenticating proxy, nobody signs in with a password.
    let passwords = app.control.proxy_auth().is_none();
    let mail = app.control.mail_on();
    // What opens an account nobody has signed in to yet.
    let linkers = app.control.sign_ons_that_link();
    // Said of an account disabled for going without a single sign-on, which the next one enables.
    let idle = match app.control.config().users.disable_idle_after_days {
        0 => "no recent sign-in".to_string(),
        days => format!("no sign-in in {days} days"),
    };
    let mut rows = String::new();
    for u in &users {
        let state = match (u.disabled, u.must_change_password) {
            (true, _) if u.disabled_reason.is_some() => format!(r#"<span class="status bad">disabled</span><span class="sub">{idle}</span>"#),
            (true, _) => r#"<span class="status bad">disabled</span>"#.to_string(),
            (false, true) => r#"<span class="status warn">must change password</span>"#.to_string(),
            // Made for single sign-on only, or its password taken away, and no single sign-on yet.
            (false, false) if !u.has_password && !u.has_single_sign_on => {
                if linkers.is_empty() {
                    r#"<span class="status warn">can't sign in</span><span class="sub">no provider links it by address</span>"#.to_string()
                } else {
                    format!(r#"<span class="status">waiting for first sign-in</span><span class="sub flow">through {}</span>"#, esc(&one_of(&linkers)))
                }
            }
            (false, false) => r#"<span class="status ok">active</span>"#.to_string(),
        };
        let me = matches!(&user.who, Principal::User { id, .. } if *id == u.id);
        let edit = picker::Edit {
            held: &u.tags,
            href: format!("/users/{}/tags", u.id),
            subject: &u.email,
            addable: true,
            holder: Holder::User,
            reach: Some(&reach.by_tag),
        };
        let tags = edit.cell_and(user, &by_rule(&u.rule_tags));
        let post = |action: &str, label: &str, danger: bool, confirm: Option<String>| {
            menu_post(&format!("/users/{}", u.id), &user.csrf_field(), &[("action", action)], label, danger, confirm.as_deref())
        };
        let mut items = vec![edit.link(user, "menu-item", "Edit tags", &format!("Edit tags of {}", u.email))];
        if !me {
            items.push(if u.role == Role::Admin {
                let sent = invitations.iter().filter(|i| i.invited_by == u.id).count();
                let question = (sent > 0).then(|| format!("Make {} a member? The {} they sent end.", u.email, count(sent, "invitation", "invitations")));
                post("member", "Make member", false, question)
            } else {
                post("admin", "Make admin", false, Some(format!("Make {} an administrator? They can see and change everything here.", u.email)))
            });
            if passwords {
                let codes = if u.has_totp { " their sign-in codes are turned off," } else { "" };
                let reset = format!(
                    "Reset the password of {}? Their sessions end, their API tokens are revoked, enrollment tokens they haven't used are deleted,{codes} and they must replace the new password when they next sign in. Their SSH keys and machines stay: the next page lists them.",
                    u.email
                );
                items.push(post("reset", "Reset password", false, Some(reset)));
                // Only where a single sign-on would still reach them.
                let sign_ons = if u.has_password { app.control.sign_ons_of(u) } else { Vec::new() };
                if !sign_ons.is_empty() {
                    let remove = format!("Remove the password of {}? They are signed out, and can then sign in only with {}.", u.email, one_of(&sign_ons));
                    items.push(post("remove-password", "Remove password", false, Some(remove)));
                }
            }
            let revoke = format!("Revoke every API token of {}? Anything using them stops working.", u.email);
            items.push(post("revoke-tokens", "Revoke API tokens", false, Some(revoke)));
            items.push(format!(r#"<a class="menu-item" href="/users/{}/access">SSH keys and machines</a>"#, esc(&u.id)));
            items.push("<hr>".into());
            items.push(if u.disabled {
                post("enable", "Enable", false, None)
            } else {
                let sent = invitations.iter().filter(|i| i.invited_by == u.id).count();
                let also = if sent > 0 { format!(" {} they sent end.", count(sent, "invitation", "invitations")) } else { String::new() };
                post("disable", "Disable", true, Some(format!("Disable {}? They are signed out, and their machines stop serving tunnels.{also}", u.email)))
            });
            // Going without a sign-in disabled it, so the next one would enable it again.
            if u.disabled_reason.is_some() {
                let keep = format!("Keep {} disabled? Signing in through single sign-on won't enable it again; only an administrator can.", u.email);
                items.push(post("keep-disabled", "Keep disabled", true, Some(keep)));
            }
        }
        let you = if me { r#"<span class="sub you">you</span>"# } else { "" };
        let actions = format!("{you}{}", row_menu(&u.email, &items));
        rows.push_str(&format!(
            r#"<tr><td><span class="name">{name}</span><span class="sub wrap">{email}{personal}</span></td><td>{role}</td><td>{tags}</td><td>{state}</td><td>{last}</td><td class="num">{actions}</td></tr>"#,
            name = esc(if u.display_name.is_empty() { &u.email } else { &u.display_name }),
            email = esc(&u.email),
            personal = u.personal_tag.as_deref().map(|t| format!(" · <code>{}</code>", esc(t))).unwrap_or_default(),
            role = u.role.as_str(),
            last = u.last_login_at.as_deref().map(when).unwrap_or_else(|| "never".into()),
        ));
    }
    let form_error = attempt.map(|(_, m)| m);
    let bad_password = form_error.is_some_and(|m| m.contains("password"));
    let typed = |name: &str| esc(attempt.and_then(|(f, _)| f.get(name)).unwrap_or(""));
    let admin_role = attempt.is_some_and(|(f, _)| f.get("role") == Some("admin"));
    let all_tags: Vec<(String, String)> = app.control.tags(&user.who).into_iter().map(|t| (t.name, t.description)).collect();
    let tags_field = picker::fieldset("Tags", &all_tags, attempt.map_or(&[], |(f, _)| &f.want), Some("For the new user"));
    let password_field = |label: &str| {
        format!(
            r#"<label for="up">{label}</label><input id="up" type="password" name="password" autocomplete="new-password" minlength="{MIN_PASSWORD_CHARS}"{}>
"#,
            invalid(bad_password)
        )
    };
    // With a provider that links accounts by address, the choice is how they sign in. Otherwise
    // with email, an invitation is the usual way, and a password is for someone without an inbox here.
    let (submit, how_they_sign_in) = if passwords && !linkers.is_empty() {
        let names = esc(&one_of(&linkers));
        let how = attempt.and_then(|(f, _)| f.get("how")).unwrap_or("sso");
        let option = |value: &str, label: &str, class: &str| {
            let checked = if how == value { " checked" } else { "" };
            format!(r#"<label><input type="radio" name="how" value="{value}"{class}{checked}> {label}</label>"#)
        };
        (
            format!(
                r#"<div class="spaced"><fieldset class="choice"><legend>How they sign in</legend>{sso}{invite}{password}</fieldset>
<div class="revealed">{field}</div></div><button class="btn primary spaced">Add user</button>"#,
                sso = option("sso", &format!("Single sign-on only, with {names}"), ""),
                invite = if mail { option("invite", "An emailed invitation, to choose for themselves", "") } else { String::new() },
                password = option("password", "A password", r#" class="reveals""#),
                field = password_field("Password (empty = generate one)"),
            ),
            format!("With single sign-on only there's no password: the account opens at their first sign-in with {names}. A password you give them is replaced when they first sign in."),
        )
    } else if mail {
        (
            format!(
                r#"<button class="btn primary spaced" name="how" value="invite">Send invitation</button>
<details class="more"{open}><summary>Set a password yourself instead</summary><div>{field}<button class="btn spaced" name="how" value="password">Add with a password</button></div></details>"#,
                open = if bad_password { " open" } else { "" },
                field = password_field("Password (empty = generate one)"),
            ),
            super::email::invitation_note(),
        )
    } else if passwords {
        (
            format!(r#"{}<button class="btn primary spaced">Add user</button>"#, password_field("Password (empty = generate one)")),
            "They replace a password you set here when they first sign in. With a single sign-on provider, they can sign in with that instead.".to_string(),
        )
    } else {
        (r#"<button class="btn primary spaced">Add user</button>"#.to_string(), "They sign in through the proxy, once it vouches for this address.".to_string())
    };
    let body = format!(
        r#"<h1>Users</h1><p class="lede">People who can sign in, and the tags that decide which tunnels they reach.</p>
{err}<div class="spaced">{list}</div>
{invitations}
<div class="section" id="add"><h2>Add a user</h2></div>
<div class="card form">{form_error}<form method="post" action="/users">{csrf}
<label for="ue">Email</label><input id="ue" type="email" name="email" value="{email}"{email_invalid} required>
<label for="un">Name</label><input id="un" name="display_name" value="{name}" maxlength="100">
<label for="ur">Role</label><select id="ur" name="role"><option value="member">Member</option><option value="admin"{admin_selected}>Administrator</option></select>
{tags_field}{submit}</form>
<p class="note">{how_they_sign_in}</p></div>{registry}"#,
        registry = picker::registry(app, user),
        list = table(&[Text("User"), Text("Role"), Text("Tags"), Text("Status"), Text("Last sign-in"), Actions], &rows, "No users yet. Add the first one below."),
        invitations = invitations_section(user, &invitations, &users),
        err = alert(error),
        form_error = form_alert(form_error),
        email = typed("email"),
        name = typed("display_name"),
        admin_selected = if admin_role { " selected" } else { "" },
        email_invalid = invalid(form_error.is_some() && !bad_password),
        csrf = user.csrf_field(),
    );
    page(&title_of("Users", form_error.is_some()), Some(user), &body)
}

pub async fn users(AdminUser(user): AdminUser, State(app): State<AppState>) -> Response {
    users_page(&user, &app, None, None)
}

pub async fn create_user(State(app): State<AppState>, Posted(user, fields): Posted<Fields>) -> Response {
    let form = match Submitted::parse(fields) {
        Ok(f) => f,
        Err(e) => return (StatusCode::BAD_REQUEST, users_page(&user, &app, Some(&e), None)).into_response(),
    };
    let refused = |message: &str| (StatusCode::BAD_REQUEST, users_page(&user, &app, None, Some((&form, message)))).into_response();
    if let Err(e) = form.create_missing(&app, &user.who) {
        return refused(&e);
    }
    let tags = match app.control.registered(&form.want) {
        Ok(tags) => tags,
        Err(e) => return refused(&e.message),
    };
    let (email, name, password) = (form.get("email").unwrap_or(""), form.get("display_name").unwrap_or(""), form.get("password").unwrap_or(""));
    let role = form.get("role").and_then(Role::parse).unwrap_or(Role::Member);
    let proxied = app.control.proxy_auth().is_some();
    // The choice, or the button pressed; a form with neither is the one without email.
    let how = match form.get("how") {
        // Nobody signs in with a password behind the proxy.
        _ if proxied => "sso",
        Some(how) => how,
        None if app.control.mail_on() && password.is_empty() => "invite",
        None => "password",
    };
    if !password.is_empty() && how != "password" {
        return refused("You typed a password but chose another way for them to sign in. Clear the password, or add them with a password.");
    }
    // The tags were checked above, and the account exists (with a password to show) whatever happens.
    let give_tags = |id: &str| {
        if !tags.is_empty()
            && let Err(e) = app.control.set_user_tags(&user.who, id, &tags)
        {
            tracing::error!(user = %id, error = %e.message, "could not give a new user their tags");
        }
    };
    match how {
        "invite" => {
            return match app.control.invite(&user.who, email, name, role, &tags).await {
                Ok(_) => done("/users", Done::InvitationSent),
                Err(e) => refused(&e.message),
            };
        }
        "sso" => {
            return match app.control.create_sso_only_user(&user.who, email, name, role) {
                Ok(u) => {
                    give_tags(&u.id);
                    done("/users", if proxied { Done::UserAddedForProxy } else { Done::UserAddedForSignOn })
                }
                Err(e) => refused(&e.message),
            };
        }
        _ => {}
    }
    let created = app.control.create_user(&user.who, email, name, role, (!password.is_empty()).then_some(password)).await;
    let (u, generated) = match created {
        Ok(created) => created,
        Err(e) => return refused(&e.message),
    };
    give_tags(&u.id);
    match generated {
        Some(generated) => shown_once(
            &user,
            &format!("Password for {}", u.email),
            "Give it to them over a channel you trust. They must replace it when they first sign in.",
            &generated,
            &invitation(&app, &u.email, &generated),
            "/users",
        ),
        None => done("/users", Done::UserAdded),
    }
}

/// Sends an invitation again. The old link keeps working if this one can't be sent.
pub async fn resend_invitation(State(app): State<AppState>, Path(id): Path<String>, AdminPosted(user, _): AdminPosted<NoFields>) -> Response {
    match app.control.resend_invitation(&user.who, &id).await {
        Ok(Some(_)) => done("/users", Done::InvitationResent),
        Ok(None) => failed(&user, StatusCode::NOT_FOUND, "/users", "Users", "That invitation is already gone."),
        Err(e) => (StatusCode::BAD_GATEWAY, users_page(&user, &app, Some(&e.message), None)).into_response(),
    }
}

pub async fn revoke_invitation(State(app): State<AppState>, Path(id): Path<String>, AdminPosted(user, _): AdminPosted<NoFields>) -> Response {
    outcome(&user, app.control.revoke_invitation(&user.who, &id), "/users", "Users", Done::InvitationRevoked, "That invitation is already gone.")
}

#[derive(Deserialize)]
pub struct UserActionForm {
    action: String,
    #[serde(default)]
    tags: String,
}

pub async fn update_user(State(app): State<AppState>, Path(id): Path<String>, Posted(user, f): Posted<UserActionForm>) -> Response {
    let (result, what) = match f.action.as_str() {
        "reset" => match app.control.reset_password(&user.who, &id).await {
            Ok(reset) => {
                let email = app.control.user(&user.who, &id).map(|u| u.email).unwrap_or_default();
                let tokens = match reset.enrollment_tokens_deleted {
                    0 => String::new(),
                    n => format!(" {} they hadn't used {} deleted.", count(n, "enrollment token", "enrollment tokens"), if n == 1 { "was" } else { "were" }),
                };
                let lede = format!("Their sessions have ended, their API tokens are revoked and any sign-in codes are off.{tokens} They must replace this password when they next sign in.");
                let left = app.control.left_after_reset(&user.who, &id).map(|left| after_reset(&user, &app, &id, &left)).unwrap_or_default();
                let more = format!("{}{left}", invitation(&app, &email, &reset.password));
                return shown_once(&user, &format!("New password for {email}"), &lede, &reset.password, &more, "/users");
            }
            Err(e) => return (StatusCode::BAD_REQUEST, users_page(&user, &app, Some(&e.message), None)).into_response(),
        },
        "remove-password" => (app.control.remove_password(&user.who, &id).map(drop), Done::PasswordRemoved),
        "revoke-tokens" => (app.control.revoke_tokens(&user.who, &id).map(drop), Done::TokensRevoked),
        "tags" => (app.control.set_user_tags(&user.who, &id, &[f.tags]).map(drop), Done::TagsSaved),
        "admin" => (app.control.update_user(&user.who, &id, Some(Role::Admin), None).map(drop), Done::RoleChanged),
        "member" => (app.control.update_user(&user.who, &id, Some(Role::Member), None).map(drop), Done::RoleChanged),
        "disable" => (app.control.update_user(&user.who, &id, None, Some(true)).map(drop), Done::UserDisabled),
        "enable" => (app.control.update_user(&user.who, &id, None, Some(false)).map(drop), Done::UserEnabled),
        "keep-disabled" => (app.control.update_user(&user.who, &id, None, Some(true)).map(drop), Done::UserKeptDisabled),
        _ => return failed(&user, StatusCode::BAD_REQUEST, "/users", "Users", "That isn't something that can be done to a user."),
    };
    match result {
        Ok(()) => done("/users", what),
        Err(e) => (StatusCode::BAD_REQUEST, users_page(&user, &app, Some(&e.message), None)).into_response(),
    }
}

/// A user's SSH keys and machines as two lists, each row with when it was added. `removable`:
/// with a button on each row; without, for the page that shows a new password once, which a
/// button would leave. No SSH list where the server has no gateway and they have no key.
fn still_theirs(user: &UiUser, app: &AppState, id: &str, email: &str, left: &StillTheirs, removable: bool) -> String {
    let button = |field: &str, value: &str, label: &str, name: &str, question: &str| {
        if !removable {
            return String::new();
        }
        format!(
            r#"<td class="num"><form method="post" action="/users/{id}/access" data-confirm="{question}">{csrf}<input type="hidden" name="{field}" value="{value}"><button class="btn danger small" aria-label="{label} {name}">{label}</button></form></td>"#,
            id = esc(id),
            question = esc(question),
            csrf = user.csrf_field(),
            value = esc(value),
            name = esc(name),
        )
    };
    let never = || r#"<span class="when">never</span>"#.to_string();
    let mut keys = String::new();
    for k in &left.ssh_keys {
        let question = format!("Delete the SSH key {} of {email}? It stops opening the SSH gateway as them, and connections using it end now.", k.name);
        keys.push_str(&format!(
            r#"<tr><td><span class="name">{name}</span><code class="sub">{fingerprint}</code></td><td>{added}</td><td>{used}</td>{remove}</tr>"#,
            name = esc(&k.name),
            fingerprint = esc(&k.fingerprint),
            added = when(&k.created_at),
            used = k.last_used_at.as_deref().map(when).unwrap_or_else(never),
            remove = button("ssh_key", &k.id, "Delete", &k.name, &question),
        ));
    }
    let mut machines = String::new();
    for a in &left.machines {
        let tunnels = match a.tunnels {
            0 => "Any tunnel it adds is".to_string(),
            1 => "Its tunnel is".to_string(),
            n => format!("Its {n} tunnels are"),
        };
        let question = format!("Revoke the machine {} of {email}? {tunnels} deleted, and it can't connect again until it is enrolled again.", a.name);
        machines.push_str(&format!(
            r#"<tr><td>{name}<code class="sub">{id}</code></td><td>{added}</td><td>{seen}</td><td class="num">{tunnels}</td>{remove}</tr>"#,
            id = esc(&a.id),
            // No link beside a password shown once: following it would leave the password behind.
            name = if removable { format!(r#"<a class="name" href="/machines/{}">{}</a>"#, esc(&a.id), esc(&a.name)) } else { format!(r#"<span class="name">{}</span>"#, esc(&a.name)) },
            added = when(&a.created_at),
            seen = a.last_seen_at.as_deref().map(when).unwrap_or_else(never),
            tunnels = a.tunnels,
            remove = button("machine", &a.id, "Revoke", &a.name, &question),
        ));
    }
    let actions: &[super::html::Th] = if removable { &[Actions] } else { &[] };
    let ssh = if left.ssh_keys.is_empty() && app.control.ssh_gateway().is_none() {
        String::new()
    } else {
        format!(
            r#"<div class="section"><h2>SSH keys</h2></div>{}"#,
            table(&[&[Text("Key"), Text("Added"), Text("Last used")], actions].concat(), &keys, "No SSH keys: nothing opens the SSH gateway as them.")
        )
    };
    format!(
        r#"{ssh}<div class="section"><h2>Machines</h2></div>{}"#,
        table(&[&[Text("Machine"), Text("Added"), Text("Last seen"), Number("Tunnels")], actions].concat(), &machines, "No machines: nothing publishes tunnels as them.")
    )
}

/// Under a new password: what the reset left in place, to look through, and where to remove it.
fn after_reset(user: &UiUser, app: &AppState, id: &str, left: &StillTheirs) -> String {
    if left.ssh_keys.is_empty() && left.machines.is_empty() {
        return r#"<p class="note spaced">They have no SSH keys and no machines, so nothing else acts as them.</p>"#.to_string();
    }
    format!(
        r#"<p class="note spaced">A reset leaves their SSH keys and machines in place. If someone else may have used this account, check when each was added and remove any that isn't theirs.</p>
<p class="spaced"><a class="btn" href="/users/{id}/access" target="_blank" rel="noopener noreferrer">Review and remove {OPENS_ELSEWHERE}</a></p>
<p class="note">It opens in a new tab, so the password stays on this page.</p>
{lists}"#,
        lists = still_theirs(user, app, id, "", left, false),
        id = esc(id),
    )
}

/// A user's SSH keys and machines, for an administrator to remove what isn't theirs: where
/// "Reset password" sends them, and a row menu's entry at any other time.
pub async fn user_access_page(AdminUser(user): AdminUser, State(app): State<AppState>, Path(id): Path<String>) -> Response {
    let (Some(u), Ok(left)) = (app.control.user(&user.who, &id), app.control.left_after_reset(&user.who, &id)) else {
        return not_there(&user, "/users", "Users", "There is no user with that id.");
    };
    let body = format!(
        r#"{back}<h1>SSH keys and machines of <em>{email}</em></h1>
<p class="lede">Each of these acts as them, and a password reset leaves it in place. Remove any that isn't theirs.</p>
{lists}"#,
        back = back("/users", "Users"),
        email = esc(&u.email),
        lists = still_theirs(&user, &app, &u.id, &u.email, &left, true),
    );
    page("SSH keys and machines", Some(&user), &body)
}

#[derive(Deserialize)]
pub struct AccessForm {
    #[serde(default)]
    ssh_key: String,
    #[serde(default)]
    machine: String,
}

/// Removes one SSH key or one machine of a user, from the page above.
pub async fn user_access(State(app): State<AppState>, Path(id): Path<String>, AdminPosted(user, f): AdminPosted<AccessForm>) -> Response {
    let to = format!("/users/{id}/access");
    if !f.ssh_key.is_empty() {
        return outcome(&user, app.control.delete_ssh_key_of(&user.who, &id, &f.ssh_key), &to, "SSH keys and machines", Done::SshKeyDeleted, "That SSH key is already gone.");
    }
    // Only a machine of this user's: the page is about them.
    let theirs = app.control.left_after_reset(&user.who, &id).is_ok_and(|left| left.machines.iter().any(|a| a.id == f.machine));
    let result = if theirs { app.control.revoke_agent(&user.who, &f.machine) } else { Ok(false) };
    outcome(&user, result, &to, "SSH keys and machines", Done::MachineRevoked, "That machine is already gone.")
}

/// Without scripts, a user's Edit link opens this page of checkboxes.
pub async fn user_tags_page(AdminUser(user): AdminUser, State(app): State<AppState>, Path(id): Path<String>) -> Response {
    let Some(u) = app.control.user(&user.who, &id) else {
        return not_there(&user, "/users", "Users", "There is no user with that id.");
    };
    let all: Vec<(String, String)> = app.control.tags(&user.who).into_iter().map(|t| (t.name, t.description)).collect();
    let boxes = if all.is_empty() {
        r#"<p class="note">There are no tags yet: create them under <a href="/tags">Tags</a>.</p>"#.to_string()
    } else {
        picker::fieldset("Tags", &all, &u.tags, None)
    };
    let body = format!(
        r#"{back}<div class="head"><div><div class="eyebrow">User</div><h1>Tags of <em>{email}</em></h1></div></div>
<div class="card form"><form method="post" action="/users/{id}/tags">{csrf}<input type="hidden" name="base" value="{base}">
{boxes}<button class="btn primary">Save</button></form></div>"#,
        back = back("/users", "Users"),
        email = esc(&u.email),
        id = esc(&u.id),
        csrf = user.csrf_field(),
        base = esc(&u.tags.join(" ")),
    );
    page("User tags", Some(&user), &body)
}

/// Saves a user's tags from the picker or the page above: only what changed since it was shown.
pub async fn user_tags(State(app): State<AppState>, Path(id): Path<String>, Posted(user, fields): Posted<Fields>) -> Response {
    let form = match Submitted::parse(fields) {
        Ok(f) => f,
        Err(e) => return (StatusCode::BAD_REQUEST, users_page(&user, &app, Some(&e), None)).into_response(),
    };
    if let Err(e) = form.create_missing(&app, &user.who) {
        return (StatusCode::BAD_REQUEST, users_page(&user, &app, Some(&e), None)).into_response();
    }
    let result = match form.change() {
        Some((add, remove)) => app.control.change_user_tags(&user.who, &id, &add, &remove),
        None => app.control.set_user_tags(&user.who, &id, &form.want),
    };
    match result {
        Ok(_) => done("/users", Done::TagsSaved),
        Err(e) => (StatusCode::BAD_REQUEST, users_page(&user, &app, Some(&e.message), None)).into_response(),
    }
}

// ---- signing in to private tunnels -----------------------------------------------------------

#[derive(Deserialize)]
pub struct TunnelQuery {
    #[serde(default)]
    host: String,
    #[serde(default)]
    state: String,
    #[serde(default, rename = "return")]
    back: String,
}

/// Where a private tunnel sends a browser that has no tunnel cookie yet. Signed in (the
/// extractor sees to that) and allowed, the browser goes back with a one-time code.
pub async fn auth_tunnel(user: UiUser, State(app): State<AppState>, axum::extract::Query(q): axum::extract::Query<TunnelQuery>) -> Response {
    let Some(me) = &user.user else {
        let body = r#"<div class="auth"><h1>Use your <em>account</em></h1><p class="lede">Protected tunnels open for user accounts. You are signed in with an admin token; sign out and sign in with your email.</p></div>"#;
        return (StatusCode::FORBIDDEN, page("Protected tunnel", Some(&user), body)).into_response();
    };
    if !crate::tunnel_auth::token_safe(&q.state) {
        return (StatusCode::BAD_REQUEST, page("Protected tunnel", Some(&user), &alert(Some("This sign-in link is incomplete. Open the tunnel's address again.")))).into_response();
    }
    match app.control.tunnel_sign_in(&user.who, &q.host, &q.state) {
        TunnelSignIn::Allowed { callback } => {
            let back = safe_path(Some(&q.back)).unwrap_or("/");
            Redirect::to(&format!("{callback}&return={}", url::encode(back))).into_response()
        }
        TunnelSignIn::NotFound => {
            let body = format!(r#"<div class="auth"><h1>Not found</h1><p class="lede">There is no protected tunnel at <code>{}</code>.</p></div>"#, esc(&q.host));
            (StatusCode::NOT_FOUND, page("Protected tunnel", Some(&user), &body)).into_response()
        }
        TunnelSignIn::Denied => {
            let body = format!(
                r#"<div class="auth"><div class="eyebrow">Protected tunnel</div><h1>No <em>access</em></h1>
<p class="lede">You're signed in as {email}, but you don't have access to <code>{host}</code>. Ask its owner or an administrator.</p>
{switch}</div>"#,
                email = esc(&me.email),
                host = esc(&q.host),
                // Behind a proxy, it's the proxy that decides who this is.
                switch = if user.through_proxy() {
                    String::new()
                } else {
                    format!(
                        r#"<form class="spaced" method="post" action="/logout">{}<input type="hidden" name="next" value="{}"><button class="btn">Switch account</button></form>"#,
                        user.csrf_field(),
                        esc(&format!("/auth/tunnel?host={}&state={}&return={}", url::encode(&q.host), url::encode(&q.state), url::encode(&q.back))),
                    )
                },
            );
            (StatusCode::FORBIDDEN, page("No access", Some(&user), &body)).into_response()
        }
    }
}

// ---- approving `magicpipes login`, and MagicPipes signing in as a person (`magicpipes up`) -------

#[derive(Deserialize)]
pub struct CodeQuery {
    #[serde(default)]
    code: String,
}

/// "12 hours", "90 minutes".
fn lasting(secs: u64) -> String {
    match secs {
        s if s >= 7200 && s % 3600 == 0 => format!("{} hours", s / 3600),
        s => count((s / 60).max(1) as usize, "minute", "minutes"),
    }
}

/// The page `magicpipes login`, and `magicpipes up` (or a release's `magicpipes connect`) signing in,
/// open: shows the waiting request and asks to approve it. A sign-in names MagicPipes, not the
/// command, since either may have asked.
pub async fn device(user: UiUser, State(app): State<AppState>, axum::extract::Query(q): axum::extract::Query<CodeQuery>) -> Response {
    let req = app.control.device_request(&q.code);
    let connect = req.as_ref().is_some_and(|r| r.purpose == Purpose::Connect);
    let title = if connect { "Approve a sign-in" } else { "Approve a machine" };
    if user.user.is_none() {
        let body = if connect {
            r#"<h1>Use your <em>account</em></h1><p class="lede">You are signed in with an admin token. Sign in with your user account to connect as yourself.</p>"#
        } else {
            r#"<h1>Use your <em>account</em></h1><p class="lede">You are signed in with an admin token. Sign in with your user account to enroll your own machine, or create an enrollment token under <a href="/machines">Machines</a>.</p>"#
        };
        return page(title, Some(&user), body);
    }
    let Some(req) = req else {
        let body = format!(
            r#"<h1>Code not found</h1><p class="lede">The code <code>{}</code> is unknown, was already used, or has expired. Run the <code>magicpipes</code> command again.</p>"#,
            esc(&q.code)
        );
        return (StatusCode::NOT_FOUND, page(title, Some(&user), &body)).into_response();
    };
    let (eyebrow, question, asked, what, warning) = if connect {
        (
            // Under a header that says MagicPipes already: no eyebrow.
            "",
            format!("Sign in on <em>{}</em>?", esc(&req.agent_name)),
            "MagicPipes on that computer asked to sign in as you",
            format!(
                "It can then list and reach the apps you may open, for {} or until you sign out everywhere.",
                lasting(app.control.config().users.session_max_age_secs)
            ),
            "Only approve a request you just started yourself: an approved computer reaches your apps as you.",
        )
    } else {
        (
            "magicpipes login",
            format!("Approve <em>{}</em>?", esc(&req.agent_name)),
            "A machine asked to sign in as you",
            "Its protected and private tunnels are for you alone until it shares one with a tag you hold (<code>magicpipes add --tag</code>).".to_string(),
            "Only approve a request you just started yourself: an approved machine acts as you and can publish tunnels in your name.",
        )
    };
    let body = format!(
        r#"<div class="auth">{eyebrow}<h1>{question}</h1>
<p class="lede">{asked} {ago} seconds ago, from <code>{client}</code>. Compare the code with the one in its terminal.</p>
<div class="card"><div class="stat"><div class="k">Code</div><div class="v sm"><code>{code}</code></div></div>
<form method="post" action="/cli">{csrf}<input type="hidden" name="code" value="{code}">
<p class="note">{what}</p>
<div class="row"><button class="btn primary" name="answer" value="approve">Approve</button><button class="btn danger" name="answer" value="deny">Deny</button></div></form></div>
<p class="note">{warning}</p></div>"#,
        eyebrow = if eyebrow.is_empty() { String::new() } else { format!(r#"<div class="eyebrow">{eyebrow}</div>"#) },
        ago = req.age_secs,
        client = esc(&req.client.to_string()),
        code = esc(&req.user_code),
        csrf = user.csrf_field(),
    );
    page(title, Some(&user), &body)
}

#[derive(Deserialize)]
pub struct DeviceAnswer {
    #[serde(default)]
    code: String,
    #[serde(default)]
    answer: String,
}

pub async fn answer_device(State(app): State<AppState>, Posted(user, f): Posted<DeviceAnswer>) -> Response {
    let approved = f.answer == "approve";
    let connect = app.control.device_request(&f.code).is_some_and(|r| r.purpose == Purpose::Connect);
    match app.control.answer_device_login(&user.who, &f.code, approved) {
        Ok(()) => {
            let (title, lede) = match (approved, connect) {
                (true, false) => ("Approved", "Go back to the terminal: the machine finishes signing in by itself."),
                (false, false) => ("Denied", "The machine was not signed in."),
                (true, true) => ("Approved", "Go back to the terminal: MagicPipes carries on by itself."),
                (false, true) => ("Denied", "MagicPipes on that computer was not signed in."),
            };
            page(title, Some(&user), &format!(r#"<div class="auth"><h1>{title}</h1><p class="lede">{lede}</p></div>"#))
        }
        Err(e) => (StatusCode::BAD_REQUEST, page("Approve a machine", Some(&user), &alert(Some(&e.message)))).into_response(),
    }
}

// ---- tags ----------------------------------------------------------------------------------

/// What deleting a tag does, in the words of the question asked first.
fn tag_reach(people: usize, tunnels: usize) -> String {
    let (who, what) = (count(people, "person", "people"), count(tunnels, "shared tunnel", "shared tunnels"));
    match (people, tunnels) {
        (0, 0) => "Nobody holds it, and no tunnel relies on it.".to_string(),
        (_, 0) => format!("It leaves {who}."),
        (0, _) => format!("It leaves {what}, which stop admitting people through it."),
        _ => format!("It leaves {who} and {what}, which stop admitting people through it."),
    }
}

/// Tags a person holds because of rules, under those assigned to them. Nothing when there are none.
fn by_rule(tags: &[String]) -> String {
    if tags.is_empty() {
        return String::new();
    }
    format!(r#"<div class="byrule"><span class="sub">by rule</span> {}</div>"#, chips(tags))
}

/// A form that came back on the Tags page, and why.
enum TagsAttempt<'a> {
    Tag(&'a TagForm, &'a str),
    Rule(&'a RuleForm, &'a str),
}

/// What a rule says, in a cell: `groups has eng` from where.
fn rule_says(r: &TagRuleView) -> String {
    if r.source == ANY_SOURCE {
        return format!(r#"A confirmed address at <code>{}</code>"#, esc(&r.value));
    }
    let bound = match r.bound_ids.as_deref().map(|ids| ids.split_once('/')) {
        None => String::new(),
        Some(Some((org, team))) => format!(", team id {} of organization id {}", esc(team), esc(org)),
        Some(None) => format!(", organization id {}", esc(r.bound_ids.as_deref().unwrap_or_default())),
    };
    format!(r#"<code>{}</code> has <code>{}</code><span class="sub wrap">from {}{bound}</span>"#, esc(&r.claim), esc(&r.value), esc(&r.source_name))
}

/// The Tags page's rules: the list, and the form for another.
fn rules_section(user: &UiUser, app: &AppState, tags: &[TagView], attempt: Option<(&RuleForm, &str)>) -> String {
    let Ok(rules) = app.control.tag_rules(&user.who) else {
        return r#"<div class="section" id="rules"><h2>Rules</h2></div><p class="note below-section">The rules can't be read right now. The server's log says why.</p>"#.to_string();
    };
    let rows: String = rules
        .iter()
        .map(|r| {
            let effect = match r.only_through {
                0 => format!("Nobody holds {} only through it.", r.tag),
                n => format!("{} {} only through it, and lose it.", count(n, "person holds", "people hold"), r.tag),
            };
            // A GitHub rule that the wrong organization or team bound first can be bound again.
            let unbind = match &r.bound_ids {
                Some(_) => format!(
                    r#"<form class="inline" method="post" action="/tags/rules/{id}/unbind" data-confirm="Unbind this rule? {effect} The next sign-in from {value} binds it again.">{csrf}<button class="btn small ghost" aria-label="Unbind the rule giving {tag_text}">Unbind</button></form> "#,
                    id = esc(&r.id),
                    effect = esc(&effect),
                    value = esc(&r.value),
                    csrf = user.csrf_field(),
                    tag_text = esc(&r.tag),
                ),
                None => String::new(),
            };
            format!(
                r#"<tr><td class="tagcol">{tag}</td><td class="wrap">{says}</td><td class="num">{holders}</td><td class="num">{unbind}<form class="inline" method="post" action="/tags/rules/{id}/delete" data-confirm="Remove this rule? {effect}">{csrf}<button class="btn danger small" aria-label="Remove the rule giving {tag_text}">Remove</button></form></td></tr>"#,
                tag = chips(std::slice::from_ref(&r.tag)),
                tag_text = esc(&r.tag),
                says = rule_says(r),
                holders = r.holders,
                id = esc(&r.id),
                effect = esc(&effect),
                csrf = user.csrf_field(),
            )
        })
        .collect();
    let list = table(&[Text("Gives"), Text("To whoever"), Number("People"), Actions], &rows, "No rules yet: people hold only the tags assigned to them.");
    let form = if tags.is_empty() {
        r#"<p class="note">Create a tag first, then add a rule that gives it.</p>"#.to_string()
    } else {
        let typed = |pick: fn(&RuleForm) -> &str| attempt.map_or("", |(f, _)| pick(f));
        let tag_options: String = tags
            .iter()
            .map(|t| format!(r#"<option value="{n}"{s}>{n}</option>"#, n = esc(&t.name), s = if typed(|f| &f.tag) == t.name { " selected" } else { "" }))
            .collect();
        let source_options: String = app
            .control
            .rule_sources()
            .iter()
            .map(|s| format!(r#"<option value="{v}"{sel}>{n}</option>"#, v = esc(&s.issuer), n = esc(&s.name), sel = if typed(|f| &f.source) == s.issuer { " selected" } else { "" }))
            .collect();
        let hours = app.control.config().users.session_max_age_secs / 3600;
        let error = attempt.map(|(_, why)| why);
        format!(
            r#"<div class="card form spaced">{alert}<form method="post" action="/tags/rules">{csrf}
<label for="rt">Tag</label><select id="rt" name="tag">{tag_options}</select>
<label for="rs">From</label><select id="rs" name="source">{source_options}</select>
<label for="rc">Claim</label><input id="rc" name="claim" placeholder="groups" maxlength="200" spellcheck="false" autocomplete="off" value="{claim}">
<label for="rv">Value</label><input id="rv" name="value" placeholder="engineering" maxlength="256" spellcheck="false" autocomplete="off" required value="{value}"{invalid}{focus}>
<button class="btn primary">Add rule</button></form>
<p class="note">From a provider or the proxy, the claim is one its sign-ins carry, such as <code>groups</code>, and someone matches when it is the value or lists it, exactly. From GitHub, it's <code>github:org</code> (<code>acme</code>) or <code>github:team</code> (<code>acme/platform</code>), and the rule holds to the organization it first matches, not to another that takes the name. From any sign-in, leave the claim empty and enter a domain: everyone with a confirmed address there gets the tag at once. Otherwise it comes at each person's next sign-in, and lasts {hours} hours unless they sign in that way again.</p></div>"#,
            alert = form_alert(error),
            csrf = user.csrf_field(),
            claim = esc(typed(|f| &f.claim)),
            value = esc(typed(|f| &f.value)),
            invalid = invalid(error.is_some()),
            // The form is under every rule; a refusal brings it, and why, into view.
            focus = if error.is_some() { " autofocus" } else { "" },
        )
    };
    format!(
        r#"<div class="section" id="rules"><h2>Rules{count}</h2></div><p class="note below-section">A rule gives a tag to the people a sign-in says should have it.</p>{list}{form}"#,
        count = if rules.is_empty() { String::new() } else { format!(r#"<span class="count">{}</span>"#, rules.len()) },
    )
}

/// `error`: about the list. `attempt`: a form that came back, and why.
fn tags_page(user: &UiUser, app: &AppState, error: Option<&str>, attempt: Option<TagsAttempt>) -> Response {
    let users = app.control.users(&user.who);
    let reach = app.control.private_reach(&user.who);
    let tags = app.control.tags(&user.who);
    let (attempt, rule_attempt) = match attempt {
        Some(TagsAttempt::Tag(f, why)) => (Some((f, why)), None),
        Some(TagsAttempt::Rule(f, why)) => (None, Some((f, why))),
        None => (None, None),
    };
    let mut rows = String::new();
    for t in &tags {
        let holders = users.iter().filter(|u| u.tags.contains(&t.name) || u.rule_tags.contains(&t.name)).count();
        let tunnels = reach.by_tag.get(&t.name).copied().unwrap_or(0);
        let (state, flip, label, ask) = if t.access {
            let ask = (tunnels > 0).then(|| format!("Turn off access for {}? {} stop admitting people through it.", t.name, count(tunnels, "shared tunnel", "shared tunnels")));
            (r#"<span class="status ok">grants access</span>"#, "off", "Turn off", ask)
        } else {
            (r#"<span class="when">label only</span>"#, "on", "Turn on", None)
        };
        rows.push_str(&format!(
            r#"<tr><td class="wrap"><code>{name}</code></td><td class="wrap">{description}</td><td>{state} <form class="inline" method="post" action="/tags/access"{ask}>{csrf}<input type="hidden" name="name" value="{name}"><input type="hidden" name="access" value="{flip}"><button class="btn small ghost" aria-label="{label} {name}">{label}</button></form></td><td>{created}</td><td class="num"><form method="post" action="/tags/delete" data-confirm="Delete {name}? {effect}">{csrf}<input type="hidden" name="name" value="{name}"><button class="btn danger small" aria-label="Delete {name}">Delete</button></form></td></tr>"#,
            name = esc(&t.name),
            description = esc(&t.description),
            ask = ask.map(|q| format!(r#" data-confirm="{}""#, esc(&q))).unwrap_or_default(),
            effect = esc(&tag_reach(holders, tunnels)),
            created = when(&t.created_at),
            csrf = user.csrf_field(),
        ));
    }
    let form_error = attempt.map(|(_, m)| m);
    let body = format!(
        r#"<h1>Tags</h1><p class="lede">Tags decide who can open which protected or private tunnel.</p>
<details class="more"><summary>How access works</summary><div>
<p>A person can open a protected or private tunnel when they share a tag with it that grants access: a protected one after signing in, a private one through <code>magicpipes up</code>. A tag that doesn't is only a label. Matching is exact.</p>
<p>Everyone also holds a personal tag (<code>user:…</code>), which the server puts on the tunnels of their machines. That's how people reach their own tunnels, and adding someone's personal tag to a tunnel shares it with just them.</p>
<p>Deleting a tag removes it from everyone and everything at once.</p></div></details>
{err}<div class="spaced">{list}</div>
<div class="section"><h2>Create a tag</h2></div>
<div class="card form">{form_error}<form method="post" action="/tags">{csrf}
<label for="tn">Name</label><input id="tn" name="name" placeholder="team:dev" maxlength="64" value="{name}"{name_invalid} required>
<label for="td">Description</label><input id="td" name="description" maxlength="200" value="{description}">
<label><input type="checkbox" name="access" value="on"{access}> Grants access: people and the tunnels sharing it connect</label>
<button class="btn primary">Create tag</button></form>
<p class="note">Lowercase <code>key</code> or <code>key:value</code> with a-z, 0-9 and <code>._-</code>; <code>user:</code> is for personal tags. Example tags: {examples}</p></div>
{rules}"#,
        rules = rules_section(user, app, &tags, rule_attempt),
        list = table(&[Text("Tag"), Text("Description"), Text("Access"), Text("Created"), Actions], &rows, "No tags yet. Create the first one below."),
        err = alert(error),
        form_error = form_alert(form_error),
        name = esc(attempt.map_or("", |(f, _)| &f.name)),
        description = esc(attempt.map_or("", |(f, _)| &f.description)),
        name_invalid = invalid(form_error.is_some()),
        access = if attempt.is_none_or(|(f, _)| f.access.as_deref() == Some("on")) { " checked" } else { "" },
        csrf = user.csrf_field(),
        examples = chips(&["team:dev".into(), "contractor:acme".into()]),
    );
    page(&title_of("Tags", form_error.is_some() || rule_attempt.is_some()), Some(user), &body)
}

pub async fn tags(AdminUser(user): AdminUser, State(app): State<AppState>) -> Response {
    tags_page(&user, &app, None, None)
}

#[derive(Deserialize)]
pub struct TagForm {
    name: String,
    #[serde(default)]
    description: String,
    /// `on` or absent (an unchecked box), or `off`.
    access: Option<String>,
}

pub async fn create_tag(State(app): State<AppState>, Posted(user, f): Posted<TagForm>) -> Response {
    match app.control.create_tag(&user.who, &f.name, &f.description, f.access.as_deref() == Some("on")) {
        Ok(_) => done("/tags", Done::TagCreated),
        Err(e) => (StatusCode::BAD_REQUEST, tags_page(&user, &app, None, Some(TagsAttempt::Tag(&f, &e.message)))).into_response(),
    }
}

#[derive(Deserialize, Default)]
pub struct RuleForm {
    #[serde(default)]
    tag: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    claim: String,
    #[serde(default)]
    value: String,
}

pub async fn create_tag_rule(State(app): State<AppState>, Posted(user, f): Posted<RuleForm>) -> Response {
    match app.control.create_tag_rule(&user.who, &f.source, &f.claim, &f.value, &f.tag) {
        Ok(r) => done("/tags", if r.source == ANY_SOURCE { Done::RuleAddedNow } else { Done::RuleAdded }),
        Err(e) => (StatusCode::BAD_REQUEST, tags_page(&user, &app, None, Some(TagsAttempt::Rule(&f, &e.message)))).into_response(),
    }
}

pub async fn delete_tag_rule(State(app): State<AppState>, Path(id): Path<String>, Posted(user, _): Posted<NoFields>) -> Response {
    outcome(&user, app.control.delete_tag_rule(&user.who, &id), "/tags", "Tags", Done::RuleRemoved, "That rule is already gone.")
}

pub async fn unbind_tag_rule(State(app): State<AppState>, Path(id): Path<String>, Posted(user, _): Posted<NoFields>) -> Response {
    outcome(&user, app.control.unbind_tag_rule(&user.who, &id), "/tags", "Tags", Done::RuleUnbound, "That rule is already gone.")
}

pub async fn delete_tag(State(app): State<AppState>, Posted(user, f): Posted<TagForm>) -> Response {
    outcome(&user, app.control.delete_tag(&user.who, &f.name), "/tags", "Tags", Done::TagDeleted, "That tag is already gone.")
}

pub async fn tag_access(State(app): State<AppState>, Posted(user, f): Posted<TagForm>) -> Response {
    let on = f.access.as_deref() == Some("on");
    match app.control.set_tag_access(&user.who, &f.name, on) {
        Ok(true) => done("/tags", if on { Done::AccessOn } else { Done::AccessOff }),
        Ok(false) => failed(&user, StatusCode::NOT_FOUND, "/tags", "Tags", "That tag is already gone."),
        Err(e) => (StatusCode::FORBIDDEN, tags_page(&user, &app, Some(&e.message), None)).into_response(),
    }
}

// ---- hostnames ---------------------------------------------------------------------------------

/// A wildcard's tunnels, for scanning: a few, and how many more (never just one more).
fn tunnels_cell(names: &[String]) -> String {
    const SHOWN: usize = 3;
    if names.is_empty() {
        return r#"<span class="sub">none yet</span>"#.into();
    }
    let shown = if names.len() <= SHOWN + 1 { names.len() } else { SHOWN };
    let mut cell: Vec<String> = names[..shown].iter().map(|n| format!("<code>{}</code>", esc(n))).collect();
    if shown < names.len() {
        cell.push(format!(r#"<span class="sub">and {} more</span>"#, names.len() - shown));
    }
    cell.join(" ")
}

/// What removing a registration does, in the words of the question asked first.
fn hostname_removal(h: &HostnameView) -> String {
    let effect = match (h.hostname.starts_with("*."), h.tunnel.as_deref(), h.tunnels.len()) {
        (false, Some(t), _) => format!("Its tunnel, {t}, is deleted."),
        (true, _, n) if n > 0 => format!("The {} under it {} deleted.", count(n, "tunnel", "tunnels"), if n == 1 { "is" } else { "are" }),
        _ => "No tunnel uses it.".into(),
    };
    format!("Remove {}? {effect}", h.hostname)
}

/// `error`: about the list. `attempt`: the form that came back, and why.
fn hostnames_page(user: &UiUser, app: &AppState, error: Option<&str>, attempt: Option<(&HostnameForm, &str)>) -> Response {
    let assigned = attempt.map_or("", |(f, _)| f.assign.as_str());
    let private_checked = if attempt.is_some_and(|(f, _)| f.private.is_some()) { " checked" } else { "" };
    let selected = |value: String| if value == assigned { " selected" } else { "" };
    let mut rows = String::new();
    for h in app.control.hostnames(&user.who) {
        let served_by = match (&h.owner_email, &h.agent_name) {
            (Some(email), _) => format!(r#"{} <span class="sub">their machines</span>"#, esc(email)),
            (None, Some(agent)) => format!(r#"{} <span class="sub">service agent</span>"#, esc(agent)),
            (None, None) => "—".into(),
        };
        let tunnel = if h.hostname.starts_with("*.") { tunnels_cell(&h.tunnels) } else { tunnels_cell(h.tunnel.as_slice()) };
        let from_ca = if h.authority.is_some() { r#"<span class="sub">this server's CA</span>"# } else { "" };
        // A private one has no certificate, and needs none.
        let tls = if h.private { r#"<span class="sub">none needed</span>"#.to_string() } else { badge(h.tls) };
        let private = if h.private { r#"<span class="sub">private: through magicpipes up</span>"# } else { "" };
        rows.push_str(&format!(
            r#"<tr><td class="wrap"><span class="name">{host}</span>{private}</td><td>{served_by}</td><td class="wrap">{tunnel}</td><td>{tls}{from_ca}</td><td>{created}</td><td class="num"><form method="post" action="/hostnames/delete" data-confirm="{question}">{csrf}<input type="hidden" name="hostname" value="{host}"><button class="btn danger small" aria-label="Remove {host}">Remove</button></form></td></tr>"#,
            host = esc(&h.hostname),
            question = esc(&hostname_removal(&h)),
            created = when(&h.created_at),
            csrf = user.csrf_field(),
        ));
    }
    let users: String = app
        .control
        .users(&user.who)
        .iter()
        .filter(|u| !u.disabled)
        .map(|u| format!(r#"<option value="user:{}"{}>{} (their machines)</option>"#, esc(&u.id), selected(format!("user:{}", u.id)), esc(&u.email)))
        .collect();
    let agents: String = app
        .control
        .agents(&user.who)
        .iter()
        .filter(|a| a.owner_user_id.is_none())
        .map(|a| format!(r#"<option value="agent:{}"{}>{} (service agent)</option>"#, esc(&a.id), selected(format!("agent:{}", a.id)), esc(&a.name)))
        .collect();
    let form_error = attempt.map(|(_, m)| m);
    let body = format!(
        r#"<h1>Hostnames</h1><p class="lede">Your own domains, outside <code>{base}</code>, each served by one person's machines or one service agent.</p>
{err}<div class="spaced">{list}</div>
<div class="section"><h2>Register a hostname</h2></div>
<div class="card form">{form_error}<form method="post" action="/hostnames">{csrf}
<label for="hn">Hostname</label><input id="hn" name="hostname" placeholder="shop.example.com or *.example.com" maxlength="253" value="{typed_host}"{host_invalid} required>
<label for="ha">Served by</label><select id="ha" name="assign"{assign_invalid} required><option value="">Choose…</option>{users}{agents}</select>
<label><input type="checkbox" name="private" value="on"{private_checked}> Private: reached only through <code>magicpipes up</code>; no public DNS</label>
<button class="btn primary">Register</button></form>
<p class="note">An exact name, or a wildcard such as <code>*.example.com</code> for every name one label under it, with DNS pointing at this server unless it's private. An exact name's certificate is ordered as soon as you register it; a wildcard's names each get one when a tunnel takes them. If one can't be ordered, <a href="/settings#certificates">add your own</a>. Then serve a tunnel with <code>magicpipes add PORT --hostname NAME</code>. Removing a registration deletes the tunnels it allowed. A private one is for port, SSH and desktop tunnels, such as <code>magicpipes add 5432 --tcp --hostname db.home.example</code>.</p></div>"#,
        base = esc(&app.control.config().base_domain),
        list = table(&[Text("Hostname"), Text("Served by"), Text("Tunnel"), Text("TLS"), Text("Registered"), Actions], &rows, "No custom hostnames yet. Register one below, or use names under the base domain."),
        err = alert(error),
        form_error = form_alert(form_error),
        typed_host = esc(attempt.map_or("", |(f, _)| &f.hostname)),
        host_invalid = invalid(form_error.is_some() && !assigned.is_empty()),
        assign_invalid = invalid(form_error.is_some() && assigned.is_empty()),
        csrf = user.csrf_field(),
    );
    page(&title_of("Hostnames", form_error.is_some()), Some(user), &body)
}

pub async fn hostnames(AdminUser(user): AdminUser, State(app): State<AppState>) -> Response {
    hostnames_page(&user, &app, None, None)
}

#[derive(Deserialize)]
pub struct HostnameForm {
    hostname: String,
    /// `user:<id>` or `agent:<id>`.
    #[serde(default)]
    assign: String,
    /// The checkbox: present when ticked.
    #[serde(default)]
    private: Option<String>,
}

pub async fn create_hostname(State(app): State<AppState>, Posted(user, f): Posted<HostnameForm>) -> Response {
    let (owner, agent) = match f.assign.split_once(':') {
        Some(("user", id)) => (Some(id), None),
        Some(("agent", id)) => (None, Some(id)),
        _ => (None, None),
    };
    match app.control.create_hostname(&user.who, &f.hostname, owner, agent, f.private.is_some()) {
        Ok(h) if h.private => done("/hostnames", Done::PrivateHostnameRegistered),
        Ok(h) if app.control.certificate_covers(&h.hostname) => done("/hostnames", Done::HostnameCovered),
        Ok(h) if h.hostname.starts_with("*.") => done("/hostnames", Done::WildcardRegistered),
        Ok(h) if h.authority.is_some() => done("/hostnames", Done::HostnameFromAuthority),
        Ok(_) => done("/hostnames", Done::HostnameRegistered),
        Err(e) => (StatusCode::BAD_REQUEST, hostnames_page(&user, &app, None, Some((&f, &e.message)))).into_response(),
    }
}

pub async fn delete_hostname(State(app): State<AppState>, Posted(user, f): Posted<HostnameForm>) -> Response {
    outcome(&user, app.control.delete_hostname(&user.who, &f.hostname), "/hostnames", "Hostnames", Done::HostnameRemoved, "That hostname is already gone.")
}

// ---- audit log -------------------------------------------------------------------------------

pub async fn audit(AdminUser(user): AdminUser, State(app): State<AppState>) -> Response {
    let Ok(entries) = app.control.audit_entries(&user.who, 200) else {
        return failed(&user, StatusCode::INTERNAL_SERVER_ERROR, "/", "Apps", "The audit log can't be read right now. The server's log says why.");
    };
    let users = app.control.users(&user.who);
    let name = |id: &str| users.iter().find(|u| u.id == id).map(|u| u.email.clone()).unwrap_or_else(|| id.to_string());
    let mut rows = String::new();
    for e in &entries {
        rows.push_str(&format!(
            r#"<tr><td>{at}</td><td>{actor}</td><td><code>{action}</code></td><td class="wrap"><code>{resource}</code></td><td class="wrap">{detail}</td></tr>"#,
            at = when(&e.at),
            actor = esc(&name(&e.actor)),
            action = esc(&e.action),
            resource = esc(&e.resource),
            detail = esc(&e.detail),
        ));
    }
    let body = format!(
        r#"<h1>Audit log</h1><p class="lede">Sign-ins, account changes and management actions, newest first. Kept for {days} days.</p>
<div class="spaced">{list}</div>"#,
        days = app.control.config().users.audit_retention_days,
        list = table(&[Text("When"), Text("Who"), Text("Action"), Text("On"), Text("Detail")], &rows, "Nothing recorded yet."),
    );
    page("Audit log", Some(&user), &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleting_a_tag_says_what_it_leaves() {
        assert_eq!(tag_reach(0, 0), "Nobody holds it, and no tunnel relies on it.");
        assert_eq!(tag_reach(1, 0), "It leaves 1 person.");
        assert_eq!(tag_reach(0, 2), "It leaves 2 shared tunnels, which stop admitting people through it.");
        assert_eq!(tag_reach(3, 1), "It leaves 3 people and 1 shared tunnel, which stop admitting people through it.");
    }
}
