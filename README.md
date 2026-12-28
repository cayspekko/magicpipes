# MagicPipes

Self-hosted tunnels: expose an application on a private machine (behind NAT, a home router or a
firewall) at a public HTTPS URL with one command.

```console
$ magicpipes add 8080
Checking local service...     ✓
Connecting to server...       ✓
Registering tunnel...         ✓
Checking HTTPS certificate... ✓
Verifying public endpoint...  ✓

Tunnel ready

  URL:    https://bright-otter.t.example.com
  Local:  http://127.0.0.1:8080

Tunnel active in background. Anyone with the URL can reach it.
```

The command exits only after an HTTPS request to the public URL has gone through the tunnel to
your application. The tunnel then keeps running in a background agent after the CLI exits.

* **`magicpipesd`** runs on a public server: HTTPS reverse proxy, automatic certificates (ACME),
  agent endpoint, JSON API and a management UI.
* **`magicpipes`** runs on your machine: CLI plus one background agent that holds an outbound,
  authenticated connection to the server and forwards traffic to local ports.

Nothing listens for inbound connections on your machine. You don't configure a reverse proxy,
create per-app DNS records, or restart anything when you add a tunnel. HTTP/1.1 and WebSockets
both work. `magicpipes add --serve <dir>` publishes a directory of files with a built-in web
server, `magicpipes add --shell` shares a terminal in the browser (like ttyd), and
`magicpipes add 5432 --tcp --allow-cidr <network>` (or `--udp`) publishes any service on a raw
public port. See
[docs/ROADMAP.md](docs/ROADMAP.md) for what comes next (an SSH gateway, browser desktop).

> **Public means public.** Anyone who knows a tunnel URL can reach it. The random name is not
> access control. Put authentication in your application if it needs it.

---

## 1. Server setup

### Requirements

* A Linux (or macOS) host with a public IP and ports **80**, **443** and **8443** reachable (or
  only 80 and 443, with [one port for everything](#configure-and-start)).
* DNS (no per-tunnel records are ever needed):
  * `*.t.example.com  A  <server IP>` (wildcard for tunnels)
  * `example.com      A  <server IP>` (management hostname; any name works)

### Get the binaries

Prebuilt archives are attached to each
[GitHub release](https://github.com/cayspekko/magicpipes/releases). Each archive holds both
`magicpipes` and `magicpipesd`; checksums are in `SHA256SUMS`.

| Platform | Archive |
|---|---|
| macOS, Apple silicon | `magicpipes-v<version>-aarch64-apple-darwin.tar.gz` |
| Windows x86-64 | `magicpipes-v<version>-x86_64-pc-windows-msvc.zip` |
| Linux x86-64 (static) | `magicpipes-v<version>-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64 (static) | `magicpipes-v<version>-aarch64-unknown-linux-musl.tar.gz` |

**On Windows, run the agent only on a machine where you trust every local user account.** On macOS
and Linux the agent is protected from other users of the same machine. On Windows the same
protections are now there, and none of them has been tried with a second account, so the advice
stands until someone has:

- A served folder serves nothing from outside itself, whatever links someone who can write to it
  puts there.
- The agent's state folder (`.magicpipes` in your profile, or `MAGICPIPES_HOME`) is made for your
  account, the system and administrators only, and one that is there already is closed the same
  way. Where that can't be done (a drive without permissions, a folder that is another account's),
  commands refuse to use it and say so: set `MAGICPIPES_HOME` to a folder of your own.
- The agent's pipe admits those same three and nobody else, and a command looks at who made the
  pipe it found and sends nothing to one another account made. That matters most for an API token
  given to `magicpipes up` (`--api-token`, `--api-token-file`, `MAGICPIPES_API_TOKEN`), which goes
  to the agent; signing in through the browser sends it no secret.

A Windows machine that only you use is not affected.

Or build from source:

```bash
cargo build --release
```

This produces `target/release/magicpipesd` and `target/release/magicpipes` (Rust 1.99+, no
system dependencies; SQLite is bundled).

### Configure and start

```bash
magicpipesd init-config > /etc/magicpipes/magicpipesd.toml   # then edit base_domain, hostname, acme_email
magicpipesd --config /etc/magicpipes/magicpipesd.toml
```

A minimal configuration:

```toml
base_domain = "t.example.com"
data_dir = "/var/lib/magicpipes"

[management]
hostname = "example.com"

[tls]
mode = "acme"                       # Let's Encrypt via HTTP-01 on port 80
acme_directory = "letsencrypt-staging"   # switch to "letsencrypt" once everything works
acme_email = "ops@example.com"
```

See [`magicpipesd.example.toml`](magicpipesd.example.toml) for every option (listen addresses,
timeouts, limits). Logging: `MAGICPIPESD_LOG=info` (or `RUST_LOG`). Config path can also come
from `MAGICPIPESD_CONFIG`.

**Choosing the names.** To a browser, every tunnel under `base_domain` is the same site as every
other, and as the management host when that shares their registrable domain (`example.com`
above). A page on any tunnel, a member's public one included, can then set cookies that all of
them receive; a few hundred push the management session and tunnel sign-ins out of the browser.
Putting the management host under another registrable domain (`mp.example.net`, with tunnels
under `t.example.com`) keeps it out of reach. Only a [Public Suffix List](https://publicsuffix.org/)
entry for `base_domain` makes each tunnel a site of its own, which also keeps tunnels' cookies and
requests apart from each other (see [Public and private](#public-and-private)).

**TLS modes**

| `tls.mode` | Use | Notes |
|---|---|---|
| `acme` (default) | Production | One certificate per tunnel hostname, issued when the tunnel is registered, cached in `data_dir/certs`, renewed after 2/3 of its lifetime. Needs port 80 for HTTP-01. Failed orders back off (`failure_backoff_secs`) to respect CA rate limits. |
| `files` | Bring your own (e.g. a wildcard cert from your existing tooling) | `tls.cert_file` / `tls.key_file`; must cover `*.<base_domain>`. |
| `dev-ca` | Local testing only | Generates a CA in `data_dir/dev-ca/ca.crt`; clients must trust it explicitly. |

The management listener uses the same certificate source for `management.hostname`, or
`management.cert_file` / `management.key_file` if set.

**Names in public logs.** A publicly trusted authority (in `acme` mode, Let's Encrypt) publishes
every certificate it issues in Certificate Transparency logs, which anyone can search. With one
certificate per tunnel, every tunnel's hostname is published there as it is registered, private
tunnels' too, along with the management hostname. To keep tunnel names out of them, use one
wildcard certificate for `*.<base_domain>`: from DNS-01 (`[tls.dns01]`), your own (`files`, or one
added under **Certificates**), or a private authority (`dev-ca`, `[[tls.authorities]]`), whose
certificates aren't logged. Only the wildcard's name is published then.

**Your own certificates** work alongside any mode, for a name the usual source can't serve: an
internal name, one without port 80, a certificate from a company CA, or a wildcard you already have.
A name one covers uses it and is never ordered. Add one in either of two ways:

* On the **Settings** page, under **Certificates**: paste the certificate and its private key. They're
  kept in `data_dir/provided-certs` (0600), and in use at once.
* In the configuration file, when another tool renews it. Changed files are picked up within 5 minutes.
  Files that can't be used leave the loaded certificate in use, and the page says why.

  ```toml
  [[tls.certificates]]
  cert_file = "/etc/magicpipes/shop.crt"
  key_file = "/etc/magicpipes/shop.key"
  ```

Nothing renews these for you. The Settings page shows what's about to expire, and the home page warns
when one in use is within 30 days of it. An expired one stays in use and its tunnels show their
certificate as failed, until you replace or remove it; removing it hands its names back to the usual
source. The management hostname never uses one, so a bad certificate can't lock you out of the page
that fixes it: use `management.cert_file` for that.

**Certificate authorities of the server's own** issue the certificates of every name under a domain,
whatever the mode: for internal names such as `*.exhub.internal`, which Let's Encrypt can't serve,
or a closed network with no Let's Encrypt at all.

```toml
[[tls.authorities]]
domain = "exhub.internal"          # the domain and every name under it, at least two labels
# cert_file = "/etc/magicpipes/exhub-ca.crt"  # your own CA (PEM, its certificate first, then any above it),
# key_file = "/etc/magicpipes/exhub-ca.key"   #   instead of one the server makes
```

* Without `cert_file` and `key_file`, the server makes a CA in `data_dir/authorities/<domain>/`
  (its key 0600), valid for 10 years and limited to that domain by an X.509 name constraint: a device
  that trusts it trusts it for nothing else.
* With your own, it's checked at start: a CA certificate, the key that goes with it, not expired, and
  name constraints (if any) that allow the domain. An intermediate limited to the domain is the
  safest kind to give it.
* Its certificates last 30 days, are issued again at every start and renewed at two thirds, and are
  never ordered from anyone else. A certificate you brought for a name still comes first.
* Devices trust them once the CA's certificate is installed: **Settings → Certificate authorities**
  shows each one with its SHA-256 fingerprint, and anyone signed in downloads it from
  `https://<management host>/ca/<domain>.crt` (linked from each tunnel it issued for), or
  `GET /api/v1/authorities`. `magicpipes add` prints that address, and checks the new tunnel
  through that CA.
* An authority whose domain covers the base domain and the management hostname makes a server that
  needs nothing from outside: `tls.mode = "acme"` then needs no `public.http_listen`, and names
  outside the authorities' domains can't be registered.

**Wildcard certificates from Let's Encrypt (DNS-01)**: one certificate for a domain and every name one
label under it, so a new tunnel needs no certificate of its own and its name never appears in the
public certificate logs. The server proves the domain through DNS with a small DNS responder of its
own, so no DNS host's API key is involved, whoever hosts your DNS:

```toml
[tls.dns01]
domains = ["t.example.com", "example.org"]   # each gets "t.example.com" and "*.t.example.com"
# listen = "0.0.0.0:53"                       # UDP and TCP; port 53 must reach it from the internet
# zone = "acme.example.com"                   # for DNS hosts that can't delegate an _acme-challenge name
# nameserver = "example.com"                  # this server's name in those records (default: management.hostname)
```

At the domains' DNS host, once, either delegate each `_acme-challenge` name to the server:

```text
_acme-challenge.t.example.com.   NS     example.com.
_acme-challenge.example.org.     NS     example.com.
```

or, where the DNS host won't take an NS record with an underscore, delegate one zone and point each
`_acme-challenge` name into it with a CNAME (set `zone`):

```text
acme.example.com.                NS     example.com.
_acme-challenge.t.example.com.   CNAME  t.example.com.acme.example.com.
_acme-challenge.example.org.     CNAME  example.org.acme.example.com.
```

* Covered: each domain itself and the names one label under it, including the management hostname
  and every tunnel when the base domain is one of them, and names under a registered wildcard
  (`*.example.org`) when its domain is. Deeper names keep a certificate each, from HTTP-01.
* The responder answers only those challenge names, with values only while an order is waiting
  (TTL 1); anything else gets `REFUSED`. It isn't a resolver. Answers are rate-limited, with a share
  per source address and a part kept for queries about a challenge that is waiting, and stay under
  512 bytes.
* **Settings → Wildcard certificates** lists the records each domain needs and how its certificate
  is doing, with the reason when an order failed. Orders retry after `failure_backoff_secs`.
* Needs `tls.mode = "acme"`. A domain can't be both here and under `[[tls.authorities]]`. When the
  base domain and the management hostname are covered, `public.http_listen` isn't needed.
* In Docker, publish port 53 for UDP and TCP (`"53:53/udp"`, `"53:53"`); the image may bind it
  (`net.ipv4.ip_unprivileged_port_start = 0`).

**TCP and UDP ports** are off until you give the server a port range:

```toml
[ports]
range = "65500-65535"        # each port is usable for TCP and for UDP
# public_host = "example.com"  # host in tcp:// and udp:// URLs (default: management.hostname)
```

Every port in the range must reach `magicpipesd` from the internet, for both TCP and UDP (cloud
firewall, router forwarding). Ports are bound when a tunnel claims them, so the range may
overlap ports other programs use; those are skipped. Each agent may hold up to
`agents.max_ports_per_agent` ports (default 10), and a member's machines together up to
`users.max_ports_per_user` (a quarter of the range, or a machine's share if that is more).

**One port for everything.** Give `management.listen` the same address as `public.https_listen`,
and the management UI, API and agent endpoint share port 443 with the tunnels: a connection that
asks for `management.hostname` goes to them, and every other name to the tunnels. Nothing needs to
split the port in front of `magicpipesd`, and the management address has no port in it.

```toml
[public]
https_listen = "0.0.0.0:443"
[management]
listen = "0.0.0.0:443"        # the same address: one listener
hostname = "example.com"
```

Each side keeps its own certificate (the management hostname never uses a tunnel's or one you
brought) and its own connection limits. Behind a proxy that sends PROXY headers, `proxy_protocol`
must then be the same in `[public]` and `[management]`. Switching an existing server to it needs
a restart, since the ports change.

**Behind a reverse proxy or load balancer**, list its addresses in `trusted_proxies` so the server
sees real client addresses (for login rate limits, per-client connection caps, `--allow-cidr`
and the `X-Forwarded-For` tunnels receive). From anyone else, the forwarding headers a client sends
(`Forwarded`, `X-Real-IP`, `X-Forwarded-Port`, `-Prefix`, `-Server`, `-Scheme`, `-Ssl`,
`X-Original-URL`, `X-Rewrite-URL`, `X-Original-Host` and the like) never reach an application;
`X-Forwarded-For`, `-Host` and `-Proto` are set by the server. Their spellings with `_` for `-`
(`X_Forwarded_For`), and those of `X-MagicPipes-User` and the like, never reach one from anybody,
since some application servers read both spellings as one; other names with `_` pass. A TCP load
balancer that passes TLS through, such as HAProxy in `mode tcp`, should send a PROXY header
(`send-proxy-v2` on its `server` lines), and the matching listeners need `proxy_protocol = true`:

```toml
trusted_proxies = ["172.23.0.2/32"]   # the proxy's own address

[public]
proxy_protocol = true
[management]
proxy_protocol = true
[ports]
proxy_protocol = true
```

List only the proxy itself, not its whole network: anything at a listed address can name any
client, and skips the per-client limits. A PROXY header that names no client (`UNKNOWN`, or v2
with no IP addresses) counts as an unknown client, `[::]:0`, which only a port open to everyone
admits; v2 `LOCAL`, the proxy's own health check, counts as the proxy. In Docker, give the proxy a fixed address on its network.
Connections from addresses outside `trusted_proxies` still work, with the peer as the client
and its own forwarding headers dropped. Without `trusted_proxies`, every client behind the
proxy shares one address, so ten failed logins from anyone would rate-limit everyone's failed
attempts (valid tokens are always accepted).

### Administrator bootstrap

On first start the server creates an admin token and writes it to `<data_dir>/admin-token`
(mode 0600). The token is never logged. Read it, keep it somewhere safe, delete the file.

```bash
cat /var/lib/magicpipes/admin-token        # first start
magicpipesd --config ... admin-token       # create another admin token
magicpipesd --config ... admin-token --rotate   # revoke all others, and their UI sessions
```

Sign in to the UI at `https://example.com:8443` with that token ("Use an admin token" on the
sign-in page). The admin token always works, whatever else is configured; keep it for
emergencies.

**The session key.** `<data_dir>/session-key` (0600, made at first start) signs what people carry
between the management host and tunnels: every tunnel cookie, sign-in code and `magicpipes
up` connect pass, the attempts of single sign-on and sign-in codes, and what the server keeps
encrypted (providers' tokens for sessions, the keys of sign-in codes) is sealed under a key
derived from it. Whoever has a copy can make any of those for anyone, on any tunnel, so keep it
with the database's backups and as carefully as the admin token. To make a new one, stop the
server, delete the file and start it: every tunnel cookie, pass and sign-in under way ends
(people sign in again), and stored sign-in code keys can no longer be read, so people who use
codes need a recovery code or an administrator's **Reset password**.

### Users

Under **Users**, administrators add people with an email address, a role and a password (or
let the server generate one, shown once). Everyone must replace a password set by an
administrator when they first sign in. With a mail server, they're invited by email instead: see
[Email](#email).

Someone who will only ever sign in with Google (or another provider) needs no password at all.
Where a provider has `link_by_email = true`, or behind the [authenticating proxy](#authenticating-proxy),
**How they sign in** offers **Single sign-on only**, already chosen: the account has no password,
the Users list says it's **waiting for first sign-in** and through which provider, and their first
sign-in there opens it, with nothing to change. Without such a provider nothing would open it, so the
choice isn't offered. **Remove password** in a person's row menu does the same for an existing
account: they're signed out, their API tokens keep working, and from then on they sign in only
through single sign-on. It's offered only where a provider still reaches them. **Reset password**
gives them one again.

* **Roles**: *administrators* manage tunnels, agents, users, tags, enrollment tokens and the
  audit log; *members* manage their own account (password, API tokens, sessions) and their own
  machines and tunnels. Design: [docs/USERS.md](docs/USERS.md).
* **Tags** (Tags page, e.g. `dev`): labels on people, service machines and tunnels.
  Administrators create them, assign them to people, and decide per tag whether it **grants
  access**. Someone can open a private tunnel when they and the tunnel share a tag that grants
  access; that is the only rule. Every account also gets a **personal tag** (`user:k8p4x2m9qa`,
  random; the UI shows the person), made with it and put on every tunnel of that person's
  machines, which is how owners get into their own tunnels. No one else can hold it and its
  access can't be turned off, but it can go on any tunnel to share that tunnel with one person
  (`--tag user:k8p4x2m9qa`). Other tags on a tunnel must be ones its owner holds
  (`magicpipes add 3000 --tag dev`), checked each time. A tunnel's tags are its own: taking `dev`
  away from someone doesn't unshare the tunnels they already shared with `dev`. A tag that
  doesn't grant access is just a label.
  Matching is exact; nobody can give themselves a tag. Deleting a tag takes it away from
  everyone and everything at once. In the UI, **Edit** next to a user's or a service agent's tags opens a
  picker: every tag as a pill grouped by key, a filter box (Enter picks the first match) and a
  tray of what will be added (green, `+`) or removed (red, `−`), with a warning when a removal
  closes private tunnels. Administrators can also type a tag that doesn't exist yet and create
  it there; it is registered (without a description) only when you save. Nothing changes until
  you save, and saving applies only those changes, so another administrator's edit made
  meanwhile is kept. Without JavaScript, Edit opens a page
  of checkboxes instead.
* **Tag rules** (Tags page → Rules) give tags from what a sign-in says, besides those assigned:
  * **A provider's or the proxy's claims.** `groups` has `eng` gives `team:eng` to whoever that
    provider says is in `eng`. Any claim that is a string or a list of strings works (`groups`,
    Google's `hd`, Entra's `roles`, a namespaced one), and someone matches when the claim is the value
    or lists it, exactly. A claim the ID token lacks is read from the provider's UserInfo endpoint.
    With plain proxy headers, set `groups_header` (comma-separated); with a signed token, its claims
    count.
  * **GitHub's organizations and teams**: the claims `github:org` (`acme`) and `github:team`
    (`acme/platform`), compared without case. A rule holds to the organization it first matches,
    by GitHub's id, so one that takes the name after a rename or deletion doesn't match; to follow
    a rename, make the rule again. The Tags page shows the id a rule holds to; if the wrong
    organization signed in first, **Unbind** it, and the next matching sign-in binds it again. Sign-ins ask GitHub to read organizations (`read:org`) only
    once such a rule exists, and an organization that restricts OAuth apps has to allow yours.
  * **A confirmed address's domain**, from any sign-in: everyone whose address is shown to be theirs
    at `example.com` gets the tag at once.

  A claim rule applies at each person's next single sign-on through that source, which replaces what
  they matched there before, and lasts `session_max_age_secs` (12 hours) unless they sign in that way
  again: being taken out of a group at the provider takes the tag away by then at the latest, however
  else they sign in meanwhile. Removing a rule takes its tag from whoever held it only through the
  rule, at once. Only administrators write rules, and a rule only gives a tag an administrator made,
  never a personal one. The Users page shows tags people hold by rule under those assigned. A change
  in what someone matched is in the audit log as `user.rule_tags`, with the tags they hold by rule
  from that source from then on.
* **Sign-in protection**: passwords are stored as Argon2id hashes and need at least 12
  characters. After 10 failed attempts within 15 minutes, an account accepts one attempt every
  10 seconds, right password or not. An address with 10 failed attempts within 5 minutes
  (an IPv6 /64 counts as one) gets no password checked at all until it waits. A wrong password
  and an unknown email get the same answer. The sign-in form only accepts posts from its own
  page, so another site can't sign your browser into its account.
* **Sign-in codes**: anyone with a password can turn them on from the Account page (**Sign-in
  codes**, **Set up**). Scan the QR code with an authenticator app (1Password, Google
  Authenticator, Microsoft Authenticator, or any other that does TOTP), then enter a code and your
  password. From then on, signing in with the password, or with an emailed link, also takes the
  6-digit code the app shows, and each code works once. You get 10 recovery codes, shown once,
  each good once in place of a code; the Account page says how many are left and makes new ones.
  After 5 wrong codes in 15 minutes, an account takes no more until those 15 minutes are over.
  Turning codes on signs you out on other devices. If someone loses their phone and recovery
  codes, an administrator's **Reset password** turns their codes off. The key is kept encrypted
  under a key from `<data_dir>/session-key`; if that file is replaced, codes stop working and
  recovery codes or a reset get people back in. Accounts that sign in through a provider rely on
  the provider's own second factor.
* **Single sign-on**: see below, or the **Settings** page.
* **Sessions** last `[users] session_max_age_secs` (12 hours) and survive server restarts.
  Changing your password, being disabled, or "Sign out everywhere" ends them. Signing out here
  doesn't sign you out at a single sign-on provider. A browser terminal or desktop ends with the
  session that opened it, and a WebSocket to a private tunnel with its tunnel cookie.
* **API tokens** (Account page) act as their user with the user's current role:
  `Authorization: Bearer tok_…`. Disabling the user stops them. "Reset password" revokes them, and
  so does "Revoke API tokens" on the Users page; signing out everywhere doesn't.
* **Taking an account back**: an administrator's **Reset password** (Users page) gives the person
  a new password, shown once, ends their sessions, revokes their API tokens, turns their sign-in
  codes off and deletes the enrollment tokens of theirs that nobody has used yet. Their SSH keys
  and machines stay, because most are their own: the page with the new password lists each with
  when it was added, and **SSH keys and machines** in the person's row menu removes any that
  isn't theirs. If someone else may have held the account, look through both.
* **Audit log**: sign-ins (including failed ones), account changes, deletions, revocations and
  enrollment tokens and their use (`agent.enroll`, with the machine's owner), kept for
  `[users] audit_retention_days` (90). What machines do to their own tunnels is there too, with
  the address of the machine's connection: `tunnel.create`, `tunnel.change` (its access or target
  changed) and `tunnel.remove`. A reconnect that changes nothing isn't recorded. An administrator
  releasing a kept name is `name.release`.


### Settings for when you know what you're doing

The defaults are the safe ones. These turn something on, or tighten it further, on purpose:

| Setting | Default | What it does |
|---|---|---|
| `add --allow-any` | off | Opens a raw port to the whole internet |
| `add --site` | off | Lets HTML and SVG in a served folder run scripts |
| `add --allow-sensitive-root` | off | Serves a home folder, a hidden folder in it, or the filesystem root |
| `add --allow-sensitive-socket` | off | Publishes a Unix socket that usually hands over the machine or your keys, such as Docker's or your SSH agent's |
| `add --write` | off | Lets anyone with a terminal's link, and whoever controls the server, run commands as you |
| `[public] allow_cookie_domain` | off | Lets applications set cookies for the whole base domain, which reach other tunnels and the management host |
| `[[oidc]] trust_email` | off | Accepts addresses the provider didn't verify, which also name people to machines' browser terminals |
| `[[oidc]] allow_unverified_admin` | off | Lets those addresses reach administrators' accounts |
| `[[oidc]] link_by_email` | off | Lets a first sign-in use an existing account with the same address |
| `[proxy_auth] trust_email` | off | Accepts addresses nothing says were verified |
| `[proxy_auth] allow_unverified_admin` | off | Lets those addresses reach administrators' accounts |
| `[proxy_auth] auto_create` | off | Gives anyone new with an accepted address a member account |
| `[smtp] tls = "none"` | off | Sends mail unencrypted, for a relay on this machine or a network you trust. A password is never sent this way; to any host but this machine the server warns at start-up and the Settings page says "Not encrypted" |
| `[smtp] ca_file` | none | Trusts a private CA for the mail server, as well as the public ones |
| `[public] body_idle_timeout_secs` | off | Closes a connection after this long with no byte moving; breaks long polling and server-sent events if set below their quiet periods |
| `[ports] tcp_idle_timeout_secs` | off | The same for raw TCP ports |
| `[ports] max_connections`, `max_connections_per_member`, `max_connections_per_client` | 10000, a quarter of it, 256 | Open TCP connections across all port tunnels; of those, what one member's port tunnels may hold, counted across all their machines (a service agent has a share of its own); and what one client address may hold (or one IPv6 /48). A raw connection lasts as long as both ends keep it, so these keep one member's application, or one visitor, from leaving other people's port tunnels without connections. Past a share, new connections are closed at once and counted as refused on the tunnel's page |
| `[public] max_connections_per_client` | 64 | Open HTTPS connections per client address, or per IPv6 /48 (one site's allocation: its /64s share it, as people behind one IPv4 address do). When all of `max_connections` are taken, the connection idle longest (no request under way) is closed for the newcomer |
| `[management] max_connections`, `max_connections_per_client` | 1024, 64 | The same for the management listener. An agent's session stops counting once it has signed in. When every place is taken, a connection with no request under way, or one busy for over 2 s (its requests counted together unless 2 s apart), is closed for the newcomer. A request has 15 s and 64 KiB for its body, and an answer nobody reads is closed after 30 s without a byte moving |
| `[ssh] max_connections`, `max_connections_per_client` | 1024, 32 | Open connections to the SSH gateway (per client address, or IPv6 /48) |
| `[users] max_agents_per_user` | 25 | Machines a member may enroll themself (0: no limit) |
| `[users] max_tunnels_per_user`, `max_ports_per_user`, `max_new_certificates_per_user_per_day` | 100, a quarter of the `[ports]` range (or `max_ports_per_agent` if that is more), 20 | What a member may have across all their machines: tunnels, public TCP/UDP ports, and with ACME new hostnames per 24 hours. The limits per agent (`[agents] max_tunnels_per_agent` 50, `max_ports_per_agent` 10, `max_new_certificates_per_day` 20) still apply to each machine. Past one, a new tunnel is refused with `limit_reached`; tunnels that exist stay. 0: no limit. Administrators' machines and service agents have only the limits per agent |
| `[agents] max_registrations_per_minute` | 60, or `max_tunnels_per_agent` if that is more | Tunnels one machine may add, change or remove a minute; past it `magicpipes add` answers `rate_limited` for a moment. Reconnecting, which registers every tunnel again as it is, isn't counted, and `magicpipes remove` is never refused. 0: no limit |
| `[agents] name_hold_days`, `max_held_names` | 30, 1000 | Days a removed tunnel's name is kept for whoever had it, and how many names are kept at once for one person or service agent; at the limit their new tunnels take only names they already hold (`limit_reached`). `name_hold_days = 0`: names are free as soon as a tunnel is removed |
| `[users] max_sign_in_exchanges` | 16 | Single sign-ons being finished with their providers at once. Each provider may hold an equal share (half with one or two providers, 5 with three, 4 with four), so providers that stop answering hold up only their own sign-ins; set it to at least the number of providers |

### Single sign-on

People can sign in through any OpenID Connect provider: Google, Microsoft (directories and personal
accounts), GitLab, Okta, authentik, Keycloak, Authelia, Dex and others, and through GitHub. Each
provider adds a "Continue with ..." button to the sign-in page, next to the password form.

**On the Settings page** (administrators), choose **Add** and a kind of provider. The page says
what to do at the provider and shows the redirect URI to register:
`https://<management hostname>/auth/oidc/<id>/callback`, with the management port if it isn't 443.
Paste the client ID and secret, plus whatever else that kind of provider needs, such as authentik's
address and application slug. Everything else comes from the provider's discovery document.
**Check and add** asks the provider about itself first and says what's wrong, such as a wrong
address or no usable signing key (authentik needs a **Signing Key** chosen; RS256 and ES256 are
accepted). It takes effect at once, without a restart. A wrong client ID or secret only shows at
the first sign-in, so try it from a private window.

The issuer can't be edited, because accounts are tied to it. To change it, remove the provider and
add it again. Removing a provider keeps its people's accounts; the page warns if any of them would
lose their only way in. It ends at once what the provider vouched for: sessions made through it,
the tunnel cookies and connect passes of the people who held one (they sign in to tunnels again
and approve `magicpipes up` again; their other sessions stay), and the tags its rules gave.
The same happens to one session when a re-check finds its provider no longer vouches for it.

**Who gets in.** Having an account at the provider isn't enough. Someone who has signed in here
before is recognized by the provider's subject id, so changing their address there changes
nothing here. A first sign-in needs an email the provider says it verified, and then one of:

* the address is listed under **New administrators**: a new administrator's account;
* the address's domain is listed under **New members** (exactly; no subdomains): a new member's
  account;
* an account with that address exists and the provider has "Let a first sign-in use an existing
  account" on: it signs in to that account, and only one identity per provider can do so.

These lists apply to every provider, so only add a provider you trust. Anyone else is told their
address can't sign in here. To let in one person with an address outside your domains, add them
under **Users** and turn on that linking option; only do so for a provider that doesn't let people
choose or reuse addresses (Google and most company directories are fine; check first for a
self-hosted one where people edit their own email).

**GitHub and other public services.** Anyone can have a Google or GitHub account, so signing in with
one creates nothing unless the rules above say so. GitHub works like the others on the Settings page,
with an OAuth App instead of a discovery document, and with GitHub Enterprise Server if you change its
address. Someone is recognized by their numeric GitHub id, and only an address GitHub says is verified
counts. An address stays verified there after someone leaves a company, so think before listing a
domain under **New members**, or linking accounts by address.

**Providers that don't verify addresses.** Microsoft Entra never states `email_verified`, and
authentik since 2025.10 says `false` by default, so new people can't get in until you turn on
**Trust this provider's email addresses** for that provider. With it on, **anyone who can choose
their address at the provider could use any address on your lists**, so stop people changing theirs
there first (in authentik, turn off **Allow users to change email**). An address the provider didn't
verify still can't become or take over an administrator, unless you also turn on **Let those
addresses reach administrators' accounts**: you need that if your own first sign-in comes through
such a provider.

The temporary password an administrator set stops working once its owner has signed in with
single sign-on, and no password change is asked for. A password the person chose keeps working.
If a provider goes away, an administrator can give its users a password with "Reset password",
which also revokes their API tokens.
The admin token works regardless.

**More for each provider** (OpenID Connect providers; on the Settings page or in the file):

* **Scopes** (`scopes`): what a sign-in asks for, `openid email profile` unless you say otherwise.
  Add `groups` for a provider that only sends groups when asked (Okta, for one), for
  [tag rules](#users), and `offline_access` for one that only gives a refresh token then (Okta,
  Microsoft Entra, authentik), for re-checks.
* **Re-checks.** Every `[users] sso_recheck_secs` (an hour; 0 turns them off), the server asks the
  provider about each session again with the refresh token it gave. If the provider no longer
  honors it, because the person was removed or disabled there, the session ends at once, and the
  tags rules gave them from that provider go. Otherwise their current claims update their tags from
  rules. A provider that can't be reached changes nothing until the next round. The tokens are kept
  encrypted with the session, under a key from `<data_dir>/session-key`. A provider that gives no
  refresh token (Google without offline access, GitHub, the proxy) leaves a session to its
  `session_max_age_secs`.
* **Go straight here from the sign-in page** (`auto_redirect`), for one provider at most:
  `/login` goes to it, keeping where to go next. Passwords and other providers stay at
  `/login?method=password`, and the admin token at `/login?method=token`. Signing out then lands on
  `/signed-out`, which doesn't go anywhere by itself.
* **Signing out here signs out at the provider too** (`sign_out`), if it says where in its
  discovery document (`end_session_endpoint`). That also signs people out of everything else using
  it, so it's off unless you turn it on. Register `https://<management hostname>/signed-out` there
  as a post-logout redirect URI; the provider comes back to it.

**When someone leaves.** Removing a person at the provider stops their sign-ins, and with re-checks
their sessions, but not what they left here: API tokens, machines, and tags an administrator gave
them. Set `[users] disable_idle_after_days` (say 30; 0, the default, is off) and an account that
signs in only through single sign-on is disabled once nothing has vouched for it in that many days:
no sign-in, no re-check its provider answered, no administrator enabling it. That signs them out,
stops their API tokens, and their machines stop serving tunnels. Someone still there just signs in
again, which enables the account at once, and their machines start serving again by themselves.
Whoever owns a machine is told by email (if mail is set up), since otherwise they'd only see their
tunnels stop. On the Users page such an account says "no sign-in in 30 days", and **Keep disabled**
stops a sign-in from enabling it. Accounts with a password aren't affected: a provider can't vouch
for those. It has to be longer than `session_max_age_secs`, since a session without re-checks
vouches for nobody while it lasts.

**In the configuration file.** The same settings can go in `magicpipesd.toml`. They show on the
Settings page as locked, and a provider there wins over one of the same id on the page. Lists from
the file and the page are combined. A missing `client_secret_file` stops the server from starting.

```toml
[users]
bootstrap_admins = ["you@example.com"]
allowed_email_domains = ["example.com"]

[[oidc]]
id = "google"                              # part of the callback URL
label = "Google"                           # "Continue with Google"
issuer = "https://accounts.google.com"     # exactly as the provider states it
client_id = "1234.apps.googleusercontent.com"
client_secret_file = "/etc/magicpipes/google-secret"
# link_by_email = true
# trust_email = true
# allow_unverified_admin = true            # needs trust_email
# scopes = ["openid", "email", "profile", "groups", "offline_access"]
# auto_redirect = true                     # the sign-in page goes straight here
# sign_out = true                          # signing out here signs out there too
```

GitHub isn't OpenID Connect, so it says so, and its issuer is its address:

```toml
[[oidc]]
id = "github"
kind = "github"
label = "GitHub"
issuer = "https://github.com"              # or a GitHub Enterprise Server's address
client_id = "Iv1.0123456789abcdef"
client_secret_file = "/etc/magicpipes/github-secret"
```

### Authenticating proxy

If the management host already sits behind something that signs people in (oauth2-proxy, Authelia,
authentik's outpost, Pomerium, Cloudflare Access, or Caddy or nginx with forward auth), it can tell
MagicPipes who they are, instead of a sign-in page here. It's off unless `[proxy_auth]` is set.

A **signed token** is the safer way, because a forged request can't make one:

```toml
[proxy_auth]
mode = "jwt"
jwt_header = "Cf-Access-Jwt-Assertion"     # or Authorization, for oauth2-proxy's bearer token
jwks_url = "https://team.cloudflareaccess.com/cdn-cgi/access/certs"
issuer = "https://team.cloudflareaccess.com"
audience = "your-application-audience"
```

**Plain headers** are for proxies that can't sign anything. They're believed only from an address
in `trusted_proxies` that also sends a shared secret of at least 16 characters, so configure the
proxy to add that header:

```toml
trusted_proxies = ["172.23.0.2/32"]   # at the top of the file: the proxy's own address

[proxy_auth]
mode = "headers"
user_header = "X-Forwarded-Email"
secret_header = "X-MagicPipes-Proxy-Secret"
secret_file = "/etc/magicpipes/proxy-secret"
```

The proxy must replace any copy of these headers a client sends. A header sent twice counts as
nobody, in case a client's copy is beside the proxy's. `groups_header = "X-Forwarded-Groups"`
also reads a comma-separated list of groups for [tag rules](#users), as the claim `groups`.

**Who gets in** follows the single sign-on rules above: someone seen before is recognized by their
identity, and a first visit needs a verified address. A token says so with `email_verified`; for a
token that doesn't, and for plain headers, set `trust_email = true`, since the proxy is what checked
the address. Then an account an administrator created with that address, an address under **New
administrators**, or a domain under **New members** lets them in. `auto_create = true` also gives
anyone else with an accepted address a member account. An unverified address reaches an
administrator's account only with `allow_unverified_admin = true`, so you need that if your own
first sign-in comes through plain headers.

**How it behaves:**

* Every page request has to keep naming the same person. If it stops, or names someone else, the
  session ends, so signing out at the proxy signs out here.
* Passwords and sign-in providers aren't offered, since their sessions couldn't last. An admin token
  still works, at `/login?method=token`, for when the proxy is down or misconfigured.
* "Sign out" leads to `sign_out_url`, if you set it, such as `https://auth.example.com/logout`.
  Otherwise there's no such button, because signing out here alone would sign you straight back in.
* These headers never reach a tunnel's application, except `Authorization`, which may be the
  application's own.

**What the proxy needs.** It has to read HTTP, so it must terminate TLS for the management host and
connect to MagicPipes over HTTPS, keeping the `Host` header. A proxy that passes TLS through by SNI,
such as HAProxy in TCP mode, can't do this. For plain headers, `management.proxy_protocol` must be
off, so that the connection's address is the proxy's. Let these paths past the proxy's sign-in,
because agents and scripts have their own credentials: everything under `/api/`, plus `/healthz`
and `/metrics`.

Tunnels aren't covered: this signs people in to the management host, and private tunnels then work
as usual.

### Email

With a mail server, administrators can invite people by email, people can get a link to sign in
if they forget their password, and anyone can [get alerts by email](#health-and-history). Set it up under **Settings → Email**, which connects and signs in
before saving, or in the configuration file, where it's then locked on the page:

```toml
[smtp]
host = "smtp.example.com"
username = "magicpipes@example.com"
password_file = "/etc/magicpipes/smtp-password"
from = "MagicPipes <magicpipes@example.com>"
# port = 587                               # the usual one: 587 with STARTTLS, 465 with TLS, 25 with none
# tls = "starttls"                         # or "implicit" (the default on port 465), or "none"
# ca_file = "/etc/magicpipes/smtp-ca.pem"  # a private CA, as well as the public ones
```

With STARTTLS or TLS, the certificate has to check out and nothing is sent otherwise: not the
password, not who the message is for. Messages link to `management.hostname`, never to whatever a
request's `Host` said. **Send a test message** on the Settings page shows whether mail arrives.

**Invitations.** On the Users page, **Send invitation** emails a link with the role and tags you
chose. It works once, for 7 days. Whoever opens it chooses a password or any sign-in provider, and
the account is created then. Having the link is the proof, so a provider's own idea of their address
doesn't matter and the account gets the invited address, verified. Pending invitations are listed on
the same page, where you can send one again (the old link stops working) or revoke it. One from an
administrator who is disabled or made a member ends with that. The audit log names the tags on
`invitation.create`, and on the new account as `user.tags` by whoever invited them. Adding someone with a password is
still there under **Set a password yourself instead**, or, with a provider that links accounts by
address, as one of the choices under **How they sign in**.

**Sign-in links.** **Forgot your password?** on the sign-in page emails a link that works once, for
15 minutes. Whoever uses it can also choose a new password, which ends their other sessions. A link
only goes to an account with a password and a confirmed address:

* An address an administrator typed in isn't confirmed, since it could be someone else's. A person
  confirms theirs from the Account page, and the link has to be opened while signed in to that account.
  Accepting an invitation confirms it, and so does signing in with a provider that verified it.
* An account that only signs in with a provider gets none, since a link would be a way around that
  provider's own checks, such as a second factor.

The page answers the same way in the same time whether or not an account exists: requests are only
queued there, and everything else happens in the background. Each address gets at most 3 links per 15
minutes, each client may ask 10 times an hour, and the server sends at most 500 messages an hour
(100 per administrator), of which at most 300 are sign-in links, so that people asking for links
can't use up what invitations, confirmations and alerts need. A code stays out of every server's logs because it's in the link's `#fragment`,
and only pressing the page's button uses it, so a mail scanner opening the link changes nothing.
Without scripts, the page asks for the code, which the message also gives on its own line.

Behind an [authenticating proxy](#authenticating-proxy), none of this is offered: people sign in
there, and an administrator adding them is what lets them in.

### Settings and the generated configuration

Listeners, domains, TLS and other startup settings stay in your configuration file. Sign-in
providers, the mail server and the lists above can also be set on the Settings page, which keeps them
in the database, their client secrets in `<data_dir>/oidc-secrets/` and the mail server's password in
`<data_dir>/smtp-password` (mode 0600).

The settings in effect, from both places, are always on disk at
`<data_dir>/magicpipesd.generated.toml`, rewritten at startup and after every change. The Settings
page shows it and offers it as a download. It holds no secrets, only the paths of secret files, and
editing it does nothing. To start another server from it, copy it elsewhere, along with the secret
files, and pass it with `--config`; its providers are then locked on that server's Settings page.

### Docker

The [`Dockerfile`](Dockerfile) builds static musl binaries in `rust:1.99-alpine` (pinned by
digest) and copies them into a `FROM scratch` image (~30 MB). The image contains only both
binaries, a CA bundle (ACME has to verify the CA's HTTPS endpoint) and `/data`. It runs as UID
65532. Its `agent` target is the agent alone
([in a container or Kubernetes](#in-a-container-or-kubernetes)).

```bash
$EDITOR docker/magicpipesd.toml        # base_domain, management.hostname, acme_email
docker compose up -d --build
docker compose exec magicpipesd magicpipesd enroll        # enrollment token for `magicpipes login`
docker compose exec magicpipesd magicpipesd admin-token   # admin token for the UI/API
docker compose logs -f
```

For TCP/UDP tunnels, publish the `[ports]` range too (commented out in the compose file). Docker
starts a proxy process per published port, so for a large range use `network_mode: host`
instead.

[`docker-compose.yml`](docker-compose.yml) publishes 80, 443 and 8443 and keeps state in the
`magicpipes-data` volume. It hardens the container: read-only root, tmpfs `/tmp`, all
capabilities dropped, `no-new-privileges`. Binding 80/443 without root uses the
`net.ipv4.ip_unprivileged_port_start=0` sysctl, which applies only inside the container's
network namespace. There is no shell in the image, so `docker exec ... sh` and `cat` do not
work; use the `magicpipesd` subcommands above, or `docker compose cp` to copy files out.

### systemd

```ini
# /etc/systemd/system/magicpipesd.service
[Unit]
Description=MagicPipes server
After=network-online.target
Wants=network-online.target

[Service]
# notify: the server says when it's ready, and names its new process at an upgrade.
Type=notify
NotifyAccess=all
ExecStart=/usr/local/bin/magicpipesd --config /etc/magicpipes/magicpipesd.toml
# `systemctl reload` restarts it without downtime (see "Upgrades without downtime").
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure
User=magicpipes
AmbientCapabilities=CAP_NET_BIND_SERVICE
StateDirectory=magicpipes

[Install]
WantedBy=multi-user.target
```

The server shuts down gracefully on `SIGTERM`: it stops accepting connections, closes agent
sessions (agents reconnect when it is back) and gives in-flight requests up to 15 s. Connections
that haven't sent a request yet, such as those browsers open in advance, close at once. A unit with
`Type=simple` still works; it just can't be upgraded without downtime.

### Upgrades without downtime

Once a day the server looks for a new release (one request to the project's latest GitHub release,
`[upgrades] check = false` to stop it), and administrators see it on the **Settings** page. A
release only counts if it's signed by a key built into the binaries; a release that fixes a
security problem opens an alert until the server has it.

```bash
magicpipesd --config /etc/magicpipes/magicpipesd.toml --upgrade --check   # what's available
sudo magicpipesd --config /etc/magicpipes/magicpipesd.toml --upgrade      # move to it
```

`--upgrade` downloads this platform's binary, checks its signature and checksum, runs it, and puts
it in place of the running server's binary, keeping the old one beside it (`magicpipesd.old`). Then
the running server hands over to it, which nobody using a tunnel notices:

1. It backs up the database into `<data_dir>/backups` (the newest 5 are kept), and has the new
   version read the configuration and migrate a copy of it. Anything it refuses stops the upgrade
   here, and the old version carries on.
2. It starts the new version with its listening sockets, so none ever closes, and waits until it's
   ready (certificates loaded, database migrated).
3. It stops accepting connections, and asks each machine to connect again, which reaches the new
   version. Meanwhile the new version holds requests for those machines' tunnels for a moment
   (`[upgrades] hold_secs`, 15) instead of failing them.
4. It finishes the requests and connections it has, up to `[upgrades] drain_secs` (30), and exits.

An administrator can do the same with the button on the **Settings** page, which shows each step as
it goes, if the server's own user may write to its binary's directory; otherwise the page shows
the command. `--upgrade --restart` hands over to the binary in place without downloading anything
(after you installed one yourself, or to restart without downtime; `systemctl reload` does the
same), and `--upgrade --rollback` puts back the binary the last upgrade replaced. `--json` prints
the outcome as JSON. Machines older than protocol 12 move too: their connection is closed once
it's idle, and they reconnect.

What can't move between processes starts over: sign-ins and `magicpipes login` approvals in
progress, rate-limit counts, the last day of history kept in memory (the 5-minute history in the
database stays), and UDP flows. Long connections (WebSockets, TCP tunnels, terminals) end after
`drain_secs`. It works on Linux and macOS; it needs `Type=notify` under systemd, and isn't for
launchd or Windows (restart the service) or containers (pull the new image).

---

## 2. Enroll a machine

**With an account** (users, see "Users" above), run this on the machine and approve it in the
browser:

```bash
magicpipes login --server https://example.com:8443
```

The CLI prints a link and a code, and opens the server's page where you sign in, check that the
code matches. The machine then belongs to you: you manage it and its tunnels, and it publishes
with your tags (it has none of its own). Without a terminal, add `--browser` to wait for the
approval anyway.

**With an enrollment token**: create a single-use token (valid 1 hour by default) on the server,
on the UI's Machines page ("Enroll a machine"), or via `POST /api/v1/enrollments`. Administrators choose who
the machine belongs to (nobody, for a *service agent*, which then gets tags of its own), and
whether its tunnels may be public:

```bash
magicpipesd --config /etc/magicpipes/magicpipesd.toml enroll
# magicpipes login --server https://example.com:8443 --token mpenr_...
```

Run the printed command on the application machine:

```bash
magicpipes login --server https://example.com:8443 --token mpenr_...
```

Either way, the enrollment token is exchanged for a long-lived **agent credential** stored in
`~/.magicpipes/config.json` (mode 0600). The server stores only a SHA-256 hash of it. To keep the
token out of shell history and away from other programs on the machine, use `--token-file <file>`,
pass it as `MAGICPIPES_TOKEN` or type it at the prompt. For a
`dev-ca` server, add `--ca-cert path/to/ca.crt`.

The same file keeps what the server said about itself when the machine enrolled: its base domain
and the port of its public addresses (`public_port`). After `magicpipes add`, the agent checks a
public tunnel from outside only at its own hostname under that base domain and at that port, so
a server that is later taken over can't send that check to another address or port. A machine
enrolled with an older server is told the port the first time it connects to a newer one, and
keeps it from then on. If you change the server's public port (`url_port`, or `https_listen`),
`add` on each machine answers `protocol` and says so: delete `public_port` from its `config.json`
and restart the agent, or run `magicpipes login` again.

To revoke a machine (lost laptop, leaked credential), click **Revoke** next to the agent in the
UI or call `DELETE /api/v1/agents/{id}` (administrators, or the machine's owner). Its credential stops working at once, its live session
is closed and its tunnels are deleted. Enroll it again with a new token to bring it back.

---

## 3. Use tunnels

### Public, protected and private

A tunnel is at one of three levels, and `add`, `list`, the pages and `"visibility"` in the JSON say
which, in these words:

| Level | Who opens it | Kinds |
|---|---|---|
| **public** | anyone who has its address | websites, folders, terminals; ports with an allow-list |
| **protected** | people it's shared with, after signing in to the management UI | websites, folders, terminals, SSH (the gateway), desktops (in the browser) |
| **private** | people it's shared with, only through [`magicpipes up`](#private-ones-with-magicpipes-up) on their computer | websites, ports, SSH machines, desktops, and anything on a [private name](#your-own-hostnames) |

People it's shared with are those who share a tag with it that grants access: its owner through
their personal tag, and others through the tags it was given. Machines enrolled before the server
had user accounts make public tunnels; machines enrolled since make protected ones (a port:
private) unless asked otherwise.

```bash
magicpipes add 3000 --protected               # only you (your personal tag), after signing in
magicpipes add 3000 --tag dev                 # you, and everyone with dev (you must hold it), after signing in
magicpipes add 3000 --tag user:k8p4x2m9qa     # you, and that one person (their personal tag)
magicpipes add 3000 --private --tag dev       # the same people, only through magicpipes up
magicpipes add 3000 --public                  # anyone; refused if the enrollment doesn't allow it
```

**`--private` on a website changed its meaning in 0.4.0:** in 0.3.0 and earlier it meant behind a
sign-in, which is `--protected` now, and it now means only through `magicpipes up`. Scripts that
want the old behavior say `--protected`; a `--tag` alone, or nothing where the machine's default
isn't public, still makes a website protected, as before. Tunnels that exist keep their level, and
`"visibility"` for a website behind a sign-in reads `"protected"` (it read `"private"`). On a port,
`--private` means what it meant, and `--protected` is refused with the reason (a raw port can't
show a sign-in page). Lines of `MAGICPIPES_TUNNELS` and the Kubernetes annotation
`magicpipes.io/visibility` are typed words too, so `--private` (or `private`) there makes a private
website after the agent's upgrade, and the agent's log says which level each tunnel got. An SSH or
desktop tunnel is protected unless asked otherwise, reached through the server's gateway or a page
in the browser; with `--private` (0.5.0 and earlier refused it without a `--hostname` at a
[private name](#your-own-hostnames)) only `magicpipes up` reaches it, and the gateway and the
browser answer for it as for a name nobody has.
`~/.magicpipes/tunnels.json` isn't typed words: what it holds keeps its meaning. A server too old
for private websites answers `--private` on a website with `server_outdated` before anything is
registered.

`--protected`, `--private` or `--tag` over a public tunnel closes it at once, and `--private` over
a protected website, SSH machine or desktop narrows it to `up`, ending what was open through the
gateway or a browser. The other way round is refused (`public_not_allowed`, or
for a private one `invalid_request`, "remove it first"): an `add` never opens a tunnel wider, so
that a copy of the machine's token can't either. Removing it and adding it again with `--public` is refused too
while its name is kept (below): publish the application under another name, or remove the tunnel
and ask an administrator to release the name first.

**A removed tunnel's name is kept for you for 30 days** (`[agents] name_hold_days`). People know a
tunnel by its address, and their browsers keep what its pages left there, so the name isn't free
the moment the tunnel goes: only your own machines take it again (for a service agent's tunnel,
only that agent), and anyone else's `add` with it answers `name_taken`. A name that was private
comes back only as private. Administrators see the kept names under **Tunnels**, "removed names",
and can release one there (or with `DELETE /api/v1/held-names/{name}`); released, anyone may take
it and it may be public. At most 1,000 names are kept for one person or service agent
(`max_held_names`): past that, a new tunnel of theirs takes only a name they already hold
(`limit_reached`), which matters only to machines that make up a new name for every tunnel.

A private tunnel of a service agent carries only the tags given with `--tag` (from the agent's
own): without one, nobody can open it.

**Changes from other sites are refused.** All tunnels under the base domain are one site to a
browser, so a page on any of them (a member's public tunnel, or a script injected into another
application) could make a visitor's browser send requests to your private tunnel with the visitor's
tunnel cookie. The server therefore refuses, with `403 forbidden`, a `POST`, `PUT`, `PATCH` or
`DELETE` request and a WebSocket handshake to a private tunnel that a browser sent from a page of
another origin: `Sec-Fetch-Site: same-site` or `cross-site`, or, from a browser without Fetch
Metadata, an `Origin` that isn't the tunnel's own. Your app's own pages, links and `GET` requests
from anywhere, and clients that aren't browsers (`curl`, scripts with a cookie) are unaffected. An
app that takes such requests from other sites on purpose, and checks `Origin` itself, can turn the
refusal off with `magicpipes add … --allow-cross-site` (Kubernetes: the annotation
`magicpipes.io/cross-site: allow`); the same `add` without it turns it back on, and the API's
tunnel JSON then has `"cross_site": true`. Public tunnels refuse nothing: they have no sign-in to
borrow.

**What an application behind a tunnel still does itself.** A page under the base domain can still
send your private tunnel `GET` requests as the visitor (it can't read the answers), and with
`--allow-cross-site`, everything else. So, as on any website: don't change anything on a `GET`,
check `Origin` on WebSocket handshakes if you allow other sites, and don't trust a cookie you didn't
set, since any page under the base domain can set one for you. (`/.magicpipes/logout` is
MagicPipes' own: it signs a visitor out only for a `POST` from your tunnel's own pages, and shows
anything else a button to do it.)

**Limits on headers.** A request whose head (request line, headers and cookies) is up to 64 KiB is
always served; one of 128 KiB or more always gets `431`, on tunnels and the management host alike,
and in between it depends on how the bytes arrive. So about 16 cookies of 4 KiB set for the whole
base domain can be enough to lock a browser out until they expire or are cleared. An
application's response head over 64 to 100 KiB (cookies, mostly) isn't passed on: the visitor gets
`502 upstream_error` saying the application answered with more headers than can be passed on. That
isn't counted under "Couldn't reach app", since the application did answer.

### Your own hostnames

Tunnels are `<name>.<base domain>` unless an administrator registers a hostname of your own
under **Hostnames** (or `POST /api/v1/hostnames`), for one person's machines or one service
agent. Its DNS must point at the server.

* An exact name such as `shop.example.com` (a bare domain works too). Its certificate is ordered as
  soon as it is registered.
* A wildcard such as `*.exhub.internal`: its machines may use any name one label under it
  (`tunnel.exhub.internal`, not `a.b.exhub.internal`), one tunnel per name, and each name gets its
  own certificate when a tunnel takes it: from Let's Encrypt (so each counts against
  `max_new_certificates_per_day`), or under a [certificate authority](#configure-and-start) of the
  server's own, from that. With its domain under [`[tls.dns01]`](#configure-and-start), all of them
  share one wildcard certificate instead. A name registered on its own wins over the wildcard, but
  can't be registered for someone else while a tunnel under the wildcard has it.

```bash
magicpipes add 8000 --hostname shop.example.com             # only on a machine it was assigned to
magicpipes add 8000 --hostname shop.example.com --no-verify # register now; skip the certificate wait and public check
magicpipes add 3000 --hostname wiki.exhub.internal          # under *.exhub.internal, if that's assigned to you
```

`--no-verify` is for moving a site over: register the tunnel while DNS (or a proxy in front)
still points at the old server, switch it, then run the same command without `--no-verify` to
check the public address. Removing a registration deletes the tunnels it allowed: the one on an
exact name, or those under a wildcard that have no registration of their own.

**Private names.** A registration marked **Private** when it is made (`"private": true` with the
API; it can't be changed afterwards) is reached only through [`magicpipes up`](#private-ones-with-magicpipes-up):
it needs no public DNS and orders no certificate, and nothing on the server's public listeners
answers for it (a request for one of its names gets what an unknown name gets). Under it, a
machine it is assigned to serves TCP, UDP, SSH, RDP and VNC tunnels, always private, and reached
only through `up`: not through the SSH gateway, a browser terminal or a browser desktop.
`--public`, `--remote-port`, `--allow-cidr` and `--allow-any` are refused. The tunnel is named as
a website on a hostname is: `--name` if given, else the hostname's first label when no other tunnel
has it, else a made-up name; so `db.home.example` and `db.lab.example` can both exist. The Hostnames
page and `GET /api/v1/hostnames` mark it (`"private": true`, with `"tls": "none"`).

**Private websites.** A website on a private name (`magicpipes add 8080 --hostname wiki.home.example`)
is reached only through `magicpipes up` too: from anywhere else its address answers exactly as an
address with no tunnel, its sign-in included. Through `up`, the server ends the browser's TLS itself,
for that hostname only, and serves the site as any website, knowing the person from their connect
pass: there is no sign-in page, and the app gets `X-MagicPipes-User` and `X-MagicPipes-User-Id` as
usual. `--public` and `--protected` are refused there, with the reason; asking nothing or
`--private` gives this level, which `add`, `list` and `--json` show as `private` (with
`"up_only": true` in `add --json`): "wiki is private: open https://wiki.home.example while
magicpipes up is running." The same level under the base domain is `add 8080 --private`
(`https://<name>.<base domain>`, through `up` only). Its certificate must come from
somewhere that needs no public check, since nothing reaches the server under that name from
outside: a `[tls.dns01]` wildcard, a `[[tls.authorities]]` domain or a certificate an administrator
brought (otherwise `unsupported`, with the reason; the development CA vouches only for the server's
own names). Its name is never sent to a public CA: if that certificate is removed later, the site's
certificate shows as failed, with the reason, until there is another. Such a site accepts from other sites a link someone follows and nothing else (no
frames, images, scripts or requests in the background), unless it was added with
`--allow-cross-site`. A connection to it counts among the person's 64 through `up` and ends with
their access: the pass expiring, signing out everywhere, a tag taken away.

`magicpipes up` opens it: the website gets an address of its own in `127.77.0.0/16` and a listener,
and each connection the browser makes is carried, still encrypted, to the server inside a
connection made with the person's pass, as for a private port; the agent ends no TLS and holds no
certificate. With administrator rights it gets its name, `https://wiki.home.example`, at port 443,
and port 80 of that address answers on the computer itself with a redirect to the same path at
`https://` (it never goes to the server, and the redirect names the website's hostname from the
server's list, never the `Host` the request sent). Without names (`up --no-admin` or
`--no-names`), it still gets its address and a port, but a browser can't open it there: it
needs its name for TLS and its cookies, so `up` and `list` say "needs its name: run up without
--no-admin, or tell your program the name", and `--json` has `"needs_name": true`; a program told
the name (`curl --connect-to wiki.home.example:443:127.77.0.5:49152 https://wiki.home.example/`)
works. If its certificate is from a `[[tls.authorities]]` domain, `up` says so once per authority,
with the address of its certificate (`<server>/ca/<domain>.crt`), which the computer must trust for
a browser to open the site without a warning; nothing is installed for you.

```bash
magicpipes add 5432 --tcp --hostname db.home.example       # under a private *.home.example assigned to you
magicpipes add 3389 --rdp --hostname office.home.example --tag team:it
```

Its address is that hostname at the port `up` gives it, the app's own for TCP and UDP
(`db.home.example:5432`), 22 for SSH, 3389 for RDP and 5900 for VNC (`office.home.example:3389`), in
`add`, `list`, `status`, the tunnel's page and the Apps page, with nothing to open in a browser and
no `ssh -J` line. An agent asks a server too old for this before sending it
(`server_outdated`).

* Opening a private tunnel in a browser without being signed in shows the sign-in page, then
  comes back to the same address. Signed in without a shared tag: an "access denied" page. API
  clients and scripts get `401 unauthenticated` or `403 forbidden` instead.
* The application receives `X-MagicPipes-User` (email) and `X-MagicPipes-User-Id` on every
  request; clients can't forge them through the tunnel. Trust them only if the application can be
  reached through the agent alone (listening on `127.0.0.1`, say): anyone who can reach its port
  directly can send them. Visitors of one tunnel share the server's connections to the application
  (pooled, several requests one after another on each), so an application must not tie who is
  asking to a connection: read the headers on every request. It never sees MagicPipes' own
  cookies: the tunnel's, or the
  management host's session, even from a client that sends it there.
* Taking a tag away, disabling a user or "Sign out everywhere" takes effect on the next request,
  and closes open WebSockets.
* `https://<tunnel>/.magicpipes/` is reserved on every tunnel, public ones too
  (`/.magicpipes/logout` signs out of a private one). Signing in to a private tunnel needs
  JavaScript: the one-time sign-in code travels in the URL fragment, where no server or log sees
  it, and a small page of MagicPipes' passes it on.
* A sign-in to a private tunnel starts only from the browser's own navigation to it (not from a
  page's script), and only with the state cookie the tunnel host set for that attempt. The first
  time a browser is sent to sign in to a tunnel, the redirect clears what the browser keeps for its
  address (`Clear-Site-Data: "cache", "storage"`: service workers, local storage, IndexedDB, cached
  pages), which the name's previous holder, or the application while it was public, may have left
  there; a browser that has signed in to this tunnel before keeps its storage (cookies always
  stay). A service worker the browser still holds from before is replaced, at its next update, by
  one that removes itself. What this doesn't stop: a worker that answers navigations from its own
  cache runs its page once more when the visitor next opens the address, before the server hears
  of it. That page can't finish a sign-in or read the private application, but it can show
  anything under the tunnel's address, a fake sign-in form included. Giving a name that served a
  public application to another person's private tunnel is where that risk comes from.
* The readiness check of a private tunnel goes through the server to the local application
  (the public address would ask for a sign-in).
* A private TCP or UDP tunnel has no public port, since a raw port can't ask anyone to sign in:
  people reach it at its address while `magicpipes up` runs on their computer (see
  [Private ones](#private-ones-with-magicpipes-up)).
* The UI lists tunnels shared with you under **Shared with you**; `GET /api/v1/shared` too.

### Apps

**Apps** is the page people land on after signing in: everything they may open, as tiles, whoever's
machine serves it. That's their own tunnels, private ones shared with them through a tag, and public
ones. Each tile opens its app in a new tab:

| Tunnel | Opens |
|---|---|
| Web app, `--serve`, a read-only `--shell`, a terminal or desktop the machine serves (`--ssh --web`, `--vnc --web`) | its address |
| SSH | the browser terminal, where the server's SSH authority is on; otherwise the `ssh -J` command to copy |
| RDP, VNC | the desktop in the browser |
| TCP, UDP | nothing to open: the address to copy, which for a private one works while `magicpipes up` runs on your computer |

A writable terminal (`--shell --write`) opens only from the full link its machine prints, which the
server never has, so its tile says where to get it. A tile says **Offline** when its machine isn't
connected, and **Can't reach app** when the app didn't answer or failed the server's check. Past
ten apps there's a search, and filters by kind (and **Mine**) appear when there's more than one to
choose from; both work without JavaScript.

Whoever manages a tunnel gives it a **title** (up to 40 characters, shown in place of its name) and
a **description** (up to 100) under **How it looks in Apps** on its page, or through the API.
Registering the tunnel again keeps them. Today's tables are under **Tunnels**.

```bash
magicpipes add 8080                 # random name, e.g. https://bright-otter.t.example.com
magicpipes add 3000 --name myapp    # https://myapp.t.example.com
magicpipes add 5173 --json          # machine-readable output (see below)
magicpipes add --serve ./dist       # serve a directory with the built-in file server
magicpipes add --shell -- htop      # a terminal in the browser (read-only unless --write)
magicpipes add 5432 --tcp --allow-cidr 203.0.113.0/24   # a raw TCP port, for one network
magicpipes add 53 --udp --allow-any # a UDP port, open to anyone
magicpipes add 5432 --tcp --tag dev # a private TCP tunnel, no public port: for you and dev
magicpipes up db                    # on another computer: reach it at db.t.example.com:5432

magicpipes list                     # tunnels on this machine and their status
magicpipes status                   # login, agent and connection status
magicpipes remove myapp             # by name, id or local port; ends its open connections too

magicpipes agent status
magicpipes agent stop               # tunnels stay registered and resume on next start; `up` doesn't
magicpipes agent start
magicpipes agent run                # foreground (systemd, launchd, containers, debugging)
magicpipes agent logs [-f]
magicpipes agent install            # Windows: start the agent each time you sign in
magicpipes agent uninstall
magicpipes agent install --system   # Windows, as administrator: an agent that starts with the computer
magicpipes --system add 8080 --name shop --public   # any command, for that agent
```

Some names are reserved (`invalid_name`): the server's own (`admin`, `manage`, `www`, `api`, ...)
and ones a page could use to pass for its sign-in (`login`, `auth`, `sign-in`, `sso`, `account`,
`id`, `oauth` and a few like them, and the first label of the management host: `mp` when it is
`mp.example.com`). A tunnel that held one of the latter before they were reserved keeps it.

All tunnels on a machine share **one agent process** (per user). The first `add` starts it;
later commands reuse it. The agent restores all tunnels when it starts and reconnects with
backoff when the connection drops.

### Serving a directory

`magicpipes add --serve <dir>` publishes a directory without running a web server yourself,
much like miniserve. The agent serves the files itself, so no local port is opened.

```console
$ magicpipes add --serve ./dist --name docs
Checking directory...         ✓
...
  URL:    https://docs.t.example.com
  Serving: /home/me/project/dist
```

* Read-only: nothing can be uploaded or changed.
* A directory's `index.html` is served at its URL. Without one, the directory is shown as a
  listing in the MagicPipes look (light and dark), with file-type icons, sorting by name, size
  or date, and breadcrumbs.
* Clicking a file the browser can show (images, audio, video, PDF, text and source code, CSV)
  opens it in a new tab; anything else downloads. Source and config files (`.md`, `.rs`,
  `.toml`, `.ts`, ...) are served as UTF-8 plain text so they display instead of downloading.
  Every row also has a download button. `Range` requests (resumable downloads, video seeking)
  and `Last-Modified` work.
* **Bulk download:** tick files and folders (or select all) and download them as one `.tar.gz`,
  or use **Download folder**. The archive is streamed as it is built, so size is no problem; the
  browser just cannot show a percentage.
* `--no-list` turns listings and folder downloads off; files are then reachable only by exact
  path (and `index.html`).
* Hidden files and directories (names starting with `.`, such as `.env` or `.git`) are never
  listed, served or archived. Symlinks are followed only if they stay inside the served
  directory (folder symlinks are not followed into archives).
  The check and the read can't be separated: someone who can write to the directory can't swap a
  file for a symlink at the right moment to leave it (on Windows since 0.5.0).
* **Pages can't run scripts unless you say so.** HTML, SVG and XML files open with scripts and
  forms turned off, so a file in a shared folder can't read the rest of it with a visitor's session
  and send it elsewhere. Their own styles and images still load. For a web app or a site you trust,
  add `--site`.
* **Some folders need `--allow-sensitive-root`:** the filesystem root, your home folder, a hidden
  folder in it (`~/.ssh`) and anything holding this agent's files, since plenty of secrets aren't
  in hidden files.
* Running `add --serve` again for the same directory returns the same tunnel, applying `--site`
  as given. `--list` or `--no-list` change the listing; with neither it stays as it was.
  `magicpipes remove <name>` stops serving it.

> Everything in the directory (except hidden entries) is public. Serve a dedicated build or
> export directory, not a source checkout.

### Sharing a terminal

`magicpipes add --shell` puts a terminal on a public URL, like ttyd: your login shell, or any
program given after `--`. Each visitor gets **their own copy** of the program in a new
terminal, which is stopped when they close the tab. The page uses the MagicPipes look, and the
terminal resizes with the window.

```console
$ magicpipes add --shell --name top -- htop
Checking program...           ✓
...
  URL:    https://top.t.example.com
  Shell:  htop (read-only)
  In:     /home/me/project
```

* **Read-only by default.** Visitors watch the program's output; the agent ignores their
  keystrokes. That suits dashboards and logs: `htop`, `btop`, `tail -f app.log`,
  `watch kubectl get pods`.
* **`--write` lets visitors type.** The URL then carries a secret: `https://name.t.example.com/#k=…`.
  Without the full link the page connects to nothing. The part after `#` is never sent in HTTP
  requests, so it does not appear in proxy or server logs. Anyone with the link can run commands
  as you, so share it like a password. Running the same `add` again prints the same link;
  `magicpipes remove <name>` revokes it, and re-adding without `--write` ends open sessions.
* The program runs in the directory where you ran `add`, with the agent's environment, plus
  `TERM=xterm-256color` and without `MAGICPIPES_TOKEN` and `MAGICPIPES_API_TOKEN`; an agent the
  CLI starts doesn't have them either. An agent you run yourself (`magicpipes agent run`, as in a
  container) keeps the environment it was started with, which on Linux a program it starts can
  read (`/proc/<pid>/environ`): there, give the enrollment token as `MAGICPIPES_TOKEN_FILE`, and
  anyone with a `--write` link can read whatever the agent's user can. On Windows the default is
  PowerShell (ConPTY).
* Nerd Font icons (Starship, Powerlevel10k, `eza --icons`, …) render for every viewer: the
  page bundles the symbols-only Nerd Font and downloads it (1.2 MB, once) only when an icon is
  on screen. Emoji and CJK take two columns, as in current terminals.
* `--max-clients N` limits how many programs run at once (default 5): a session's place is given
  back only once its program has gone. A tunnel starts at most 60 programs a minute, so opening and
  closing sessions in a loop can't run them, and their login scripts, without limit.
* Running the same command from the same directory again returns the same tunnel. `list` shows
  it as `shell:htop (read-only)`; `list --json` includes the `share_url`.

> The MagicPipes server relays the terminal and can read it (it terminates TLS for every
> tunnel). With `--write` that includes the link's secret, so whoever controls the server can run
> commands as you. Only use `--write` through a server you trust, and your own SSH for anything the
> server operator should not see.

### Unix sockets

An application that listens on a Unix socket gets an address the same way, on macOS and Linux:

```console
$ magicpipes add --unix /run/app.sock --private --name app
Checking socket...            ✓
Connecting to server...       ✓
Registering tunnel...         ✓
Checking HTTPS certificate... ✓
Checking tunnel...            ✓

Tunnel ready

  URL:    https://app.mp.example.com
  Local:  unix:/run/app.sock
```

Everything else works as it does for a port: `--name`, `--private`, `--tag`, `--hostname`, re-running
the command, and `--tcp` for a raw port in front of a socket. `magicpipes remove` also takes the path.
UDP needs a port, and Windows isn't supported yet: `--unix` fails there with `unsupported`.

* **Connections reach the socket as you.** That's what the agent runs as, so the socket's file
  permissions say nothing about who gets through the tunnel, and whoever does gets anything the service
  behind it trusts your user for. A database that lets its local users in without a password (peer
  authentication) lets them in too. So think about `--private`, or `--allow-cidr` with `--tcp`.
* **Some sockets need `--allow-sensitive-socket`**, because publishing one usually hands over more
  than anyone means to: Docker, Podman, containerd and other container or virtual machine engines
  (root on the machine, in effect), the system's services (D-Bus, systemd), your SSH or GPG agent,
  SSH's shared connections, tmux and screen sessions, and this agent's own socket. They're recognized
  by name and place, through any links, so this can't catch everything: it's a seatbelt, not a
  promise. Think of it before publishing a socket you don't know.
* **The path is kept as you gave it** (made absolute), and links are followed each time it connects. A
  deploy can point `current` at a new release under a running tunnel. A connection already open keeps
  going until the old release stops, as it would with a port.
* **Your server sees only the file's name** (`unix:app.sock`), since the full path can name you.
* **The application may restart.** A new socket file at the same path just works. While nothing
  answers, the tunnel says `local_unreachable`, as it does for a port.

Socket paths are limited to about 100 bytes by the operating system.

### Apps that only speak HTTPS

Some apps answer only HTTPS, with a certificate they made themselves: Proxmox's web UI on 8006, a
NAS, a router's admin page. `--local-https` has the agent speak TLS to the app:

```console
$ magicpipes add 8006 --local-https --private --name pve
...
  URL:    https://pve.mp.example.com
  Local:  https://127.0.0.1:8006

Tunnel active in background. Private: only you can open it, after signing in.
The app's certificate is kept, and only an app showing it is reached (SHA-256 3A:5F:…).
After the app gets a new certificate, run this command again.
```

People see your server's certificate, as for any tunnel; the app's own stays between the agent and
the app. WebSockets pass through as on any HTTP tunnel, so an app's consoles keep working.

* **The certificate is kept when you add it.** There's nothing to check a self-made certificate
  against, so the agent remembers the one the app shows (the SHA-256 browsers show too), and from
  then on reaches only an app showing that one. Someone in between, on the network with `--host`,
  would have to show another.
* **After the app gets a new certificate,** requests fail with `local_unreachable` and the agent's
  log says why. Run the same `add` again: it keeps the new one, and `--json` says which it replaced
  (`replaced_certificate`).
* **HTTP/1.1 and TLS 1.2 or later.** Very old admin pages that only offer TLS 1.0 can't be reached.
* `--host` reaches an HTTPS app elsewhere on the machine's network, and sends that name to the app
  (SNI); an address sends none.

### SSH

With `[ssh]` in the server's configuration, a machine's sshd can be reached through the server, from
anywhere, with nothing else opened to the internet:

```console
$ magicpipes add 22 --ssh --name dev-box --tag team:dev
Checking local service...     ✓
Connecting to server...       ✓
Registering tunnel...         ✓
Checking tunnel...            ✓

Tunnel ready

  SSH:    ssh -J mp.example.com:2222 dev-box
  Local:  ssh://127.0.0.1:22
```

Whoever connects needs a public key on their account, under **Account → SSH keys**, or
`POST /api/v1/ssh-keys`. Then:

```console
$ ssh -J mp.example.com:2222 doug@dev-box
```

* **There are two locks.** The gateway checks that your key is on an account that shares a tag with
  the tunnel; owners get in through their personal tag. Then the machine's own sshd logs you in as usual,
  with its `authorized_keys`. Neither replaces the other. The same key can do both, but needn't.
* **The server can't read the session.** Your `ssh` talks to the real sshd inside the tunnel, so scp,
  rsync, git and port forwarding all work, the server holds no credentials for your machines, and it
  sees only encrypted traffic. Your `ssh` checks the machine's host key as it would anywhere, so the
  first connection asks about it. The gateway's own key is on the Account page.
* **It's protected,** never public: `--public` is refused. For a port anyone can reach, use
  `--tcp`.
* **Or private,** with `--private`: then the gateway doesn't know it (no `ssh -J`, not in its
  list) and no terminal opens in the browser. People it's shared with run
  [`magicpipes up`](#private-ones-with-magicpipes-up) and `ssh dev-box.t.example.com`, and the
  server passes on bytes it can't read. `--private` over a protected one narrows it and ends the
  sessions open through the gateway; back to protected means removing it first. A private one
  needs no `[ssh]` gateway on the server (a protected one answers `ssh_disabled` without it),
  and nor does one on a [private name](#your-own-hostnames). It needs `magicpipes` and
  `magicpipesd` newer than 0.5.0 (`server_outdated` or `agent_outdated` otherwise); on older
  ones a private name does the same, where the server has a gateway.
* **The gateway does nothing else.** It runs no commands and forwards nothing back in. Plain
  `ssh -p 2222 mp.example.com` lists the machines you can reach, and
  `ssh -p 2222 mp.example.com config >> ~/.ssh/config` makes plain `ssh dev-box` work. A machine you
  can't reach gets the same answer as one that doesn't exist.
* **Access follows your account.** Losing the tag, deleting the key, or being disabled ends sessions
  at once. Keys don't expire, and signing out everywhere leaves them alone.
* **Keys are Ed25519 or ECDSA**, up to 20 per account, and each can be on only one account. RSA and
  hardware (`sk-`) keys aren't taken yet: make one with `ssh-keygen -t ed25519`.

`--host` reaches an sshd elsewhere on the machine's network. Connections appear in the audit log as
`ssh.connect`, once a minute per key and machine at most.

#### Terminals in the browser

Everyone who can reach an SSH tunnel also gets **Open terminal**, in the Tunnels list and on the
tunnel's page: their own shell in the browser, logged in as the account they type, with no key on the
device they're using. The server is a certificate authority. For each session it makes a key and a
certificate that names the person by their MagicPipes email and lasts five minutes, and logs in with it
through the same tunnel as `ssh -J`. The machine decides who may be which account, so one SSH tunnel
can serve many accounts, each person their own.

Once per machine, as root (the tunnel's page shows these lines with your server's key), then reload sshd:

```console
# echo 'ssh-ed25519 AAAA… magicpipes user CA' > /etc/ssh/magicpipes_ca.pub
# cat >> /etc/ssh/sshd_config <<'EOF'
TrustedUserCAKeys /etc/ssh/magicpipes_ca.pub
AuthorizedPrincipalsFile %h/.ssh/authorized_principals
EOF
```

Then each account lists, one per line, the MagicPipes addresses that may log in as it:

```console
$ echo 'ann@example.com' >> ~/.ssh/authorized_principals
```

* **The server can read browser sessions,** and anyone controlling it could log in to every machine
  that trusts its key, as any account that lists someone. `ssh -J` stays end to end. The key is
  `<data_dir>/ssh-user-ca`, kept like the server's other secrets, and `GET /api/v1/ssh-ca` gives its public half.
* **The machine's host key is kept** the first time a browser terminal connects, and a different one is
  refused, since that would mean something is in between. After reinstalling the machine, its owner
  forgets the old key on the tunnel's page.
* **Access follows your account,** as for `ssh -J`: losing the tag, being disabled or signing out
  everywhere ends the session. Each person may have 8 open.
* **Addresses are principals.** With `trust_email` on for a sign-in provider, someone who can choose
  their address there can take on an address an account lists, unless an account already has it.
* Opened terminals appear in the audit log as `ssh.terminal`.

#### A terminal this machine serves

`--web` makes the terminal a website of its own, served by the machine's agent instead of the
server:

```console
$ magicpipes add 22 --ssh --web --name dev-box
```

It is at `https://dev-box.t.example.com`, on [Apps](#apps) among the terminals, and it has a
website's [levels](#public-protected-and-private): protected unless you say `--private`, shared
with the people who hold one of its tags, never public. Whoever opens it types the account to log
in as, as with the server's terminal. It needs no `[ssh]` gateway on the server, and nothing but
this command on the machine.

Here the agent is the certificate authority. It makes its key the first time
(`~/.magicpipes/ssh-user-ca`), and for each session a key and a five-minute certificate naming the
person by the address the server signed them in with. The command prints the line that makes an
account trust it for one person, which the account's owner adds, with no root and no change to
sshd:

```console
$ echo 'cert-authority,principals="ann@example.com" ssh-ed25519 AAAA… magicpipes-agent' >> ~/.ssh/authorized_keys
```

Several addresses go in one line, separated by commas. Someone the account doesn't list is told
the line to ask for. (For every account at once, root can instead give sshd the same key as
`TrustedUserCAKeys` together with an `AuthorizedPrincipalsFile`, as for
[the server's terminal](#terminals-in-the-browser); the key alone lets nobody in, since no
account is named like an address.)

* **What can log in stays on the machine.** The server holds no key the machine trusts: it says
  who is asking, and the agent refuses a session nobody is named for. It still terminates the
  browser's connection, so it can read a session, and someone controlling it could pose as a person
  an account lists. It could not log in to the machines of every agent, as with its own authority.
* **The machine's host key is kept** when the tunnel is added (`host_key` in the JSON), and a
  machine showing another one is refused: it may be something in between. Any later `add` for the
  tunnel keeps the key the machine shows then, so after reinstalling the machine, run the same
  `add` again (`replaced_host_key` says which one went), from where you trust the way to it.
* **Access follows the tunnel,** like any protected or private website: losing its tag or being
  disabled ends the session, and `--private` keeps the page off the internet, for
  [`magicpipes up`](#private-ones-with-magicpipes-up) only. Each person may have 8 sessions open on
  a machine's agent, which holds 64 in all.
* **Addresses are principals,** as for the server's terminal: with `trust_email` on for a sign-in
  provider, someone who can choose their address there can take on one an account lists. A line
  outlives the person it names, so take it out when they leave. An address with characters other
  than letters, digits and `@ . _ + -` can't be named in a certificate, and its person is told so.
* **Only certificates.** A password, or a key of the person's own, isn't offered: for those, use
  `ssh -J` or `magicpipes up`. Six logins a machine refuses is all a person gets in a minute.
* Sessions are in the agent's log (`magicpipes logs`), with who opened them and as which account.

It needs `magicpipes` newer than 0.5.0 on the machine; any server that has protected websites will
do.

### Remote desktop

A Windows machine's Remote Desktop opens in the browser, from the server's management site, with
nothing opened to the internet and nothing to install where you are:

```console
$ magicpipes add 3389 --rdp --name office-pc --tag team:dev
Checking local service...     ✓
Connecting to server...       ✓
Registering tunnel...         ✓
Checking tunnel...            ✓

Tunnel ready

  Desktop: https://mp.example.com:8443/desktop/office-pc
  Local:   rdp://127.0.0.1:3389

Tunnel active in background. Private: only you, people with team:dev can open it, after signing in here and then to Windows.
Remote Desktop clients reach it at office-pc.t.example.com:3389 while magicpipes up runs on their computer.
```

**Open desktop**, in the Tunnels list and on the tunnel's page, asks for the Windows account and
password, and shows the desktop in the page, sized to the window. Ctrl+Alt+Del and the Windows key
have buttons of their own, since the browser keeps them.

* **Turn on Remote Desktop** in Windows (Settings → System → Remote Desktop; Windows Pro or
  Enterprise). The agent can run on that machine, or on another one with `--host` naming it.
* **There are two locks.** MagicPipes lets in the people who share a tag with the tunnel, as for any
  private tunnel; then Windows checks its own account and password. MagicPipes never keeps the
  password.
* **The server can read browser sessions**, as with terminals in the browser: it does the TLS step
  with the machine for the browser, so the session is readable on the server. A Remote Desktop
  client (`mstsc`, Windows App) through `magicpipes up` stays end to end.
* **The machine's certificate is kept** the first time a desktop opens, and a different one is
  refused, since that would mean something is in between. After reinstalling Windows or changing
  its certificate, the tunnel's owner forgets the old one on the tunnel's page.
* **It's protected,** never public: `--public` is refused. For a port anyone can reach, use
  `--tcp`.
* **Or private,** with `--private`: then no page opens it in the browser, so the server never does
  the TLS step and can't read the session. People it's shared with run `magicpipes up` and connect
  a Remote Desktop client. `--private` over a protected one narrows it and closes the desktops
  open in browsers; back to protected means removing it first.
* **Access follows your account:** losing the tag, being disabled or signing out everywhere closes
  the desktop. Each person may have 8 open.
* **With a Remote Desktop client**, run `magicpipes up` and connect the client to
  `office-pc.t.example.com` (see [Private ones](#private-ones-with-magicpipes-up)). With
  `--no-admin`, use the address and port `up` shows instead.
* Opened desktops appear in the audit log as `rdp.desktop`, once a minute per person and machine at most.

#### VNC

Linux desktops, Macs and Raspberry Pis usually offer VNC rather than RDP. `--vnc` gives them the
same **Open desktop**, with [noVNC](https://github.com/novnc/noVNC) in the page:

```console
$ magicpipes add 5900 --vnc --name studio --tag team:dev
...
  Desktop: https://mp.example.com:8443/desktop/studio
  Local:   vnc://127.0.0.1:5900

Tunnel active in background. Private: only you, people with team:dev can open it, after signing in here, then to the VNC server if it asks.
VNC viewers reach it at studio.t.example.com:5900 while magicpipes up runs on their computer.
```

* **Press Connect first.** If the VNC server asks for a password, or a user name and password, the
  page asks for them then and passes them on. MagicPipes never keeps them.
* **The server can read VNC sessions**, in the browser and through `magicpipes up` alike: most
  VNC servers don't encrypt, and the server passes their bytes on as they are. Between your browser
  and the server, and the server and the agent, it's all inside TLS.
* **No certificate is kept,** since VNC servers rarely have one. Classic VNC passwords are at most 8
  characters and weak against anyone who sees the exchange; a server with its own user accounts
  (VeNCrypt) is better.
* **It's protected,** as for RDP (`--public` refused), or private with `--private` (no page in
  the browser, only a VNC viewer through `magicpipes up`), and access follows your
  account. Desktops of both kinds count toward the 8 each person may have open. Opened desktops
  appear in the audit log as `vnc.desktop`.
* **With a VNC viewer** (TigerVNC, RealVNC, macOS Screen Sharing), run `magicpipes up` and connect
  it to `studio.t.example.com`.

With `--web` the machine's agent serves the page itself, as a website of its own, the way
[`--ssh --web`](#a-terminal-this-machine-serves) does for a terminal:

```console
$ magicpipes add 5900 --vnc --web --name studio
```

It is at `https://studio.t.example.com`: protected unless you say `--private`, shared through its
tags, never public, and on [Apps](#apps) among the desktops (among the web apps, with a server
of 0.5.0 or older). The page is the same noVNC, and the
agent carries its bytes to the VNC server, which still checks its own password. The agent opens a
desktop only for someone the server names, 8 at a time each. The server still carries the bytes,
so what the list above says of reading sessions holds here too; what changes is that the desktop
has an address and a level of its own, and `--private` keeps even its page off the internet. It
needs `magicpipes` newer than 0.5.0 on the machine. (`--rdp --web` isn't offered: the RDP client
is 6 MB, too much for an agent to carry. A Windows desktop opens from the server's page, or in its
own client through `magicpipes up`.)

### TCP and UDP ports

For anything that is not HTTP (databases, SSH, game servers, MQTT, DNS), `--tcp` or `--udp`
gives the tunnel a port on the server instead of a hostname:

```console
$ magicpipes add 5432 --tcp --name db --allow-cidr 203.0.113.0/24
Checking local service...     ✓
Connecting to server...       ✓
Registering tunnel...         ✓
Checking tunnel...            ✓
Verifying public endpoint...  ✓

Tunnel ready

  URL:    tcp://example.com:65507
  Local:  tcp://127.0.0.1:5432
```

```bash
psql -h example.com -p 65507 -U me mydb
```

* **The port stays the same** for the tunnel: re-running `add`, restarting the agent or the
  server keeps it. `--remote-port N` asks for a specific port inside the server's range.
* **A new port says who may connect:** `--allow-cidr` (repeatable: networks or single addresses),
  or `--allow-any` for the whole internet, with only your service's own authentication in front of
  it. With neither, `add` makes the tunnel private on a machine whose tunnels are private by
  default (see below), and refuses elsewhere (`invalid_request`). Other clients are disconnected at
  once. Re-adding without either keeps the list, and a new `--allow-cidr` that is inside it
  (`10.1.0.0/16` for `10.0.0.0/8`) replaces it. A port that has a list is never widened in place,
  so that a copy of the machine's token can't do it quietly: `add` refuses `--allow-any` or a wider
  `--allow-cidr` (another network, `0.0.0.0/0`) with `invalid_request`, and the server keeps the
  list it has whatever a client sends, noting the attempt in the audit log (`tunnel.allow_kept`).
  To let more in, remove the tunnel and add it again (`--remote-port` keeps the port if it's free).
* **UDP allow-lists aren't authentication.** A datagram's source address can be forged, so a
  forged packet can reach your service past `--allow-cidr` (the reply goes to the forged address).
* **Readiness:** the server opens a connection to your service through the agent (so a service
  that is down fails the `add`), then this machine connects to the public port. If that last
  connection does not come through, `add` still succeeds but warns (`"reachable": false`): the
  server's firewall may not forward the port, or your network may be unable to reach its own
  public address.
* **UDP** has no connections, so `add --udp` cannot check the service end to end
  (`"verified": false`). Each client address gets its own path to your service; it is forgotten
  after a minute without datagrams. Fine for DNS, syslog, game servers and the like; a poor fit
  for VPNs such as WireGuard, which suffer when tunneled over TCP.
* While the agent is offline the port stays reserved: connections are accepted and closed.
* Traffic is not decrypted: the server sees only what your protocol sends (use TLS or SSH
  inside for anything private). Each agent connection carries at most 256 TCP connections and
  UDP clients at once.

#### Private ones, with `magicpipes up`

A raw port can't ask anyone to sign in, so a private TCP or UDP tunnel gets no port on the server.
On a machine whose tunnels are private by default (enrolled once the server had user accounts),
that's what `add --tcp` and `add --udp` make; elsewhere, add `--private` or `--tag`. Its address is
its name at the app's own port, and the people it's shared with reach it there while `magicpipes
up` runs on their computer:

```console
$ magicpipes add 5432 --tcp --name db --tag dev
...
  Reach:  db.t.example.com:5432
  Local:  tcp://127.0.0.1:5432

Tunnel active in background. Private: only you, people with dev can reach it, at that address while magicpipes up runs on their computer.
```

`magicpipes up` reaches every app you may open from your computer, each at an address of its own
and, with administrator rights, at its usual port and under its name (on Windows only the name
needs them): the private TCP and UDP tunnels, private websites, SSH machines and
remote desktops shared with you, whoever published them. The server says which those are, their
ports, and the name of each: under the server's domain, or under a [private
name](#your-own-hostnames) such as `db.home.example`. That is the list the Apps page shows. The
agent does the reaching, beside publishing your tunnels; `up` starts it if it isn't running (on a
computer that was never enrolled too) and stays attached to it:

```console
$ magicpipes up
Names under t.example.com will lead to this server's apps on this computer. Continue? [y/N] y
magicpipes up needs administrator rights for names and addresses. Password for you:
Connected to https://example.com:8443, as you. 4 apps:

  db.t.example.com:5432         TCP   Orders database
  nas.t.example.com:22          SSH
  office-pc.t.example.com:3389  RDP                    offline
  dns.t.example.com:53          UDP

Press Ctrl+C to disconnect.
```

```bash
psql -h db.t.example.com -U me mydb     # in another terminal: no port to remember
ssh nas.t.example.com                   # an SSH machine, with your key on your account
```

* **Names only narrow the list**: `magicpipes up db office-pc` reaches just those (a tunnel's
  name, or an app's hostname in full, such as `db.home.example`). A name you can't reach stops `up` before anything is set up
  (`not_found`), and so does one with a port (`invalid_name`): ports are the server's to say. Web
  apps open in a browser instead, from the Apps page. At most 256 apps at once.
* **Each domain is approved once.** The first `up` that makes names under a domain (the server's,
  or a private name's such as `home.example`) shows it and asks; the answer is kept for that
  server, up to 16 domains (`--domain`, which may be repeated, gives them without asking, for
  scripts). Apps under a domain you didn't approve are left out, with a line giving the command
  that approves it; with none approved at all, `up` stops (`domain_not_approved`). One run asks
  about at most 16 domains, however many the server lists. While `up` runs, a new domain is never
  approved: its apps are left out, saying so once, until the next `up`. An approved domain stays
  approved until it is taken out of `~/.magicpipes/addresses.json` by hand: there's no command that
  forgets one.
  Names are only ever made under approved domains, and every name is one label under one of them.
* **The list is kept current.** While `up` runs, the agent reads it again every 30 seconds, and at
  once (at most every 10 seconds) when a connection is refused: an app shared with you appears,
  with its address, name and listener, and one taken away closes, each with a line saying so, while
  the others carry on.
* **Addresses are kept**: each app has its own address in `127.77.0.0/16`, the same every time
  (`~/.magicpipes/addresses.json`), so `known_hosts` entries and saved connections keep working.
* **Administrator rights** are asked for through `sudo`, each time, and only a small helper holds
  them: it adds the apps' loopback addresses (macOS), opens their ports below 1024 or keeps a
  redirect table of its own (Linux, `nft`), and writes a marked block in `/etc/hosts`. Everything
  outside the block stays as it was. `up` starts it and hands it to the agent, which tells it
  what to do; it undoes all of it when the agent goes down, or when the agent ends however it
  ends. Whatever a helper that was killed left, the next `up` or `magicpipes down` clears.
  `--no-names` keeps the addresses and usual ports but writes no names.
* **Without administrator rights** (`--no-admin`, for containers, CI and scripts): no names, no
  domain to approve, and each app at its own port above 1024, on its own address on Linux and on
  `127.0.0.1` on macOS (where other loopback addresses need administrator rights). The list says
  where each is.
* **On Windows** only the names need administrator rights: an ordinary user may listen on each
  app's address and at its usual port there, so the agent opens those itself. For the names, `up`
  has Windows ask whether magicpipes may make changes to the computer (User Account Control; the
  program isn't signed, so Windows shows an unknown publisher). The helper that starts then only
  writes the marked block in `C:\Windows\System32\drivers\etc\hosts`, and takes it out again
  as above; answering No ends `up` with `admin_unavailable`. `up --no-names` asks nothing and
  needs no administrator rights there: addresses and usual ports, without names. An app whose
  port Windows itself holds on every address and doesn't share (135 and 445 where this was tried)
  is at its own port, without a name, and `up` says so. A block left behind (the computer lost
  power) is cleared by the next `up` that makes names, or by `magicpipes down`, which then asks at
  the same prompt.
  An agent still running from 0.4.0 or before can't do this and `up` says so (`agent_outdated`):
  `magicpipes agent stop`, then `up` again. An API token given to `up` there is exposed to other local
  users (see the Windows warning under "Get the binaries"); signing in through the browser isn't.
* **`--json`** prints one line, then keeps running:
  `{"server", "domain", "domains", "signed_in", "as", "apps": [{"name", "kind", "address", "port",
  "hostname", "host", "online", "title"}]}`. `domains` are the approved domains names are made
  under, and `domain` the first of them; `host` is the app's name as the server gives it, and
  `hostname` that name when it was written on this computer. `domain` is `null`, `domains` empty and
  `hostname` left out when there are no names; `title` is there when the tunnel has one; `as` is the account's email (left out when
  signed in with the admin token). Without names, every line of the text output starts with the
  app's name.
* **Signing in.** The first time, `up` shows an address and a code, and opens the address in a
  browser if it can: approve it there, or on any other device where you're signed in. That lasts as
  long as a browser session (`session_max_age_secs`, 12 hours by default), kept in
  `~/.magicpipes/connect.json`. `--no-browser` only shows them. The agent never asks; it uses the
  pass `up` kept. When the sign-in ends (it expired, or "Sign out everywhere"), the apps stay where
  they are but connections are refused, with one line saying so, and an attached `up` shows the
  sign-in address again; once approved, the same addresses work again. A sign-in the server
  refuses is presented once, never again: it is dropped from `connect.json`, so `list` doesn't
  present it on every run either.
* **For scripts**, an API token from your account page signs in with no browser:
  `MAGICPIPES_API_TOKEN`, or `--api-token-file`. Each connection is opened with a pass that lasts
  8 hours (less if the token itself expires sooner) and ends with it, so a connection a script
  holds is cut after 8 hours at the latest, and the agent gets a new pass for the connections it
  opens after 15 minutes. Deleting the token stops new passes at once, but a pass already given
  works until it ends, up to 8 hours later: to stop someone now, sign them out everywhere, reset
  their password or disable the account. A token the server refuses isn't presented again: the
  apps stay, connections are refused, and `up` must be run again with a valid one.
* **Any computer:** it needn't be enrolled. Without `magicpipes login`, name the server with
  `--server` (and `--ca-cert` for a private CA); there the agent only reaches apps (`add` answers
  `not_logged_in`, and `status` says `"connection": "not_logged_in"`), and exits a few seconds
  after nothing is up. An agent older than the `up` command is `agent_outdated`: restart it with
  `magicpipes --upgrade --restart`. A server too old to list apps for `up` is `server_outdated`.
* **Access is checked for every connection**, and open ones close when it goes: a tag taken away,
  the user disabled, "Sign out everywhere", the tunnel removed. A tunnel you can't reach is
  `not_found`, whether or not it exists. Each person can have 64 connections and UDP clients open
  at once, shared by all the apps; UDP clients are forgotten after a minute without datagrams.
* **Until it's stopped**: the apps stay up while `up` runs, also with none left (one shared with
  you later appears). Ctrl+C (or the terminal closing, or `up` being killed) has the agent take
  them away. They also go when the agent stops (`agent stop`, which says so, `"up_stopped": true`
  with `--json`; `up` then ends with
  `agent_unavailable`). A new agent taking over (`magicpipes --upgrade`) carries them on: a
  connection open finishes on the agent before, `up` attaches to the new one, and nothing is
  interrupted. Where there's no take-over (Windows, or an agent run in the foreground), upgrading
  means restarting the agent, which takes them away like `agent stop`, attached or `--detach`, and
  says so: run `up` again afterwards.
* **`--detach`** returns once the apps are up and leaves the agent reaching them until
  `magicpipes down`, for scripts (with `--no-admin` for now).
* **`magicpipes list`** and **`magicpipes status`** show both halves: what you publish and what you
  reach. `list --json` has the apps where `up` put them under `up` (`{"server", "domain",
  "signed_in", "as", "since", "apps"}`); while nothing is up, `up` is `null` and `apps` lists what `up`
  would reach, as the server says (`{"server", "domain", "apps": [{"name", "kind", "hostname",
  "online", "port", "title"}]}`, or `null` when it couldn't ask). `status --json` says whether it's
  up under `up` (`{"server", "since", "apps", "attached", "detached", "admin", "signed_in",
  "signed_in_until", "as"}`, or `null`): `signed_in_until` is when the pass in use ends (`null`
  when signed out), and `as` whom the list is for. The text of `status` says nothing about `up`
  while nothing is up. An agent reaching apps isn't idle (`agent stop --if-idle`).
* **`magicpipes down`** (from another terminal) has the agent take the apps away, and answers once
  their names, addresses and listeners are gone; it also clears what a killed agent or helper
  left, asking for administrator rights only then. With nothing up and nothing left, it says so
  and succeeds. `--json`: `{"stopped", "pid", "cleared"}` (`pid` is the agent's). One `up` runs at
  a time for each user; a second is refused (`busy`).
* **Its limits:** it is for a personal computer, not a shared one: anyone else who signs in to
  this computer can use the apps' addresses, as yours (as with `ssh -L`). Two accounts on one
  computer running `up` at the same time take each other's names and addresses away. Once
  disconnected, a name means what it meant before: `db.t.example.com` resolves on the internet to
  the server again. On macOS and Windows, a port an app doesn't use answers with this computer's own programs
  that listen on every address (`ssh db.t.example.com` reaches this Mac's own sshd if Remote Login
  is on); on Linux, the redirect table refuses those ports at once (a TCP connection is reset, and
  sending a UDP datagram fails). Programs that ask a DNS server directly (`dig`, `nslookup`) don't
  see the names. Administrator rights refused, or a helper that couldn't start, is
  `admin_unavailable`.
* The audit log records approvals (`connect.approve`) and use (`tunnel.connect`, once a minute at
  most per person and tunnel).
* **`magicpipes connect`**, which reached one app at a time before, is retired: it says to use
  `magicpipes up <name>` (with `--no-admin` for a port of its own, as `connect --local` gave).

### `add` semantics

* The local service must already be accepting connections. The agent tries `127.0.0.1` and then
  `::1`; `--host` picks another local address, and `--unix` a socket.
* **Idempotent:** running `add <port>` again for a port that already has a tunnel returns the
  existing tunnel (`"created": false`) after re-verifying it. `add <port> --name X` reuses
  tunnel `X` if it already points at that port, and fails with `name_conflict` if it points
  elsewhere. A name owned by another agent fails with `name_taken`, and so does one that
  someone else's tunnel had until it was removed in the last 30 days.
* Readiness: the command succeeds only after (1) the local port answers, (2) the agent is
  connected and authenticated, (3) the server has installed the route, (4) the certificate for
  the hostname is ready, and (5) an HTTPS request to the public URL came back from your
  application through this tunnel. The probe is `GET <--probe-path>` (default `/`); any
  application status (200, 401, 404, ...) counts. If the app accepts the connection but sends
  no HTTP response (WebSocket-only servers), the probe retries as a WebSocket upgrade.
* `--timeout` (default 120 s) bounds the whole operation, including certificate issuance. If it
  fails, nothing is printed on stdout except a JSON error with `--json`, the exit code is
  nonzero, a tunnel created by this command is removed again, other tunnels are not touched,
  and an agent started by this command exits if it has nothing else to do.
* A slow certificate (`tls_timeout`) does not stop the server: it keeps trying in the
  background, so rerunning `add` later usually succeeds at once.
* **Checks:** after that, the server checks the tunnel's app on its own once a minute, through
  this machine: `GET <--probe-path>` on an HTTP tunnel (any answer counts), the banner of an SSH
  server, the greeting of a VNC server, the answer of an RDP one, and for other ports that the
  machine reached the app. Two failures in a row open a "Check failing" alert. `--no-check` turns
  them off for the tunnel; running the same `add` without it turns them back on. The tunnel's
  page shows the last check.
* **Other origins:** a private HTTP tunnel refuses unsafe requests and WebSocket handshakes from
  pages of other origins ("Changes from other sites are refused", above). `--allow-cross-site`
  lets them through for the tunnel; running the same `add` without it refuses them again.

### JSON output and exit codes

`--json` prints exactly one JSON document on stdout. Progress lines go to stderr (`-q` silences
them).

```json
{
  "id": "tn_abc123",
  "name": "bright-otter",
  "public_url": "https://bright-otter.t.example.com",
  "target": "http://127.0.0.1:8080",
  "status": "ready",
  "background": true,
  "created": true
}
```

A tunnel whose certificate comes from one of the server's own certificate authorities also has
`"authority": "exhub.internal"`, that CA's domain.

`"visibility"` (in `add --json`, `list --json` and the API's tunnel and Apps JSON) is `"public"`,
`"protected"` or `"private"`, as [Public, protected and private](#public-protected-and-private)
says; in 0.3.0 and earlier a protected tunnel read `"private"`. A website reached only through `up` also
has `"up_only": true`. In `up --json` and under `up` in `list --json`, a website that has no name
there (`--no-admin`, `--no-names`) has `"needs_name": true` beside its `address` and `port`, and one
whose certificate is from a server authority has `"authority"`, that authority's domain.

On failure:

```json
{ "error": { "code": "tls_failed", "message": "certificate provisioning failed.\n...", "step": "tls" } }
```

| Exit | Codes | Meaning |
|---|---|---|
| 0 | | Success (for `add`: verified ready) |
| 1 | `internal`, `invalid_request`, `bad_request`, `protocol`, `busy`, `install_failed`, `rate_limited`, `invalid_server`, ... | Unexpected error, or a request that can't be served as it is |
| 2 | | Invalid command-line usage |
| 3 | `not_logged_in`, `unauthorized`, `invalid_enrollment_token`, `config_error`, `forbidden`, `unauthenticated`, `admin_unavailable`, `domain_not_approved` | Enrollment, credentials or local configuration; for `magicpipes up`, administrator rights refused or not set up, or the server's domain not approved on this computer |
| 4 | `local_unreachable`, `invalid_port`, `invalid_host`, `invalid_directory`, `invalid_command`, `invalid_socket`, `spawn_failed` | Nothing listening locally, `--serve` directory missing, `--unix` path not a socket or refused, or `--shell` program not found |
| 5 | `server_unreachable`, `agent_unavailable`, `agent_start_failed`, `agent_not_running`, `agent_protocol`, `agent_outdated`, `mail_failed` | Cannot reach server or agent, or the running agent (or, for the server, the machine's magicpipes) is too old for the request |
| 6 | `name_conflict`, `name_taken`, `email_taken`, `tag_unknown`, `public_not_allowed`, `invalid_name`, `limit_reached`, `not_found`, `port_unavailable`, `kind_mismatch`, `ports_disabled`, `ssh_disabled`, `ssh_key_taken`, `server_outdated`, `unsupported`, `invalid_cidr`, `mail_not_configured` | Naming/registry, the server cannot give out that port, or the server needs a newer version |
| 7 | `tls_failed`, `tls_timeout` | Certificate not ready |
| 8 | `probe_failed` | Public URL did not reach the application |
| 9 | `release_unreachable`, `release_invalid`, `upgrade_not_possible`, `upgrade_failed` | `--upgrade`: no release to be read, one whose signature or checksum doesn't match (nothing installed), an install that can't replace itself (a package manager or a container owns it, its directory isn't writable, or the build trusts no release key), or a new version that didn't take over (the old one carries on, its binary back) |
| 129, 130, 143 | | `magicpipes up` stopped by SIGHUP, Ctrl+C or SIGTERM before the apps were up (128 and the signal's number, as a shell reports it); stopped once they are up, `up` exits 0 |

`name_conflict`: one of your own tunnels already uses the name for another target. `name_taken`:
another machine's agent owns it, or it is kept for whoever had it until lately. `busy`: the local agent is in the middle of a conflicting operation.
`rate_limited`: too many failed attempts from this client, or a machine added, changed and removed
tunnels too often within a minute (try again shortly). `limit_reached`: a limit per machine or per
member (tunnels, ports, new hostnames a day). Codes are listed in
`crates/magicpipes-core/src/error.rs`; new ones may appear in later versions, so treat an unknown
code like `internal`.

Pages the server generates for public traffic say which of these it was in an `x-magicpipes-error`
header, so a script can tell them from the application's own answers:

| HTTP | Code | Meaning |
|---|---|---|
| 400 | `bad_host`, `bad_uri` | The request's host or address is malformed |
| 404 | `tunnel_not_found` | No tunnel has this address |
| 405 | `method_not_allowed` | `CONNECT` isn't supported |
| 421 | `misdirected_request` | The request names a different host than its TLS connection |
| 502 | `agent_offline` | The machine serving the tunnel isn't connected |
| 502 | `tunnel_inactive` | The agent no longer serves this tunnel |
| 502 | `local_unreachable`, `upstream_error`, `bad_upstream` | The application couldn't be reached, broke off, or sent an invalid answer |
| 503 | `agent_busy` | The agent's connections are all full (224 each), or this visitor has 64 open; try again shortly |
| 504 | `upstream_timeout` | The application didn't answer in time |

### Start the agent when you sign in

The agent starts when a command first needs it, so after a restart a machine's tunnels stay down
until someone runs one. On Windows, one command has it start each time you sign in:

```sh
magicpipes agent install             # no administrator rights, no password
magicpipes agent install --dry-run   # print the task and the command that makes it; change nothing
magicpipes agent uninstall           # a running agent keeps running
```

* It makes a task in the system's Task Scheduler, named `MagicPipes agent` and sixteen characters
  that stand for your account and home. At your sign-in the task runs `magicpipes agent start` as
  you, without elevation and without a window, on battery too. The agent it starts is the one any
  command would start: the same home, log, `agent stop` and `--upgrade`, and it takes up the tunnels
  it had.
* If this machine is enrolled and no agent is running, `install` starts it at once, through the
  task, so you see the task work. On a machine not enrolled yet it only makes the task.
* Run again, it changes only what differs and says so (`"changed": false`): run it again after
  moving the program, or to switch back on a task someone disabled.
* `--json` prints `installed`, `changed`, `task`, `runs` (the task's command line), `enrolled` and
  `started`; `uninstall` prints `removed` and `task`. With `--dry-run` both print `dry_run`,
  `installed`, `task` and `commands`, and `install` also `changed`, `runs` and `files` (the task as
  XML). If the scheduler refuses, the error is `install_failed` with what it said.
* The task carries `MAGICPIPES_HOME` when the command has it, and nothing else of the environment:
  where `MAGICPIPES_SOCKET` or `MAGICPIPES_CONFIG` is set, `install` refuses (`invalid_request`),
  since the agent started at sign-in would be another one.
* It starts when **you** sign in, not when the computer starts: for tunnels that must be up with
  nobody signed in, that is the system agent, which isn't built yet
  ([roadmap](docs/ROADMAP.md#system-install-an-agent-that-outlives-its-users)).

On Linux and macOS the command isn't built yet and says so (`unsupported`): use a service manager.

### The system agent: tunnels that start with the computer

For sites that should be up whoever is signed in, or nobody: an agent that belongs to no person.
Built for Windows so far. With administrator rights **only the tests in CI have run it** (Windows
Server 2022), and nobody has restarted a computer with it (see the
[roadmap](docs/ROADMAP.md#system-install-an-agent-that-outlives-its-users), 16c): try it on a
machine you can afford to before you rely on it. In a terminal opened as administrator:

```sh
magicpipes agent install --system              # what it does is below
magicpipes --system login --server https://mp.example.com:8443 --token <enrollment token>
magicpipes --system add 8080 --name shop --public
magicpipes --system list                       # every command takes --system
magicpipes agent install --system --dry-run    # print each step; needs no rights, changes nothing
magicpipes agent uninstall --system            # its state stays unless --purge
```

* **It runs as Local Service**, an account of Windows' own that can't sign in, from when the
  computer starts: a task in the Task Scheduler named `MagicPipes system agent`. It has no
  administrator rights. It reaches local ports as any account does, and files that account may read.
* **`install --system`** makes `C:\ProgramData\MagicPipes` for its state, open to administrators, the
  system and Local Service and nobody else; copies the program to
  `C:\Program Files\MagicPipes\magicpipes.exe`, where only administrators can replace it; makes the
  task; and starts the agent if it is enrolled. Run again, it changes only what differs, and
  `--json` says what (`changed`, `home`, `program`, `task`, `runs`, `allow_shell`, `enrolled`,
  `started`). A folder someone else made at that place is taken only if it is empty; otherwise
  `install` refuses and says to look at it (`install_failed`).
* **Only administrators give it commands.** `--system` on any command means that agent, and
  needs a terminal opened as administrator (`admin_unavailable`, exit 3, otherwise); with no
  system agent installed it says so (`not_found`). Your own agent and the system agent run side by
  side, each with its own identity on the server; `magicpipes status` without `--system` says in
  one line that there is a system agent (`"system_agent": true`) and shows none of its tunnels.
* **Its tunnels come back by themselves** after a restart of the computer. `--system agent stop`
  stops it until the next restart or the next command that needs it. If it ever ends by itself,
  nothing starts it again before then: Windows restarts a service, not a task (a true service is
  later on the roadmap).
* **No terminals unless you say so:** `add --shell` on the system agent is refused (`forbidden`)
  unless it was installed with `--allow-shell`, since nobody sits behind that account.
  `magicpipes up` isn't for it at all (`unsupported`).
* **Its log** is `C:\ProgramData\MagicPipes\agent.log` (`magicpipes --system agent logs`).
* **Upgrading:** `magicpipes --system --upgrade` from the copy in `Program Files` replaces it;
  then `magicpipes --system agent stop` and `agent start`, a gap of a second or so. Or put a new
  program anywhere and run `agent install --system` from it, which copies it and restarts the agent.
* Other services that run as Local Service on the same computer could read its state; an account
  of its own would need a password kept somewhere, which this doesn't do.

### Run the agent under a service manager

```ini
# ~/.config/systemd/user/magicpipes.service
[Service]
ExecStart=/usr/local/bin/magicpipes agent run
Restart=on-failure
[Install]
WantedBy=default.target
```

The CLI talks to whichever agent holds the lock: a supervised `agent run` and CLI-started
agents can't both run, because only one agent per `MAGICPIPES_HOME` can exist.

### In a container or Kubernetes

`docker build --target agent -t magicpipes-agent .` builds an image of the agent alone (releases can
also push it to a registry: [CI and releases](#ci-and-releases)). It runs `magicpipes agent run`
set up by its environment:

```bash
docker run -d -v magicpipes-agent:/data -e MAGICPIPES_SERVER=https://mp.example.com \
  -e MAGICPIPES_TOKEN=mpe_… -e MAGICPIPES_TUNNELS="80 --host shop --name shop --public" \
  -e MAGICPIPES_HEALTH_LISTEN=9090 magicpipes-agent
```

* **`MAGICPIPES_TUNNELS`** (or a file named by `MAGICPIPES_TUNNELS_FILE`) declares the tunnels, one
  per line, written as the arguments of `magicpipes add`, each with a `--name` or `--hostname`. At
  each start the agent adds them, trying again while an app is still starting, and removes those it
  served that aren't declared any more. A wrong line stops it, naming the line.
* **`MAGICPIPES_HEALTH_LISTEN`** answers `/livez`, and `/readyz` once it's connected and serving
  every declared tunnel (503 until then, saying what it waits for).
* **The first start enrolls** with `MAGICPIPES_SERVER` and `MAGICPIPES_TOKEN`, keeping the identity
  in `/data`. In Kubernetes, keep `config.json` as a Secret instead and point `MAGICPIPES_CONFIG` at
  it.

* **`MAGICPIPES_INGRESS_CLASS=magicpipes`** serves the cluster's Ingress objects of that class as
  tunnels, one per host, as they come and go, and writes each one's public hostname to its status.
  A backend is a Service in the Ingress's own namespace, reached at its cluster IP (a headless one
  by its name); `ExternalName` Services are refused. Whoever may create Services there decides what
  they reach, endpoints they write themselves included, so limit that with RBAC and network policy.

These are read only by `agent run` in the foreground. [docs/KUBERNETES.md](docs/KUBERNETES.md) has a
gateway Deployment, a sidecar, and replicas: several copies of one machine serving side by side,
once **Replicas** is on for it (its page in the UI, or `PATCH /api/v1/agents/{id}`).

### Upgrading magicpipes

```bash
magicpipes --upgrade --check     # what's available
magicpipes --upgrade             # move to it without dropping a connection
```

`--upgrade` downloads this platform's binary from the latest release, checks its signature and
checksum, runs it, and puts it in place of this machine's `magicpipes`, keeping the old one beside
it (`magicpipes.old`). A new agent then starts from it and takes over from the running one, which
finishes what it's serving first: visitors notice nothing. `--upgrade --restart` does the take-over
alone (after installing a binary yourself), and `--upgrade --rollback` puts back the binary the last
upgrade replaced. An agent started with `agent run` (a service, a container) isn't taken over: put
the new binary in place, then restart it, or pull the new image. The take-over needs Linux or macOS;
on Windows, `magicpipes agent stop` and start it again (which disconnects `magicpipes up`).

**Upgrades the server asks for.** `magicpipes --upgrade --allow-remote` lets whoever manages the
machine on the server ask it to upgrade, from its page in the UI or the API: the agent then reads
the latest release from its own source (`MAGICPIPES_RELEASE_SOURCE`, else the project's), checks the
signature itself, and installs nothing else, so the server can only ask. It takes one ask a minute
at most; after an upgrade that fails and is rolled back, the next ask waits 10 minutes, then twice as
long after each further failure (up to a day), until the agent restarts or upgrades. Off unless you
turn it on; `--deny-remote` turns it off again.

#### After 0.5.0 (not yet released)

* **Server first, then the machines,** as always; each still works with the other's 0.5.0. The
  protocol is 18 and the database is 0.5.0's.
* **Restart each agent** after upgrading it where there is no take-over (Windows: `magicpipes
  agent stop`, then any command): `add --private` on a machine and `add --web` say
  `agent_outdated` to an agent still running from 0.5.0.
* **`--private` on `--ssh`, `--rdp` and `--vnc`** was refused without a private hostname. It now
  makes the machine [private](#public-protected-and-private): reached only through `magicpipes up`,
  with no entry at the SSH gateway and no page in the browser. It needs this release on both
  sides (`server_outdated`, `agent_outdated` otherwise). Machines already made are untouched.
* **A private SSH machine needs no `[ssh]` gateway,** under the server's own domain or a private
  name: 0.5.0 answered `ssh_disabled` for one at a private name on a server without a gateway.
* **Going back to 0.5.0:** a machine made private is a protected one to a 0.5.0 server, which
  would hand it to the gateway and the pages again. An agent of this release doesn't register
  it there and shows why; remove it and add it again as `--protected` to use it with that server,
  and don't run a 0.5.0 agent for it.
* **New:** [`add <port> --ssh --web`](#a-terminal-this-machine-serves) and `add <port> --vnc
  --web`: a machine's terminal or desktop as a website of its own, protected or private, which
  the agent serves. No server setting, and any server version serves it.
* **Fixed on Windows:** `--upgrade` could end on `upgrade_not_possible`, "being used by another
  process", when something held the new binary open for a moment; nothing was changed, and a
  second try worked. It waits up to a second now. And `login` or `agent install` could return a
  moment before the agent's pid file was there.

#### From 0.4.0 to 0.5.0

* **In any order.** The protocol (17) and the database are 0.4.0's: a 0.4.0 server works with
  0.5.0 machines and a 0.5.0 server with 0.4.0 ones, and a server goes back to 0.4.0 as it came.
  On Linux and macOS nothing changes; `magicpipes agent install` and `uninstall` are new and say
  `unsupported` there.
* **On Windows, restart the agent** after upgrading it: `magicpipes agent stop`, then any command.
  Windows has no take-over, and `magicpipes up` says `agent_outdated` to an agent still running
  from 0.4.0.
* **`magicpipes up` on Windows** needed `--no-admin` in 0.4.0. Without it, it now gives each app
  its usual port and its name, and has Windows ask for administrator rights for the names (User
  Account Control); `up --no-names` asks nothing. With `--no-admin` each app is now at its own
  address (`127.77.x.y`) where it was at `127.0.0.1`, at a port of its own as before: the list and
  `--json` say where.
* **The agent on Windows is for its account alone.** Its pipe admits that account, the system and
  administrators, and its state folder (`.magicpipes`, or `MAGICPIPES_HOME`) is closed to everyone
  else at the first command. A state folder that can't be closed (a drive without permissions,
  another account's folder) is refused, where 0.4.0 used it: set `MAGICPIPES_HOME` to a folder of
  your own. Another account that used your agent through `MAGICPIPES_SOCKET` no longer can.
* **New on Windows:** `magicpipes agent install` starts the agent each time you sign in, and
  `magicpipes agent install --system` installs [one that starts with the
  computer](#the-system-agent-tunnels-that-start-with-the-computer). A new error code,
  `install_failed` (exit 1), is theirs.

#### From 0.3.0 to 0.4.0

* **The server first, then the machines.** A 0.3.0 agent keeps working with a 0.4.0 server. A
  0.4.0 `magicpipes` refuses with `server_outdated`, before anything is registered, to ask a 0.3.0
  server for a private website, and `magicpipes up` needs a 0.4.0 server.
* **The database moves on** at the server's first start (migrations 22 and 23: private names and
  private websites). `magicpipesd --upgrade` backs it up into `<data_dir>/backups` first; otherwise
  back up the data directory yourself. 0.3.0 can't open the migrated database, so
  `--upgrade --rollback` to it stops before handing over; going back means 0.3.0 with that backup,
  and losing what changed since.
* **`add --private` on a website now means only through `magicpipes up`**, and behind a sign-in is
  `--protected`, which 0.3.0 doesn't know. A `--tag` alone, or nothing where the machine's default
  isn't public, means protected in both. Tunnels that exist keep their level. [Public, protected and
  private](#public-protected-and-private) has the details.
* **`add --ssh`, `--rdp` or `--vnc` with `--private`** is refused unless `--hostname` puts it at a
  private name: under the server's own domain these are protected. (Versions after 0.5.0 take it.)
* **`"visibility"` reads `"protected"`** where it read `"private"` (a website, SSH or a desktop
  behind a sign-in), in `add --json` and `list --json` and in the API. Scripts that compare the word
  need changing.
* **Declared tunnels, before upgrading their agent** (`MAGICPIPES_TUNNELS`, the Ingress annotation
  `magicpipes.io/visibility`): `--private` (or `private`) on a website makes it reached only
  through `up` after the upgrade, and a `MAGICPIPES_TUNNELS` line with `--ssh`, `--rdp` or `--vnc`
  and `--private` is refused, which stops the agent from starting, so its other tunnels are down
  too. What works in both versions: drop `--private` (keep or add a `--tag`), and say `--protected`
  once the agent is on 0.4.0.
* **`magicpipes connect` is retired:** it says to use [`magicpipes up`](#private-ones-with-magicpipes-up).
* **Rolling an agent back to 0.3.0** while `magicpipes up` runs on it is refused (0.3.0 has no
  `up`): run `magicpipes down` first.

### Connections to the server

The agent holds 4 connections to the server, and the server spreads its tunnels' traffic across
them. Each carries up to 224 requests or connections at once, so an agent carries up to 896; one
visitor (an address, or a /64 for IPv6) still gets at most 64 of them. If one connection drops, the
others go on serving while it reconnects. `magicpipes status` shows how many are open.

* **More or fewer:** `MAGICPIPES_CONNECTIONS=8` in the agent's environment (for a container or a
  service), or `"connections": 8` in `config.json`; 1 to 8. A busy gateway wants more, a laptop is
  fine with the default.
* **The server decides how many it keeps** (`agents.max_connections`, 4 by default, 8 at most),
  since each may make the server hold up to 128 MiB on its way there (its receive window), and about
  56 MiB more for visitors who read slowly (up to 256 KiB for each of its 224 public streams). An
  agent asking for more goes on with what's allowed, and asks again every few minutes. One that
  reconnects before the server has noticed its old connections are gone (after a network change, up
  to `[agents] session_timeout_secs`, 45 s) keeps trying, and `magicpipes status` says why.
* An agent opens more than one only to a server that keeps them together (`magicpipesd` with
  protocol 9). Older servers get one, as before.

### Local files and environment

| | |
|---|---|
| `MAGICPIPES_HOME` | State directory (default `~/.magicpipes`, mode 0700): `config.json`, `tunnels.json`, `connect.json`, `addresses.json`, `agent.sock`, `agent.lock`, `agent-start.lock`, `agent.pid`, `agent.log` |
| `MAGICPIPES_SOCKET` | IPC endpoint override: Unix socket path (limited to ~104 bytes), or a named pipe name (`\\.\pipe\...`) on Windows. On Unix, put it in a directory only you can write to: the CLI ignores a socket another user owns or serves, and `--upgrade` only ever replaces the binary it was run as |
| `MAGICPIPES_TOKEN` | Enrollment token for `login`, and for `agent run`'s first start (or `MAGICPIPES_TOKEN_FILE`) |
| `MAGICPIPES_SERVER`, `MAGICPIPES_CA_CERT`, `MAGICPIPES_AGENT_NAME` | `login`'s `--server`, `--ca-cert` and `--name`; with a token, `agent run` enrolls with them at its first start |
| `MAGICPIPES_CONFIG` | Read `config.json`, the machine's identity, from this file instead (a Kubernetes Secret) |
| `MAGICPIPES_TUNNELS`, `MAGICPIPES_TUNNELS_FILE` | Tunnels `agent run` serves, one per line as `add` arguments ([containers](#in-a-container-or-kubernetes)) |
| `MAGICPIPES_HEALTH_LISTEN` | `agent run` answers `/livez` and `/readyz` here: a port, or `address:port` |
| `MAGICPIPES_INGRESS_CLASS`, `MAGICPIPES_INGRESS_NAMESPACE` | `agent run` serves the cluster's Ingress objects of this class (in this namespace) as tunnels ([Kubernetes](docs/KUBERNETES.md#ingress)) |
| `MAGICPIPES_KUBE_DIR` | Where the Kubernetes service account's `token` and `ca.crt` are (default `/var/run/secrets/kubernetes.io/serviceaccount`) |
| `MAGICPIPES_API_TOKEN` | API token for `up`, instead of signing in in a browser |
| `MAGICPIPES_LOG` | Agent log filter, e.g. `debug` |
| `MAGICPIPES_CONNECTIONS` | Connections the agent holds to the server, 1 to 8 (default 4, or `connections` in `config.json`) |
| `MAGICPIPES_RELEASE_SOURCE` | Where `--upgrade` reads releases from (`release.json` and its signature) instead of the project's latest GitHub release |
| `MAGICPIPES_PROBE_ADDR` | Testing: connect readiness probes to this IP instead of resolving DNS |

---

## 4. Management API

All endpoints except `enroll`, the CLI's sign-ins (`device`, `passes/device`) and the agent
endpoint require `Authorization: Bearer <token>`: an admin token, or a user's API token, which can
do what its user can do; `connect` takes a connect pass instead, and `apps` takes either. Endpoints for administrators
answer `403 forbidden` to members.

| Method | Path | |
|---|---|---|
| GET | `/api/v1/status` | Server version, base domain, counts |
| GET | `/api/v1/tunnels` | `{"tunnels": [...]}` |
| GET | `/api/v1/tunnels/{id or name}` | One tunnel |
| PATCH | `/api/v1/tunnels/{id or name}` | `{"title", "description"}`: how it looks in Apps; a field left out stays, `null` or `""` clears it; returns `{"tunnel"}` |
| DELETE | `/api/v1/tunnels/{id or name}` | 204; the owning agent is notified and stops serving it; 404 if absent |
| GET | `/api/v1/agents` | Enrolled agents and connection state (`connections`: how many are open; `version`: the connected agent's release; `remote_upgrade`: its user lets the server ask it to upgrade) |
| POST | `/api/v1/agents/{id}/upgrade` | 202; asks the machine to upgrade itself, which it does only if its user allowed it (`magicpipes --upgrade --allow-remote`, else 409 `upgrade_not_possible`); whoever manages it may ask |
| GET | `/api/v1/server/upgrade` | Administrators: `running`, `latest`, `newer`, `security`, `notes`, `checked_at`, `why_not` (why the server can't upgrade itself, if it can't) and `last` (how the last upgrade went); `?check=true` asks the release source first |
| POST | `/api/v1/server/upgrade` | Administrators: 202 `{"id"}`; starts upgrading to the latest release, as the Settings page does; follow it with GET |
| DELETE | `/api/v1/agents/{id}` | 204; revokes the credential, closes the session, deletes its tunnels; 404 if absent |
| POST | `/api/v1/enrollments` | 201 `{"enrollment_token", "expires_in_secs"}`; optional body `{"owner_user_id"?, "tags"?, "allow_public"?, "default_private"?}`; `tags` only for a service agent (no owner). Members may enroll only their own machines |
| POST | `/api/v1/enroll` | Exchange an enrollment token for agent credentials (used by `login`) |
| GET | `/api/v1/me` | `{"kind": "admin_token"}` or `{"kind": "user", "user": {...}}` |
| GET | `/api/v1/shared` | Tunnels you can reach but don't manage (`name`, `public_url`, `kind`, `visibility`, `owner_email`) |
| GET | `/api/v1/apps` | `{"domain", "as", "apps": [...]}`: everything you may open, as Apps shows it: `name`, `title`, `description`, `kind`, `category` (`web`, `files`, `terminal`, `desktop`, `port`), `url` (what opens it in a browser) or `command` (what to copy: for a private TCP or UDP tunnel, or anything on a private name, its address; such an app has no `url`), `needs_link`, `status` (`ok`, `offline`, `app_unreachable`, `port_closed`), `mine`, `visibility`, `owner_email`, `reach` (whether `magicpipes up` reaches it), `port` (where it does, when the app has one) and `host` (its hostname: `<name>.<domain>`, or a [private name](#your-own-hostnames), whose first label needn't be the name; only for a client that sends `X-MagicPipes-Protocol: 16` or more, and for one that sends less or nothing, `reach` is `false` for an app on a private name; a [private website](#your-own-hostnames) has `reach: true` and `port` 443 for a client that sends 17 or more, and `reach: false` for one that sends less). `domain` is the base domain; `as` is whom the list is for (the account's email; left out for the admin token). Takes an API token or a connect pass (used by `up`), and answers with `X-MagicPipes-Protocol` |
| PATCH | `/api/v1/agents/{id}` | `{"tags"?, "replicas"?}`; a service agent's tags (administrators); `replicas`: several runs of the machine may serve at once, each the tunnels it registered (whoever manages it). Turning it off keeps the newest run |
| GET | `/api/v1/tags` | `{"tags": [{"name", "description", "access", "created_at"}]}` (administrators; personal tags not listed) |
| POST | `/api/v1/tags` | 201; body `{"name", "description"?, "access"?}` (`access` defaults to true; `user:` names are reserved) |
| PATCH | `/api/v1/tags/{name}` | `{"access": bool}`: whether it grants access |
| GET | `/api/v1/tag-rules` | `{"rules": [{"id", "source", "source_name", "claim", "value", "tag", "holders", "only_through", "created_at", "bound_ids"}], "sources": [{"issuer", "name", "kind"}]}` (administrators). `bound_ids`: the GitHub organization id (`"2"`) or organization and team ids (`"2/7"`) a GitHub rule holds to since its first matching sign-in, `null` before |
| POST | `/api/v1/tag-rules` | 201 `{"rule"}`; body `{"source", "claim"?, "value", "tag"}`: `source` is a source's `issuer`, or `*` with a domain as `value` for an address's domain. At most 500 |
| DELETE | `/api/v1/tag-rules/{id}` | 204; whoever held its tag only through it loses it |
| DELETE | `/api/v1/tag-rules/{id}/binding` | 204; a GitHub rule holds to no ids again, and whoever held its tag only through it loses it; the next matching sign-in binds it |
| DELETE | `/api/v1/tags/{name}` | 204; removes it from every user, agent and tunnel |
| GET | `/api/v1/hostnames` | `{"hostnames": [{"hostname", "owner_user_id"?, "owner_email"?, "agent_id"?, "agent_name"?, "tunnel"?, "tunnels"?, "tls", "authority"?, "created_at"}]}` (administrators: all; others: those assigned to them), and `"private": true` for a [private](#your-own-hostnames) one, whose `tls` is `none`. A wildcard (`*.example.com`) lists the tunnels under it in `tunnels`, and `tls` is the worst of theirs; `authority` is the `[[tls.authorities]]` domain whose CA issues its certificates |
| POST | `/api/v1/hostnames` | 201; body `{"hostname", "owner_user_id"? \| "agent_id"?, "private"?}` (exactly one of the first two; administrators). `hostname` is an exact name or a wildcard `*.domain`; `private` (default `false`, set now or never) makes it reached only through `magicpipes up` |
| DELETE | `/api/v1/hostnames/{hostname}` | 204; deletes the tunnels it allowed |
| GET | `/api/v1/held-names` | `{"held_names": [{"name", "hostname", "holder_user_id"? \| "holder_agent_id"?, "holder_email"?, "holder_agent_name"?, "was_private", "released_at", "held_until"}], "total"}`: names of removed tunnels kept for whoever had them, the 500 removed latest (administrators) |
| DELETE | `/api/v1/held-names/{name}` | 204; releases a kept name, so anyone may take it and it may be public (administrators) |
| GET | `/api/v1/authorities` | `{"authorities": [{"domain", "made_here", "not_after", "fingerprint", "pem"}]}`: the server's own certificate authorities (`[[tls.authorities]]`), for devices to trust; any signed-in caller |
| POST | `/api/v1/device` | Starts a browser-approved `magicpipes login` (used by the CLI) |
| POST | `/api/v1/device/poll` | Its result: `pending`, `approved` (with `enrollment_token`, or for `up` a `pass` and `expires_at`), `denied` or `expired` |
| POST | `/api/v1/passes` | 201 `{"pass", "expires_at"}`: a connect pass for 8 hours, or until your API token expires if that is sooner, for the token's user (used by `up`) |
| POST | `/api/v1/passes/device` | Starts a browser-approved sign-in for `magicpipes up`; body `{"machine"}` |
| POST | `/api/v1/probes` | `{"kept": n}`; body `{"results": [{"tunnel", "ok", "said"?}]}`, at most 200: what `magicpipes probe` found from outside. Results for tunnels you don't manage are left out |
| GET | `/api/v1/connect/{name}` | With a connect pass: `{"name", "kind", "online"}` for a private TCP or UDP tunnel, an SSH machine, a remote desktop or a [private website](#your-own-hostnames) you can reach, else 404; with `Upgrade: magicpipes-connect/1`, a connection to it (used by `up`): for a website, TLS to its hostname inside, then HTTP/1.1 |
| GET | `/api/v1/users` | `{"users": [...]}`: every account for administrators, your own for members |
| POST | `/api/v1/users` | 201 `{"user", "password"?}`; body `{"email", "display_name"?, "role"?, "password"?, "sign_in"?}`. Without `password` one is generated and returned once. `"sign_in": "sso"` makes an account with no password, which the first single sign-on through a provider with `link_by_email` (or the proxy) opens; `400 invalid_request` with a `password`, or where no provider would open it. `409 email_taken` if the email has an account |
| GET | `/api/v1/users/{id}` | One user |
| PATCH | `/api/v1/users/{id}` | `{"role"?: "admin" \| "member", "disabled"?: bool, "tags"?: [...]}`; role and status not for your own account |
| POST | `/api/v1/users/{id}/password` | `{"password", "enrollment_tokens_deleted", "ssh_keys", "machines"}`: a new generated password the user must change; ends their sessions, revokes their API tokens and deletes their unused enrollment tokens. `ssh_keys` and `machines` are what stays and still acts as them, each with `created_at`, to review |
| DELETE | `/api/v1/users/{id}/password` | `{"user"}`: removes the password, so they sign in only through single sign-on; ends their sessions, keeps their API tokens. `404 not_found` if they have none; `400 invalid_request` where no single sign-on would reach them |
| DELETE | `/api/v1/users/{id}/tokens` | `{"revoked": n}`: revokes all of a user's API tokens (your own, or anyone's for an administrator) |
| GET | `/api/v1/users/{id}/access` | `{"ssh_keys", "machines"}`: a user's SSH keys and machines, each with when it was added (administrators) |
| DELETE | `/api/v1/users/{id}/ssh-keys/{key}` | 204; deletes one of a user's SSH keys, and connections using it end (administrators). A machine goes with `DELETE /api/v1/agents/{id}` |
| GET | `/api/v1/invitations` | `{"invitations": [...]}`, newest first (administrators) |
| POST | `/api/v1/invitations` | 201 `{"invitation"}`, once the mail server has taken the message; body `{"email", "display_name"?, "role"?, "tags"?}`. Replaces any invitation for that address. `409 email_taken`, `409 mail_not_configured`, `502 mail_failed` |
| POST | `/api/v1/invitations/{id}/resend` | `{"invitation"}`: sends it again with a new link, for another 7 days. The old link stops working once this one has gone out |
| DELETE | `/api/v1/invitations/{id}` | 204; its link stops working |
| GET | `/api/v1/tokens` | Your API tokens (never their secrets) |
| POST | `/api/v1/tokens` | 201 `{"api_token", "token"}`; body `{"name", "expires_in_days"?}`; the secret is returned once; at most 20 per user |
| DELETE | `/api/v1/tokens/{id}` | 204 |
| GET | `/api/v1/ssh-ca` | `{"public_key"}`: the certificate authority browser terminals log in with, for sshd's `TrustedUserCAKeys`; `ssh_disabled` (409) without a gateway |
| GET | `/api/v1/ssh-keys` | Your public keys for the SSH gateway |
| POST | `/api/v1/ssh-keys` | 201 `{"ssh_key"}`; body `{"public_key", "name"?}`; `invalid_ssh_key` (400), `ssh_key_taken` (409), or `limit_reached` (409) past 20 |
| DELETE | `/api/v1/ssh-keys/{id}` | 204; connections using it end |
| GET | `/api/v1/audit?limit=N` | `{"entries": [{"at", "actor", "action", "resource", "detail"}]}`, newest first |
| GET | `/api/v1/agent/connect` | Agent transport (HTTP upgrade); not for humans |

User object: `id`, `email`, `display_name`, `role`, `has_totp` (signing in with their password also
takes a code), `disabled`, `disabled_reason` (only `idle`, when
`disable_idle_after_days` did it rather than an administrator: their next single sign-on enables it
again), `must_change_password`,
`has_password` (false for someone who only signs in with single sign-on), `has_single_sign_on`
(they have signed in through a provider or the proxy; false with no password either means the
account waits for its first single sign-on), `email_verified` (they
proved the address is theirs), `tags` (assigned), `rule_tags` (given by tag rules now), `personal_tag`,
`created_at`, `last_login_at`.

Invitation object: `id`, `email`, `display_name`, `role`, `tags`, `invited_by` (a user's id or
`admin-token`), `created_at`, `expires_at`, `expired`. Never its code.

Agent object: `id`, `name`, `connected`, `remote_addr`, `connected_at`, `protocol` (the connected
agent's protocol version), `owner_user_id`, `owner_email`, `tags` (what it publishes with: its owner's, or a service agent's own),
`allow_public`, `default_private`, `replicas` (several runs may serve at once), `runs` (runs connected
now: more than one only with replicas), `connections` (across them), `last_seen_at`, `tunnels`, `created_at`.

Tunnel object: `id`, `name`, `hostname`, `public_url`, `target`, `agent_id`, `visibility`,
`tags` (the owner's personal tag included), `access` (private: the tags that let people in), `status`
(`connected` / `disconnected` / `error` = local app unreachable or too slow on the last request, or failing its last check), `tls`
(`ready` / `pending` / `failed`), `tls_error`, `created_at`, `requests`, `upstream_errors`,
`last_request_at`, `checks` (does the server check it), `check_path` (HTTP: what a check requests).
Errors: `{"error": {"code", "message"}}`.

Tunnels are created by agents, not through the API: the target is a port on the agent's
machine, and only the agent may decide what it connects to.

### Health and history

The **Health** page leads with one line on what's wrong, if anything, then lists tunnels (requests,
failures by cause, response time) and machines (connections, round trip, reconnects), those in
trouble first, and only the certificates that failed or expire within 14 days. A tunnel's page
charts its requests, failures and response times, and a machine's page its round trips and
connections, over the last 15 minutes (by 10 seconds) or 24 hours (by 5 minutes). People see their
own machines and tunnels; administrators see everything.

The server samples every 10 seconds. The last day is in memory, and 5-minute slots are kept in the
database for `[monitoring] history_days` (7 by default, up to 30), which adds "Last 7 days" (and,
at 30, "Last 30 days") to the charts and brings the last day back after a restart.

**Checks.** Once a minute (`[monitoring] check_interval_secs`) the server checks each tunnel's
app through its machine, as a visitor's request reaches it, unless the tunnel was added with
`--no-check` or `[monitoring] synthetics = false`. The check is marked `User-Agent:
MagicPipes-Check` and `X-Magicpipes-Probe: check`, so an app can leave it out of its logs. A
tunnel whose machine is offline isn't checked: that has its own alert. When the app can't be
reached, the machine says why (refused, timed out, a missing socket, permissions, a changed
certificate), and the tunnel's page and the alert say it too. These checks start where
the server is, so they can't see a problem in DNS or a firewall in front of it.

**From outside.** `magicpipes probe` checks the public address of each tunnel you manage from
wherever it runs, the way a visitor reaches it: through DNS, firewalls, a proxy in front of the
server, and the certificate visitors get. HTTP tunnels get `GET <--probe-path>` (any answer counts)
and public TCP ports have to connect; other kinds go through the management address or the SSH
gateway rather than an address of their own, and tunnels with `--no-check` are left alone, as are
those reached only through `magicpipes up` (`"up_only": true` in the tunnel list), whose address
answers nobody outside on purpose; the server ignores results for them. It reports to the server,
and the tunnel's page shows the last result. Run it on another network, on a schedule, with an API
token:

```sh
# crontab on a machine outside the server's network
*/5 * * * *  MAGICPIPES_API_TOKEN=tok_... magicpipes probe --server https://example.com:8443 --quiet
```

`magicpipes probe web db` checks only those; `--no-report` only prints what it finds; `--json` prints
`{"results": [{"tunnel_id", "name", "url", "ok", "said"}], "reported"}`. It exits with 8
(`probe_failed`) when a check failed, and `--quiet` prints only those. A report counts for an alert
for an hour, so a probe that stops running doesn't leave one open for long.

**Alerts.** Rules judge every sample, and an alert opens once a problem shows on two samples in a
row and closes after three fine ones. Open alerts lead the Health page, show as a count beside
Health in the navigation, and sit at the top of the tunnel's or machine's page. People see those
about their own machines and tunnels; administrators see all of them.

| Alert | When |
|---|---|
| Offline | A machine with tunnels has been offline over 2 minutes |
| Fewer connections | A machine has held fewer connections than it had for 5 minutes |
| Slow round trips | 95% of a machine's round trips in 5 minutes took over 500 ms |
| Reconnecting often | More than 5 reconnects in an hour |
| Agent out of date | The machine's agent speaks an older protocol than the server |
| Couldn't reach app | Over 5% of at least 20 requests in 5 minutes (serious) |
| Certificate failed | Ordering or renewing a tunnel's certificate failed (serious) |
| Certificate expiring | Within 14 days; serious within 3 |
| New certificates nearly used up | A machine used over 80% of `max_new_certificates_per_day` |
| Ports nearly used up | Over 90% of the `[ports]` range is in use |
| Key changed | A browser terminal or desktop refused a machine's changed key, in the last day (serious) |
| Check failing | The server's last two checks of a tunnel's app failed (serious) |
| Unreachable from outside | The last two reports from `magicpipes probe` said its address failed (serious) |

**Alert email.** With [email](#email) set up, each person chooses on their Account page what alerts
they get by email: none (the default), those about their own machines and tunnels (for an
administrator, service agents' and the server's too), or, for administrators, every alert. Messages
go only to a confirmed address. The first change waits 30 seconds for what comes with it, and nobody
gets more than one message every 10 minutes; each lists what opened, got worse or closed since the
last.

**Webhooks.** Administrators add webhooks under **Settings → Alert webhooks**. Each alert that opens,
gets worse or closes is posted at once to every webhook, as JSON:

```json
{
  "event": "opened",
  "text": "Opened: Check failing, web. The last 2 checks failed: Couldn't reach the app: connection refused by 127.0.0.1:3000. https://example.com:8443/tunnels/tn_abc",
  "alert": {
    "id": "al_x7Qe…",
    "rule": "check_failing",
    "title": "Check failing",
    "severity": "bad",
    "subject": "tunnel:tn_abc",
    "name": "web",
    "detail": "The last 2 checks failed: Couldn't reach the app: connection refused by 127.0.0.1:3000.",
    "opened_at": "2026-11-11T14:05:10Z",
    "closed_at": null,
    "url": "https://example.com:8443/tunnels/tn_abc"
  },
  "server": "https://example.com:8443",
  "sent_at": "2026-11-11T14:05:10Z"
}
```

`event` is `opened`, `worse`, `closed`, or `test` from **Send test**. Slack, Mattermost and Google
Chat show `text` as it is; for Discord, add `/slack` to the end of its webhook address. Each request
has `X-MagicPipes-Event` and `X-MagicPipes-Signature: sha256=<hex>`, the HMAC-SHA256 of the body
under a secret shown once, when the webhook is added. The address has to be HTTPS (or HTTP to the
server's own machine), redirects aren't followed, and a delivery is tried three times, over about a minute.
The Settings page shows how each webhook's last delivery went, and only the address's host, since
an address like Slack's is a secret itself. Up to 10 webhooks.

Alert email and deliveries waiting to go are kept in memory, so a restart loses them. For other
systems, scrape `/metrics`.

### Metrics for Prometheus

`GET /metrics` on the management host answers administrators, with a bearer token (the admin token
or an administrator's API token) or signed in, in Prometheus' text format. Counters start at zero
when the server starts.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: magicpipes
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/magicpipes-token   # an administrator's API token
    static_configs:
      - targets: ["mp.example.com:8443"]
```

| Metric | |
|---|---|
| `magicpipes_agent_up{agent_id, agent}` | 1 while the machine's agent is connected, for every enrolled machine |
| `magicpipes_agent_connections`, `magicpipes_agent_data_streams` | Its connections to the server, and the streams open on them (idle pooled ones included) |
| `magicpipes_agent_ping_seconds{connection}` | Round trip on each connection, timed every 15 seconds behind its traffic; missing after a ping went unanswered |
| `magicpipes_tunnel_info{tunnel, kind, hostname, agent_id}` | One per tunnel; the others carry just `tunnel` |
| `magicpipes_tunnel_up` | 1 while its machine's agent is connected |
| `magicpipes_tunnel_requests_total` | HTTP requests and port connections passed to the agent, failed ones included |
| `magicpipes_tunnel_failures_total{cause}` | Those that failed before the app answered: `agent_offline`, `local_unreachable`, `upstream_timeout`. An app's own errors, such as a 500, aren't counted |
| `magicpipes_tunnel_refused_total` | Turned away with `agent_busy`: the machine or the client had no streams left |
| `magicpipes_tunnel_response_seconds` | Histogram of the time to the response's headers, or for a port connection to the machine's go-ahead |
| `magicpipes_tunnel_bytes_total{direction}` | `to_app` and `from_app`: HTTP bodies, and everything through a port, WebSocket, the SSH gateway or `up`. Browser terminals and desktops aren't counted yet |
| `magicpipes_tunnel_last_request_time_seconds` | Its last request or connection, in Unix time |
| `magicpipes_certificate_ready{hostname}`, `magicpipes_certificate_expiry_time_seconds` | Each HTTP tunnel's certificate, and the management host's |
| `magicpipes_ports{state}` | `total` in the `[ports]` range, and `used` |
| `magicpipes_alerts_open{severity}` | Alerts open on the Health page: `warn` and `bad` |
| `magicpipes_build_info{version}`, `magicpipes_start_time_seconds` | |

Alerts to start from: `magicpipes_agent_up == 0` for 5 minutes,
`increase(magicpipes_tunnel_failures_total[5m]) > 0`, and
`magicpipes_certificate_expiry_time_seconds - time() < 14 * 86400`.

---

## 5. Troubleshooting

| Symptom | What to check |
|---|---|
| `local_unreachable` (exit 4) | Is the app running? `curl http://127.0.0.1:<port>`. If it only listens on another address, pass `--host`. The tunnel's page shows why the machine couldn't reach it, from its last check: refused, timed out, a missing socket, permissions, or a changed certificate. |
| `server_unreachable` | `magicpipes status` shows the last connection error. Check that port 8443 is reachable and the server URL matches `management.hostname`. |
| `unauthorized` | The agent credential was revoked or the server database was reset: run `magicpipes login` again. |
| `tls_failed` | `ACME challenge could not be completed`: port 80 must reach `magicpipesd` for `<name>.<base_domain>` (wildcard DNS correct? firewall?). Look at the server log and the tunnel's `tls_error` in the UI/API. After a failure the hostname is not retried for `failure_backoff_secs`. |
| `tls_timeout` | The CA is slow. The order continues in the background; rerun `add` shortly. |
| `probe_failed` ... "not through this tunnel" | The public hostname resolves somewhere else: check the `*.<base_domain>` DNS record. |
| Browser shows a MagicPipes 502 page | `agent_offline`: the agent is stopped or disconnected (`magicpipes agent status`). `local_unreachable`: the agent is up but the app is down. |
| Dev servers reject the Host header (Vite: "Blocked request") | The original `Host` (the public hostname) is preserved. Allow it in the dev server (e.g. Vite `server.allowedHosts`). |
| Agent logs | `magicpipes agent logs -f`, or `magicpipes agent run` in the foreground with `MAGICPIPES_LOG=debug`. |

---

## 6. Development

```bash
cargo test --workspace     # unit tests + end-to-end tests (real processes, dev CA, loopback)
cargo clippy --workspace --all-targets
scripts/smoke-test.sh target/release   # quick end-to-end check of built binaries
```

To measure a change against a baseline, on macOS or Linux (see
[`scripts/bench`](scripts/bench/README.md)):

```bash
scripts/bench/build.sh base origin/main
scripts/bench/build.sh new
scripts/bench/compare.sh base new
```

### CI and releases

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs on every push to `main` and every
pull request: clippy and the test suite on Linux, macOS and Windows, `cargo deny
check`, and a build of both images from the `Dockerfile` (the server, and `--target agent`),
each of which then runs its binary's `--version`. Images are built, never pushed. A push or pull
request that changes only documentation (files under `docs/`, and Markdown files anywhere) doesn't
run it: no build or test reads them.

The test suite runs in three jobs per OS at once: the trust suite (`--test trust`), the e2e suite
(`--test e2e`), and the rest (every package's unit tests, `--test flood` and the doc tests) with
clippy. The rest job first checks that every test target is named by one of the three, so a new
file under `crates/*/tests/` fails CI until it's added to the `tests:` lines of `ci.yml`.

On Windows one more job runs the two end-to-end tests that need administrator rights, which a
runner's account has: the system agent installed for real, and `magicpipes up` writing names to the
system's hosts file. The Windows jobs were added on 2026-12-23, after the suites passed on a
Windows 11 machine by hand, and pass on the runner (Windows Server 2022) since 2026-12-24. The
tests that need an SSH server to connect to are left out on Windows: the tests' own is Unix's
`sshd`.

[`.github/workflows/release.yml`](.github/workflows/release.yml) runs when a GitHub release is
published:

1. clippy and the test suite on Linux and macOS;
2. a release build for each of the four targets above, each on its own OS (native ARM64
   runners for Linux ARM64);
3. `scripts/smoke-test.sh` against each build on that OS: real server with a dev CA, login,
   `add`, a public HTTPS request through the tunnel, `agent stop`;
4. the server and agent images for `linux/amd64` and `linux/arm64`, made from those same Linux
   binaries (`docker/Dockerfile.release`, `scripts/release-images.sh`), the amd64 ones run once;
5. if all of that passed, the four archives, the bare binaries, `SHA256SUMS` and the manifest
   `--upgrade` reads are attached to the release: `release.json`, listing each binary's address
   and SHA-256, and `release.json.sig`, its Ed25519 signature;
6. then, if a registry is set up (below), the images are pushed as `<repository>/magicpipes` and
   `<repository>/magicpipes-agent`, tagged with the version and, unless it's a pre-release,
   `latest`.

To publish, bump the `version` in `Cargo.toml` on `main` (binaries compare it with the release's
to decide whether to upgrade), then create a GitHub release with the tag `v` and that version, such
as `v0.2.0`, on a commit from `main`. The workflow refuses tags without the `v`, tags that aren't on
`main`, and tags that don't match `Cargo.toml`. Release notes that contain `[security]` mark it as a
security fix. The toolchain is pinned to Rust 1.99.

Everything the workflows and the Dockerfiles fetch by name is pinned: an action by the commit its
tag pointed to, with the tag in a comment (`actions/checkout@11d5960… # v4`), and an image by tag
and digest (`alpine:3@sha256:…`). A tag can be moved to other code; a commit or a digest can't. The
jobs that build what a release ships restore no build cache. A pin never moves by itself, so a fix
to an action or a base image arrives only when someone moves its pin. To move one, look up what its
tag points to now:

```bash
git ls-remote https://github.com/actions/checkout 'refs/tags/v4' 'refs/tags/v4^{}'   # an action
docker buildx imagetools inspect alpine:3                                            # an image
```

For an action, take the line ending in `^{}` if there is one, else the only line; for an image,
take `Digest`. Read what changed (`https://github.com/<owner>/<action>/compare/<old>...<new>`), put
the new value wherever the old one stands (`grep -rn <old> .github Dockerfile docker`), and try it
with a dry run (below) before the next release. `dtolnay/rust-toolchain` is pinned to a commit of
its `1.99` branch (`refs/heads/1.99`), which also decides the exact Rust release (1.99.1).

To try all of it first, choose **Run workflow** on the workflow's page under Actions: a dry run
runs the same tests, builds, smoke tests and images, and publishes and pushes nothing.

The images go to the registry named by the `release` environment's variable `IMAGE_REPOSITORY`
(such as `registry.gitlab.com/your-group/magicpipes`), signed in with its secrets
`IMAGE_REGISTRY_USERNAME` and `IMAGE_REGISTRY_PASSWORD`. Use a token that can only push to that
one place, such as a GitLab project deploy token with `read_registry` and `write_registry`.
Without `IMAGE_REPOSITORY`, a release pushes no images and says so.

The manifest is signed in the `publish` job, which runs in a GitHub environment named `release`
holding the secret `MAGICPIPES_RELEASE_KEY`. To set it up once, run `scripts/release-key.sh`, which
makes the key with OpenSSL, add the public key it prints to `RELEASE_KEYS` in
`crates/magicpipes-core/src/release.rs`, and store the private key as that secret. Binaries
install only releases signed by a key they were built with, so the workflow also refuses a key
that isn't in that list. Whoever controls the repository can therefore ship an upgrade.
On your own machine, `cargo test --workspace` and `scripts/smoke-test.sh <bin dir>` check a build
for that platform.

The end-to-end tests in `crates/magicpipes-cli/tests/e2e.rs` start real `magicpipesd` and
`magicpipes` processes and cover HTTP, streaming, WebSockets, the UI, the API, agent and server
restarts, upgrades without downtime (from a signed release they serve themselves), removal,
concurrent startup, authentication failures and certificate failures. An
ACME test against [Pebble](https://github.com/letsencrypt/pebble), with real HTTP-01
validation, is ignored by default because it needs Docker; the doc comment on
`acme_with_pebble` has the setup commands.

Further reading:

* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): design decisions, library choices, limitations,
  and the production acceptance test.
* [skills/magicpipes/SKILL.md](skills/magicpipes/SKILL.md): instructions for AI coding agents.

Workspace layout:

```text
crates/magicpipes-core     wire protocol, yamux driver, names, secrets
crates/magicpipes-server   magicpipesd: control/ (registry), data/ (proxy), certs/, mgmt/, gateway.rs
crates/magicpipes-cli      magicpipes: CLI commands, client.rs (agent lifecycle), agent/ (session, forward, ops, serve, shell)
```

## License

MIT ([LICENSE](LICENSE)). For the web terminal, both binaries embed xterm.js and its
fit and unicode11 addons (MIT, © the xterm.js authors) and Symbols Nerd Font Mono from Nerd Fonts
(MIT, © Ryan L McIntyre); their licenses ship as `LICENSE-xterm.js`, `LICENSE-xterm-addon-fit`,
`LICENSE-xterm-addon-unicode11` and `LICENSE-nerd-fonts` in release archives. For the VNC desktop
page, both binaries embed noVNC 1.7.0, unchanged (MPL-2.0, © the noVNC authors; its `core/des.js`
is under BSD-style licenses, as its `LICENSE.txt` says) and pako (MIT); the source
is in [crates/magicpipes-core/assets/vnc](crates/magicpipes-core/assets/vnc) and at
<https://github.com/novnc/noVNC>, and the licenses ship as `LICENSE-novnc`, `LICENSE-novnc-MPL-2.0`,
`LICENSE-novnc-BSD-2-Clause`, `LICENSE-novnc-BSD-3-Clause` and `LICENSE-pako`. The management UI
uses icons from Lucide (ISC, © Lucide Contributors, with portions © Cole Bemis as part of Feather);
its license ships as `LICENSE-lucide`.

Third-party Rust dependencies are checked by `cargo deny check` against [deny.toml](deny.toml)
(permissive licenses only, no known advisories, crates.io only); CI runs it on every push.
