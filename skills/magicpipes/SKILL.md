---
name: magicpipes
description: Expose a locally running web app or WebSocket server at a public HTTPS URL with the magicpipes CLI, so you can hand the user a working link. Use after starting a dev server when the user wants to open, share or test the app from another device or network.
---

# Sharing a local app with MagicPipes

`magicpipes add <port>` publishes `http://127.0.0.1:<port>` at a public `https://` URL. It exits
0 **only after** an HTTPS request to that URL reached the app through the tunnel. The tunnel keeps
running in a background agent after the command returns, so you do not need to keep a terminal
open.

## Workflow

1. Start the app and wait until it accepts connections on its port, e.g.
   `npm run dev -- --port 5173 &`.
2. Run:

   ```bash
   magicpipes add 5173 --json
   ```

3. Parse **stdout** as one JSON document. Progress lines go to stderr; ignore them.

   ```json
   {"id":"tn_…","name":"bright-otter","public_url":"https://bright-otter.t.example.com","target":"http://127.0.0.1:5173","status":"ready","background":true,"created":true}
   ```

4. Give the user `public_url`. `visibility` is one of three words: `"public"`, anyone with the
   link can reach it; `"protected"`, they (and people with the tunnel's other `tags`; `user:…`
   tags are personal) must sign in to open it; `"private"`, only they and those people, and only
   through `magicpipes up` on their computer.

**`--private` on a website changed its meaning** in 0.4.0: in 0.3.0 and earlier it meant behind a
sign-in and now means only through `magicpipes up`. For what it used to do, use `--protected`. So:
add `--protected` to keep it to the user behind a sign-in, `--tag dev` to share it with people
holding `dev` too (only tags the user holds; still behind a sign-in), `--tag user:…` to share it
with one person (their personal tag, as the user gives it to you), `--private` for only through
`magicpipes up`, or `--public` for a link anyone can open; without any, the server applies the
machine's default. On `--tcp`/`--udp`, `--private` is as before (no public port) and `--protected`
is refused. A website, SSH machine or desktop made private can't be made protected or public by
another `add`: remove it first. With `--json`, a protected or private tunnel's `access` lists the tags that let people in
and `owner_tag` is the user's own.

Use `--name <label>` for a stable, readable hostname (`https://<label>.<base domain>`), or
`--hostname shop.example.com` for a hostname an administrator assigned to the user or this machine
(`not_found` means it isn't assigned). An assigned wildcard such as `*.exhub.internal` allows any
name one label under it (`--hostname wiki.exhub.internal`). When the JSON has `"authority":
"exhub.internal"`, the certificate is from the server's own CA for that domain: browsers warn until
that CA is installed, which the human output says where to download. `--no-verify` registers without
the certificate wait and public check (the JSON then has `"verified": false`); use it only when the
user says DNS doesn't point at the server yet (a private website has no DNS to wait for). Running
the same `add` again is safe: it returns the existing tunnel (`"created": false`).

A private website (`--private`, or any website on a private name an administrator registered,
`--hostname wiki.home.example` under a private `*.home.example`) is reached only through
`magicpipes up`: the JSON has `"visibility": "private"` and `"up_only": true`, and `public_url` is
where it opens (`https://wiki.home.example`). Tell the user it opens at that address in a browser
while `magicpipes up` runs on the computer, for them and people with its tags, with no sign-in;
from anywhere else it doesn't exist. `--public` and `--protected` are refused on a private name
(`invalid_request`), and `unsupported` means the server has no certificate for that name that
needs no public check (an administrator's to set up). `server_outdated` for `--private` on a
website means the server is too old for it: offer `--protected`. In `up --json`, such a website
without its name (`--no-admin`, `--no-names`) has `"needs_name": true`: a browser can't open it at the
address and port given, only a program told the name; `"authority"` there names the server
authority whose certificate the computer must trust.

The server then checks the app once a minute through this machine (`GET` on `--probe-path` for
HTTP, any answer counting). If the app shouldn't get those requests, add `--no-check`; running the
same `add` without it turns checks back on.

A private tunnel refuses `POST`, `PUT`, `PATCH`, `DELETE` and WebSocket handshakes that a browser
sends from a page of another origin (another tunnel or site): `403` with
`X-MagicPipes-Error: forbidden`. Its own pages, `GET`s, and clients that aren't browsers (`curl`)
are unaffected. Add `--allow-cross-site` only when the user says another site's pages must send the
app such requests (for example a front end on another tunnel calling an API); running the same
`add` without it refuses them again.

## On failure

The exit code is nonzero and stdout holds `{"error":{"code","message","step"}}`. Don't
present a URL. Act on the code:

| Exit | `error.code` | What to do |
|---|---|---|
| 3 | `not_logged_in`, `unauthorized` | The machine is not enrolled. Ask the user to run `magicpipes login --server <url>` in their terminal (they approve it in the browser), or for an enrollment token: `magicpipes login --server <url> --token <token>`. |
| 4 | `local_unreachable` | The app is not listening yet, or binds another address. Wait or fix the app, then retry; use `--host ::1` if it listens only on IPv6. |
| 4 | `invalid_socket` | With `--unix`: the path isn't a socket, or it hands over the machine or the user's keys. Ask the user; see above. |
| 5 | `server_unreachable`, `agent_start_failed` | Check `magicpipes status`; see `magicpipes agent logs`. |
| 5 | `agent_outdated` | The background agent is older than the CLI: run `magicpipes agent stop`, then the command again (the agent restarts). If the message says to upgrade magicpipes, the machine's install is too old for its server. |
| 6 | `name_conflict`, `name_taken`, `invalid_name` | Choose another `--name`, or `magicpipes remove <name>` first. `name_taken` is also the answer for a name someone else's tunnel had until it was removed in the last 30 days: choose another name. |
| 6 | `server_outdated`, `unsupported` | The server is too old for this request (for a private `--tcp`/`--udp` tunnel, or `up`). Tell the user it needs a newer `magicpipesd`. With `--unix`, `unsupported` means this machine is on Windows: use a port; from `up` without `--no-admin` on Windows with magicpipes 0.4.0 or older too: run it with `--no-admin`. From `connect`, which is retired: use `up` as its message says. |
| 3 | `domain_not_approved` | From `up`: the server's apps' names are under a domain the user hasn't approved on this computer. Show the user the domain in the message and ask; only if they agree, run the same `up` with `--domain <that domain>` (repeat it for several). Or use `--no-admin` or `--no-names`, which make no names. When only some apps are under an unapproved domain, `up` goes up without them and says so on stderr, with the command: ask the user the same way. |
| 6 | `public_not_allowed` | This machine may only publish private tunnels, or the tunnel exists already as a private one, which an `add` never makes public, or its name was a private tunnel's until lately. Retry without `--public`, or use another `--name`. Removing the tunnel and adding it again with `--public` does not work: the name stays private for 30 days unless an administrator releases it, so tell the user that. |
| 6 | `tag_unknown` | The tag doesn't exist. Ask the user which tag to use. |
| 3 | `forbidden` | The user doesn't hold that tag (or it is someone's personal tag). Retry without `--tag`, or ask the user. |
| 7 | `tls_failed`, `tls_timeout` | Certificate not ready. For `tls_timeout`, retry after ~30 s. For `tls_failed`, report the message to the user (server DNS/port 80 problem). |
| 8 | `probe_failed` | The URL did not reach the app. Report the message; if the app needs a specific path to answer, retry with `--probe-path /health`. |
| 9 | `release_unreachable`, `release_invalid`, `upgrade_not_possible`, `upgrade_failed` | Only from `--upgrade`: report the message. `release_invalid` means nothing was installed; `upgrade_not_possible` says why this install can't replace itself (a package manager, a container, a directory it can't write); `upgrade_failed` means the old version carries on. Don't work around any of them. |

`magicpipes status --json` says how many connections the agent holds to the server
(`connections`, 4 normally). If the user's service sees `agent_busy` under heavy load, a gateway
agent can hold up to 8 (`MAGICPIPES_CONNECTIONS=8` in its environment) if the server allows them.

If the app only speaks HTTPS with its own certificate (Proxmox on 8006, a NAS, a router), add
`--local-https`: the agent speaks TLS to it and keeps the certificate it shows (`local_certificate`
in the result). If requests later fail with `local_unreachable` because the app got a new
certificate, run the same `add` again; `replaced_certificate` says which one it replaced. Tell the
user when that happens.

If the app listens on a Unix socket rather than a port (macOS and Linux), use
`magicpipes add --unix /run/app.sock --json`; the rest works the same, and `target` is
`unix:<path>`. Connections reach the socket as the user, so its file permissions don't protect it:
prefer `--private`. `invalid_socket` means the path isn't a socket, or is one that hands over the
machine or the user's keys (Docker's, an SSH agent's). Only pass `--allow-sensitive-socket` if the
user asked for that exact socket after being told what it gives away.

To reach this machine's sshd through the server, use `magicpipes add 22 --ssh --json`. It is
protected (`--public` is refused), and `public_url` is the `ssh -J` command to give people. They
also need a public key on their account, and the machine's own `authorized_keys` still applies.
With `--private` (also on `--rdp` and `--vnc`; needs `magicpipes` and a server newer than 0.5.0,
else `server_outdated`) the gateway and the browser don't know it: the JSON has
`"visibility": "private"` and `"up_only": true`, and `public_url` is its name and port
(`dev-box.t.example.com:22`), reached only while `magicpipes up` runs on the computer of someone
it's shared with. `ssh_disabled` means the server has no
gateway: tell the user, and don't fall back to `--tcp --allow-any` unless they ask.

`magicpipes add 22 --ssh --web --json` instead publishes a terminal page the agent itself serves:
a website (`"kind": "http"`, `public_url` is its `https://` address), protected by default,
`--private` for `magicpipes up` only, never public, and needing no gateway. People it's shared
with open it and type an account. The JSON has `ssh_ca`, the agent's certificate authority: tell
the user that an account lets someone in with the line
`cert-authority,principals="<their sign-in address>" <ssh_ca>` in its `~/.ssh/authorized_keys`
(don't add it yourself unless asked: it decides who can log in). `host_key` is the machine's
host key as kept. If the machine later shows another one, sessions are refused: that is what a
reinstalled machine looks like, and also what something sitting in between looks like, so ask the
user before running the same `add` again, which keeps whatever key the machine shows then
(`replaced_host_key` says which one went). `local_unreachable` means the port isn't an SSH
server's.

To open a Windows machine's Remote Desktop in the browser, use `magicpipes add 3389 --rdp --json`
(with `--host <address>` for another machine on this network, and `--tag` for who may open it). It
is protected, as for SSH, and `public_url` is the page that opens the desktop: people sign in there, then
to Windows with its own account. Native Remote Desktop clients reach it at `<name>.<domain>:3389`
while `magicpipes up` runs on their computer (see below). Windows must have Remote Desktop turned on, or the `add` fails with
`local_unreachable`. `server_outdated` means the server doesn't know RDP tunnels yet.

For a VNC server (Linux desktops, Macs with Screen Sharing on, Raspberry Pis), use
`magicpipes add 5900 --vnc --json` the same way: protected, `public_url` is the page that
opens it, the VNC server's own password (if any) is typed there, and viewers reach it at
`<name>.<domain>:5900` while `magicpipes up` runs on their computer. `--vnc --web` instead
publishes the desktop as a website the agent serves (`"kind": "http"`, `public_url` its
`https://` address; protected, or `--private`; never public); `local_unreachable` then means the
port isn't a VNC server's. `--rdp --web` doesn't exist.

## Databases and other non-HTTP services

`magicpipes add 5432 --tcp --json` (or `--udp`) publishes a raw port. With `--private` or `--tag`, and
by default on a machine whose tunnels are private, it gets no public port: `public_url` is then its
address, `<name>.<domain>:<port>` (the app's own port), where people reach it while `magicpipes up`
runs on their own computer. (In 0.3.0 and earlier it was the command `magicpipes connect <name>`.) With
`--hostname db.home.example` (also for `--ssh`, `--rdp`, `--vnc`), it is at a private name an
administrator registered for the user or this machine: always private, reached only through
`magicpipes up` (no SSH gateway, browser terminal or browser desktop), and `--public`,
`--remote-port`, `--allow-cidr` and `--allow-any` are refused. It is named by `--name`, else the
hostname's first label if free, else a made-up name: read `name` from the JSON. `public_url` is the
hostname at the port `up` gives it: `db.home.example:5432`, or `:22`, `:3389`, `:5900` for SSH, RDP
and VNC. `server_outdated` means the server is too old for that. A public port
needs `--allow-cidr <network>` or `--allow-any`; only use `--allow-any` if the user asked for the
whole internet. A port that has a list is never widened in place (`invalid_request`, "remove it
first"): a re-add's `--allow-cidr` may only narrow it, and `--allow-any` or a wider network takes
`magicpipes remove` and a new `add` (with `--remote-port` to keep the port, if it's still free). `invalid_request` without either means this machine's default is public: ask the
user which they want.

To reach private apps from this computer (macOS, Linux and Windows), use `up` without administrator rights,
which needs no password and writes nothing outside `~/.magicpipes`. With nothing typed it reaches
every app the server says the user may open (TCP, UDP, SSH, RDP and VNC tunnels; web apps open in a
browser instead); names narrow that. With `--detach` it returns once the apps are up and the agent
keeps reaching them until `magicpipes down`:

```bash
magicpipes up db dns --no-admin --detach --json
```

It prints `{"server","domain","domains","signed_in","as","apps":[{"name","kind","address","port","host","online","title"}]}`
(`title` only when the tunnel has one; `as` is the account it reaches them as; `host` is the app's
hostname as the server gives it, such as `db.t.example.com` or a private `db.home.example`, whose
first label needn't be `name`; `up` takes either a name or a full hostname): connect each client to its app's `address` and `port` (each
app keeps them between runs). Without `--detach` it prints the same line first and stays attached
(run it in the background); stopping it, however, takes the apps away. Stopped (Ctrl+C, SIGTERM,
SIGHUP) before it printed the list, it exits 130, 143 or 129 with nothing on stdout: nothing is up
(with `--detach`, check `list --json`). A name with a port
(`db:5432`) is `invalid_name`: ports are the server's to say. `not_found` means no app by that name
is shared with the user.

The first time, it prints an approval address and code on stderr and waits up to 10 minutes: give the
user both, and they approve it in a browser on any device. With `MAGICPIPES_API_TOKEN` set (an API
token from the user's account page), it needs no approval. It needs no `magicpipes login` (give
`--server <management URL>` then). While it runs, apps shared with the user later appear and those
taken away close, each with a line on stderr, and the others carry on. When the sign-in ends,
connections are refused and `signed_in` turns `false` in `list --json` and `status --json`; an
attached `up` prints a new approval address: give it to the user.

`magicpipes list --json` and `status --json` show it under `up` (`null` when nothing is up); when
nothing is up, `list --json` shows under `apps` what `up` would reach (`null` if it couldn't ask),
and while it's up, `status --json` has `up.signed_in_until` (RFC 3339, when the pass in use ends;
`null` when signed out) and `up.as`. A refused API token is never presented again: connections are
refused and `signed_in` is `false` until you run `up` again with a valid one. Stop it with
`magicpipes down --json` (`{"stopped","pid","cleared"}`), which also works when nothing runs. Only one
`up` runs per user: `busy` means one is running already; run `magicpipes down` first if it's yours.
`agent_outdated` means the running agent is older: run `magicpipes --upgrade --restart`, then try
again. On Windows (and with an agent run in the foreground) a restart or upgrade stops the agent,
which takes the apps away: an attached `up` ends with `agent_unavailable` (exit 5), a `--detach`
one is gone; run `up` again afterwards. `magicpipes agent stop --json` says `"up_stopped": true`
when it ended an `up` this way; `agent start` doesn't bring it back. Don't run `up` without `--no-admin` for the user: it asks for their password through `sudo`
(on Windows, at the system's prompt on their screen, which only they can answer)
to give apps names and usual ports, and the first time asks them to approve each domain those
names are under, which they should do themselves in a terminal. `admin_unavailable` means those rights were refused:
suggest `--no-admin`. On Windows `up --no-names` is the exception: it needs no administrator rights
and asks nothing, and puts each app at its own address and its usual port (`127.77.0.12:5432`),
without names; it stays attached (`--detach` needs `--no-admin`). `magicpipes connect` is retired: it only says to use `up`.

## Other commands

```bash
magicpipes list --json        # {"tunnels":[{"name","public_url","target","status"}...],"up":null,"apps":...}
magicpipes remove <name|port|socket path> # stop publishing
magicpipes status --json      # login/agent/connection state
```

In a container, `magicpipes agent run` takes its tunnels from `MAGICPIPES_TUNNELS`: one per line,
written as `add` arguments, each with `--name` or `--hostname` (for example
`8080 --name shop --public`). It removes tunnels that aren't declared any more, and keeps trying a
declared one until its app answers. `MAGICPIPES_HEALTH_LISTEN=9090` serves `/readyz` (200 once
every declared tunnel works; 503 with `waiting` entries, each a `tunnel` and an error code, until
then). The first start enrolls with `MAGICPIPES_SERVER` and `MAGICPIPES_TOKEN`. Several pods
can serve the same tunnels as copies of one machine (one identity) once replicas are on for it:
`PATCH /api/v1/agents/<id>` with `{"replicas": true}`. With `MAGICPIPES_INGRESS_CLASS=magicpipes`, the
agent serves the cluster's Ingress objects of that class instead of (or as well as) declared lines:
one tunnel per host, one path `/`, options in `magicpipes.io/*` annotations. See
`docs/KUBERNETES.md`.

After a restart of the computer, tunnels come back only once the agent runs again: with the next
command that needs it, or, on Windows, at sign-in once the user ran `magicpipes agent install`
(no administrator rights; `--json` gives `installed`, `changed`, `task`, `enrolled`, `started`;
`--dry-run` changes nothing; `magicpipes agent uninstall` takes it out). Run it only when the user
asks for tunnels that survive a restart: it changes what their account starts at sign-in. On Linux
and macOS it answers `unsupported` (exit 6).

`--system` on any command means the system agent: one that starts with the computer and belongs to
no account (Windows; `magicpipes agent install --system`, in a terminal opened as administrator).
Don't add `--system` unless the user asks for that agent: without administrator rights it answers
`admin_unavailable` (exit 3), with none installed `not_found` (exit 6), and off Windows
`unsupported`. It refuses `add --shell` (`forbidden`) unless installed with `--allow-shell`, and
`up` altogether. `magicpipes status --json` says `"system_agent": true` where one is installed.

To check whether tunnels are reachable from the internet, not just from the server, run
`magicpipes probe --json` with an API token in `MAGICPIPES_API_TOKEN` (add `--server <management
URL>` off an enrolled machine). It checks HTTP tunnels and public TCP ports the token's user manages,
from this computer, prints `{"results":[{"tunnel_id","name","url","ok","said"}],"reported"}`, and
reports to the server. Exit 8 (`probe_failed`, with an `error` in the JSON) means a check failed:
`said` gives why (DNS, refused, TLS, timeout). Run from the server's own network it proves little.

To upgrade magicpipes itself, only when the user asks: `magicpipes --upgrade --check --json` says
whether a newer release is available (`newer`, `latest`, `can_upgrade`, `why_not`), and
`magicpipes --upgrade --json` installs it (the release's signature is checked first) and has a new
agent take over without dropping a connection (`upgraded`, `from`, `to`, `pid`). Don't run
`--allow-remote`, which lets the server ask this machine to upgrade itself, unless the user asks
for exactly that. From 0.3.0 to 0.4.0, the README's "From 0.3.0 to 0.4.0" says what changes (the
server goes first; `--private` and `"visibility"` changed): tell the user before upgrading. From
0.4.0 to 0.5.0 only Windows changes ("From 0.4.0 to 0.5.0"): restart the agent after upgrading it
(`magicpipes agent stop`), and `magicpipes up` without `--no-admin` or `--no-names` opens the
system's prompt for administrator rights, which nobody answers in a script.

## Notes

* Dev servers with host checks (e.g. Vite) must allow the public hostname, for example
  `server.allowedHosts: ['.t.example.com']`, or requests get rejected by the app itself.
* WebSockets work at the same URL with `wss://`.
* Do not pass secrets from the user into URLs. Public tunnels have no access control of their
  own; private ones admit only signed-in users who share a tag with them that grants access
  (the owner through their personal tag).
