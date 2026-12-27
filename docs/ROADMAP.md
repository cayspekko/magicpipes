# MagicPipes roadmap

Milestone 1 (HTTP/WebSocket tunnels behind public HTTPS hostnames) is done; see
[ARCHITECTURE.md](ARCHITECTURE.md). This document records where MagicPipes goes next and why
each design was chosen, so the reasoning survives longer than the conversation that produced it.

The goal: whatever is running on a machine (a web app, a database, sshd, an RDP desktop, a
directory of files), one `magicpipes add` makes it reachable, both by the native client
(`ssh`, `psql`, `mstsc`) and, where it makes sense, straight from a browser.

## The model: ingress kind × local target

Milestone 1 has one tunnel shape: public HTTPS hostname → local TCP port. The new features mix
two independent choices, so the tunnel model splits into two axes:

| Ingress (how the public side looks; the server's concern) | Local target (what the agent connects to; the agent's concern) |
|---|---|
| `http`: hostname + TLS on :443 (today) | `tcp`: host:port (today) |
| `tcp`: a port allocated from a range | `unix`: a Unix socket path |
| `udp`: a port allocated from a range | `static`: a directory served by the agent itself |
| `ssh`: an entry on the SSH gateway | `shell`: a terminal the agent opens (for the web terminal) |

Any sensible combination is valid (for example HTTP over a Unix socket, or a Unix socket
behind a TCP port). The server only needs to know the ingress kind; the agent only needs to know
the local target.

The wire protocol already supports this: a server-opened stream is `ServerOpen::Data` + a status
byte + raw bytes, which does not care what the bytes are. TCP, SSH, Unix sockets and static
files all reuse it. Only UDP needs a new stream type (`ServerOpen::Datagram`).

## Feature matrix

What you expose, and every way people can reach it:

| Local service | CLI | Public HTTPS hostname | Public TCP/UDP port | SSH gateway (`ssh -J`) | Browser (management UI) |
|---|---|---|---|---|---|
| HTTP app | `add 8080` (`--local-https` for one that only speaks HTTPS) | ✅ today | ✅ TCP (optional) | — | via its hostname |
| HTTP over Unix socket | `add --unix /run/app.sock` | ✅ today | ✅ today (TCP) | — | via its hostname |
| Static files | `add --serve ./dist` | ✅ today | — | — | via its hostname (listing) |
| Any TCP service | `add 5432 --tcp` | later (TLS SNI routing on 443) | ✅ today (TCP); private: `magicpipes connect` | — | — |
| Any UDP service | `add 53 --udp` | — | ✅ today (UDP); private: `magicpipes connect` | — | — |
| SSH | `add 22 --ssh` | with `--web`: a terminal page of its own (agent-side SSH client), protected or private | ✅ TCP (`add 22 --tcp`) | ✅ today | 🖥 terminal (server-side SSH client); 📁 files over SFTP (planned) |
| Shell (no sshd) | `add --shell [-- prog]` | ✅ today (terminal page) | — | — | 🖥 via its hostname (agent-side pty) |
| RDP | `add 3389 --rdp` | — | ✅ TCP (`add 3389 --tcp`); native clients through `magicpipes connect` | — | 🖥 desktop (IronRDP), today |
| VNC | `add 5900 --vnc` | with `--web`: a desktop page of its own (served by the agent), protected or private | ✅ TCP (`add 5900 --tcp`); native viewers through `magicpipes connect` | — | 🖥 desktop (noVNC), today |
| SPICE (QEMU VMs) | `add 5900 --spice` (planned) | — | ✅ TCP today (`--tcp --private`); remote-viewer through `magicpipes connect` | — | 🖥 later, maybe (spice-html5) |

`--host somehost` (and a `host:port` positional shorthand) works on every row except static
files and shell, so an agent can publish services elsewhere on its LAN.

What the server can read:

| Path | Server sees plaintext? |
|---|---|
| HTTPS hostname | yes (it terminates TLS, as today) |
| TCP/UDP port, SSH gateway | no, unless the service itself is plaintext |
| Browser terminal / desktop | yes, unavoidably; this also makes session recording possible |

## CLI shape

Everything stays under `add`, following the existing convention (positional port, `--host`,
`--name`, `--json`):

```text
magicpipes add 8080                          # http (unchanged)
magicpipes add --serve ./dist                # static files
magicpipes add --shell -- htop               # web terminal (read-only; --write needs the #k= link)
magicpipes add --unix /run/app.sock          # http over a unix socket
magicpipes add 5432 --tcp --allow-any        # → tcp://example.com:65307
magicpipes add 53 --udp --allow-any --host 10.0.0.2  # → udp://example.com:65311
magicpipes add 22 --ssh                      # → ssh -J example.com:2222 <name>
magicpipes add 3389 --rdp --host win-box     # → port + browser desktop
```

`--remote-port N` requests a specific port inside the range. JSON output gains `kind` and
`public_port`, and `public_url` becomes `tcp://…`, `udp://…` or the `ssh -J …` command.

## Static files (`--serve`)

A built-in file server, in the spirit of miniserve.

- Runs **inside the agent**: when the server opens a stream for a static tunnel, the agent runs
  hyper's HTTP/1 server directly on that stream. No local port is opened, and the server needs
  no changes (it is an ordinary HTTP tunnel to the server).
- GET/HEAD only, `Range` requests, `ETag`/`Last-Modified` with conditional requests,
  content types from the file extension, `index.html` for directories.
- Safe defaults for the public internet: read-only, no uploads, dotfiles hidden and refused,
  symlinks that resolve outside the root refused, `nosniff`.
- Directory listing is on by default (as in miniserve) with a warning on stderr;
  `--no-list` turns it off. The listing uses the management UI's theme, with file-type icons,
  sorting, open-in-browser for media/PDF/text, and select-all + bulk download as a streamed
  `.tar.gz`.
- Later: `--spa` (unknown paths serve `index.html`), `--auth`, zip as a second archive format.

## TCP and UDP ports

How ngrok does it, for comparison: `ngrok tcp 22` gives `tcp://0.tcp.ngrok.io:14523`. The
hostname is shared (DNS for the edge fleet) and the port alone is the routing key. The port is
random and changes on every reconnect unless you pay for a reserved address. The agent's
connection is multiplexed (muxado) and each TCP connection becomes a new stream with a header
naming the tunnel, the same shape as our `ServerOpen::Data`. ngrok requires a card on file for
TCP endpoints because raw ports attract abuse; it offers IP restrictions; it has no UDP.

**Shipped** as `add --tcp` / `add --udp` (see ARCHITECTURE.md, "Port tunnels"). It follows the
design below with two differences: non-HTTP tunnels keep their `<name>.<base_domain>` hostname
row (names stay unique across kinds; the hostname is never routed or certified), and readiness
is two steps: the server's check of the path to the local service must pass, while this
machine's connection to the public port only warns when it fails (some networks cannot reach
their own public address). The PROXY protocol (v1/v2) is supported for servers behind a TCP
load balancer.

Our design:

- Server config `[ports] range = "65300-65355"`; a port allocator in SQLite (`tunnels` gains
  `kind` and `public_port`, unique on (kind, port); `hostname` becomes optional so non-HTTP
  tunnels never order certificates).
- Ports are **stable per tunnel name** (re-adding the same name returns the same port), unlike
  ngrok's rotation; rotation exists to stop free users squatting, which does not apply to a
  self-hosted server. `--remote-port N` requests a specific one.
- A listener manager diffs the published route table and binds/unbinds ports (still data
  plane: no database on the connection path). A tunnel's port stays bound while its agent is
  offline, and connections are closed immediately, so nothing else can take the port.
- Ready = the server opened a stream end-to-end and received `STREAM_OK`, so the agent really
  reached the local target.
- Raw ports have no TLS or authentication at the gateway: `--allow-cidr` from the start.
- UDP: one stream per client address, length-prefixed datagrams, idle timeout, flow cap per
  tunnel. Fine for DNS, syslog and game lobbies; poor for WireGuard or VPNs (TCP-over-TCP
  meltdown under loss), which will be documented. Readiness cannot be verified
  (`"verified": false`).
- Docker: publishing a large port range starts one `docker-proxy` per port; the compose file
  should use `network_mode: host` for this.
- Later: a `tls` ingress that routes raw TLS connections by SNI on :443 without consuming a
  port (Postgres, MQTT, any TLS-speaking service). The data plane already reads SNI.

## SSH gateway

**Shipped** as `add --ssh` (see ARCHITECTURE.md, "SSH gateway"). It follows the design below, except
that keys are added on the Account page or through the API, since a `magicpipes ssh-key add` would let a
stolen agent token add keys; and the gateway itself writes the `~/.ssh/config` entries
(`ssh -p 2222 host config`), since it knows what a person can reach and the CLI on their machine doesn't.
Only Ed25519 and ECDSA keys so far. The SSH web terminal is done too, with option 2 below (the server
is the certificate authority, and it is also the SSH client): see ARCHITECTURE.md, "Browser terminals".

The original idea was "the key decides which machine you reach, and the server mirrors the
client's ssh commands". That cannot be done transparently: the key only appears during user
authentication, after the key exchange, when the session is already with the gateway. Mirroring
would mean terminating SSH, logging into the target with the gateway's own credentials and
replaying shell/exec/sftp/port-forwards (the sshpiper model): buildable, but the server would
see every session in plaintext and hold credentials for every machine.

Instead, `magicpipesd` runs a **jump host** on :2222 (`russh`) that only:

1. authenticates the user's key, GitHub-style (`ssh_keys` registry, keys granted to agents or
   tunnels; `magicpipes ssh-key add ~/.ssh/id_ed25519.pub` or the UI), and
2. accepts `direct-tcpip` channels for a tunnel name and pipes them into a stream to the agent,
   which connects to the local sshd.

```text
ssh -J example.com:2222 dev-box
```

`magicpipes ssh-config` prints `~/.ssh/config` entries so plain `ssh dev-box` works. The
inner SSH session is end-to-end between the client and the real sshd, so scp, rsync, sftp, git,
port forwarding and agent forwarding all work, and the target's `authorized_keys` still
applies; the gateway sees only ciphertext. A plain `ssh -p 2222 example.com` (no `-J`) gets a
"your hosts are … use `ssh -J …`" message and is disconnected.

## Browser access: one relay, many uses

Every browser feature except the SSH terminal is the same server piece: authenticate the UI
user, then pipe a WebSocket into a tunnel stream.

| Feature | Browser side | Server side | Agent side |
|---|---|---|---|
| VNC desktop (**done**: `add --vnc`) | noVNC (MPL-2.0) | plain relay | TCP to the VNC server |
| SPICE desktop (later, maybe) | spice-html5 (LGPL-3.0) | a relay per channel; TLS per channel for TLS-only servers | TCP to the SPICE server |
| RDP desktop (**done**: `add --rdp`) | IronRDP compiled to WASM | relay + the TLS step of the RDP handshake (RDCleanPath, as in Devolutions Gateway), which lets it read the session (below) | TCP to the RDP server |
| Shell terminal (**done**: `add --shell`) | xterm.js (MIT), served by the agent | none: an ordinary tunnel WebSocket | pty (`portable-pty`, ConPTY on Windows) |
| SSH terminal (**done**) | xterm.js | SSH client (`russh`) through the tunnel | TCP to sshd |
| SSH files (planned) | a file list, upload and download | SFTP client (`russh-sftp`) through the tunnel (below) | TCP to sshd |

### Web terminal: build, don't embed ttyd

ttyd is a standalone C program (libwebsockets, libuv, xterm.js), not a library. It starts a
command on the machine it runs on. Embedding it gains nothing:

- It already works with MagicPipes today: `ttyd -p 7681 bash` then `magicpipes add 7681`.
  This will be documented as the zero-effort option.
- It cannot use the SSH tunnel; it would have to run on the server and start `ssh` there, so
  the server would hold credentials anyway.

Our own is small: xterm.js over a WebSocket, with two back ends (SSH terminal and agent shell,
table above). The agent shell is effectively a remote shell, so it must be opted into per tunnel
and never on by default.

The agent shell shipped first, as `magicpipes add --shell [-- program]`, without waiting for
users: the agent serves the xterm.js page and the WebSocket on the tunnel's own hostname (like
`--serve`, no server change), and every session runs its own copy of the program (the ttyd
model). It is read-only unless added with `--write`; a writable tunnel has a secret key that
travels in the URL fragment (`#k=…`, never sent in HTTP requests) and is checked by the agent
before anything is spawned. Once users exist, the management UI can list shell tunnels and open
them for logged-in users with grants instead of a link. Later: `--shared` (everyone watches one
session, like tmux), and a key for read-only terminals.

### Touch-friendly terminal

The terminal page renders on a phone, but using a shell there is hard: the on-screen keyboard
has no Esc, Tab, Ctrl or arrows, covers the prompt, and swipes do not scroll. Planned, in the
page only (no agent or server change), and shared by the SSH web terminal later:

- a key bar above the on-screen keyboard (Esc, Tab, Ctrl and Alt as sticky modifiers, arrows,
  `|`, `~`, `/`, `-`, PgUp/PgDn), as in Termux and Blink;
- layout that follows `visualViewport`, so the keyboard never covers the cursor line;
- input that survives mobile keyboards: autocorrect and autocapitalize off, IME composition
  (Android keyboards send whole words) turned into plain keystrokes;
- swipe to scroll the scrollback; in full-screen programs (vim, htop) swipes become arrow keys
  or mouse wheel events;
- tap to focus and raise the keyboard, long-press to select and copy, a paste button;
- pinch to change the font size, remembered per device;
- read-only terminals keep the keyboard hidden: scroll and zoom only.

Logging in to the SSH terminal (a browser has no SSH private key):

1. Password typed into the browser: easy, but it passes through the server.
2. MagicPipes as an SSH certificate authority: the target's sshd trusts a MagicPipes CA key
   (`TrustedUserCAKeys`, an opt-in one-time change), and the server issues a 5-minute
   certificate for the logged-in UI user. This is how Teleport and Cloudflare's browser SSH work.

### Web RDP: IronRDP first, Guacamole as fallback

| Option | Notes |
|---|---|
| **IronRDP** (Devolutions, Rust, MIT/Apache) | RDP client in the browser via WASM; the server only relays and does the TLS step. Pure Rust, keeps the single scratch binary. Younger, less battle-tested. |
| Apache Guacamole (`guacd` + `guacamole-common-js`) | Very mature (clipboard, audio, file transfer), but `guacd` is a second container written in C (FreeRDP), which breaks the scratch-image model. |
| Our own RDP client | Too much protocol work. |

VNC is nearly free once the relay exists.

**What IronRDP's browser client is (checked 2026-11-09, from its source and docs).** The answers that
decide the design:

* **The server would read the session.** The browser client only connects through an
  RDCleanPath proxy: the browser sends its X.224 request over a WebSocket, the proxy completes
  TLS with the machine itself and returns the machine's certificate chain, and from then on the
  browser sends plain RDP inside the WebSocket while the proxy re-encrypts it
  (`crates/ironrdp-web/src/session.rs`; Devolutions Gateway's `rd_clean_path.rs`). That's on
  purpose, to avoid TLS in TLS. So the proxy sees the screen and the keystrokes. NLA (CredSSP)
  runs in the browser and the password reaches the machine encrypted, but the proxy sees the
  NTLM challenge and response, which can be cracked offline when the password is weak; Kerberos
  needs a KDC proxy as well.
* **Nobody checks the machine's identity.** The Gateway's TLS step accepts any certificate, and
  the browser uses the first one it's handed without checking it. Ours would keep each machine's
  certificate the first time, as browser terminals keep SSH host keys.
* **No end-to-end mode exists.** A fork of `ironrdp-web` could run rustls in WebAssembly over the
  WebSocket, leaving the server a plain relay of ciphertext, at the cost of maintaining the fork,
  TLS in TLS, slower crypto, and no TLS 1.0/1.1 servers (inferred; nothing upstream discusses it).
* **What works in the browser:** clipboard both ways (text, HTML, images, files), keyboard as
  scancodes with the machine's layout, Ctrl+Alt+Del and the Windows key, resizing, NLA with NTLM.
  **What doesn't:** audio, several monitors, reconnecting, drive redirection, H.264 and the
  graphics pipeline (EGFX). Decoding runs on the page's main thread, and an open issue has it
  freezing under fast screen updates.
* **Linux desktops are weak:** xrdp shows corrupted tiles in 16-bit color, and GNOME Remote
  Desktop refuses it, since it doesn't offer EGFX (both open issues). Windows 10/11 and Server
  2016-2025 are what Devolutions' products and Cloudflare's browser RDP (generally available since
  2025-09) run it against.
* **Maturity:** everything is 0.x; the npm packages had one release in the last 12 months; 72
  open issues, among them a server-supplied desktop size allocated without a bound and quadratic
  clipboard handling.
* **Fit here:** the crates need Rust 1.94 and the 2024 edition, which the move to 1.99 covers; the
  server needs only the small `ironrdp-rdcleanpath`, and the browser part is the npm build,
  vendored (`mgmt/assets/desktop/README`). The TLS step is a rustls client with ring that pins a
  self-signed certificate. Licenses are MIT or Apache-2.0, but the npm packages carry no license
  files. The RDP package is one 6.1 MB JavaScript file with its WebAssembly (about 4.5 MB) inlined
  as base64, plus a 129 KB Svelte web component; built here, the `.wasm` could be served on its own.
  Its page needs `'wasm-unsafe-eval'`, inline styles, `data:` images for cursors and, for the npm
  build, `data:` in `connect-src`: a page with its own CSP, as the terminal page has.
* **Decided (2026-11-09): the stock client**, trusting the server as browser SSH terminals do,
  rather than a fork that keeps the server to ciphertext. `ssh -J` and native RDP clients through
  `magicpipes connect` stay end to end. As with terminals: the session cookie, the page's origin and
  `authorize(user, Connect, tunnel)` before the WebSocket, and again on every publish; the server
  does the TLS step over the agent's ordinary data stream, so the agent changes nothing; the
  browser's RDCleanPath `destination` is ignored, since the tunnel decides where it goes; and each
  machine's certificate is kept the first time, a different one refused, like SSH host keys.
  Linux desktops stay second-class for now, where VNC (noVNC, MPL-2.0) may serve better.

### Touch-friendly desktops

Both desktop pages work on a phone only as far as tapping goes. What each client brings, checked
in the vendored builds (2026-11-09):

* **noVNC** handles touch in its core: tap is a click, two- and three-finger taps are the right and
  middle buttons, long-press and drag work, two fingers scroll, pinch zooms. What our page lacks:
  - a keyboard button that raises the phone's keyboard (a hidden input, as noVNC's own app has,
    whose input becomes keysyms);
  - the key bar planned for the terminal (Esc, Tab, sticky Ctrl, Alt and Super, arrows, F-keys);
  - zoom and pan as well as fit-to-window (`clipViewport` and `dragViewport`);
  - a layout that follows `visualViewport`, so the keyboard doesn't cover the screen;
  - the dot cursor (`showDotCursor`) where the server hides its own, and full screen.
* **IronRDP's component** handles no touch at all; it takes mouse and keyboard events only. So the
  page turns touches into mouse events itself (tap, long-press for the right button, two fingers
  for the wheel, pinch for a local zoom), or upstream gets it. Phone keyboards send text, not key
  codes (`keyCode` 229, composition), so typed text goes as Unicode key events, which the session
  supports; the key bar sends scancodes (Esc, Tab, Ctrl+Alt+Del, the Windows key). The session
  starts at the phone's size and follows rotation (Display Control is on already).

VNC first, as noVNC brings most of it; then RDP. The key bar and keyboard button are shared with
the touch-friendly terminal (phase 1c), so whichever comes first builds them.

### Files to and from a desktop

* **RDP:** IronRDP's RDP package (0.7.0) has clipboard file transfer: `RdpFileTransferProvider`,
  `initiateFileCopy` and the file-contents callbacks. Files copied on Windows can be pasted in the
  page to download, and files dropped on the page pasted into Windows. Our page turns on neither
  the clipboard (`enableClipboard`) nor a provider yet; text clipboard comes with the same switch.
  Transfers are chunked, so the server's 4 MiB message limit holds, and the server sees the files
  as it sees the session. Drive redirection (a folder in Explorer) isn't in the browser client.
  Printer redirection is (`printerName`, print-job callbacks): later, a printed page could become a
  PDF download.
* **VNC:** noVNC has no file transfer (RFB has none as standard, and TightVNC's and UltraVNC's
  extensions aren't in noVNC). Two ways, to choose when building:
  - for Macs and Linux, the SSH files page below, on the same machine's sshd;
  - a **Files** panel on the desktop page, served by the agent from a folder its user names
    (`--files <dir>` on `add --vnc` or `--rdp`), built on `--serve`'s listing plus upload. The agent
    only ever touches the folder its user configured, so the server still names a tunnel and never
    a path. This works for any desktop, Windows included, and needs upload limits (per file, per
    request, free space) and the desktop's own access check.

### Files over SSH: an SFTP browser

**Files** beside **Open terminal** on an SSH tunnel: a page that lists folders and downloads,
uploads, makes folders, renames and deletes (deleting asks first). Like the browser terminal, the
server logs in with a five-minute certificate from its own authority, naming the person by email,
and sshd maps that to an account (`AuthorizedPrincipalsFile`); then it opens the `sftp` subsystem
instead of a pty, with `russh-sftp` (3.0.1, Apache-2.0, a new dependency). A certificate for files
needs no `permit-pty`, so it carries no extensions at all.

* **Trust** is the browser terminal's: the server reads what passes. `scp` and `sftp` through
  `ssh -J` stay end to end.
* **Paths** are the person's, inside their own login, and sshd's permissions apply: the server
  passes on what they chose and never picks a path on the machine itself.
* **Bounds:** uploads and downloads stream (nothing whole in memory), with a size limit per upload
  in the server's settings, transfers per person, and timeouts. Downloads are attachments with
  `nosniff`, never rendered on the management host.
* Files opened appear in the audit log (`ssh.files`), once a minute per person and machine at most.

### SPICE: QEMU, libvirt and Proxmox virtual machines

SPICE is QEMU's remote display protocol. Unlike VNC, each channel (main, display, inputs, cursor,
audio, USB) is its own TCP connection to the same port, the main channel first, and servers often
accept only TLS. Looked into 2026-11-09, for libvirt and Proxmox.

* **Native viewers work today.** `magicpipes add 5900 --tcp --private` and `magicpipes connect`
  carry every channel, since each is just another connection, TLS included; remote-viewer then
  opens `spice://127.0.0.1:<port>`. libvirt's automatic ports change when a VM restarts, so give
  each VM a fixed SPICE port in its domain XML.
* **First, `--spice` for native viewers:** a kind like `--rdp`, private by default and listed as a
  desktop, and `magicpipes connect --open` writing a `.vv` file for the local port and starting
  remote-viewer. Proxmox hands remote-viewer a `.vv` file that goes through its `spiceproxy` (port
  3128) with a ticket that expires in about 30 seconds and names the node's own address; tunneled
  as a private TCP port, `magicpipes connect <name> --vv <file>` would rewrite the file's proxy to
  the local port and start remote-viewer at once.
* **Later, maybe, in the browser:** spice-html5, the only maintained browser client (0.3.0 from
  2020, with commits again in 2026; oVirt dropped it as slow). It's LGPL-3.0, a license new to this
  project and the owner's call. The server side is a relay like VNC's, but with one WebSocket per
  channel, the `binary` subprotocol answered, and the desktop limit counting desktops rather than
  sockets. It speaks no TLS, so a TLS-only SPICE server would need the server to do TLS per
  channel, as for RDP. It has the main, display, inputs, cursor, audio and port channels; no USB,
  files or smartcards.
* **Proxmox in the browser** goes through `--local-https` to its web UI, whose consoles are noVNC
  and xterm.js; SPICE there would need MagicPipes to hold Proxmox API credentials for its tickets.
  libvirt VMs can also offer VNC (`<graphics type='vnc'>`), which `--vnc` serves today.
* **Not Rust:** `spice-client` builds to WebAssembly but is GPL-3.0, which this project can't bundle;
  Shaken Fist's `shakenfist-spice-*` crates (Apache-2.0) are protocol and decompression pieces, months
  from a client.

### A machine's page as an app of its own (`--web`)

The pages above belong to the server: one list on the management host, opened by whoever a
machine's tags admit, with the server holding the credential (SSH) or doing the handshake (RDP).
Two things followed that people didn't expect (2026-12-26). `--private` couldn't mean for a
machine what it means for a website, since the gateway and these pages reached it anyway; and a
terminal or desktop wasn't something to share, name or keep private the way any other web app is.

* **Private machines** (15i): `add --ssh|--rdp|--vnc --private` is taken, and means what the word
  says: only through `magicpipes up`, with no gateway entry and no page. It reverses decision 15
  of PRIVATE-CLIENT.md, which refused it.
* **`add <port> --ssh --web`, `--vnc --web`** (15j): the agent serves the terminal or desktop
  page itself, as it does `--shell`'s, on a hostname of its own. To the server it is a website
  and nothing else, so tags, protected or private, hostnames, private names and `up` all apply
  with no code there. For SSH the agent, not the server, holds the authority that signs login
  certificates, and an account trusts it with one `authorized_keys` line: no root on the machine,
  and no credential for it on the server. The server still names who is asking, as it does for
  every protected website.
* **Chosen against:** a "kind" of its own with server-side support (every level and name rule
  again, for a page); caching the server's page assets at the edge (the page would still be the
  server's, and the session with it); the server's authority for the agent's terminal (the agent
  would need the server's key, or the server would again decide who logs in where).
* **RDP isn't carried:** its page needs the RDCleanPath step, which is server-side code, and a
  6 MB client. The agent stays small; `--rdp --private` with a native client covers a private
  desktop. Asked for, it would be IronRDP's connector in the agent: a decision for then.
* **Later, maybe:** the server's own terminal and desktop pages becoming these (one way to do
  each thing), once `--web` has been lived with; SFTP files on the same page.

## Prerequisite for browser access and the SSH gateway: users

Today the management UI has a single admin token. Desktops and SSH terminals in the browser
need real accounts, which also own the SSH gateway keys (the agent shell manages with its
secret link until then):

- `users` table with web login (password, OIDC, sign-in codes);
- per-user SSH keys and grants (which agents/tunnels, and whether terminal/desktop is allowed);
- an audit log of who opened which session and when; optional terminal session recording
  (asciinema format).

The design, with tag-based access in place of per-user grants, is in [USERS.md](USERS.md). Done in
phase 4, apart from terminal session recording, which is still to come.

**Passkeys.** Anyone who signs in through a provider (OpenID Connect, GitHub, an authenticating
proxy) already gets the provider's passkeys, and its policies can require them: nothing to build
here. Password accounts have sign-in codes (TOTP), which stop reused and guessed passwords but not
phishing. Passkeys for them (phase 4b) mean WebAuthn on the server, most likely written on `ring`:
the main Rust library, `webauthn-rs`, is MPL-2.0 and built on OpenSSL. They'd be bound to the
management hostname, never the base domain that tunnels share. Signing in with one needs a script
(`navigator.credentials`), so a password and code stay the way in without scripts. Tests would use
Chrome's virtual authenticator through the headless Chrome script. Worth building when people run
MagicPipes without an identity provider and ask for it.

**Accounts for single sign-on only** (phase 4c, done). Without a mail server, an administrator who
added a person always got a generated password, shown once with "they must replace it when they
first sign in": for someone who will only ever sign in with Google, a password nobody needs, to pass
on over a channel you trust. Found while moving a team's devbox onto mp.applegate.us with Google
sign-in. Built:

- On the Users page, where a provider links first sign-ins by address (`link_by_email`), a "How
  they sign in" choice: **Single sign-on only, with Google** (first, and chosen), an emailed
  invitation when there's a mail server, or **A password**, whose field shows only when chosen (CSS,
  no script). Behind the authenticating proxy everyone added there is single sign-on only. Without
  such a provider the form is as before: nothing would open the account.
- In the API, an optional `"sign_in": "sso"` on `POST /api/v1/users`; leaving it out keeps the
  generated password, so scripts are unaffected. Users carry `has_single_sign_on`.
- In the Users list, **waiting for first sign-in**, through which providers, until then.
- **Remove password** in a person's row menu and `DELETE /api/v1/users/{id}/password`, offered and
  allowed only where a provider still reaches them, with the question naming the effect ("They are
  signed out, and can then sign in only with Google.").
- The e2e test `accounts_for_single_sign_on_only`: such an account can't sign in with a password,
  opens at its first sign-in through the fake provider, and is never sent to change a password.

## Monitoring: health, history, alerts and synthetic checks

Before this, the server counted requests and "couldn't reach app" per tunnel since it started, and
knew whether each machine was connected and each certificate fine: no history, latency, error by
cause, alert, or way for a monitoring system to read any of it. Decided 2026-11-10.

* **Counting stays on the data plane** as atomics (no lock, no database on the request path):
  errors by cause (agent offline, couldn't reach app, app too slow, agent busy), time to first byte
  in fixed buckets, bytes each way, ping round trips.
* **A sampler on the control threads** reads them every 10 s into a bounded history in memory
  (the last 15 minutes by 10 s, the last day by 5 minutes), and keeps 5-minute rollups in SQLite
  for 7 days by default, up to 30 (`[monitoring] history_days`).
* **`/metrics`** in Prometheus's text format, for Grafana and the like, read with an
  administrator's API token or the admin token (`Authorization: Bearer`), or by a signed-in
  administrator, on the management host only. Done in phase 11.
* **Health and alerts in the app:** rules give each machine, tunnel and certificate a state (ok,
  warn, bad) with hysteresis (2 bad samples open an alert, 3 good ones close it); open alerts show
  on a Health page, as a count in the header and on the pages they concern. People see alerts for
  their own machines and tunnels, administrators all (`authorize`). Rules to start with: a machine
  offline over 2 minutes or short of connections over 5; pings slow (95th percentile over 500 ms)
  or reconnects over 5 an hour; a tunnel's errors over 5% of at least 20 requests in 5 minutes; a
  synthetic check failing twice; a certificate expiring within 14 days (warn) or 3 (bad), or a
  renewal failing; ACME orders over 80% of the day's limit; the port range over 90% used; an
  outdated agent; a machine's key refused for changing.
* **Synthetic checks, on by default** (`[monitoring] synthetics`, and off per tunnel with
  `add --no-check`): once a minute the server opens a stream through each tunnel's machine to its
  app, as a visitor's request does, and has a short exchange: `GET <--probe-path>` on HTTP (any
  answer counts), SSH's banner, VNC's greeting, RDP's answer. Marked `x-magicpipes-probe`. Done in
  11d; going through the machine reaches private tunnels too. Instead of checks of its own, which
  would repeat the server's, the agent says why it couldn't reach an app (protocol 10): what
  only it can see.
* **From outside:** `magicpipes probe`, run with an API token on any network (cron, another
  server, CI), checks each tunnel's public address as a visitor reaches it, through the DNS,
  firewall and proxy the server can't see past, and reports to the server; two failed reports in a
  row open an alert. The CLI rather than the agent, which would need a protocol change and more
  memory, and is often on the server's own network. Done in 11e (decided 2026-11-11).
* **Certificate changes** come from comparing each hostname's fingerprint and expiry between
  samples: renewed, replaced, expiring, renewal failed. (Expiring and failing are alerts since
  11c; renewed and replaced are still to do.)
* **The dashboard says what's wrong first:** one sentence of overall health, open alerts, then
  machines (connections, round trip, reconnects, uptime), tunnels (requests per minute, errors by
  cause, latency, last check) and only the certificates in trouble or expiring within 30 days, each
  number with its period.
* **Telling people** (11e): each person chooses alert email on their Account page (off by default;
  their own machines and tunnels, or for administrators everything), sent as a digest at most every
  10 minutes; administrators add webhooks on the Settings page, which get each change at once as
  signed JSON with a `text` field chat services show. Webhooks per person, and email for a change
  of severity downward, are left out until someone needs them.

## Kubernetes: MagicPipes as a cluster's ingress

Pods that need a web presence, published through MagicPipes the way an Ingress publishes them.
Discussed 2026-11-09.

**Decided: no plain transport on the pod network, and no server that dials pods.**

* **Plain agent-to-server traffic** would put the agent's token and every user's traffic on the pod
  network in the clear, which most clusters don't encrypt, for a small gain. Writes are already
  batched, so TLS works on 64 KiB chunks at several GB/s per core; one session carried about
  1.7 GB/s of downloads and 130k small requests a second on a 4-vCPU VM (2026-11-09). How much of
  that is TLS hasn't been measured, and nothing changes without that measurement. The one place
  plain is safe is inside one pod, over loopback or a Unix socket (last step below).
* **A forwarder inside the server** that reaches pods directly would break the two rules the
  security model rests on: the agent always dials out, and the server names a tunnel, never an
  address. A compromised or buggy server could reach every Service in the cluster, and what's
  published would move from what the cluster chose to what the server's settings say. A gateway
  agent in the cluster takes the same path, one pod-network hop longer.

**What works today, and where it stops.** A gateway (one agent Deployment, `magicpipes add 80 --host
web.default.svc.cluster.local`, a Service balancing replicas) and a sidecar (`agent run` in the
foreground, `login` with `MAGICPIPES_TOKEN` or a token file) both work. The limits:

* An agent is one TCP connection, capped at 224 concurrent public streams, and all its TLS runs
  through that one connection. Fine for an app, a ceiling for a gateway carrying a cluster.
* A hostname is owned by one agent, so replicas with sidecars fight over it, and a rolling update
  can't hand it over.
* A sidecar costs an agent (about 10 MB), a connection and an enrollment per pod.

**Plan, in order.** For most clusters the gateway with a controller; sidecars where an app needs its
own identity, or to be reached pod by pod.

1. **Container packaging:** a scratch image of the static agent; tunnels declared in a file or in
   environment variables instead of `add` commands; a readiness endpoint. For sidecars and
   gateways alike. *Done 2026-11-12* ([KUBERNETES.md](KUBERNETES.md)): the declarations are `add`
   arguments, one per line; the first start enrolls from the environment, or the identity comes
   from a Secret (`MAGICPIPES_CONFIG`).
2. **Several connections per agent:** a session over a few TCP connections lifts the 224-stream and
   one-connection ceiling and spreads TLS across cores. A data-path change: benchmarked, and the
   mux's one-queue design (`SEND_QUEUE`, batching) revisited per connection.
3. **Several agents per tunnel:** replicas, rolling updates and a highly available gateway; the
   server picks among the live sessions serving a tunnel. *Done 2026-11-12, as copies of one
   machine* ([replicas](KUBERNETES.md#replicas)): pods share one identity, and with replicas on for
   it, each run serves the tunnels it registered. Different machines joining one tunnel (agents
   sharing a tag, with a rule in `authorize`) isn't built: copies cover the cases above without
   changing who owns a hostname.
4. **An Ingress / Gateway API controller** (`ingressClassName: magicpipes`), a separate binary that
   configures the gateway from cluster objects, as cloudflared and ngrok's operator do. *Done
   2026-11-12 for Ingress, inside the gateway agent* ([Ingress](KUBERNETES.md#ingress)): with
   `MAGICPIPES_INGRESS_CLASS`, the agent watches Ingress objects itself, with a minimal client of
   its own (no `kube-rs`), and declares each host as a tunnel. One Deployment, no binary between it
   and the agent. The Gateway API (HTTPRoute) isn't built.
5. **Plain transport over loopback only,** for an agent in the server's own pod, and only if a
   profile shows TLS matters.

## Upgrades: the binary replaces itself, without downtime

Asked for 2026-11-13. Today an upgrade stops the old process and starts the new one. For the server
that takes every tunnel down until it's back and the agents have reconnected: 6 s in production on
2026-11-13, most of it the process stopping and starting. For a machine, its tunnels go down while
its agent restarts, and requests in flight are cut. Nothing tells a running binary that a newer
release exists; the `outdated_agent` alert only compares protocol versions. This is about the
binaries installed on a host (systemd, launchd, Windows, or started by hand), not container images,
which upgrade by pulling a new image; a server in a container gets the check and the command to run,
nothing more.

*Built 2026-11-13* (README "Upgrades without downtime" and "Upgrading magicpipes", ARCHITECTURE.md
"Upgrades without downtime"). Where it differs from the plan below, the notes in italics say how.

* **Signed releases first.** Releases are GitHub archives with `SHA256SUMS` beside them, which prove
  nothing to a binary installing itself: whoever can publish a release could ship code to every
  server and machine. Each release gets a manifest (version, and per target the archive's URL and
  SHA-256), signed with an Ed25519 key whose public half is built into the binaries and checked with
  `ring`, which is already a dependency. A binary installs only a release signed by that key, for
  its own target, and newer than itself. *Decided 2026-11-13:* the private key is a GitHub secret,
  kept in a `release` environment so only the release workflow reads it, and that workflow signs
  the manifest once every platform's build has passed. Whoever controls the repository can
  therefore ship an upgrade; the owner accepted that. The release workflow also has to refuse a tag
  that doesn't match the workspace version: 0.1.2 was tagged with no archives, and the binaries
  still say 0.1.1. *Built: the manifest lists the bare binaries, which releases now carry beside
  the archives, so installing needs no unpacking; `scripts/release-key.sh` makes the key, and the
  workflow refuses one whose public half isn't built in. The key was made on 2026-11-14 and its
  public half is in `RELEASE_KEYS`.*
* **The check.** The server reads the latest manifest once a day on the control threads (one HTTPS
  request to the release source, bounded in size and time, `[upgrades] check = false` to turn it
  off, `[upgrades] source` for a mirror). Administrators see "0.2.0 is available" on the Settings
  page; a release the manifest marks as a security fix opens an alert. Agents report their release
  version as well as their protocol (protocol 12), so machine pages say what each runs. Agents
  don't each call out: the server passes on the latest version as a hint, and the agent checks the
  signature itself before acting on it. *Built without the hint: machine pages compare an agent's
  version with the server's latest release, and `magicpipes --upgrade --check` asks the source
  itself, which only happens when someone runs it. `GET /api/v1/server/upgrade?check=true` checks
  at once.*
* **`magicpipesd --upgrade` and `magicpipes --upgrade`.** Download the release for this target,
  check its signature and checksum, run the new binary's self-test against the live configuration,
  replace the binary atomically (written beside it, then renamed; the old one kept for rolling
  back), then hand over to it as below and report how that went. `--upgrade --check` says what's
  available and whether this install can upgrade itself, and if not why: the binary isn't
  writable, a package manager owns it (Homebrew, Nix, apt), or it runs in a container. `--json`
  and new error codes as for every command. `--upgrade --rollback` goes back to the kept binary,
  and for the server, the database backup taken before (what changed since is lost, so it asks
  first). *Built: rolling back puts the kept binary back and hands over to it; if the newer version
  had migrated the database, the older one refuses it, the handover fails safely, and the message
  names the backup to restore by hand. `--upgrade --restart` hands over without downloading.*
* **The server's handover**, on Linux and macOS:
  1. Rehearse: migrate a copy of the database with the new binary, as deploys are rehearsed by hand
     today, then back up the real one.
  2. The old process stops background work (certificate renewals, sweeps, alerts) and changes (the
     API and UI answer "upgrading, try again in a few seconds" for that short time), so the
     database is the new process's alone.
  3. It starts the new binary with its listening sockets inherited, so nothing is ever unbound. The
     new process migrates the database, loads, and takes over the management listener.
  4. The old process asks each agent to reconnect (protocol 12). Agents connect to the new process
     and register their tunnels there, keeping their old connections for streams in flight. Until
     they have, the old process keeps serving public traffic.
  5. Once every machine has moved, or after 10 s, the old process stops accepting public
     connections. A request the new one can't place yet, for a tunnel whose machine was connected
     before, waits a few seconds for it instead of failing (bounded per tunnel).
  6. The old process lets requests in flight finish, gives long connections (WebSockets, TCP
     tunnels, SSH, terminals) up to `[upgrades] drain_secs`, then exits. Under systemd the new
     process tells it its PID first (`sd_notify`'s `MAINPID`, with `Type=notify`).

  If the new process fails its self-test or isn't ready in time, the old one stops it, puts the
  previous binary back and carries on; if it had already migrated the database, the backup goes
  back too, with nothing lost, since the old process stopped writing in step 2. What can't move
  between processes is said up front: pending sign-ins, rate-limit counts and UDP flows start over,
  and long connections end after the drain. Windows restarts plainly at first, with the short wait
  in step 5 covering most of the gap. *Built in a simpler order: there's no read-only moment. The
  new process says ready once its certificates are loaded; the old one then stops accepting at
  once (connections wait in the shared sockets' queues for the new one), and only then asks agents
  to reconnect, while the new one holds their tunnels' requests (`hold_secs`). The old process's
  background work runs until then and the new one's starts after, and migrations must keep the
  previous release working (a rule in CLAUDE.md), so neither stops writing.*
* **A machine's handover** is simpler, since the agent dials out: the new agent starts beside the
  old, connects as a second run of the machine (the server's support for copies) marked as taking
  over, and the server sends new streams to it while the old run finishes its own, even with
  replicas off. Then the old agent hands over the lock and the CLI's socket, and exits. A background
  agent started by the CLI does this itself; one under a service manager does it where the manager
  allows a new main process (systemd), and restarts plainly where it doesn't (launchd), with the
  server's short wait covering the gap. On Windows the running `.exe` is renamed aside before the
  new one takes its name. *Built for the background agent the CLI starts, which hands the new one
  its lock and socket as inherited descriptors. An agent run in the foreground (a service, a
  container) isn't taken over, and Windows has no take-over: `--upgrade` puts the binary in place
  and says to restart it.*
* **The server, from the UI.** This is the point of the UI part: administrators upgrade the server
  itself from the Settings page. A button names the effect ("Upgrades to 0.2.0 and migrates the
  database. Connections stay up; long ones get 30 s to finish."), then a page follows the steps and
  says how it ended, with the version now running. It needs the binary somewhere the server's own
  user may write; otherwise the page shows the command to run instead. Administrators only
  (`authorize`), with the CSRF token, and recorded in the audit log.
* **Asking a machine to upgrade itself,** from its page in the UI or the API, opt-in. *Decided
  2026-11-13.* The machine's own user turns it on with `magicpipes --upgrade --allow-remote` (and
  off with `--deny-remote`); it's kept in the machine's `config.json`, which the server can't write,
  and off by default. The agent reports it, so the button shows only where it's on. The server only
  asks; the agent installs nothing but a signed release newer than its own, for its own target,
  from its own release source, and hands over as above. So a hostile server can at most make an
  opted-in machine install a genuine newer release early. Whoever manages the machine may ask
  (`authorize`'s Manage rule), and it's in the audit log. This relaxes the rule that the server
  never chooses what runs on an agent's machine, so ARCHITECTURE.md's security model changes with
  it. *Built so that it stays within the rule: the message (`ServerOpen::Upgrade`) carries nothing
  for the agent to act on, and the agent chooses the release and its source.*

## Apps: a portal for the people who use the tunnels

The management UI is built for whoever publishes and runs tunnels: tables of hostnames, targets,
tags and counters. Most people who sign in only want to open something: a dashboard, a desktop, a
terminal. **Apps** is a page for them: everything they may open, as tiles with an icon and a
name, one click from signing in. It pairs with the browser features (terminals, RDP and VNC
desktops), which are already pages on the management host. *Asked for 2026-11-21; the plan was
read back with a mockup, and phase 13 built the same day.*

**What's on it.** Every tunnel the person may open (`authorize`'s Connect), whoever's machine
serves it: their own, private ones shared with them through a tag, and public ones. Today's
`control.shared` covers part of it; one new `control.apps(who)` lists them all, with offline
machines included and labelled rather than hidden. Each kind opens the way it does today:

| Tunnel | The tile | Opens |
|---|---|---|
| Web app (`add 8080`, `--unix`, `--local-https`) | the app's icon, or the generic web-app one | its hostname, in a new tab |
| Static files (`--serve`) | files | its hostname (the listing) |
| Web terminal (`--shell`) | terminal | its hostname; a writable one needs the secret in its link, which only its machine has, so the tile says to get the full link from whoever shared it (`magicpipes list` for its owner) |
| SSH | SSH terminal | `/terminal/<name>` where the SSH gateway's authority is on; otherwise the `ssh -J` command to copy |
| RDP, VNC | remote desktop, VNC desktop | `/desktop/<name>`; `magicpipes connect <name>` for a native client, under **More** |
| TCP, UDP port | port (database for well-known database ports) | nothing to open: the address, or `magicpipes connect <name>` for a private one, to copy |

**The page.**

- **Apps becomes the landing page** (`/`) for everyone, and today's tables move to **Tunnels**
  (`/tunnels`). Nav: Apps, Tunnels, Machines, Health, Account, then the administrators' pages.
- A grid of tiles that wraps (two across at 320 px), sorted by title. A tile is one link, the whole
  tile, with the icon in a rounded square, the title (two lines at most), and under it the
  description or the kind ("Remote desktop · RDP"). Trouble is words, not only colour:
  **Offline** when the machine isn't connected, **Can't reach app** when the server's checks fail.
- Filters as links, so they work without scripts: a search box (`?q=`, title, name and description)
  and kind chips (Web, Desktops, Terminals, Files, Ports, Mine), each only when the list has some.
  Past 200 tiles, the first 200 and a way to the rest.
- Empty: for someone who publishes, the `magicpipes add` to copy; for someone who doesn't, that
  apps appear here once an administrator gives them a tag that opens some.
- `GET /api/v1/apps` returns the same list (title, description, kind, what opens it, icon address,
  status), so other dashboards can show it.

**Titles and descriptions.** A tile shows the tunnel's name unless it has a **title** (up to 40
characters) and an optional **description** (up to 100). Whoever manages the tunnel sets them: a
"How it looks in Apps" card on the tunnel's page, `PATCH /api/v1/tunnels/{id}`, and
`magicpipes add --title "Grafana" --description "Team dashboards"`, so declared tunnels in Kubernetes
get them too. Like tags, the server keeps them and the agent re-registers with "no change".

**Icons.** In this order, unless the tunnel's manager chose one:

1. **The app's own icon** (phase 13b), found through its tunnel: the server reads the start of the
   app's `/` (at most 64 KiB, following at most three redirects within the same tunnel) for
   `<link rel="apple-touch-icon">` or `<link rel="icon">`, preferring the largest PNG, and falls
   back to `/favicon.ico`. This is what Homarr does, and the only source that's always the right
   logo with no licence question, as the app itself serves it. It runs where the monitoring checks
   do (control threads, `handle.open`, outside the data budget): when a tunnel is first registered,
   weekly after that, and when its manager asks. Only paths on the tunnel itself are followed, never
   another host, so the server still names a tunnel and never an address. `[apps] fetch_icons`
   (on by default) turns it off.
2. **The generic icon for its kind**, drawn for this: Lucide's grid and stroke (24 × 24, round caps
   and joins, the 1.5 stroke of the rest of the UI), shown at 28 px on a tinted tile. Nine, derived
   from Lucide's ISC shapes: web app, files, terminal, SSH terminal (terminal with a key), remote
   desktop (a monitor with windows), VNC desktop (a monitor with a pointer), TCP port, UDP port, and
   database for TCP ports such as 5432, 3306, 6379 and 27017. The kind's name is under the title,
   so RDP and VNC are told apart by more than a drawing.

A manager can choose instead (phase 13c):

- **A logo** from a bundled library: a curated set of about 200 self-hosted apps from
  [Simple Icons](https://simpleicons.org) (CC0-1.0, single-path monochrome SVG, about 0.3 MB in the
  server, nothing in the agent). They're drawn in the theme's ink, or in the brand's colour where it
  has 3:1 contrast with the tile in that colour scheme, so they look like one family with the
  generic icons. Only icons whose own entry is CC0 are taken (some carry Apache-2.0, CC-BY-SA or
  custom terms); the vendored folder gets a README with version and the CC0 licence, and its
  disclaimer, as other vendored assets do. The picker suggests the logo whose name or alias matches
  the tunnel's name, but nothing is applied automatically: a tunnel named `plex` needn't be Plex.
- **An image they upload**: PNG, JPEG, GIF, WebP or ICO, checked by its first bytes, at most
  64 KiB. Never SVG from outside: an SVG opened directly runs scripts on the management origin.
- **The generic icon**, to opt out of the app's own.

Why not a larger library: Dashboard Icons (Apache-2.0) and selfh.st (CC-BY-4.0) cover nearly every
self-hosted app, but they're colour artwork that won't match the theme, a few megabytes, licensed
over logos their projects don't own (Simple Icons lists some of the same logos under AGPL or
CC-BY-SA), and selfh.st needs visible attribution. Loading either from a CDN, as Homepage and Dashy
do, would add a third-party origin to the CSP. Simple Icons covers about 80% of a 110-app test
list, and has removed big vendors' logos (Microsoft, Adobe, AWS) at their request; the app's own
icon covers those and the rest.

**Storing and serving icons.** Images are content-addressed rows in SQLite (`icons`: SHA-256,
type, bytes), referenced from the tunnel; one uploaded and one fetched per tunnel at most, so the
total is bounded like tunnels are (`max_tunnels_per_agent`), and unreferenced rows are removed. A new migration adds the
table and nullable `title`, `description` and `icon` columns to `tunnels`, which the previous
release ignores. `GET /icons/<sha256>` on the management host, for signed-in people, sends the
stored type with `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none';
sandbox` and a year's private caching, so the page's `img-src 'self'` stays as it is. Bundled logos
and generic icons are inline SVG, as the UI's icons are today.

**Uploading.** The UI has no file uploads yet: forms are URL-encoded, with a 64 KiB body limit. An
upload form needs `multipart/form-data`, which is axum's `multipart` feature (it brings in the
`multer` crate, MIT) on one route with its own limit. Without it, images come only from the API
(`PUT /api/v1/tunnels/{id}/icon`, the raw image as the body) and `magicpipes add --icon ./logo.png`.
`--icon` also takes a library name (`--icon grafana`), `app` or `generic`. An image from the CLI
goes to the server in its own RPC after registering, not inside `RegisterTunnel`.

**Wire and compatibility.** `title`, `description` and `icon` are optional fields of
`RegisterTunnel` (protocol 15; 14 went to the server's public port). An agent given them refuses with `server_outdated` against an older
server rather than drop them; older agents never send them. Changes are in the audit log
(`tunnel.appearance`). None of it touches the data plane: the page, the icons and the fetching are
all control-plane work.

**Tests.** e2e: Apps lists what each person may open and nothing else (yours, shared by tag,
public; another's private one absent); an app's icon is fetched through its tunnel, and one on
another host, an SVG, an oversized one and one past three redirects are ignored; icons are served
with those headers and only to signed-in people; uploads over the limit or of the wrong type fail
with a reason; `--title` and `--icon` against an older server give `server_outdated`. Unit tests for
reading `<link>` tags and checking image types; a migration test from an old database; the smoke
test sets a title and reads it back from `/api/v1/apps`. In a browser: light and dark at 1180, 1024
and 320 px with no apps, one, several and 300, the longest titles, every kind and status; the tile
tint's contrast measured; tiles reached and opened with the keyboard.

**Later (13d):** favourites per person, pinned to the top; a server-wide logo library that
administrators add to; Apps on a hostname of its own (or the base domain) instead of the
management host; `magicpipes apps` in the CLI.

## Security: after the 2026-11 audit

A security audit ran in November 2026 ([final report](security/FINAL-REPORT.md); the record is in
[`docs/security/`](security/), and [`security/LEDGER.md`](security/LEDGER.md) has every finding,
decision and exception). This section is the list to come back to: what was built, **what is
outstanding**, and what the audit proposed.

### Built

- The audit's own fixes: 93 findings, all four High ones fixed and verified, among them the edge
  rule for private tunnels (`add --allow-cross-site` gives it up for one tunnel) and connection
  limits that count an IPv4 address or an IPv6 /48 as one client.
- Decided by the owner after the audit, built, and reviewed
  ([review](security/turns/after-audit/REVIEW.md)): a share per member and a limit per visitor
  address for port connections; limits per member for tunnels, ports and new certificates, a
  provider's share of sign-in exchanges and a rate on a machine's registrations; a removed
  tunnel's name held 30 days for whoever had it; SSH keys and machines listed for review after a
  password reset; an 8-hour pass for `magicpipes connect` with an API token; the agent ending a
  removed tunnel's raw connections; the server telling agents the port of its public addresses
  (protocol 14).
- `serde_json` and `pin-project-lite` updated for two advisories and a yanked release; `serde`
  and `ecdsa` for two more yanked releases (the second a P-521 fix that by reading doesn't reach
  this server: ledger LR-74); `lettre` and `p521` for six advisories of 2026-12-10 (LR-75).
- The release pipeline's actions and base images pinned (see "Not yet proven" below).
- Found by the first CI run on Linux and fixed: an archive of a served folder more than about
  1,000 levels deep left files out and used up the agent's file handles (SEC-094).
- After 0.3.0, not yet in a release: an agent that the server refused for room on every
  connection at once (after a network change, while the server still counted the old ones) gave
  up and stayed disconnected until restarted, seen on one machine for two days. It now keeps
  trying (ledger LR-77).
- The tests and CI take less than half the time with the same 723 tests (2026-12-11): password
  hashing is optimized in test builds, the server under test is compiled once, four tests wait
  out a shorter interval of the same kind, and CI runs the tests in three jobs per system and
  skips changes that are documentation only. A CI run took 7 minutes where it took 16. Left as
  they are: the tests that wait on fixed product intervals (alerts, health, single sign-on,
  mail), 20 to 50 s each. The ledger's "Now" has the measurements.
- [`SECURITY.md`](../SECURITY.md), and all 26 [exceptions](security/EXCEPTIONS.md) accepted by
  the owner.

### Outstanding

**Waiting for the owner's decision.** Each stays as built until decided.

- Whether an IPv6 /48 should count as one client for `max_connections_per_client` (SEC-077;
  ledger, decision 2).
- Whether the management site should give way when full: the longest-idle connection, then the
  one busy longest (SEC-083; decision 3).
- Two behaviours the follow-up work chose, to confirm or change: a private tunnel's name comes
  back only as private, even for its owner, until an administrator releases it
  (`name_hold_days = 0` turns the hold off); and deleting an API token does not end a `connect`
  pass already given, for up to 8 hours ("Sign out everywhere", a password reset or disabling
  the account still do).
- The new limits' defaults: 100 tunnels, a quarter of the port range and 20 new certificates a
  day per member; 60 registrations a minute per machine; 256 port connections per visitor
  address; 1,000 held names per person.

**Found by the review of the follow-up work, not fixed** (all Low;
[review](security/turns/after-audit/REVIEW.md), R-1 to R-6):

- R-4: two dialogs still say that deleting an API token stops everything using it. With the
  8-hour pass that is no longer true. Fix the text, or make revoking a token end its passes.
- R-1: behind a proxy that names no client, the limit per visitor address on port tunnels
  applies to every visitor together. Exempt trusted proxies as the other listeners do, or say so
  in the README.
- R-2: `magicpipes add --hostname` without `--name` is refused when the name it would pick is
  held for someone else; it should pick another name.
- R-3: a copied machine token can fill its owner's 1,000 held names; an administrator can only
  release them one at a time. Add a way to release all of one holder's names.
- R-5: `POST /api/v1/users/{id}/password` can lose the password it just set if listing what
  stays fails.
- R-6: `config.json` is read, changed and written without a lock when the agent first learns the
  server's port.
- Two things the review could not confirm: a token made while a password reset runs; and
  `DELETE /api/v1/hostnames/<a tunnel's own hostname>` deleting that tunnel's row while the
  registry keeps the tunnel.

**Findings still open.**

- Windows (Medium): a served file swapped for a link (SEC-050), and the agent's pipe answered by
  another local user (SEC-051). SEC-050 was reproduced on a Windows 11 machine and fixed there on
  2026-12-23 (its finding has the tests and what wasn't tried); it stays in this list until the
  fix has been reviewed. The agent's pipe and its state folder are made with their own permissions
  since the same day (this account, the system and administrators; ARCHITECTURE "Who may open the
  pipe, and the state folder"). For SEC-051 a command now refuses a pipe that another account made
  (2026-12-23, ARCHITECTURE "Who answers at the pipe"); that was tried with one account only, so
  the finding stays open until someone tries it with two. Nothing on Windows was tested in the audit. The README says to
  run the agent on Windows only where every local user is trusted. To fix and test on a Windows
  machine. Since phase 15c the pipe carries a secret for the first time: an API token given to
  `magicpipes up` goes to whatever answers as the agent (finding 20 in
  [PRIVATE-CLIENT.md](PRIVATE-CLIENT.md); the README says so). The exception for SEC-051
  (EXC-11) was accepted on 2026-12-07, before that; whether it covers this is the owner's to say.
- Cookies between tunnels under one base domain (SEC-014, SEC-084; accepted as EXC-13). What
  ends it: the base domain on the Public Suffix List, or the management host on a domain of its
  own.
- A flood of one tunnel can shut out the other tunnels of the same machine (SEC-055; EXC-18). A
  share per tunnel would end it.
- The sign-in limiter can keep out a client that never failed, about one try in sixty under
  attack (SEC-067; EXC-26). No fix found yet.
- No setting turns off plain HTTP to the server's own machine for webhooks and providers
  (SEC-078; EXC-19).
- SEC-053's test needs Linux and has never run; SEC-092's original test needs rewriting.
- Leads left for the owner in the ledger: LR-60, LR-62, LR-63, LR-64, LR-66 (full test runs leave
  agents running), LR-68 (on Linux the `trust` tests need more than the usual 1,024 open files:
  run them after `ulimit -n 65536`), LR-69 (an archive's walk has no cap on depth of names or on
  one folder's size, and few tests), LR-73 (on macOS the flood test's flood doesn't stay in
  place, and its bar went from 200 to 169 of 224 requests: make its client and application ride
  out a buffer shortage as the product does), LR-64 (the tests pick a port that something else
  can take first), LR-76 (a client that sends too large a head can get a closed connection in
  place of the 431: read what is left for a moment before closing), LR-77's rest (the
  agent that stayed disconnected after being refused for room is fixed, see "Built"; still to
  try: the slow retry and its early wake in a running test, and whether the server should check
  a run's counted connections at once when it refuses for room).

**Not yet proven or measured.**

- The release pipeline's pins ran in the release workflow for 0.3.0 on 2026-12-10, and every job
  succeeded (SEC-075). Nobody has yet checked a downloaded file against `release.json.sig` and
  `SHA256SUMS` by hand, or upgraded a machine from a release file: the owner's two servers went
  and their six agent containers went to 0.3.0 on 2026-12-11 built from source. Then: an SBOM,
  provenance and signed images.
- On Linux: the 184 MiB per agent connection behind EXC-22 (SEC-082); two unexplained benchmark
  results (`upload_1gib` 12 to 20% slower in T08, `small_c400` 3 to 7% lower in T09); the `wan`
  benchmark suite, never run; server idle memory 1 to 3 MB higher after the follow-up work.
- Browsers other than Chrome.
- Whether the `serde_json` stack overflow could be reached on a running 0.2.0 server (lead
  LR-65).
- The Apps page (phase 13) and the handover fix came in from `main` after the audit and were not
  audited.

**Not said to the people it concerns** (ledger, "For the owner" 9aa). The README does not yet
say: that the admin token takes no second factor and can't be turned off (EXC-05); that
administrators can't require sign-in codes (EXC-20); that there is no device check (EXC-15);
that a sibling tunnel on the same machine can be shut out (EXC-18); that a webhook reaches any
port on the server's machine (EXC-19); that `--host` on a LAN is plain HTTP unless
`--local-https` (EXC-21); the memory one member can make the server hold (EXC-22); and how wide
an API token is (EXC-23).

**To set up outside the code.** GitHub's private vulnerability reporting, which `SECURITY.md`
sends reporters to.

### Proposed features

The audit compared MagicPipes with Zscaler Private Access, Cloudflare Access and ngrok
([the comparison](security/turns/T08/PARITY.md)) and proposed six features, in this order:

1. **A second factor administrators can require.** Sign-in codes are each person's choice today;
   an organization setting requires them for everyone who signs in with a password.
2. **API tokens that can't create lasting access.** A token today can add an SSH key, enroll a
   machine or make another token, so stealing one can outlast its revocation. A token without
   those powers limits what a theft is worth.
3. **A signed identity for applications.** Beside the plain `X-MagicPipes-User` header, a
   short-lived signed token with the tunnel's hostname as its audience, for applications that can
   be reached some other way than through their tunnel.
4. **An export of the audit log.** A stream of audit entries to a file or a webhook, private
   tunnels' refusals included, so a copy exists outside the server's own database.
5. **An IP allow-list for HTTP tunnels.** `--allow-cidr` exists for ports only.
6. **Separate browser sites for public deployments.** How to put a base domain on the Public
   Suffix List, so that browsers treat each tunnel as its own site.

## System install: an agent that outlives its users

Asked for 2026-12-22: on an ordinary server, without Docker, sites should be served by something
that belongs to no person, starts at boot and comes back after a restart, while anyone on the same
computer can still open a dev tunnel without a password. And it should be one command to set up.

**Decided: two agents from one program, and neither is root.** Being a service and being privileged
are separate choices. Tailscale's daemon is root and takes commands from an unprivileged "operator"
user, and that has cost it a line of security bulletins of one kind, where the daemon did for a user
what the user couldn't do themselves: serving files they couldn't read (TS-2024-001), proxying to
root-only sockets such as Docker's (TS-2026-005, TS-2026-016), SSH forwarding as root (TS-2026-004,
TS-2026-014). Serving files there now needs `sudo`. `add --serve`, `--unix` and `--shell` are
those same three features. ngrok's agent runs as its user, and its installed service
starts what a config file names. An agent also reads everything the server and public visitors send,
so what it runs as is what a bug in it costs.

| | Your agent (today) | The system agent (new) |
|---|---|---|
| For | dev tunnels, and reaching private apps with `up` | sites that outlive any login |
| Runs as | you | an account of its own, `magicpipes`, that can't sign in |
| Starts | when a command needs it; at login once installed (16a) | at boot |
| State (`MAGICPIPES_HOME`) | `~/.magicpipes` | a system folder: `/var/lib/magicpipes`, `/Library/Application Support/MagicPipes`, `%ProgramData%\MagicPipes` |
| Who gives it commands | you | administrators |
| On the server | your machine | a service agent, which nobody owns and which has tags of its own |

Both run on one computer at once: one agent per `MAGICPIPES_HOME` is the rule already, and the two
have different homes, sockets and identities. A hostname belongs to one agent on the server, so they
can't take each other's names.

**The same commands for both.** `magicpipes add 3000` goes to your agent, as today.
`sudo magicpipes --system add 8080 --name shop --public` goes to the system agent, and so does every
other command with `--system`: `list`, `status`, `remove`, `login`, `agent logs`. `--system` only
chooses the home; nothing else about a command changes. What a system agent is told is kept in its
own `tunnels.json` and resumes at boot, exactly as your agent's tunnels resume when it next starts,
so a server needs no file of declarations. Without `--system`, `status` says in one line that a
system agent is installed and how to see it; it shows none of its tunnels.

**Or a file, for configuration management.** Where `/etc/magicpipes/tunnels` exists, the system
agent serves what it lists (one line of `add` arguments each: `MAGICPIPES_TUNNELS_FILE`, as in
containers). Then the file is the whole list: `add` and `remove` are refused, naming the file,
since the agent removes at its next start whatever the file doesn't declare. `systemctl reload`
reads the file again (today it is read only at a start).

**One command to install.**

```text
magicpipes agent install             # your agent, at every login; no password
sudo magicpipes agent install --system --server https://mp.example.com --token-file ./token
sudo magicpipes agent install --system --dry-run    # print every file and command, change nothing
sudo magicpipes agent uninstall --system            # the state stays unless --purge
```

`install --system`, in order: puts the binary where only administrators can write if it isn't
already (a service must never run a file its users can replace); makes the account and the folders
(state 0700 and the account's, settings root's); writes the service and turns it on; enrolls, when
given a server and a token (from a file, the environment or the prompt, never a flag that other
users can read in the process list); then says what it did and the command that adds the first
site. Run again, it changes only what differs. `--json` and error codes as for every command.

| | Your agent at login (`agent install`) | The system agent (`agent install --system`) |
|---|---|---|
| Linux | a systemd user unit (and `loginctl enable-linger` where it should run with nobody signed in) | a systemd unit: `User=magicpipes`, `StateDirectory=`, `Restart=always`, after the network; `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, no capabilities |
| macOS | a LaunchAgent in `~/Library/LaunchAgents` (`RunAtLoad`, `KeepAlive`) | a LaunchDaemon with `UserName` |
| Windows | a task at log on, as you | a task at startup under a service account, which needs no new code; a true Windows service (the agent answering the service control manager) later |

The same command installs the helper that `magicpipes up` needs (15e): three things to install, one
way to do it.

**What it means for security.**

- Serving sites needs no administrator rights at all: the agent dials out and listens on nothing.
  They are needed once, to install.
- Publishing a site from a server is its administrators' decision, so commanding the system agent
  takes `sudo`. That is where the privilege sits: in who may tell it, not in what it runs as.
- Whoever breaks into the system agent has an account that owns nothing but its own state. It
  reaches local ports, as any local user does, and files that account may read; no home folder, and
  no root-only socket.
- `add --shell` on a system agent is refused unless it was installed with `--allow-shell`: nobody
  sits behind that account. `--serve` and `--unix` work where the account may read, such as
  `/srv/www`, which is the limit and the point.
- `magicpipes up` isn't for a system agent: it has no helper and no person to sign in.
- The two rules hold unchanged: the agent always dials out, and the server names a tunnel, never an
  address.
- Upgrading: `sudo magicpipes --upgrade` puts the new binary in place and restarts the service, a
  gap of a second or so; a take-over under systemd, without the gap, later (16e).

**Checked in the code (2026-12-22), and what has to change.**

- The home and the socket follow `MAGICPIPES_HOME` and `MAGICPIPES_SOCKET` everywhere (`state.rs`),
  so `--system` is a way to set them, not a new mechanism.
- On Unix the agent's socket admits only its own uid (`platform.rs`), so a system agent's would
  refuse root. A system agent's socket has to admit root too, and nobody else.
- On Windows the pipe's default permissions already admit the creating account, SYSTEM and
  Administrators.
- With declarations, the agent removes every tunnel nothing declares (`declared.rs`,
  `remove_others`), so today an `add` into an agent that has a file is lost at its next start:
  hence the refusal above.
- Enrolling at the first start from a server and a token file, service agents and their tags, and
  `/readyz` all exist (containers use them).

**To decide (the owner's).**

1. Whether anyone but administrators may command the system agent: members of a `magicpipes` group,
   as Tailscale's operator. Suggested: administrators only, until someone needs more.
2. Whether `list` without `sudo` shows the system agent's tunnels. Suggested: no, only that it
   exists.
3. Whether `--shell` can be turned on for a system agent at all. Suggested: only at install, with
   `--allow-shell`.
4. Getting the program itself with one command (a script that downloads a release and checks its
   signature, then packages). Suggested: after 16b, as its own piece of work.
5. On Windows, a startup task first or a true service at once. Suggested: the task first.

## Compatibility

- New protocol fields default so old agents keep working (missing `kind` = `http`).
- A new agent registering a non-HTTP tunnel must check that the server echoed `kind` back;
  otherwise an old server would silently ignore `--tcp` and create an HTTP tunnel.
- Unix-socket targets are macOS and Linux only (tokio has no `UnixStream` on Windows), and an older
  running agent reports `agent_outdated` rather than ignore `--unix`. Named pipes can come later.

## Phases

Each phase ships on its own with end-to-end tests and a case in the cross-platform smoke test.

| # | Phase | Server changes | Status |
|---|---|---|---|
| 1 | Static files (`add --serve`) | none | done |
| 1b | Agent web terminal (`add --shell`) | none | done |
| 1c | Touch-friendly web terminal (key bar, mobile input, gestures) | none | planned |
| 2 | Tunnel model refactor (`kind`) + Unix socket targets | none for sockets | done |
| 3 | TCP ports (allocator, listener manager, `--allow-cidr`) | yes | done |
| 4 | Users, SSO login, tag-based access, audit log ([design](USERS.md)) | yes | done (password accounts, tags, private tunnels, OIDC and GitHub sign-in, the Settings page, the authenticating proxy, email, `magicpipes connect`, tag rules from groups, claims, GitHub teams and address domains, disabling accounts single sign-on went quiet about, and sign-in codes from an authenticator app); the rest of "Left for later" in USERS.md to come |
| 4b | Passkeys for password accounts (WebAuthn; [why only these](#prerequisite-for-browser-access-and-the-ssh-gateway-users)) | yes | later, when asked for |
| 4c | Accounts for single sign-on only: add a person without a password, and Remove password ([plan](#prerequisite-for-browser-access-and-the-ssh-gateway-users)) | yes | done (Users page and API) |
| 5 | SSH gateway + SSH web terminal | yes | done (certificates from the server's own authority) |
| 5b | SSH files in the browser: an SFTP browser beside the terminal (`russh-sftp`) | yes | planned |
| 6 | Web RDP (IronRDP) + VNC (noVNC) | yes | done (RDP used against Windows 11 with NLA; VNC built, not yet tried against a real VNC server) |
| 6b | Touch-friendly desktops: VNC, then RDP (keyboard button, key bar, touch for RDP, zoom and pan) | none (the pages) | planned |
| 6c | Files to and from desktops: RDP's clipboard file copy, then VNC (a Files panel from a folder the agent's user names, or SSH files) | none for RDP; agent and server for the panel | planned |
| 6d | SPICE for native viewers: `--spice`, `connect --open` and Proxmox's `.vv` files (`connect --vv`) | yes (the kind) | planned |
| 6e | SPICE in the browser with spice-html5 (its LGPL-3.0 license needs the owner's OK) | yes | later, maybe |
| 7 | UDP | yes | done (with phase 3) |
| 8 | Custom hostnames (`add --hostname`, registered by an administrator; HTTP only) | yes | done: exact names and wildcards (`*.example.com`), with your own certificates per name (Settings page or `[[tls.certificates]]`), and wildcard certificates from Let's Encrypt through DNS-01 (`[tls.dns01]`), answered by the server's own DNS responder, so no DNS host's API key |
| 9 | The server as a TLS certificate authority: certificates issued from a CA configured on the server, as an alternative to Let's Encrypt (internal names, closed networks, no public DNS) | yes | done: `[[tls.authorities]]`, one per domain, made by the server (name-constrained) or your own; protocol 13 lets `add` check through it |
| 10 | Kubernetes: container image, tunnels declared in a file or environment, a readiness endpoint ([plan](#kubernetes-magicpipes-as-a-clusters-ingress)) | none | done ([KUBERNETES.md](KUBERNETES.md)) |
| 10b | Several connections per agent (past one connection and 224 streams) | yes | done (4 by default, `agents.max_connections` on the server) |
| 10c | Several agents per tunnel (replicas, rolling updates, a highly available gateway) | yes | done, as copies of one machine ([replicas](KUBERNETES.md#replicas)) |
| 10d | An Ingress / Gateway API controller (`ingressClassName: magicpipes`) | none | done for Ingress, in the gateway agent ([Ingress](KUBERNETES.md#ingress)); Gateway API later |
| 11 | Monitoring, measure: counters for errors by cause, latency and bytes, ping round trips, `/metrics` ([plan](#monitoring-health-history-alerts-and-synthetic-checks)) | yes | done |
| 11b | Monitoring, show: a sampler with bounded history, a Health page, history on machine and tunnel pages | yes | done |
| 11c | Monitoring, judge: alert rules, alerts in the app, rollups in SQLite (7 days, up to 30) | yes | done |
| 11d | Monitoring, probe: synthetic checks from the server, on by default; the agent says why it couldn't reach an app (protocol 10) | yes | done |
| 11e | Monitoring, tell: alert email and webhooks; `magicpipes probe` from outside | yes | done |
| 12 | Upgrades, check: signed release manifests, the daily check, `--upgrade --check`, machines' versions (protocol 12) ([plan](#upgrades-the-binary-replaces-itself-without-downtime)) | yes | done |
| 12b | Upgrades, server: `magicpipesd --upgrade` with the database rehearsed and backed up, a handover to the new process on inherited sockets, requests held while machines move, rollback | yes | done (Linux and macOS) |
| 12c | Upgrades, machines: `magicpipes --upgrade`, a new run taking over from the old without cutting its streams | yes | done (background agents on Linux and macOS) |
| 12d | Upgrades from the UI: the server itself, by administrators; and asking a machine to upgrade itself, where its own user turned that on (`--allow-remote`) | yes | done |
| 12e | One port: the management host as a second site on the tunnels' 443, chosen by SNI (`management.listen` = `public.https_listen`), so nothing has to split the port in front | yes | done |
| 13 | Apps: a page of everything a person may open, as tiles with an icon, a title and its status; the landing page; `GET /api/v1/apps` ([plan](#apps-a-portal-for-the-people-who-use-the-tunnels)) | yes | done (titles and descriptions from the tunnel's page and `PATCH /api/v1/tunnels/{id}`; `add --title` comes with 13c) |
| 13b | Apps' own icons, found through their tunnels (`[apps] fetch_icons`) | yes | planned |
| 13c | Choosing an icon: a bundled Simple Icons subset, uploads, `add --title`, `--description` and `--icon` (protocol 15) | yes | planned |
| 13d | Apps: favourites, a server-wide logo library, a hostname of its own, `magicpipes apps` | yes | later |
| 14 | Security, decided with the 2026-11 audit ([built](#built)): limits per member and per visitor for ports, sign-in exchanges and registrations; a 30-day hold on released names; a review list after a password reset; an 8-hour pass for API tokens' `connect`; `remove` ends raw connections; the port of public addresses (protocol 14) | yes | done |
| 14b | Security, outstanding from the audit ([list](#outstanding)): two decisions and the follow-up work's choices for the owner; the review's R-1 to R-6; the Windows findings; the open Low findings; measurements on Linux; what the README doesn't yet say | yes | outstanding |
| 14c | Security, proposed by the audit ([list](#proposed-features)): a required second factor; API tokens that can't create lasting access; a signed identity for applications; an audit log export; an IP allow-list for HTTP tunnels; Public Suffix List guidance | yes | planned, in that order |
| 14d | The release pipeline: actions and base images pinned, no restored cache in release builds; then an SBOM, provenance and signed images | none | pinned, not yet proven by a run; the rest planned |
| 15-0 | The private client, trial: the helper through sudo, a low port handed over, loopback addresses, the hosts block, nothing left after a crash ([plan](PRIVATE-CLIENT.md)) | none | done (thrown away; results in the plan) |
| 15a | The private client: `magicpipes up <names…>` and `down` on macOS and Linux against today's servers; one listener loop shared with `connect`; the address book, the hosts block and the helper; the redirect table on Linux | none | done |
| 15b | One process: reaching apps is a role of the agent (IPC `up` and `down`, and their part of `list` and `status`); the command signs in, starts the helper and hands it over; the agent starts on a computer never enrolled; a take-over carries it on; `up --detach` without administrator rights | none | done |
| 15c | One list, one wording: the Apps list answers a pass, with each app's port and how it's reached; `up` with no names; SSH tunnels through `connect`; the pages and messages name `up`; `magicpipes connect` retired; `up --no-admin` on Windows | yes, small | built; checked on macOS and Linux; the Windows part passes the lint and the smoke test on a Windows runner (2026-12-17): the next row has what is left |
| 15c, Windows | The Windows part of 15c, run on Windows: the smoke test with `up --no-admin`, attached and detached, and `down` on a Windows runner (**passed 2026-12-17** in the release workflow's dry run, which publishes nothing), then on a Windows machine (**2026-12-23**, Windows 11: the smoke test and the unit, e2e, trust and flood suites; trying it by hand is not done). No release before this: 0.3.0 reaches private apps from Windows with `connect`, which 15c retires. With it, for the owner: whether an API token may go to the agent's pipe as it is ([findings still open](#outstanding)) | none | outstanding |
| 15d | Three levels of access: a website reached only through the client, the words public, protected and private everywhere, and private names: a registered hostname or domain, marked private and unknown to public DNS, for any private app | yes | done, and on `main` since 2026-12-18 with 15a to 15c; released in 0.4.0 on 2026-12-21 (its upgrade note is in the README, "From 0.3.0 to 0.4.0"). Designed 2026-12-17 in [PRIVATE-CLIENT.md](PRIVATE-CLIENT.md) and built in three steps, each with its record there: 15d-1, private names for ports, SSH and desktops; 15d-2, private websites on the server; 15d-3, private websites in `magicpipes up` and the words (`add --protected`; `--private` on a website now means only through `up`, and on an SSH machine or a desktop it is refused without a private hostname, decision 15, reversed in 15i). Left: HTTP/2 inside the connection (a browser takes five to seven of a person's 64 places for a page), `up` with a password on macOS, and by hand on Windows |
| 15e | The helper as an installed service: no password each time, and `--detach` with names; installed by the same `agent install` command as phase 16 | none | planned |
| 15f | Names and usual ports on Windows: the agent opens each app's address and usual port itself, which needs no rights there, and a helper started through the system's prompt writes the names to the hosts file; `up --no-names` asks nothing | none | built and checked on Windows 11 on 2026-12-23, in 0.5.0 ([PRIVATE-CLIENT.md](PRIVATE-CLIENT.md), "Phase 15f: built and checked"). The elevated helper and the system's hosts file are run by CI's administrator job since 2026-12-24 (Windows Server 2022), and CI passes on macOS and Linux. Left: the system's prompt itself, answered by a person |
| 15g | A resolver with per-name rules, where the hosts file isn't enough | none | planned |
| 15h | Measure a connection each against one session for the client | maybe | planned |
| 15i | Private machines: `--private` on `--ssh`, `--rdp` and `--vnc` under the server's own domain means only through `magicpipes up` (no gateway entry, no page, no `[ssh]` needed) | yes (protocol 18) | built 2026-12-26, with its [test plan](test-plans/private-machines.md); not yet released |
| 15j | A machine's page as an app of its own: `add <port> --ssh --web` (terminal, certificates from the agent's own authority) and `--vnc --web` (noVNC), served by the agent as a protected or private website | none | built 2026-12-26, with test plans ([terminal](test-plans/agent-served-terminal.md), [desktop](test-plans/agent-served-vnc.md)); not yet released. `--rdp --web` not built, on purpose |
| 16a | Your agent at every login: `magicpipes agent install` and `uninstall` (a systemd user unit, a LaunchAgent, a task at log on), with `--dry-run` ([plan](#system-install-an-agent-that-outlives-its-users)) | none | Windows built (next row); the systemd user unit and the LaunchAgent are planned, and the command says `unsupported` there until then |
| 16a, Windows | The task at log on: made without administrator rights, runs `magicpipes agent start` as you with no window, starts the agent at once through the task when the machine is enrolled, changes only what differs when run again, `--dry-run`, `uninstall` | none | built and checked on Windows 11 on 2026-12-23, in 0.5.0: the unit tests, an end-to-end test that makes a real task, has the scheduler run it and removes it, and the smoke test. Left: an actual sign-in (the tests have the scheduler run the task instead), and an account that isn't an administrator's |
| 16b | The system agent on Linux: `sudo magicpipes agent install --system` (the account, the folders, a hardened unit, enrolling as a service agent), `--system` on every command, a socket that admits root, `--shell` refused unless allowed at install | none | planned |
| 16c | The system agent on macOS (a LaunchDaemon with `UserName`) and Windows (a task at startup under a service account) | none | Windows built (next row); macOS planned |
| 16c, Windows | `magicpipes agent install --system`: a home in `C:\ProgramData\MagicPipes` that only administrators, the system and Local Service open, the program copied under `Program Files`, a task at startup as Local Service; `--system` on every command, for administrators; started only by its task; `add --shell` refused unless installed with `--allow-shell`, `up` refused; `status` says one is there; `uninstall --system`, `--purge`. Decisions 1, 2, 3 and 5 below were taken as suggested, for the owner to confirm | none | built on Windows 11 on 2026-12-23; **run with administrator rights by CI since 2026-12-24** (Windows Server 2022: the real install, the agent as Local Service, stop and start through the task, uninstall; its first run there found the scheduler refusing the task's file, fixed since). Run as an ordinary user: the unit tests (the home's permissions on real folders, a planted or linked folder refused, the task, the program copy) and an end-to-end test of a debug build's stand-in (`--system-home`: a folder of the test's, this account in place of Local Service, a task without a trigger), which installs, enrolls, adds a tunnel, stops and starts through the task, and uninstalls. In 0.5.0. Left: a restart of the computer; `--upgrade` with `--system`; enrolling at install (`--server`, `--token-file`); the file of declarations (16d) |
| 16d | A system agent run from a file: `/etc/magicpipes/tunnels` read again on reload, and `add` and `remove` refused while the file is the list | none | planned |
| 16e | A take-over for an agent under systemd, so upgrading a system agent leaves no gap; a true Windows service; getting the program itself with one command | none | later |
