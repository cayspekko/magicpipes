#!/usr/bin/env bash
# End-to-end smoke test of built release binaries on the current OS (macOS, Linux, or Windows
# via Git Bash): starts magicpipesd with a development CA, enrolls, creates a tunnel to a local
# HTTP server, fetches it through the public HTTPS listener, serves a directory, types into a web
# terminal, echoes through TCP and UDP port tunnels, public and (with `magicpipes up`)
# private, opens a private website through `magicpipes up` and checks the words public, protected
# and private, registers an SSH tunnel and remote desktops (RDP and VNC), reaches an app that only
# speaks HTTPS and an application on a Unix socket (or, on Windows, is told that isn't
# supported), checks for an upgrade and has a new agent take over (where it can), and stops the
# agent.
#
# Usage: scripts/smoke-test.sh <directory containing magicpipes[.exe] and magicpipesd[.exe]>
#
# Nothing here can block indefinitely: CLI output goes to files (never through a pipe the
# background agent could inherit), every network call has a time limit, and the one check that
# deliberately pipes a CLI command runs under a deadline.
set -euo pipefail

BIN=$(cd "${1:?usage: smoke-test.sh <bin dir>}" && pwd)
EXE=""
[[ -f "$BIN/magicpipes.exe" ]] && EXE=".exe"
MP="$BIN/magicpipes$EXE"
MPD="$BIN/magicpipesd$EXE"

WINDOWS=""
command -v cygpath >/dev/null 2>&1 && WINDOWS=1
# Native Windows programs need Windows paths; elsewhere this is the identity.
native() { if [[ -n "$WINDOWS" ]]; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

# First Python that really runs (on Windows `python3` may be a Microsoft Store stub).
PY=""
for c in python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys' >/dev/null 2>&1; then PY=$c; break; fi
done
[[ -n "$PY" ]] || { echo "python is required for the test application"; exit 1; }

# Windows' Schannel curl would reject the dev CA for lacking a revocation endpoint.
CURL=(curl -sS --max-time 20)
[[ -n "$WINDOWS" ]] && CURL+=(--ssl-no-revoke)

WORK=$(mktemp -d)
cd "$WORK"
HTTPS=39443 MGMT=39444 HTTP=39080 APP=39090 ECHO_TCP=39091 ECHO_UDP=39092
STEP=setup
step() { STEP=$1; echo "== $1"; echo "== $1" >> transcript.log; }

# Runs a command with its output in a file (shown afterwards), so no pipe is shared with
# processes it spawns.
run() {
  local rc=0
  "$@" > cmd.out 2>&1 < /dev/null || rc=$?
  cat cmd.out
  cat cmd.out >> transcript.log
  return "$rc"
}

# On GitHub Actions, surface failures as annotations: they are public even when logs are not.
annotate() {
  [[ -n "${GITHUB_ACTIONS:-}" && -f "$2" ]] || return 0
  printf '::error title=%s::%s\n' "$1" "$(tail -n 30 "$2" | tr -d '\r' | awk '{gsub(/%/,"%25"); printf "%s%%0A", $0}')"
}

stop_pid() {
  [[ -n "$1" ]] || return 0
  if [[ -n "$WINDOWS" && -r "/proc/$1/winpid" ]]; then
    taskkill //F //T //PID "$(cat "/proc/$1/winpid")" >/dev/null 2>&1 || true
  fi
  kill "$1" 2>/dev/null || true
}

cat > server.toml <<EOF
base_domain = "t.test"
data_dir = "server"
[public]
https_listen = "127.0.0.1:$HTTPS"
http_listen = "127.0.0.1:$HTTP"
[management]
listen = "127.0.0.1:$MGMT"
hostname = "localhost"
[tls]
mode = "dev-ca"
[ports]
range = "39500-39503"
bind = "127.0.0.1"
public_host = "localhost"
[ssh]
listen = "127.0.0.1:39510"
[upgrades]
source = "http://127.0.0.1:9/"
EOF

export MAGICPIPES_HOME
MAGICPIPES_HOME=$(native "$WORK/home")
export MAGICPIPES_PROBE_ADDR=127.0.0.1

SRV="" APPPID="" ECHOPID="" SOCKPID="" HTTPSAPP="" VNCAPP="" PODPID="" UPPID="" AT_SIGN_IN=""
cleanup() {
  status=$?
  trap - EXIT
  [[ -z "$AT_SIGN_IN" ]] || "$MP" agent uninstall > /dev/null 2>&1 < /dev/null || true
  "$MP" agent stop > /dev/null 2>&1 < /dev/null || true
  stop_pid "$SRV"
  stop_pid "$APPPID"
  stop_pid "$ECHOPID"
  stop_pid "$SOCKPID"
  stop_pid "$HTTPSAPP"
  stop_pid "$VNCAPP"
  stop_pid "$PODPID"
  stop_pid "$UPPID"
  if [[ $status -ne 0 ]]; then
    echo "smoke test FAILED during step: $STEP (exit $status)"
    echo "---- server.log"; cat server.log 2>/dev/null || true
    echo "---- agent.log"; cat "$WORK/home/agent.log" 2>/dev/null || true
    echo "---- pod.log"; cat "$WORK/pod.log" 2>/dev/null || true
    annotate "smoke test failed at: $STEP" "$WORK/transcript.log"
    annotate "server.log" "$WORK/server.log"
    annotate "agent.log" "$WORK/home/agent.log"
  else
    cd / && rm -rf "$WORK" 2>/dev/null || true
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 143' TERM INT

step "start server and test app"
"$MPD" --config "$(native "$WORK/server.toml")" > server.log 2>&1 < /dev/null &
SRV=$!
mkdir -p www && echo "hello from smoke test" > www/index.html
"$PY" -m http.server "$APP" --bind 127.0.0.1 --directory www > app.log 2>&1 < /dev/null &
APPPID=$!
for _ in $(seq 1 100); do
  if [[ -f server/dev-ca/ca.crt ]] \
    && "${CURL[@]}" -o /dev/null "http://127.0.0.1:$HTTP/" 2>/dev/null \
    && "${CURL[@]}" -o /dev/null "http://127.0.0.1:$APP/" 2>/dev/null; then
    break
  fi
  sleep 0.2
done
[[ -f server/dev-ca/ca.crt ]] || { echo "server did not start"; exit 1; }
CA=$(native "$WORK/server/dev-ca/ca.crt")

step versions
run "$MP" --version
run "$MPD" --version

step enroll
run "$MPD" --config "$(native "$WORK/server.toml")" enroll
TOKEN=$(awk '{print $NF}' cmd.out | tr -d '\r' | tail -n 1)

step login
run "$MP" login --server "https://localhost:$MGMT" --token "$TOKEN" --ca-cert "$CA" --name smoke-agent

step add
run "$MP" add "$APP" --name smoke --json --timeout 60
grep -q '"status": "ready"' cmd.out
# The agent holds several connections to the server, which open a moment after the first.
for _ in $(seq 1 50); do
  "$MP" status --json > status.out 2>&1 < /dev/null
  grep -q '"connections": 4' status.out && break
  sleep 0.2
done
cat status.out | tee -a transcript.log
grep -q '"connections": 4' status.out

step "public request"
run "${CURL[@]}" -f --cacert server/dev-ca/ca.crt --resolve "smoke.t.test:$HTTPS:127.0.0.1" "https://smoke.t.test:$HTTPS/"
grep -q "hello from smoke test" cmd.out

step "upgrades"
# Without a release source to reach (and in a build that trusts no release key) both checks say
# why, with the upgrades' exit code; the network is never needed.
rc=0
MAGICPIPES_RELEASE_SOURCE="http://127.0.0.1:9/" run "$MP" --upgrade --check --json || rc=$?
[[ $rc -eq 9 ]] || { echo "magicpipes --upgrade --check: expected exit 9, got $rc"; exit 1; }
grep -Eq '"code":"(release_unreachable|upgrade_not_possible)"' cmd.out
rc=0
run "$MPD" --config "$(native "$WORK/server.toml")" --upgrade --check --json || rc=$?
[[ $rc -eq 9 ]] || { echo "magicpipesd --upgrade --check: expected exit 9, got $rc"; exit 1; }
grep -Eq '"code":"(release_unreachable|upgrade_not_possible)"' cmd.out
# A new agent takes over from the running one (on Windows the CLI says it can't), and the
# tunnel keeps answering.
run "$MP" --upgrade --restart --json
grep -q '"text"' cmd.out
run "${CURL[@]}" -f --cacert server/dev-ca/ca.crt --resolve "smoke.t.test:$HTTPS:127.0.0.1" "https://smoke.t.test:$HTTPS/"
grep -q "hello from smoke test" cmd.out

step "serve a directory"
mkdir -p site/docs && echo "static hello" > site/docs/note.txt && echo "secret" > site/.hidden
run "$MP" add --serve "$(native "$WORK/site")" --name files --json --timeout 60
grep -q '"status": "ready"' cmd.out
FILES=(--cacert server/dev-ca/ca.crt --resolve "files.t.test:$HTTPS:127.0.0.1")
run "${CURL[@]}" -f "${FILES[@]}" "https://files.t.test:$HTTPS/docs/note.txt"
grep -q "static hello" cmd.out
run "${CURL[@]}" -f "${FILES[@]}" "https://files.t.test:$HTTPS/docs/"
grep -q 'href="note.txt"' cmd.out
run "${CURL[@]}" -o /dev/null -w '%{http_code}\n' "${FILES[@]}" "https://files.t.test:$HTTPS/.hidden"
grep -q '^404' cmd.out
run "${CURL[@]}" -f -o site.tar.gz "${FILES[@]}" "https://files.t.test:$HTTPS/?archive"
run tar -tzf site.tar.gz
grep -q 'docs/note.txt' cmd.out
if grep -q 'hidden' cmd.out; then echo "hidden file in archive"; exit 1; fi

step "web terminal"
# A minimal WebSocket client (standard library only): says hello with the key, waits for the
# program's output, types a line and waits for the answer.
cat > term.py <<'PYEOF'
import base64, json, os, socket, ssl, struct, sys, time
host, port, ca, key, first, typed, second = sys.argv[1:8]
ctx = ssl.create_default_context(cafile=ca)
ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)  # Python 3.13+: the dev CA's leaf has no authority key id
sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", int(port)), timeout=20), server_hostname=host)
sock.sendall((f"GET /ws HTTP/1.1\r\nHost: {host}:{port}\r\nOrigin: https://{host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
              f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n\r\n").encode())
buf = b""
def read(n):
    global buf
    while len(buf) < n:
        chunk = sock.recv(65536)
        if not chunk: sys.exit("connection closed")
        buf += chunk
    out, buf = buf[:n], buf[n:]
    return out
while b"\r\n\r\n" not in buf: buf += sock.recv(4096) or sys.exit("closed during handshake")
head, buf = buf.split(b"\r\n\r\n", 1)
if not head.startswith(b"HTTP/1.1 101"): sys.exit(head.decode(errors="replace"))
def send(op, data):
    mask, n = os.urandom(4), len(data)
    size = bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + struct.pack(">H", n)
    sock.sendall(bytes([0x80 | op]) + size + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
screen, answered = "", 0
def until(text):
    global screen, answered
    deadline = time.time() + 20
    while text not in screen:
        if time.time() > deadline: sys.exit(f"timed out waiting for {text!r}; screen: {screen!r}")
        b0, b1 = read(2)
        n = b1 & 127
        n = struct.unpack(">H", read(2))[0] if n == 126 else struct.unpack(">Q", read(8))[0] if n == 127 else n
        op, data = b0 & 15, read(n)
        if op == 2:
            screen += data.decode(errors="replace")
            # Windows' pseudo-console asks where the cursor is and shows nothing until it's told, as
            # xterm.js does in the browser.
            while screen.count("\x1b[6n") > answered:
                answered += 1
                send(2, b"\x1b[1;1R")
        elif op == 1:
            print("control:", data.decode())
            if json.loads(data)["type"] != "ready": sys.exit("session refused")
        elif op == 8: sys.exit(f"closed; screen: {screen!r}")
        elif op == 9: send(10, data)
send(1, json.dumps({"type": "hello", "key": key, "cols": 80, "rows": 24}).encode())
until(first)
send(2, typed.encode())
until(second)
print(screen.encode("ascii", "replace").decode())
PYEOF
PROG=$(native "$(command -v "$PY")")
run "$MP" add --shell --write --name term --json --timeout 60 -- "$PROG" -c "import sys; print('shell-' + str(6*7)); print('got-' + sys.stdin.readline().strip())"
grep -q '"status": "ready"' cmd.out
KEY=$(sed -n 's/.*#k=\([A-Za-z0-9]*\)".*/\1/p' cmd.out | head -n 1)
[[ -n "$KEY" ]] || { echo "no key in the share URL"; exit 1; }
TERM_TLS=(--cacert server/dev-ca/ca.crt --resolve "term.t.test:$HTTPS:127.0.0.1")
run "${CURL[@]}" -f "${TERM_TLS[@]}" "https://term.t.test:$HTTPS/"
grep -q 'data-access="key"' cmd.out
run "$PY" term.py term.t.test "$HTTPS" "$(native "$WORK/server/dev-ca/ca.crt")" "$KEY" shell-42 $'smoke\r' got-smoke

step "tcp and udp ports"
cat > ports.py <<'PYEOF'
# serve TCP UDP: echo services.  tcp PORT MSG / udp PORT MSG: send MSG, expect it echoed.
import socket, sys, threading

def serve(tcp, udp):
    def tcp_echo(conn):
        with conn:
            while data := conn.recv(65536):
                conn.sendall(data)
    def tcp_loop():
        s = socket.create_server(("127.0.0.1", tcp))
        while True:
            threading.Thread(target=tcp_echo, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=tcp_loop, daemon=True).start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", udp))
    while True:
        data, addr = u.recvfrom(65536)
        u.sendto(b"echo:" + data, addr)

def check(kind, at, msg):
    # A port on 127.0.0.1, or address:port.
    host, _, port = at.rpartition(":")
    host, port = host or "127.0.0.1", int(port)
    msg = msg.encode()
    if kind == "tcp":
        with socket.create_connection((host, port), timeout=10) as s:
            s.sendall(msg)
            got = b""
            while len(got) < len(msg) and (chunk := s.recv(65536)):
                got += chunk
        want = msg
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        got, want = b"", b"echo:" + msg
        for _ in range(5):
            s.sendto(msg, (host, port))
            try:
                got = s.recvfrom(65536)[0]
                break
            except socket.timeout:
                pass
    print(kind, port, got)
    sys.exit(0 if got == want else 1)

if sys.argv[1] == "serve":
    serve(int(sys.argv[2]), int(sys.argv[3]))
else:
    check(sys.argv[1], sys.argv[2], sys.argv[3])
PYEOF
"$PY" ports.py serve "$ECHO_TCP" "$ECHO_UDP" > echo.log 2>&1 < /dev/null &
ECHOPID=$!
sleep 1
run "$MP" add "$ECHO_TCP" --tcp --allow-any --name ptcp --json --timeout 60
grep -q '"reachable": true' cmd.out
PTCP=$(sed -n 's/.*"public_port": *\([0-9]*\).*/\1/p' cmd.out | head -n 1)
run "$PY" ports.py tcp "$PTCP" "smoke over tcp"
run "$MP" add "$ECHO_UDP" --udp --allow-any --name pudp --json --timeout 60
PUDP=$(sed -n 's/.*"public_port": *\([0-9]*\).*/\1/p' cmd.out | head -n 1)
run "$PY" ports.py udp "$PUDP" "smoke over udp"

step "magicpipes probe"
# Checks the public TCP port from here, as a visitor would, and tells the server, with the admin
# token as its API token and the server this machine is enrolled with.
MAGICPIPES_API_TOKEN=$(tr -d '\r\n' < server/admin-token)
export MAGICPIPES_API_TOKEN
run "$MP" probe ptcp --json
unset MAGICPIPES_API_TOKEN
grep -q '"ok": true' cmd.out
grep -q '"reported": true' cmd.out

step "private tcp and udp tunnels, one at a private name"
# A person holding a tag that the machine's private tunnels carry reaches them with `magicpipes
# up` (next step), here with an API token; signing in in a browser is in the end-to-end tests.
ADMIN=$(tr -d '\r\n' < server/admin-token)
api() { "${CURL[@]}" --cacert server/dev-ca/ca.crt -H "authorization: Bearer $ADMIN" -H "content-type: application/json" "$@"; }
MGMT_URL="https://localhost:$MGMT"
run api -X POST -d '{"name":"smoke"}' "$MGMT_URL/api/v1/tags"
run api -X POST -d '{"email":"smoke@example.com","password":"correct horse battery staple"}' "$MGMT_URL/api/v1/users"
SMOKE_USER=$(sed -n 's/.*"id":"\(us_[^"]*\)".*/\1/p' cmd.out | head -n 1)
run api -X PATCH -d '{"tags":["smoke"]}' "$MGMT_URL/api/v1/users/$SMOKE_USER"
run "$MP" status --json
AGENT_ID=$(sed -n 's/.*"agent_id": *"\([^"]*\)".*/\1/p' cmd.out | head -n 1)
run api -X PATCH -d '{"tags":["smoke"]}' "$MGMT_URL/api/v1/agents/$AGENT_ID"
run "$MP" add "$ECHO_TCP" --tcp --tag smoke --name pdb --json --timeout 60
# Its address is where `magicpipes up` puts it: its name, at the port of the app it leads to.
grep -q "\"public_url\": \"pdb.t.test:$ECHO_TCP\"" cmd.out
run "$MP" add "$ECHO_UDP" --udp --tag smoke --name pdns --json --timeout 60
grep -q '"visibility": "private"' cmd.out
# A private name: registered for this machine, reached only through `magicpipes up`, at that name.
run api -X POST -d "{\"hostname\":\"*.home.example\",\"agent_id\":\"$AGENT_ID\",\"private\":true}" "$MGMT_URL/api/v1/hostnames"
grep -q '"private":true' cmd.out
run "$MP" add "$ECHO_TCP" --tcp --tag smoke --hostname pg.home.example --json --timeout 60
grep -q "\"public_url\": \"pg.home.example:$ECHO_TCP\"" cmd.out
# An SSH machine there too (the echo service stands in for its sshd): at its name and port 22, no
# `ssh -J`, and reached only through `up`.
run "$MP" add "$ECHO_TCP" --ssh --tag smoke --hostname box.home.example --name pbox --json --timeout 60
grep -q '"public_url": "box.home.example:22"' cmd.out
# The person's API token, from their account page, after the password change a new account asks for.
cat > account.py <<'PYEOF'
import http.client, re, ssl, sys, urllib.parse
host, port, ca, email, password, new = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6]
tls = ssl.create_default_context(cafile=ca)
# Python 3.13 also wants an Authority Key Identifier, which the development CA's certificates lack.
tls.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
cookie = ""
def request(method, path, form=None):
    global cookie
    c = http.client.HTTPSConnection(host, port, context=tls, timeout=20)
    headers = {"Cookie": cookie} if cookie else {}
    body = urllib.parse.urlencode(form) if form is not None else None
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body, headers)
    r = c.getresponse()
    for k, v in r.getheaders():
        if k.lower() == "set-cookie" and v.startswith("__Host-mp_session="):
            cookie = v.split(";")[0]
    html = r.read().decode()
    c.close()
    return html
csrf = lambda html: re.search(r'name="csrf" value="([^"]+)"', html).group(1)
request("POST", "/login", {"email": email, "password": password})
request("POST", "/password", {"csrf": csrf(request("GET", "/password")), "current": password, "new": new, "repeat": new})
html = request("POST", "/account/tokens", {"csrf": csrf(request("GET", "/account")), "name": "smoke"})
print(re.search(r'<pre class="term">([^<]+)</pre>', html).group(1))
PYEOF
SMOKE_TOKEN=$("$PY" account.py localhost "$MGMT" "$CA" smoke@example.com "correct horse battery staple" "another horse battery staple" | tr -d '\r')
# `magicpipes connect`, retired, says what reaches an app now.
rc=0
run "$MP" connect pdb --json || rc=$?
[[ $rc -eq 6 ]] || { echo "expected exit code 6, got $rc"; exit 1; }
grep -q 'magicpipes up pdb' cmd.out

step "private tcp and udp at once through magicpipes up"
# Where `up --json` (its first line, in the file given or up.out) says an app is.
at() { "$PY" -c 'import json, sys; v = json.loads(open(sys.argv[2]).readline()); a = [a for a in v["apps"] if a["name"] == sys.argv[1]][0]; print("%s:%s" % (a["address"], a["port"]))' "$1" "${2:-up.out}"; }
if [[ -n "$WINDOWS" ]]; then
  # On Windows only names need administrator rights, which the system's prompt gives and nothing
  # here can answer. Without names nobody is asked, and each app is at its own address and its
  # usual port, which the agent opens itself.
  MAGICPIPES_API_TOKEN=$SMOKE_TOKEN "$MP" up --no-names --json > up-usual.out 2> up-usual.err < /dev/null &
  UPPID=$!
  for _ in $(seq 1 100); do grep -q '"apps"' up-usual.out && break; sleep 0.2; done
  cat up-usual.out up-usual.err | tee -a transcript.log
  [[ "$(at pdb up-usual.out)" == 127.77.*:"$ECHO_TCP" ]] || { echo "pdb isn't at an address of its own and its usual port"; exit 1; }
  run "$PY" ports.py tcp "$(at pdb up-usual.out)" "smoke over up at its usual port"
  run "$MP" status --json
  grep -q '"admin": false' cmd.out
  run "$MP" down --json
  grep -q '"stopped":true' cmd.out
  wait "$UPPID"
  UPPID=""
fi
# With nothing typed, every app the person may open: both, through the agent, without
# administrator rights, each at the address and port its line says. Names and usual ports, which
# need sudo (on Windows, names and the system's prompt), are in an ignored end-to-end test.
MAGICPIPES_API_TOKEN=$SMOKE_TOKEN "$MP" up --no-admin --json > up.out 2> up.err < /dev/null &
UPPID=$!
for _ in $(seq 1 100); do grep -q '"apps"' up.out && break; sleep 0.2; done
cat up.out up.err | tee -a transcript.log
run "$PY" ports.py tcp "$(at pdb)" "smoke over up"
run "$PY" ports.py udp "$(at pdns)" "smoke over up"
run "$PY" ports.py tcp "$(at pg)" "smoke over up at a private name"
run "$PY" ports.py tcp "$(at pbox)" "smoke over up to ssh at a private name"
grep -q '"host":"box.home.example"' up.out
grep -q '"host":"pg.home.example"' up.out
# The agent reaches them, and says so.
run "$MP" status --json
grep -q '"attached": true' cmd.out
run "$MP" list --json
grep -q '"up": {' cmd.out
grep -q '"signed_in": true' cmd.out
run "$MP" down --json
grep -q '"stopped":true' cmd.out
# `down` answers once the agent has gone down; the command then ends cleanly.
wait "$UPPID"
UPPID=""
# Detached: it returns, and the agent stays up until `down`.
MAGICPIPES_API_TOKEN=$SMOKE_TOKEN run "$MP" up pdb --no-admin --detach --json
cp cmd.out up-detached.out
run "$PY" ports.py tcp "$(at pdb up-detached.out)" "smoke over up --detach"
run "$MP" down --json
grep -q '"stopped":true' cmd.out
run "$MP" remove pdb
run "$MP" remove pdns
run "$MP" remove pg
run "$MP" remove pbox

step "private tunnel that takes changes from other sites"
# The edge rule refuses a sibling's or another site's POST and WebSocket to a private tunnel (in a
# browser: the end-to-end and trust tests); `--allow-cross-site` turns that off, and the API says so.
run "$MP" add "$APP" --tag smoke --name smoke-wiki --allow-cross-site --json --timeout 60
grep -q '"visibility": "protected"' cmd.out
run api "$MGMT_URL/api/v1/tunnels"
grep -q '"cross_site":true' cmd.out
run "$MP" remove smoke-wiki

step "a private website through magicpipes up, and the words"
# `--protected` is behind a sign-in; `--private` on a website is reached only through `magicpipes
# up`, which without administrator rights puts it at an address and port that a program told the
# name opens (a browser needs the name: in an ignored end-to-end test). A port can't be protected.
run "$MP" add "$APP" --protected --name smoke-prot --json --timeout 60
grep -q '"visibility": "protected"' cmd.out
rc=0
run "$MP" add "$ECHO_TCP" --tcp --protected --name smoke-nope --json || rc=$?
[[ $rc -ne 0 ]] || { echo "--protected on a port was accepted"; exit 1; }
grep -q -e 'use --private' cmd.out
run "$MP" add "$APP" --private --tag smoke --name smoke-site --json --timeout 60
grep -q '"visibility": "private"' cmd.out
grep -q '"up_only": true' cmd.out
grep -q '"public_url": "https://smoke-site.t.test"' cmd.out
rc=0
run "$MP" add "$APP" --protected --name smoke-site --json || rc=$?
[[ $rc -ne 0 ]] || { echo "--protected opened a private website"; exit 1; }
grep -q 'remove it first' cmd.out
MAGICPIPES_API_TOKEN=$SMOKE_TOKEN run "$MP" up smoke-site --no-admin --detach --json
cp cmd.out up-smoke-site.out
grep -q '"needs_name":true' up-smoke-site.out
run "${CURL[@]}" --cacert server/dev-ca/ca.crt --connect-to "smoke-site.t.test:443:$(at smoke-site up-smoke-site.out)" https://smoke-site.t.test/
grep -q 'hello from smoke test' cmd.out
run "$MP" down --json
run "$MP" remove smoke-site --json
run "$MP" remove smoke-prot --json

step "ssh tunnel"
# Registered and checked through the agent, with the echo service standing in for sshd: logging in
# needs a key on an account, which the end-to-end tests do. This is for what differs by platform.
run "$MP" add "$ECHO_TCP" --ssh --name smoke-box --json --timeout 60
grep -q '"kind": "ssh"' cmd.out
grep -q 'ssh -J localhost:39510 smoke-box' cmd.out
"$PY" -c "import socket; s = socket.create_connection(('127.0.0.1', 39510), 5); s.settimeout(5); assert s.recv(32).startswith(b'SSH-2.0-')"
run "$MP" remove smoke-box --json

step "remote desktop"
# Registered and checked through the agent, with the echo service standing in for Windows, and
# reached through `magicpipes up` as a Remote Desktop client would. The page in a browser is in
# the end-to-end tests; this checks the release binary carries its client.
run "$MP" add "$ECHO_TCP" --rdp --tag smoke --name smoke-pc --json --timeout 60
grep -q '"kind": "rdp"' cmd.out
grep -q '"visibility": "protected"' cmd.out
grep -q "\"public_url\": \"$MGMT_URL/desktop/smoke-pc\"" cmd.out
cat > desktop.py <<'PYEOF'
import http.client, re, ssl, sys, urllib.parse
host, port, ca, email, password, name, file, least = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6], sys.argv[7], int(sys.argv[8])
tls = ssl.create_default_context(cafile=ca)
tls.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
def get(method, path, cookie="", form=None):
    c = http.client.HTTPSConnection(host, port, context=tls, timeout=20)
    headers = {"Cookie": cookie} if cookie else {}
    body = urllib.parse.urlencode(form) if form is not None else None
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body, headers)
    r = c.getresponse()
    data = r.read()
    cookies = [v.split(";")[0] for k, v in r.getheaders() if k.lower() == "set-cookie" and v.startswith("__Host-mp_session=")]
    c.close()
    return r.status, data, (cookies[0] if cookies else cookie)
_, _, cookie = get("POST", "/login", form={"email": email, "password": password})
status, page, _ = get("GET", "/desktop/" + name, cookie)
at = re.search(rb'src="(/assets/(?:desktop|vnc)/[0-9a-f]{16})/page.mjs"', page).group(1).decode()
status, client, _ = get("GET", f"{at}/{file}")
assert status == 200 and len(client) > least, (status, len(client))
print(f"the desktop page's client: {len(client)} bytes of {file} from {at}")
PYEOF
run "$PY" desktop.py localhost "$MGMT" "$CA" smoke@example.com "another horse battery staple" smoke-pc iron-remote-desktop-rdp.js 1000000
MAGICPIPES_API_TOKEN=$SMOKE_TOKEN run "$MP" up smoke-pc --no-admin --detach --json
cp cmd.out up-smoke-pc.out
run "$PY" ports.py tcp "$(at smoke-pc up-smoke-pc.out)" "smoke over a desktop"
run "$MP" down --json
run "$MP" remove smoke-pc --json

step "vnc desktop"
# The same for VNC, which the server only relays: the echo service stands in for a VNC server.
run "$MP" add "$ECHO_TCP" --vnc --tag smoke --name smoke-vnc --json --timeout 60
grep -q '"kind": "vnc"' cmd.out
grep -q '"visibility": "protected"' cmd.out
grep -q "\"public_url\": \"$MGMT_URL/desktop/smoke-vnc\"" cmd.out
run "$PY" desktop.py localhost "$MGMT" "$CA" smoke@example.com "another horse battery staple" smoke-vnc novnc/core/rfb.js 50000
MAGICPIPES_API_TOKEN=$SMOKE_TOKEN run "$MP" up smoke-vnc --no-admin --detach --json
cp cmd.out up-smoke-vnc.out
run "$PY" ports.py tcp "$(at smoke-vnc up-smoke-vnc.out)" "smoke over vnc"
run "$MP" down --json
run "$MP" remove smoke-vnc --json

step "a machine's page served by the agent"
# `--web` makes a machine's terminal or desktop a website of its own, which the agent serves:
# private here, and fetched through `magicpipes up` like the private website above. The server's
# SSH gateway stands in for an sshd (it shows a host key, which is all `add` asks of one; logging
# in is in the end-to-end tests), and a few lines of Python for a VNC server.
run "$MP" add 39510 --ssh --web --private --tag smoke --name smoke-term --json --timeout 60
grep -q '"kind": "http"' cmd.out
grep -q '"visibility": "private"' cmd.out
grep -q '"host_key": "SHA256:' cmd.out
grep -q '"ssh_ca": "ssh-ed25519 ' cmd.out
rc=0
run "$MP" add 39510 --ssh --web --public --name smoke-open --json || rc=$?
[[ $rc -ne 0 ]] || { echo "a terminal page was made public"; exit 1; }
rc=0
run "$MP" add "$ECHO_TCP" --vnc --web --tag smoke --name smoke-mute --json --timeout 60 || rc=$?
[[ $rc -ne 0 ]] || { echo "a desktop page was made for a port that isn't a VNC server's"; exit 1; }
grep -q 'local_unreachable' cmd.out
cat > vncapp.py <<'PYEOF'
import socket, sys, threading
srv = socket.create_server(("127.0.0.1", int(sys.argv[1])))
def greet(conn):
    with conn:
        conn.sendall(b"RFB 003.008\n")
        while conn.recv(4096):
            pass
while True:
    threading.Thread(target=greet, args=(srv.accept()[0],), daemon=True).start()
PYEOF
"$PY" vncapp.py 39097 > vncapp.log 2>&1 < /dev/null &
VNCAPP=$!
for _ in $(seq 1 50); do "$PY" -c "import socket; socket.create_connection(('127.0.0.1', 39097), 1)" 2>/dev/null && break; sleep 0.1; done
run "$MP" add 39097 --vnc --web --private --tag smoke --name smoke-screen --json --timeout 60
grep -q '"kind": "http"' cmd.out
grep -q '"visibility": "private"' cmd.out
MAGICPIPES_API_TOKEN=$SMOKE_TOKEN run "$MP" up smoke-term smoke-screen --no-admin --detach --json
cp cmd.out up-smoke-pages.out
page() { "${CURL[@]}" -f --cacert server/dev-ca/ca.crt --connect-to "$1.t.test:443:$(at "$1" up-smoke-pages.out)" "https://$1.t.test$2"; }
run page smoke-term /
grep -q 'data-access="login"' cmd.out
page smoke-term /assets/xterm.mjs > asset.out
[[ $(wc -c < asset.out) -gt 100000 ]] || { echo "the terminal page's client is missing from the agent"; exit 1; }
run page smoke-screen /
VNC_AT=$(sed -n 's/.*src="\(\/assets\/vnc\/[0-9a-f]\{16\}\)\/page.mjs".*/\1/p' cmd.out | head -n 1)
[[ -n "$VNC_AT" ]] || { echo "the desktop page names no script"; exit 1; }
page smoke-screen "$VNC_AT/novnc/core/rfb.js" > asset.out
[[ $(wc -c < asset.out) -gt 50000 ]] || { echo "the desktop page's client is missing from the agent"; exit 1; }
run "$MP" down --json
run "$MP" remove smoke-term --json
run "$MP" remove smoke-screen --json
stop_pid "$VNCAPP"
VNCAPP=""

step "an app that only speaks HTTPS"
# The dev CA's own certificate and key stand in for an app's self-signed ones: the agent speaks
# TLS to it and keeps the certificate it shows.
cat > httpsapp.py <<'PYEOF'
import http.server, ssl, sys
class Hello(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        body = b"hello over https\n"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Hello)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(sys.argv[2], sys.argv[3])
srv.socket = tls.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
PYEOF
"$PY" httpsapp.py 39093 "$CA" "$(native "$WORK/server/dev-ca/ca.key")" > httpsapp.log 2>&1 < /dev/null &
HTTPSAPP=$!
for _ in $(seq 1 50); do "$PY" -c "import socket; socket.create_connection(('127.0.0.1', 39093), 1)" 2>/dev/null && break; sleep 0.1; done
run "$MP" add 39093 --local-https --name smoke-https --json --timeout 60
grep -q '"target": "https://127.0.0.1:39093"' cmd.out
grep -q '"local_certificate"' cmd.out
run "${CURL[@]}" -f --cacert server/dev-ca/ca.crt --resolve "smoke-https.t.test:$HTTPS:127.0.0.1" "https://smoke-https.t.test:$HTTPS/"
grep -q "hello over https" cmd.out
run "$MP" remove smoke-https
stop_pid "$HTTPSAPP"
HTTPSAPP=""

step "unix socket"
if [[ -n "$WINDOWS" ]]; then
  # It says so, rather than doing something else.
  rc=0
  run "$MP" add --unix nowhere.sock --json || rc=$?
  [[ $rc -eq 6 ]] || { echo "expected exit code 6, got $rc"; exit 1; }
  grep -q '"unsupported"' cmd.out
else
  cat > sock.py <<'PYEOF'
import http.server, socketserver, sys
class Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"hello over a socket\n"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def address_string(self): return "unix"
    def log_message(self, *args): pass
class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
Server(sys.argv[1], Hello).serve_forever()
PYEOF
  "$PY" sock.py "$WORK/app.sock" > sock.log 2>&1 < /dev/null &
  SOCKPID=$!
  for _ in $(seq 1 50); do [[ -S app.sock ]] && break; sleep 0.1; done
  run "$MP" add --unix "$WORK/app.sock" --name sock --json --timeout 60
  grep -q '"status": "ready"' cmd.out
  grep -q '"target": "unix:' cmd.out
  run "${CURL[@]}" -f --cacert server/dev-ca/ca.crt --resolve "sock.t.test:$HTTPS:127.0.0.1" "https://sock.t.test:$HTTPS/"
  grep -q "hello over a socket" cmd.out
  run "$MP" remove sock
fi

step "list and remove"
run "$MP" list
run "$MP" remove smoke
run "$MP" remove files
run "$MP" remove term
run "$MP" remove ptcp
run "$MP" remove pudp
run "$MP" agent stop

step "agent run as in a container"
# In the foreground, in a home of its own, with everything in its environment: it enrolls the
# first time, serves the declared tunnel and answers its readiness probe once it does.
run "$MPD" --config "$(native "$WORK/server.toml")" enroll
POD_TOKEN=$(awk '{print $NF}' cmd.out | tr -d '\r' | tail -n 1)
HEALTH=39096
MAGICPIPES_HOME=$(native "$WORK/pod") MAGICPIPES_SERVER="https://localhost:$MGMT" MAGICPIPES_TOKEN="$POD_TOKEN" \
  MAGICPIPES_CA_CERT="$CA" MAGICPIPES_TUNNELS="$APP --name declared --public" MAGICPIPES_HEALTH_LISTEN="127.0.0.1:$HEALTH" \
  "$MP" agent run > pod.log 2>&1 < /dev/null &
PODPID=$!
for _ in $(seq 1 300); do
  "${CURL[@]}" -f -o /dev/null "http://127.0.0.1:$HEALTH/readyz" 2>/dev/null && break
  sleep 0.2
done
run "${CURL[@]}" -f "http://127.0.0.1:$HEALTH/readyz"
grep -q '"ready":true' cmd.out
run "${CURL[@]}" -f --cacert server/dev-ca/ca.crt --resolve "declared.t.test:$HTTPS:127.0.0.1" "https://declared.t.test:$HTTPS/"
grep -q "hello from smoke test" cmd.out
stop_pid "$PODPID"
PODPID=""

# A freshly started agent must not keep the CLI's output open: `magicpipes ... | cat` has to
# finish when the CLI exits, even though the agent keeps running.
step "agent does not hold the CLI's stdout"
( "$MP" agent start 2>/dev/null < /dev/null | cat > piped.out 2>/dev/null ) &
PIPE=$!
for _ in $(seq 1 150); do kill -0 "$PIPE" 2>/dev/null || break; sleep 0.2; done
if kill -0 "$PIPE" 2>/dev/null; then
  echo "pipeline still open 30s after 'magicpipes agent start': the agent inherited the CLI's stdout"
  exit 1
fi
cat piped.out
grep -q "Agent started" piped.out
run "$MP" agent stop

step "the agent at every sign-in"
if [[ -n "$WINDOWS" ]]; then
  # A task of the system's scheduler, which needs no administrator rights. The agent is stopped, as
  # after a restart, so installing starts it through the task, as signing in does.
  run "$MP" agent install --dry-run --json
  grep -q '"changed": true' cmd.out
  AT_SIGN_IN=1
  run "$MP" agent install --json
  grep -q '"changed": true' cmd.out
  grep -q '"started": true' cmd.out
  run "$MP" status --json
  grep -q '"pid"' cmd.out
  run "$MP" agent install --json
  grep -q '"changed": false' cmd.out
  grep -q '"started": false' cmd.out
  run "$MP" agent uninstall --json
  grep -q '"removed": true' cmd.out
  AT_SIGN_IN=""
  run "$MP" agent stop
  # The system agent needs administrator rights to install, which nothing here asks for: what it
  # would do is printed, and nothing is done.
  run "$MP" agent install --system --dry-run --json
  grep -q '"system": true' cmd.out
  grep -q -e '--system agent run' cmd.out
else
  # Not built there yet: it says so, and makes nothing.
  rc=0
  run "$MP" agent install --json || rc=$?
  [[ $rc -eq 6 ]] || { echo "expected exit code 6, got $rc"; exit 1; }
  grep -q '"unsupported"' cmd.out
  rc=0
  run "$MP" --system status --json || rc=$?
  [[ $rc -eq 6 ]] || { echo "expected exit code 6, got $rc"; exit 1; }
  grep -q '"unsupported"' cmd.out
fi

echo "smoke test passed"
