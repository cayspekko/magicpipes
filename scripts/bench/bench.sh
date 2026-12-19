#!/usr/bin/env bash
# One run of one benchmark suite against one build, on this machine. Prints one line per
# measurement. `compare.sh` is usually what you want; see README.md here.
#
# Usage: bench.sh <traffic|control|memory|wan|unix|ssh|connect|up> <build dir>
#
# A build dir holds magicpipes and magicpipesd; `build.sh` makes them. Settings, all optional:
#   BENCH_TOOLS            folder with mp-bench-load and mp-bench-app (default: <build dir>/../tools)
#   BENCH_SECS             seconds per measurement (default: 3)
#   BENCH_TRAFFIC_THREADS  the server's traffic threads in the control suite (default: 2)
#   BENCH_WAN_MB           MiB per download in the wan suite (default: 64; take less on a slow link)
#   BENCH_KEEP             set to keep the run's folder, with the server's log
#   BENCH_UP_APPS          the two numbers of apps the up suite reaches at once (default: "50 250")
# A file named one-port in the build dir puts the management host on the tunnels' port
# (management.listen = public.https_listen), to measure that beside the same build on two ports.
set -uo pipefail

USAGE="usage: bench.sh <traffic|control|memory|wan|unix|ssh|connect|up> <build dir>"
SUITE=${1:?$USAGE}
BIN=$(cd "${2:?$USAGE}" && pwd) || exit 2
HERE=$(cd "$(dirname "$0")" && pwd)
TOOLS=${BENCH_TOOLS:-$BIN/../tools}
SECS=${BENCH_SECS:-3}
LOAD=$TOOLS/mp-bench-load

for need in "$BIN/magicpipes" "$BIN/magicpipesd" "$LOAD" "$TOOLS/mp-bench-app"; do
  [ -x "$need" ] || { echo "$need is missing; run scripts/bench/build.sh" >&2; exit 2; }
done

# MGMT carries the agent's session, which is what wan.sh shapes.
HTTPS=21443 HTTP=21080 MGMT=21844 APP=21900 IPERF=21901 IPERF_PUBLIC=21951 SSHD=21902 GATEWAY=21960 CONNECT=21961
[ -e "$BIN/one-port" ] && MGMT=$HTTPS
for port in $HTTPS $HTTP $MGMT $APP $IPERF $IPERF_PUBLIC $SSHD $GATEWAY $CONNECT; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "port $port is in use; is another benchmark running?" >&2
    exit 2
  fi
done

# 150 clients take file descriptors in the client, the server, the agent and the application.
ulimit -n 10240 2>/dev/null || true

RUN=$(mktemp -d /tmp/mpbench.XXXXXX) || exit 2
cd "$RUN" || exit 2
CA=$RUN/server/dev-ca/ca.crt
export MAGICPIPES_HOME=$RUN/home MAGICPIPES_PROBE_ADDR=127.0.0.1 MAGICPIPES_NO_BROWSER=1
mkdir -p "$MAGICPIPES_HOME"

SERVER="" APP_PID="" IPERF_PID="" AGENT="" SSHD_PID="" CONNECT_PID="" R_AGENT="" UP_PID="" BULK_PID=""
cleanup() {
  trap - EXIT
  [ -f home/agent.pid ] && AGENT=$(cat home/agent.pid)
  [ -f r/agent.pid ] && R_AGENT=$(cat r/agent.pid)
  # Only what this run started: a real agent on this machine has another home.
  # shellcheck disable=SC2086
  kill $UP_PID $BULK_PID $R_AGENT $AGENT $SERVER $APP_PID $IPERF_PID $SSHD_PID $CONNECT_PID 2>/dev/null
  if [ -n "$SERVER" ]; then
    grep -E "panicked| ERROR " server.log | head -5 >&2
  fi
  cd /
  if [ -n "${BENCH_KEEP:-}" ]; then echo "kept $RUN" >&2; else rm -rf "$RUN"; fi
}
trap cleanup EXIT

fail() {
  echo "$1" >&2
  [ -f "${2:-}" ] && cat "$2" >&2
  exit 1
}

cat > server.toml <<EOF
base_domain = "t.test"
data_dir = "$RUN/server"
trusted_proxies = ["127.0.0.0/8"]
[public]
https_listen = "127.0.0.1:$HTTPS"
http_listen = "127.0.0.1:$HTTP"
max_connections_per_client = 2000
[management]
listen = "127.0.0.1:$MGMT"
hostname = "localhost"
max_connections_per_client = 500
[tls]
mode = "dev-ca"
[ports]
range = "21950-21959"
bind = "127.0.0.1"
public_host = "localhost"
EOF

# `start_server [VARIABLE=value]`
start_server() {
  env "$@" "$BIN/magicpipesd" --config server.toml >> server.log 2>&1 &
  SERVER=$!
  disown "$SERVER"
  for _ in $(seq 1 100); do
    [ -f "$CA" ] && (exec 3<>"/dev/tcp/127.0.0.1/$MGMT") 2>/dev/null && return
    sleep 0.1
  done
  fail "the server didn't start" server.log
}

stop_server() {
  kill "$SERVER"
  while kill -0 "$SERVER" 2>/dev/null; do sleep 0.1; done
  SERVER=""
}

login() {
  local token
  token=$("$BIN/magicpipesd" --config server.toml enroll 2>/dev/null | awk '{print $NF}' | tail -1)
  "$BIN/magicpipes" login --server "https://localhost:$MGMT" --token "$token" --ca-cert "$CA" --name bench > login.out 2>&1 ||
    fail "login failed" login.out
}

start_app() {
  "$TOOLS/mp-bench-app" "$APP" "$RUN/app.sock" > /dev/null 2>&1 &
  APP_PID=$!
  disown "$APP_PID"
  sleep 0.3
}

add() {
  "$BIN/magicpipes" add "$@" --json > add.out 2>&1 || fail "magicpipes add $* failed" add.out
}

# measure <name> <key> <hostname> <load arguments...>: `key` is the number that matters.
measure() {
  local name=$1 key=$2 host=$3
  shift 3
  printf 'test=%s key=%s ' "$name" "$key"
  "$LOAD" --port "$HTTPS" --sni "$host" --ca "$CA" --secs "$SECS" "$@"
  sleep 1
}

mb() { ps -o rss= -p "$1" | awk '{printf "%.1f", $1 / 1024}'; }

memory() {
  printf 'test=memory_server_%s key=mb mb=%s\n' "$1" "$(mb "$SERVER")"
  printf 'test=memory_agent_%s key=mb mb=%s\n' "$1" "$(mb "$AGENT")"
}

# CPU seconds a process has used.
cpu() { ps -o time= -p "$1" | awk -F: '{ s = 0; for (i = 1; i <= NF; i++) s = s * 60 + $i; print s }'; }

iperf() {
  iperf3 -c 127.0.0.1 -p "$IPERF_PUBLIC" -t "$SECS" "$@" -J |
    python3 -c 'import json, sys; print("%.2f" % (json.load(sys.stdin)["end"]["sum_received"]["bits_per_second"] / 1e9))'
  sleep 1
}

serve_a_folder() {
  mkdir www
  echo hello > www/a.txt
  for i in $(seq 1 200); do echo x > "www/f$i.txt"; done
  add --serve "$RUN/www" --public --name files
}

# Downloads alongside small requests: how long does everyone else wait?
small_during_downloads() {
  "$LOAD" --port "$HTTPS" --sni web.t.test --ca "$CA" --secs "$((SECS + 2))" --conc 2 --path /big/2048 > bulk.out &
  local bulk=$!
  sleep 1
  measure small_during_downloads p50 web.t.test --conc 1
  wait "$bulk"
  printf 'test=downloads_beside_small key=mb_s '
  cat bulk.out
  sleep 1
}

# A Unix socket beside a port, in one build: what does the socket cost?
suite_unix() {
  "$BIN/magicpipes" add --help | grep -q -- '--unix' || fail "this build has no --unix"
  start_server
  login
  start_app
  add "$APP" --public --name web
  add --unix "$RUN/app.sock" --public --name sock
  AGENT=$(cat home/agent.pid)
  sleep 0.5
  local name host
  for name in port socket; do
    host=web.t.test
    [ "$name" = socket ] && host=sock.t.test
    measure "${name}_small_c16" rps "$host" --conc 16
    measure "${name}_new_connections_c16" rps "$host" --conc 16 --close
    measure "${name}_download_1" mb_s "$host" --conc 1 --path /big/2048
    measure "${name}_download_4" mb_s "$host" --conc 4 --path /big/2048
    measure "${name}_upload_1gib" p50 "$host" --conc 1 --reqs 1 --post 1073741824
  done
}

# A person with a key on their account, and their machine enrolled, for the ssh suite.
ssh_person() {
  local admin url=https://localhost:$MGMT jar=cookies.txt email=bench@example.com password csrf id token
  admin=$(cat server/admin-token)
  password=correct-horse-battery-staple
  local curl="curl -sS --cacert $CA"
  id=$($curl -H "Authorization: Bearer $admin" -H 'content-type: application/json' -d "{\"email\":\"$email\",\"password\":\"$password\"}" "$url/api/v1/users" |
    sed -E 's/.*"id":"(us_[^"]+)".*/\1/')
  $curl -c "$jar" -o /dev/null --data-urlencode "email=$email" --data-urlencode "password=$password" "$url/login"
  csrf=$($curl -b "$jar" "$url/password" | sed -nE 's/.*name="csrf" value="([^"]+)".*/\1/p' | head -1)
  $curl -b "$jar" -c "$jar" -o /dev/null --data-urlencode "csrf=$csrf" --data-urlencode "current=$password" --data-urlencode "new=$password again" --data-urlencode "repeat=$password again" "$url/password"
  csrf=$($curl -b "$jar" "$url/account" | sed -nE 's/.*name="csrf" value="([^"]+)".*/\1/p' | head -1)
  $curl -b "$jar" -o /dev/null --data-urlencode "csrf=$csrf" --data-urlencode "public_key=$(cat ssh/client.pub)" "$url/account/ssh-keys"
  token=$($curl -H "Authorization: Bearer $admin" -H 'content-type: application/json' -d "{\"owner_user_id\":\"$id\"}" "$url/api/v1/enrollments" |
    sed -E 's/.*"enrollment_token":"([^"]+)".*/\1/')
  "$BIN/magicpipes" login --server "$url" --token "$token" --ca-cert "$CA" --name bench > login.out 2>&1 || fail "login failed" login.out
}

now() {
  perl -MTime::HiRes=time -e 'printf "%.3f\n", time'
}

# What the gateway costs: the same 1 GiB and the same logins directly to sshd, through a raw port
# tunnel, and through the gateway, with the same ssh, in the same run.
suite_ssh() {
  "$BIN/magicpipes" add --help | grep -q -- '--ssh' || fail "this build has no --ssh"
  local sshd=/usr/sbin/sshd
  [ -x "$sshd" ] && command -v ssh > /dev/null || fail "this needs OpenSSH's sshd and ssh"
  printf '[ssh]\nlisten = "127.0.0.1:%s"\n' "$GATEWAY" >> server.toml
  mkdir -p ssh
  ssh-keygen -q -t ed25519 -N '' -f ssh/host
  ssh-keygen -q -t ed25519 -N '' -f ssh/client
  cp ssh/client.pub ssh/authorized_keys
  cat > ssh/sshd_config <<EOF
Port $SSHD
ListenAddress 127.0.0.1
HostKey $RUN/ssh/host
AuthorizedKeysFile $RUN/ssh/authorized_keys
StrictModes no
UsePAM no
PidFile none
PasswordAuthentication no
LogLevel ERROR
EOF
  "$sshd" -D -e -f "$RUN/ssh/sshd_config" >> sshd.log 2>&1 &
  SSHD_PID=$!
  disown "$SSHD_PID"
  start_server
  ssh_person
  add "$SSHD" --ssh --name box
  add "$SSHD" --tcp --allow-any --name raw --remote-port 21959
  AGENT=$(cat home/agent.pid)
  cat > ssh/config <<EOF
Host direct
  HostName 127.0.0.1
  Port $SSHD
Host port
  HostName 127.0.0.1
  Port 21959
Host gw
  HostName 127.0.0.1
  Port $GATEWAY
Host box
  ProxyJump gw
Host *
  IdentityFile $RUN/ssh/client
  IdentitiesOnly yes
  UserKnownHostsFile /dev/null
  StrictHostKeyChecking no
  LogLevel ERROR
  BatchMode yes
EOF
  local path start end size=1073741824
  for path in direct port box; do
    local name=$path
    [ "$path" = box ] && name=gateway
    ssh -F ssh/config "$path" true || fail "ssh to $path failed" sshd.log
    start=$(now)
    for _ in 1 2 3 4 5 6 7 8; do ssh -F ssh/config "$path" true; done
    end=$(now)
    printf 'test=%s_login key=ms ms=%s\n' "$name" "$(awk "BEGIN {print ($end - $start) * 1000 / 8}")"
    start=$(now)
    head -c "$size" /dev/zero | ssh -F ssh/config "$path" 'cat > /dev/null'
    end=$(now)
    printf 'test=%s_upload_1gib key=mb_s mb_s=%s\n' "$name" "$(awk "BEGIN {print 1024 / ($end - $start)}")"
    start=$(now)
    ssh -F ssh/config "$path" "head -c $size /dev/zero" > /dev/null
    end=$(now)
    printf 'test=%s_download_1gib key=mb_s mb_s=%s\n' "$name" "$(awk "BEGIN {print 1024 / ($end - $start)}")"
  done
  printf 'test=server_rss_after key=mb mb=%s\n' "$(ps -o rss= -p "$SERVER" | awk '{print $1 / 1024}')"
  printf 'test=agent_rss_after key=mb mb=%s\n' "$(ps -o rss= -p "$AGENT" | awk '{print $1 / 1024}')"
}

suite_traffic() {
  start_server
  login
  start_app
  add "$APP" --public --name web
  serve_a_folder
  AGENT=$(cat home/agent.pid)
  sleep 0.5
  local server_cpu agent_cpu line requests
  server_cpu=$(cpu "$SERVER") agent_cpu=$(cpu "$AGENT")
  line=$(measure small_c16 rps web.t.test --conc 16)
  echo "$line"
  # Per request, or a build that serves more looks worse. Linux reports whole seconds, so it's rough.
  requests=$(echo "$line" | sed -E 's/.* ok=([0-9]+).*/\1/')
  printf 'test=cpu_server_small_c16 key=us_per_req us_per_req=%s\n' "$(awk "BEGIN {print ($(cpu "$SERVER") - $server_cpu) * 1000000 / $requests}")"
  printf 'test=cpu_agent_small_c16 key=us_per_req us_per_req=%s\n' "$(awk "BEGIN {print ($(cpu "$AGENT") - $agent_cpu) * 1000000 / $requests}")"
  measure small_c64 rps web.t.test --conc 64 --xff
  measure small_c150 rps web.t.test --conc 150 --xff
  # Past what one agent connection carries (224 streams).
  measure small_c400 rps web.t.test --conc 400 --xff
  measure new_connections_c16 rps web.t.test --conc 16 --close
  measure 64k_c16 mb_s web.t.test --conc 16 --path /64k
  measure download_1 mb_s web.t.test --conc 1 --path /big/2048
  measure download_4 mb_s web.t.test --conc 4 --path /big/2048
  measure upload_1gib p50 web.t.test --conc 1 --reqs 1 --post 1073741824
  if command -v iperf3 > /dev/null && command -v python3 > /dev/null; then
    iperf3 -s -p "$IPERF" > /dev/null 2>&1 &
    IPERF_PID=$!
    disown "$IPERF_PID"
    # Right after a big upload, it can take longer to start than a fixed wait allows.
    for _ in $(seq 1 50); do
      (exec 3<>"/dev/tcp/127.0.0.1/$IPERF") 2>/dev/null && break
      sleep 0.1
    done
    add "$IPERF" --tcp --allow-any --name iperf --remote-port "$IPERF_PUBLIC"
    printf 'test=iperf_1 key=gbit gbit=%s\n' "$(iperf)"
    printf 'test=iperf_reverse key=gbit gbit=%s\n' "$(iperf -R)"
    printf 'test=iperf_4 key=gbit gbit=%s\n' "$(iperf -P 4)"
  else
    echo "no iperf3 or python3: skipping the raw port measurements" >&2
  fi
  small_during_downloads
  measure small_file_c16 rps files.t.test --conc 16 --path /a.txt
  measure listing_c16 rps files.t.test --conc 16 --path /
  printf 'test=management_c8 key=rps '
  "$LOAD" --port "$MGMT" --sni localhost --ca "$CA" --secs "$SECS" --conc 8 --path /healthz
  memory after_all_of_it
}

# Tunnel traffic while the control plane is busy, with few traffic threads so that it shows.
suite_control() {
  local threads=TOKIO_WORKER_THREADS=${BENCH_TRAFFIC_THREADS:-2} busy=$((SECS + 3)) token
  start_server
  login
  stop_server
  python3 "$HERE/control.py" seed server/magicpipes.db > /dev/null || fail "seeding the database failed"
  start_server "$threads"
  start_app
  add "$APP" --public --name web
  AGENT=$(cat home/agent.pid)
  token=$(cat server/admin-token)
  sleep 1
  measure quiet rps web.t.test --conc 16

  python3 "$HERE/control.py" tags "$token" "$MGMT" 8 "$busy" > busy.out &
  local job=$!
  sleep 1.5
  measure during_tag_changes rps web.t.test --conc 16
  wait "$job"
  cat busy.out

  python3 "$HERE/control.py" enroll "$token" "$MGMT" 48 "$busy" > busy.out &
  job=$!
  sleep 1.5
  measure during_database_writes rps web.t.test --conc 16
  wait "$job"
  cat busy.out
}

# Memory after each kind of load, and after waiting.
suite_memory() {
  start_server
  login
  start_app
  add "$APP" --public --name web
  serve_a_folder
  AGENT=$(cat home/agent.pid)
  sleep 1
  memory idle
  quietly() { measure "$@" > /dev/null; }
  quietly - rps web.t.test --conc 16
  quietly - rps web.t.test --conc 150 --xff
  memory after_small_requests
  quietly - mb_s web.t.test --conc 16 --path /64k
  quietly - mb_s web.t.test --conc 4 --path /big/2048
  memory after_downloads
  quietly - rps web.t.test --conc 16 --close
  memory after_new_connections
  sleep 10
  memory 10s_later
  quietly - rps files.t.test --conc 16 --path /a.txt
  quietly - rps files.t.test --conc 16 --path /
  memory after_static_files
  sleep 30
  memory 30s_later
}

# Over a link `wan.sh on` has shaped: what a slow connection does to everyone's requests.
suite_wan() {
  if ! tc qdisc show dev lo 2>/dev/null | grep -q netem; then
    fail "nothing shapes the agent's connection; run scripts/bench/wan.sh on first"
  fi
  local size=${BENCH_WAN_MB:-64}
  start_server
  login
  start_app
  add "$APP" --public --name web
  AGENT=$(cat home/agent.pid)
  sleep 0.5
  measure small_c1 p50 web.t.test --conc 1
  measure small_c16 rps web.t.test --conc 16
  measure download_1 mb_s web.t.test --conc 1 --reqs 1 --path "/big/$size"
  "$LOAD" --port "$HTTPS" --sni web.t.test --ca "$CA" --conc 1 --reqs 1 --path "/big/$((size * 2))" > bulk.out &
  local bulk=$!
  sleep 3
  measure small_during_download p50 web.t.test --conc 1
  wait "$bulk"
  printf 'test=download_beside_small key=mb_s '
  cat bulk.out
}

# A person with an API token (in `token.txt`, read by `connect` and `up`), and their machine
# enrolled, for the connect and up suites.
connect_person() {
  local admin url=https://localhost:$MGMT jar=cookies.txt email=bench@example.com password=correct-horse-battery-staple csrf token
  local curl="curl -sS --cacert $CA"
  admin=$(cat server/admin-token)
  PERSON=$($curl -H "Authorization: Bearer $admin" -H 'content-type: application/json' -d "{\"email\":\"$email\",\"password\":\"$password\"}" "$url/api/v1/users" |
    sed -E 's/.*"id":"(us_[^"]+)".*/\1/')
  $curl -c "$jar" -o /dev/null --data-urlencode "email=$email" --data-urlencode "password=$password" "$url/login"
  csrf=$($curl -b "$jar" "$url/password" | sed -nE 's/.*name="csrf" value="([^"]+)".*/\1/p' | head -1)
  $curl -b "$jar" -c "$jar" -o /dev/null --data-urlencode "csrf=$csrf" --data-urlencode "current=$password" --data-urlencode "new=$password again" --data-urlencode "repeat=$password again" "$url/password"
  csrf=$($curl -b "$jar" "$url/account" | sed -nE 's/.*name="csrf" value="([^"]+)".*/\1/p' | head -1)
  $curl -b "$jar" --data-urlencode "csrf=$csrf" --data-urlencode "name=bench" "$url/account/tokens" | sed -nE 's/.*<pre class="term">([^<]+)<\/pre>.*/\1/p' > token.txt
  [ -s token.txt ] || fail "no API token"
  token=$(enrollment "$PERSON")
  "$BIN/magicpipes" login --server "$url" --token "$token" --ca-cert "$CA" --name bench > login.out 2>&1 || fail "login failed" login.out
}

# enrollment <user id>: a single-use token to enroll a machine of theirs.
enrollment() {
  curl -sS --cacert "$CA" -H "Authorization: Bearer $(cat server/admin-token)" -H 'content-type: application/json' \
    -d "{\"owner_user_id\":\"$1\"}" "https://localhost:$MGMT/api/v1/enrollments" | sed -E 's/.*"enrollment_token":"([^"]+)".*/\1/'
}

# measure_tcp <name> <key> <port> <load arguments...>: plain TCP to a local port.
measure_tcp() {
  local name=$1 key=$2 port=$3
  shift 3
  printf 'test=%s key=%s ' "$name" "$key"
  "$LOAD" --port "$port" --secs "$SECS" "$@"
  sleep 1
}

# What reaching a private tunnel from a computer costs: the same requests through a public TCP
# port, and through a private TCP tunnel of the same machine, to the same application, in the same
# run. Through `magicpipes connect` in builds that have it, and `magicpipes up --no-admin` (the
# agent) in those where it is retired; the lines keep their names, so builds compare.
suite_connect() {
  local by=connect host=127.0.0.1 port=$CONNECT name
  "$BIN/magicpipes" --help 2>/dev/null | grep -q '^  connect ' || by=up
  [ "$by" = connect ] || "$BIN/magicpipes" up --help > /dev/null 2>&1 || fail "this build has neither connect nor up"
  [ "$by" = up ] && export MAGICPIPES_SOCKET=$RUN/home/a.sock
  start_server
  connect_person
  start_app
  add "$APP" --tcp --allow-any --name raw --remote-port 21959
  add "$APP" --tcp --name db
  grep -q '"visibility": "private"' add.out || fail "the tunnel isn't private" add.out
  AGENT=$(cat home/agent.pid)
  if [ "$by" = connect ]; then
    "$BIN/magicpipes" connect db --local "$CONNECT" --api-token-file token.txt --json > connect.out 2>&1 &
    CONNECT_PID=$!
    disown "$CONNECT_PID"
    for _ in $(seq 1 100); do grep -q '"local"' connect.out && break; sleep 0.1; done
    grep -q '"local"' connect.out || fail "connect didn't start" connect.out
  else
    "$BIN/magicpipes" up db --no-admin --detach --api-token-file token.txt --json > up.out 2> up.err < /dev/null || fail "up didn't start" up.err
    read -r host port < <(up_at db)
  fi
  for name in port connect; do
    if [ "$name" = port ]; then
      measure_tcp "${name}_small_c16" rps 21959 --conc 16
      measure_tcp "${name}_new_connections_c16" rps 21959 --conc 16 --close
      measure_tcp "${name}_download_1" mb_s 21959 --conc 1 --path /big/2048
      measure_tcp "${name}_download_4" mb_s 21959 --conc 4 --path /big/2048
      measure_tcp "${name}_upload_1gib" p50 21959 --conc 1 --reqs 1 --post 1073741824
      continue
    fi
    measure_tcp "${name}_small_c16" rps "$port" --host "$host" --conc 16
    measure_tcp "${name}_new_connections_c16" rps "$port" --host "$host" --conc 16 --close
    measure_tcp "${name}_download_1" mb_s "$port" --host "$host" --conc 1 --path /big/2048
    measure_tcp "${name}_download_4" mb_s "$port" --host "$host" --conc 4 --path /big/2048
    measure_tcp "${name}_upload_1gib" p50 "$port" --host "$host" --conc 1 --reqs 1 --post 1073741824
  done
  # Its own process with `connect`; with `up`, the agent, which also carries the tunnels.
  if [ "$by" = connect ]; then
    printf 'test=memory_connect key=mb mb=%s\n' "$(mb "$CONNECT_PID")"
  else
    printf 'test=memory_agent_reaching key=mb mb=%s\n' "$(mb "$AGENT")"
    "$BIN/magicpipes" down > down.out 2>&1 || fail "down failed" down.out
  fi
}

# R, a second machine of the same person, in a home of its own.
r() { MAGICPIPES_HOME=$RUN/r MAGICPIPES_SOCKET=$RUN/r/a.sock "$BIN/magicpipes" "$@"; }

# start_up <names...>: `magicpipes up` on R, attached, in the background; returns once it lists
# the apps. Works where `up` is its own process and where the agent reaches the apps.
start_up() {
  # Not through `r`, so that $! is magicpipes itself, whose memory counts where it's not the agent.
  MAGICPIPES_HOME=$RUN/r MAGICPIPES_SOCKET=$RUN/r/a.sock "$BIN/magicpipes" up "$@" --no-admin --api-token-file token.txt --json > up.out 2> up.err < /dev/null &
  UP_PID=$!
  disown "$UP_PID"
  for _ in $(seq 1 1200); do grep -q '"apps"' up.out && break; sleep 0.1; done
  grep -q '"apps"' up.out || fail "up didn't list its apps" up.err
}

stop_up() {
  r down > down.out 2>&1 || fail "down failed" down.out
  while kill -0 "$UP_PID" 2>/dev/null; do sleep 0.1; done
  UP_PID=""
}

# Where up put an app: "address port".
up_at() {
  python3 -c 'import json, sys; v = json.loads(open("up.out").readline()); a = [a for a in v["apps"] if a["name"] == sys.argv[1]][0]; print(a["address"], a["port"])' "$1"
}

# What reaches on R, in MB: its agent, and `up` when that's a process of its own.
reach_mb() {
  local pids=$R_AGENT
  [ -n "$UP_PID" ] && [ -z "$AGENT_REACHES" ] && pids="$pids $UP_PID"
  # shellcheck disable=SC2086
  printf 'test=memory_reach_%s key=mb mb=%s\n' "$1" "$(ps -o rss= -p "$(echo $pids | tr ' ' ',')" | awk '{s += $1} END {printf "%.1f", s / 1024}')"
}

# What `magicpipes up` costs, as its own process (15a) or a role of the agent (15b): requests
# through it, what it does to another tunnel of the same agent and the reverse, and what reaching
# holds in memory, with one app, after load, after down, and with many apps.
suite_up() {
  "$BIN/magicpipes" up --help > /dev/null 2>&1 || fail "this build has no up"
  local apps=${BENCH_UP_APPS:-50 250} most=0 n
  for n in $apps; do [ "$n" -gt "$most" ] && most=$n; done
  # One machine publishes them all, one person has them all: past the server's usual limits.
  printf '[agents]\nmax_tunnels_per_agent = %s\n[users]\nmax_tunnels_per_user = %s\n' "$((most + 10))" "$((most + 20))" >> server.toml
  export MAGICPIPES_SOCKET=$RUN/home/a.sock
  start_server
  connect_person
  start_app
  add "$APP" --tcp --name db
  grep -q '"visibility": "private"' add.out || fail "the tunnel isn't private" add.out
  AGENT=$(cat home/agent.pid)
  mkdir -p r
  chmod 700 r
  r login --server "https://localhost:$MGMT" --token "$(enrollment "$PERSON")" --ca-cert "$CA" --name reach > login.out 2>&1 || fail "R's login failed" login.out
  r add "$APP" --public --name web2 --json > add.out 2>&1 || fail "R's add failed" add.out
  R_AGENT=$(cat r/agent.pid)
  sleep 1
  AGENT_REACHES=""
  reach_mb before_up

  start_up db
  local host port
  read -r host port < <(up_at db)
  r status --json > status.out 2>&1
  python3 -c 'import json, sys; sys.exit(0 if json.load(open("status.out")).get("up") else 1)' && AGENT_REACHES=1
  sleep 1
  reach_mb up_idle

  measure_tcp up_small_c16 rps "$port" --host "$host" --conc 16
  measure_tcp up_new_connections_c16 rps "$port" --host "$host" --conc 16 --close
  measure_tcp up_download_1 mb_s "$port" --host "$host" --conc 1 --path /big/2048
  measure_tcp up_download_4 mb_s "$port" --host "$host" --conc 4 --path /big/2048
  measure_tcp up_upload_1gib p50 "$port" --host "$host" --conc 1 --reqs 1 --post 1073741824

  # The threads up shares with the agent's other tunnels, both ways.
  measure web2_small_alone p50 web2.t.test --conc 1
  "$LOAD" --host "$host" --port "$port" --secs "$((SECS + 2))" --conc 2 --path /big/2048 > bulk.out &
  BULK_PID=$!
  sleep 1
  measure web2_small_beside_up_downloads p50 web2.t.test --conc 1
  wait "$BULK_PID"
  printf 'test=up_downloads_beside_web2_small key=mb_s '
  cat bulk.out
  sleep 1
  "$LOAD" --port "$HTTPS" --sni web2.t.test --ca "$CA" --secs "$((SECS + 2))" --conc 2 --path /big/2048 > bulk.out &
  BULK_PID=$!
  sleep 1
  measure_tcp up_small_beside_web2_downloads p50 "$port" --host "$host" --conc 1
  wait "$BULK_PID"
  BULK_PID=""
  printf 'test=web2_downloads_beside_up_small key=mb_s '
  cat bulk.out
  sleep 1
  reach_mb after_load

  stop_up
  if [ -n "$AGENT_REACHES" ]; then
    reach_mb after_down
    sleep 10
    reach_mb 10s_after_down
  fi

  # A private website (15d-3), through up: each connection is the browser's TLS inside a connect
  # upgrade, which the server ends. Beside it, the same application as a public website on the
  # public listener (R's web2) and as a private port (db, above). Builds without it skip these.
  if "$BIN/magicpipes" add --help 2>/dev/null | grep -q -e '--protected'; then
    add "$APP" --private --name site
    grep -q '"up_only": true' add.out || fail "the website isn't private" add.out
    start_up site
    read -r host port < <(up_at site)
    local through=(--port "$port" --host "$host" --sni site.t.test --ca "$CA")
    for t in "small_c16 rps --conc 16" "new_connections_c16 rps --conc 16 --close" "download_1 mb_s --conc 1 --path /big/2048" \
      "download_4 mb_s --conc 4 --path /big/2048"; do
      read -r name key args <<< "$t"
      # shellcheck disable=SC2086
      printf 'test=site_up_%s key=%s ' "$name" "$key"
      # shellcheck disable=SC2086
      "$LOAD" "${through[@]}" --secs "$SECS" $args
      sleep 1
      # shellcheck disable=SC2086
      measure "site_public_$name" "$key" web2.t.test $args
    done
    stop_up
  fi

  # Many apps: the same application, behind as many private tunnels.
  local names=(db) i
  for i in $(seq 1 $((most - 1))); do
    printf -v n 'db%03d' "$i"
    add "$APP" --tcp --name "$n"
    names+=("$n")
  done
  for n in $apps; do
    start_up "${names[@]:0:$n}"
    sleep 1
    reach_mb "${n}_apps"
    stop_up
  done
}

case $SUITE in
  traffic) suite_traffic ;;
  control) suite_control ;;
  memory) suite_memory ;;
  wan) suite_wan ;;
  unix) suite_unix ;;
  ssh) suite_ssh ;;
  connect) suite_connect ;;
  up) suite_up ;;
  *) echo "$USAGE" >&2; exit 2 ;;
esac
