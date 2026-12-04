#!/usr/bin/env bash
# Central Hub launcher: one command to install everything it needs and run it.
#
#   ./run.sh            install/update dependencies if needed, create .env on first run, start in the background
#   ./run.sh stop       stop the app (and the WhatsApp gateway)
#   ./run.sh restart    stop, then start
#   ./run.sh status     show whether it runs and its health
#   ./run.sh logs       follow the application log
#   ./run.sh test       run the test suites
#   ./run.sh foreground start the web app in the foreground (containers, process supervisors)
#
# Everything this script does is also written to logs/run.log; the app writes logs/central-hub.log and
# logs/error.log; the WhatsApp gateway writes logs/wa-gateway.log.
# Works on Linux and macOS. Needs bash, and either Python 3.10+ or a package manager (apt, dnf, yum, brew) that
# can install it. Node.js 20+ is optional (WhatsApp QR gateway only).

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
LOG_DIR="$ROOT/logs"
RUN_DIR="$ROOT/run"
VENV="$ROOT/.venv"
ENV_FILE="$ROOT/.env"
APP_PID="$RUN_DIR/central-hub.pid"
WA_PID="$RUN_DIR/wa-gateway.pid"
mkdir -p "$LOG_DIR" "$RUN_DIR"
chmod 700 "$RUN_DIR" 2>/dev/null || true

# Every message goes to the console and to logs/run.log; installer output goes to logs/run.log only.
# (No "exec > >(tee)": background processes would inherit the pipe and keep the terminal waiting.)
RUN_LOG="$LOG_DIR/run.log"
say()  { local line; line="$(date '+%Y-%m-%d %H:%M:%S') $*"; printf '%s\n' "$line"; printf '%s\n' "$line" >>"$RUN_LOG"; }
die()  { say "ERROR: $*"; exit 1; }
# Report unexpected failures of this script itself (not of background children).
trap 'rc=$?; [[ "$BASHPID" == "$$" ]] && say "ERROR: run.sh failed at line $LINENO (exit $rc). See $RUN_LOG"' ERR

# --- helpers -------------------------------------------------------------------------------------------------

env_get() {  # env_get KEY DEFAULT  -> value from the environment, else .env, else DEFAULT
  local key="$1" def="${2:-}" val=""
  if [[ -n "${!key:-}" ]]; then printf '%s' "${!key}"; return; fi
  if [[ -f "$ENV_FILE" ]]; then
    val="$(grep -E "^[[:space:]]*(export[[:space:]]+)?${key}=" "$ENV_FILE" | tail -1 | cut -d= -f2- || true)"
    val="${val%\"}"; val="${val#\"}"; val="${val%\'}"; val="${val#\'}"
  fi
  printf '%s' "${val:-$def}"
}

is_running() {  # is_running PIDFILE -> true when that process is alive
  if [[ -f "$1" ]] && kill -0 "$(cat "$1" 2>/dev/null)" 2>/dev/null; then return 0; fi
  return 1
}

rotate() {  # rotate FILE when it grows beyond 10 MB, keep 3 old copies
  local f="$1"
  [[ -f "$f" ]] || return 0
  local size; size=$(wc -c <"$f" | tr -d ' ')
  if (( size > 10000000 )); then
    for i in 2 1; do if [[ -f "$f.$i" ]]; then mv -f "$f.$i" "$f.$((i + 1))"; fi; done
    mv -f "$f" "$f.1"
  fi
}

as_root() {  # run a command as root (sudo when needed)
  if [[ "$(id -u)" -eq 0 ]]; then "$@"; elif command -v sudo >/dev/null; then sudo "$@"; else
    die "need root to run: $* (install sudo or run as root)"; fi
}

# --- Python --------------------------------------------------------------------------------------------------

find_python() {
  local c
  for c in python3.13 python3.12 python3.11 python3.10 python3; do
    if command -v "$c" >/dev/null && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
      command -v "$c"; return 0
    fi
  done
  return 1
}

install_python() {
  say "Python 3.10+ not found; installing it"
  if command -v brew >/dev/null; then brew install python@3.12 >>"$RUN_LOG" 2>&1
  elif command -v apt-get >/dev/null; then
    as_root apt-get update -y >>"$RUN_LOG" 2>&1
    as_root apt-get install -y python3 python3-venv python3-pip >>"$RUN_LOG" 2>&1
  elif command -v dnf >/dev/null; then as_root dnf install -y python3 python3-pip >>"$RUN_LOG" 2>&1
  elif command -v yum >/dev/null; then as_root yum install -y python3 python3-pip >>"$RUN_LOG" 2>&1
  else die "no supported package manager found; install Python 3.10+ and run ./run.sh again"; fi
}

ensure_venv() {
  local py
  py="$(find_python)" || { install_python; py="$(find_python)" || die "Python 3.10+ is still not available"; }
  if [[ ! -x "$VENV/bin/python" ]] || ! "$VENV/bin/python" -c 'import sys' 2>/dev/null; then
    say "Creating the Python environment in .venv ($("$py" --version))"
    rm -rf "$VENV"
    if ! "$py" -m venv "$VENV" >>"$RUN_LOG" 2>&1; then
      # Debian/Ubuntu ship venv separately
      if command -v apt-get >/dev/null; then
        local ver; ver="$("$py" -c 'import sys; print(f"{sys.version_info[0]}.{sys.version_info[1]}")')"
        as_root apt-get install -y "python${ver}-venv" >>"$RUN_LOG" 2>&1 || as_root apt-get install -y python3-venv >>"$RUN_LOG" 2>&1
        rm -rf "$VENV"; "$py" -m venv "$VENV"
      else
        die "could not create the virtual environment with $py"
      fi
    fi
  fi
  local want have
  want="$("$VENV/bin/python" -c 'import hashlib,sys; print(hashlib.sha256(open("requirements.txt","rb").read()).hexdigest())')"
  have="$(cat "$VENV/.requirements.sha256" 2>/dev/null || true)"
  if [[ "$want" != "$have" ]]; then
    say "Installing Python dependencies (requirements.txt)"
    "$VENV/bin/python" -m pip install --disable-pip-version-check -q --upgrade pip >>"$RUN_LOG" 2>&1 \
      || die "pip upgrade failed; see $RUN_LOG"
    "$VENV/bin/python" -m pip install --disable-pip-version-check -q -r requirements.txt >>"$RUN_LOG" 2>&1 \
      || die "installing Python dependencies failed (network? proxy?); see $RUN_LOG"
    echo "$want" > "$VENV/.requirements.sha256"
  fi
}

# --- configuration -------------------------------------------------------------------------------------------

ensure_env() {
  [[ -f "$ENV_FILE" ]] && return 0
  local port; port="$(env_get PORT 8000)"
  say "First run: creating .env with random secrets (dashboard on http://127.0.0.1:$port, user admin)"
  ( umask 077; "$VENV/bin/python" - "$ENV_FILE" "$port" <<'PY'
import re, secrets, sys
src = open(".env.example", encoding="utf-8").read()
values = {
    "SECRET_KEY": secrets.token_hex(32),
    "WEBHOOK_PATH_TOKEN": secrets.token_hex(24),
    "WA_GATEWAY_TOKEN": secrets.token_hex(24),
    "ADMIN_PASSWORD": secrets.token_urlsafe(15),
    "COOKIE_SECURE": "0",                     # plain HTTP on this machine; set 1 behind HTTPS
    "PUBLIC_BASE_URL": f"http://127.0.0.1:{sys.argv[2]}",
    "PORT": sys.argv[2],
}
for key, val in values.items():
    src, n = re.subn(rf"^{key}=.*$", f"{key}={val}", src, flags=re.M)
    if not n:
        src += f"\n{key}={val}\n"
open(sys.argv[1], "w", encoding="utf-8").write(src)
PY
  )
  chmod 600 "$ENV_FILE"
  say "The admin password is in .env (ADMIN_PASSWORD). Change it later in Settings."
}

# --- WhatsApp QR gateway (optional) --------------------------------------------------------------------------

wa_wanted() { [[ -n "$(env_get WA_GATEWAY_URL "")" ]]; }

node_ok() {
  command -v node >/dev/null && node -e 'const [a]=process.versions.node.split(".").map(Number); process.exit(a>=20?0:1)' 2>/dev/null
}

ensure_node() {
  wa_wanted || return 1
  if ! node_ok; then
    if command -v brew >/dev/null; then
      say "Node.js 20+ not found; installing it with Homebrew (for the WhatsApp QR gateway)"
      brew install node >>"$RUN_LOG" 2>&1 || true
    fi
  fi
  if ! node_ok; then
    say "WARNING: Node.js 20+ not found: the WhatsApp QR gateway is skipped (Telegram and WhatsApp Cloud API still"
    say "         work). Install Node.js 20+ (https://nodejs.org) and run ./run.sh restart to enable it."
    return 1
  fi
  local want have
  want="$(cd wa-gateway && node -e 'const c=require("crypto"),f=require("fs");console.log(c.createHash("sha256").update(f.readFileSync("package-lock.json")).digest("hex"))')"
  have="$(cat wa-gateway/node_modules/.lock.sha256 2>/dev/null || true)"
  if [[ "$want" != "$have" ]]; then
    say "Installing WhatsApp gateway dependencies (npm ci)"
    (cd wa-gateway && npm ci --omit=dev --no-audit --no-fund --loglevel=error --update-notifier=false) >>"$RUN_LOG" 2>&1 \
      || die "npm ci failed (network? proxy?); see $RUN_LOG"
    echo "$want" > wa-gateway/node_modules/.lock.sha256
  fi
  return 0
}

start_wa() {
  is_running "$WA_PID" && { say "WhatsApp gateway already running (pid $(cat "$WA_PID"))"; return 0; }
  local url port token
  url="$(env_get WA_GATEWAY_URL "")"; token="$(env_get WA_GATEWAY_TOKEN "")"
  port="${url##*:}"; port="${port%%/*}"; [[ "$port" =~ ^[0-9]+$ ]] || port=3100
  [[ ${#token} -ge 16 ]] || { say "WARNING: WA_GATEWAY_TOKEN is shorter than 16 characters; gateway skipped"; return 0; }
  mkdir -p "$ROOT/data/wa-auth"; chmod 700 "$ROOT/data" "$ROOT/data/wa-auth" 2>/dev/null || true
  rotate "$LOG_DIR/wa-gateway.log"
  # Started directly (no subshell) so the pid file holds node's own pid and "stop" really stops it.
  WA_GATEWAY_TOKEN="$token" WA_GATEWAY_HOST=127.0.0.1 WA_GATEWAY_PORT="$port" WA_AUTH_DIR="$ROOT/data/wa-auth" \
    nohup node "$ROOT/wa-gateway/index.js" >>"$LOG_DIR/wa-gateway.log" 2>&1 </dev/null &
  echo $! >"$WA_PID"
  sleep 1
  if ! is_running "$WA_PID"; then
    say "WARNING: the WhatsApp gateway exited right away (port $port in use?). Last lines of logs/wa-gateway.log:"
    tail -n 5 "$LOG_DIR/wa-gateway.log" || true
    rm -f "$WA_PID"
    return 0
  fi
  say "WhatsApp gateway started on 127.0.0.1:$port (pid $(cat "$WA_PID"), log logs/wa-gateway.log)"
}

# --- web app -------------------------------------------------------------------------------------------------

port_free() { "$VENV/bin/python" -c 'import socket,sys; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((sys.argv[1], int(sys.argv[2])))' "$1" "$2" 2>/dev/null; }

healthy() { "$VENV/bin/python" -c 'import sys,urllib.request; urllib.request.urlopen(sys.argv[1], timeout=3).read()' "$1" 2>/dev/null; }

uvicorn_args() {
  local host port
  host="$(env_get HOST 127.0.0.1)"; port="$(env_get PORT 8000)"
  echo "-m uvicorn app.main:app --host $host --port $port --proxy-headers --forwarded-allow-ips $(env_get FORWARDED_ALLOW_IPS 127.0.0.1) --no-server-header"
}

start_app() {
  local host port probe
  host="$(env_get HOST 127.0.0.1)"; port="$(env_get PORT 8000)"
  is_running "$APP_PID" && { say "Central Hub already running (pid $(cat "$APP_PID")) on http://$host:$port"; return 0; }
  port_free "$host" "$port" || die "port $port on $host is in use; set PORT in .env or stop the other program"
  rotate "$LOG_DIR/central-hub.console.log"
  # shellcheck disable=SC2046
  nohup "$VENV/bin/python" $(uvicorn_args) >>"$LOG_DIR/central-hub.console.log" 2>&1 </dev/null &
  echo $! >"$APP_PID"
  probe="$host"; [[ "$probe" == "0.0.0.0" || "$probe" == "::" ]] && probe=127.0.0.1
  for _ in $(seq 1 40); do
    if healthy "http://$probe:$port/healthz"; then
      say "Central Hub is running: http://$probe:$port  (pid $(cat "$APP_PID"); logs in logs/)"
      return 0
    fi
    is_running "$APP_PID" || break
    sleep 0.5
  done
  say "Central Hub did not start. Last errors (full details in logs/error.log and logs/central-hub.console.log):"
  grep -E "ERROR|CRITICAL|Error:" "$LOG_DIR/error.log" 2>/dev/null | tail -n 5 || true
  say "Check .env (or run ./run.sh foreground to watch the startup), then run ./run.sh again."
  stop_pid "$APP_PID" "Central Hub" >/dev/null 2>&1 || true
  stop_pid "$WA_PID" "WhatsApp gateway" >/dev/null 2>&1 || true
  exit 1
}

stop_pid() {  # stop_pid PIDFILE NAME
  local f="$1" name="$2" pid
  if ! is_running "$f"; then rm -f "$f"; say "$name is not running"; return 0; fi
  pid="$(cat "$f")"
  kill "$pid" 2>/dev/null || true
  for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
  kill -0 "$pid" 2>/dev/null && { say "$name did not stop in 10 s; killing it"; kill -9 "$pid" 2>/dev/null || true; }
  rm -f "$f"
  say "$name stopped"
}

# --- commands ------------------------------------------------------------------------------------------------

cmd_start() {
  say "Starting Central Hub in $ROOT"
  ensure_venv
  ensure_env
  local host port
  host="$(env_get HOST 127.0.0.1)"; port="$(env_get PORT 8000)"
  if ! is_running "$APP_PID" && ! port_free "$host" "$port"; then
    die "port $port on $host is in use; set PORT in .env or stop the other program"
  fi
  if ensure_node; then start_wa; fi
  start_app
}

cmd_stop() {
  stop_pid "$APP_PID" "Central Hub"
  stop_pid "$WA_PID" "WhatsApp gateway"
}

cmd_status() {
  local host port probe
  host="$(env_get HOST 127.0.0.1)"; port="$(env_get PORT 8000)"; probe="$host"
  [[ "$probe" == "0.0.0.0" || "$probe" == "::" ]] && probe=127.0.0.1
  if is_running "$APP_PID"; then
    if [[ -x "$VENV/bin/python" ]] && healthy "http://$probe:$port/healthz"; then
      say "Central Hub: running (pid $(cat "$APP_PID")), healthy at http://$probe:$port"
    else
      say "Central Hub: process running (pid $(cat "$APP_PID")) but /healthz does not answer; see logs/error.log"
    fi
  else
    say "Central Hub: stopped"
  fi
  if is_running "$WA_PID"; then say "WhatsApp gateway: running (pid $(cat "$WA_PID"))"; else say "WhatsApp gateway: stopped"; fi
}

cmd_test() {
  ensure_venv
  local t
  for t in tests/test_phase2.py tests/test_plans.py tests/test_chat_api.py tests/test_notify.py tests/test_report.py; do
    say "Running $t"
    (cd tests && ENV_FILE= "$VENV/bin/python" "$(basename "$t")") || die "$t failed"
  done
  say "All tests passed"
}

cmd_foreground() {
  ensure_venv
  ensure_env
  if ensure_node; then start_wa; fi
  say "Starting Central Hub in the foreground (Ctrl+C to stop)"
  trap - ERR
  # shellcheck disable=SC2046
  exec "$VENV/bin/python" $(uvicorn_args)
}

case "${1:-start}" in
  start) cmd_start ;;
  stop) cmd_stop ;;
  restart) cmd_stop; cmd_start ;;
  status) cmd_status ;;
  logs) trap - ERR; exec tail -n 50 -F "$LOG_DIR/central-hub.log" ;;
  test) cmd_test ;;
  foreground|fg) cmd_foreground ;;
  -h|--help|help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) die "unknown command '$1' (start | stop | restart | status | logs | test | foreground)" ;;
esac
