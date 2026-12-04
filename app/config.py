"""Configuration from environment variables (see .env.example).

Values come from the process environment first (systemd EnvironmentFile, docker, shell). The `.env` file in the
project root (or the file named by ENV_FILE) only fills in variables that are not set already, so `./run.sh` works
without exporting anything. Set ENV_FILE to an empty string to skip the file (the tests do this).
"""

from __future__ import annotations

import os
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parent.parent


def _load_env_file(path: Path) -> None:
    """Minimal KEY=VALUE parser: comments, blank lines, optional 'export ' and matching quotes."""
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key.isidentifier():
            os.environ.setdefault(key, value)


_env_file = os.environ.get("ENV_FILE", str(PROJECT_DIR / ".env"))
if _env_file and Path(_env_file).is_file():
    _load_env_file(Path(_env_file))


# Bumped whenever settings change from the dashboard; long-running loops rebuild clients on change.
VERSION = 0


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", PROJECT_DIR / "data"))
DB_PATH = Path(os.environ.get("DB_PATH", DATA_DIR / "central-hub.db"))
# Log files: central-hub.log (everything), error.log (warnings and errors). Empty LOG_DIR = console only.
LOG_DIR = os.environ.get("LOG_DIR", str(PROJECT_DIR / "logs"))
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO").upper()

# --- Web / auth ---
SECRET_KEY = os.environ.get("SECRET_KEY", "")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
TIMEZONE = os.environ.get("TIMEZONE", "Asia/Jakarta")
COOKIE_SECURE = _bool("COOKIE_SECURE", True)

# --- Webhook ---
# Secret path: Central posts to https://<domain>/webhook/central/<WEBHOOK_PATH_TOKEN>
WEBHOOK_PATH_TOKEN = os.environ.get("WEBHOOK_PATH_TOKEN", "")
# HMAC token from Classic Central (optional). Mode: off | log | enforce
WEBHOOK_HMAC_TOKEN = os.environ.get("WEBHOOK_HMAC_TOKEN", "")
WEBHOOK_HMAC_MODE = os.environ.get("WEBHOOK_HMAC_MODE", "log").lower()
WEBHOOK_MAX_BYTES = _int("WEBHOOK_MAX_BYTES", 1_000_000)
# New Central / HPE GreenLake webhook: the shared secret entered when creating the webhook in Central.
# Used to answer the verification challenge and to check signatures.
# SECRET2 = second secret during rotation (optional).
GREENLAKE_WEBHOOK_SECRET = os.environ.get("GREENLAKE_WEBHOOK_SECRET", "")
GREENLAKE_WEBHOOK_SECRET2 = os.environ.get("GREENLAKE_WEBHOOK_SECRET2", "")
WEBHOOK_ALLOWED_RATE = os.environ.get("WEBHOOK_ALLOWED_RATE", "120")

# --- Central API polling (opsional, read-only) ---
CENTRAL_BASE_URL = os.environ.get("CENTRAL_BASE_URL", "").rstrip("/")
CENTRAL_CLIENT_ID = os.environ.get("CENTRAL_CLIENT_ID", "")
CENTRAL_CLIENT_SECRET = os.environ.get("CENTRAL_CLIENT_SECRET", "")
CENTRAL_TOKEN_URL = os.environ.get(
    "CENTRAL_TOKEN_URL", "https://sso.common.cloud.hpe.com/as/token.oauth2"
)
CENTRAL_CA_BUNDLE = os.environ.get("CENTRAL_CA_BUNDLE", "")
POLL_ENABLED = _bool("POLL_ENABLED", True)
POLL_ALERTS_SECONDS = _int("POLL_ALERTS_SECONDS", 120)
POLL_EVENTS_SECONDS = _int("POLL_EVENTS_SECONDS", 300)
POLL_EVENTS_PER_SITE = _int("POLL_EVENTS_PER_SITE", 100)
RETENTION_DAYS = _int("RETENTION_DAYS", 30)

# --- Notifikasi ---
NOTIFY_FLUSH_SECONDS = _int("NOTIFY_FLUSH_SECONDS", 20)   # how often the notification outbox is checked

TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_API_BASE = os.environ.get("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")

# WhatsApp resmi (Meta WhatsApp Cloud API)
WA_CLOUD_TOKEN = os.environ.get("WA_CLOUD_TOKEN", "")
WA_CLOUD_PHONE_NUMBER_ID = os.environ.get("WA_CLOUD_PHONE_NUMBER_ID", "")
WA_CLOUD_API_BASE = os.environ.get("WA_CLOUD_API_BASE", "https://graph.facebook.com/v21.0").rstrip("/")
WA_CLOUD_TEMPLATE = os.environ.get("WA_CLOUD_TEMPLATE", "")        # template name (one body variable {{1}})
WA_CLOUD_TEMPLATE_LANG = os.environ.get("WA_CLOUD_TEMPLATE_LANG", "en")

# WhatsApp via QR login (wa-gateway sidecar, unofficial)
WA_GATEWAY_URL = os.environ.get("WA_GATEWAY_URL", "").rstrip("/")   # e.g. http://127.0.0.1:3100
WA_GATEWAY_TOKEN = os.environ.get("WA_GATEWAY_TOKEN", "")

DEFAULT_COUNTRY_CODE = os.environ.get("DEFAULT_COUNTRY_CODE", "62")

# --- AI agent (phase 1) ---
# AGENT_MODE: off | shadow (analysis shown in dashboard only) | active (agent message replaces rule notifications)
AGENT_MODE = os.environ.get("AGENT_MODE", "off").lower()
ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
AGENT_MODEL = os.environ.get("AGENT_MODEL", "claude-opus-5-5")
AGENT_EFFORT = os.environ.get("AGENT_EFFORT", "medium")          # low | medium | high
AGENT_WINDOW_SECONDS = _int("AGENT_WINDOW_SECONDS", 90)           # quiet period before analysis
AGENT_MAX_WAIT_SECONDS = _int("AGENT_MAX_WAIT_SECONDS", 300)      # analyse at the latest after this
AGENT_MERGE_MINUTES = _int("AGENT_MERGE_MINUTES", 30)             # new alerts join an open incident this recent
AGENT_TIMEOUT_SECONDS = _int("AGENT_TIMEOUT_SECONDS", 120)
AGENT_MAX_TOOL_CALLS = _int("AGENT_MAX_TOOL_CALLS", 15)
AGENT_MAX_REANALYSIS = _int("AGENT_MAX_REANALYSIS", 3)
AGENT_MONTHLY_TOKEN_BUDGET = _int("AGENT_MONTHLY_TOKEN_BUDGET", 5_000_000)
AGENT_MAX_CONCURRENT = _int("AGENT_MAX_CONCURRENT", 2)


# --- Proactive troubleshooting (phase 2) ---
# PROACTIVE_MODE: off | shadow (findings in the dashboard only) | active (findings are also notified)
PROACTIVE_MODE = os.environ.get("PROACTIVE_MODE", "shadow").lower()
PROACTIVE_AI = _bool("PROACTIVE_AI", True)                       # let the agent investigate findings
SWEEP_SECONDS = _int("SWEEP_SECONDS", 300)
PROACTIVE_MIN_SEVERITY = os.environ.get("PROACTIVE_MIN_SEVERITY", "Major")  # notify from this severity
PROACTIVE_COOLDOWN_MINUTES = _int("PROACTIVE_COOLDOWN_MINUTES", 30)
PROACTIVE_RECOVER_SWEEPS = _int("PROACTIVE_RECOVER_SWEEPS", 2)   # quiet sweeps before "recovered"
DET_OFFLINE_MINUTES = _int("DET_OFFLINE_MINUTES", 2)
LICENSE_REFRESH_MINUTES = _int("LICENSE_REFRESH_MINUTES", 30)  # device inventory (subscription) reload
LICENSE_EXPIRY_WARN_DAYS = _int("LICENSE_EXPIRY_WARN_DAYS", 30)  # warn about subscriptions ending within N days
# HPE GreenLake platform API (optional): subscription end dates. Personal API client for the GreenLake platform
# service with read access to Subscriptions (a different client than the Central one).
GREENLAKE_CLIENT_ID = os.environ.get("GREENLAKE_CLIENT_ID", "")
GREENLAKE_CLIENT_SECRET = os.environ.get("GREENLAKE_CLIENT_SECRET", "")
GREENLAKE_API_BASE = os.environ.get("GREENLAKE_API_BASE", "https://global.api.greenlake.hpe.com")
GREENLAKE_TOKEN_URL = os.environ.get("GREENLAKE_TOKEN_URL", "https://sso.common.cloud.hpe.com/as/token.oauth2")
DET_AUTH_FAIL_MIN = _int("DET_AUTH_FAIL_MIN", 5)                 # per 10 min
DET_DHCP_TIMEOUT_MIN = _int("DET_DHCP_TIMEOUT_MIN", 3)           # clients per 15 min
DET_ONBOARD_FAIL_PCT = _int("DET_ONBOARD_FAIL_PCT", 20)
DET_ONBOARD_MIN_ATTEMPTS = _int("DET_ONBOARD_MIN_ATTEMPTS", 10)
DET_POOR_SNR_CLIENTS = _int("DET_POOR_SNR_CLIENTS", 3)
DET_CLIENT_DROP_PCT = _int("DET_CLIENT_DROP_PCT", 50)


# --- Remediation plans + daily summary (phase 2a.2) ---
PLANS_ENABLED = _bool("PLANS_ENABLED", True)              # the agent may propose a fix plan for a finding
PLANS_WRITE_ENABLED = _bool("PLANS_WRITE_ENABLED", False)  # an admin may apply approved plans to Central
PLAN_TTL_MINUTES = _int("PLAN_TTL_MINUTES", 30)            # a plan older than this must be rebuilt first
DIGEST_ENABLED = _bool("DIGEST_ENABLED", True)             # daily summary (active mode only)
DIGEST_HOUR = _int("DIGEST_HOUR", 8)                       # local time (TIMEZONE)


# --- Chat commands + read-only API (phase 2b) ---
CHAT_COMMANDS_ENABLED = _bool("CHAT_COMMANDS_ENABLED", False)  # STATUS / PLANS / APPROVE / REJECT from chat
# Who may send commands: WhatsApp numbers (628...) and Telegram chat ids as tg:<id>, comma separated
CHAT_APPROVERS = os.environ.get("CHAT_APPROVERS", "")
CHAT_APPROVE_MAX_AGE_MINUTES = _int("CHAT_APPROVE_MAX_AGE_MINUTES", 15)  # older plans: rebuild first
HUB_API_TOKEN = os.environ.get("HUB_API_TOKEN", "")              # bearer token for /api/v1 (read-only)


# --- Network guard ---
# Networks allowed to use the dashboard and /api/v1. Everyone else (e.g. requests through a public tunnel or reverse
# proxy) only reaches /webhook/central/<token> and /healthz. Comma separated CIDRs.
DASHBOARD_ALLOW_CIDRS = os.environ.get(
    "DASHBOARD_ALLOW_CIDRS",
    "127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7")


def dashboard_networks() -> list:
    import ipaddress

    nets = []
    for part in DASHBOARD_ALLOW_CIDRS.split(","):
        part = part.strip()
        if part:
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                pass
    return nets


def proactive_on() -> bool:
    return PROACTIVE_MODE in ("shadow", "active") and central_configured()


def agent_enabled() -> bool:
    return AGENT_MODE in ("shadow", "active") and bool(ANTHROPIC_API_KEY)


def central_configured() -> bool:
    return bool(CENTRAL_BASE_URL and CENTRAL_CLIENT_ID and CENTRAL_CLIENT_SECRET)


def startup_problems() -> list[str]:
    problems = []
    if len(SECRET_KEY) < 32:
        problems.append("SECRET_KEY is empty / shorter than 32 characters")
    if len(ADMIN_PASSWORD) < 10:
        problems.append("ADMIN_PASSWORD is empty / shorter than 10 characters")
    if len(WEBHOOK_PATH_TOKEN) < 16:
        problems.append("WEBHOOK_PATH_TOKEN is empty / shorter than 16 characters")
    if AGENT_MODE not in ("off", "shadow", "active"):
        problems.append("AGENT_MODE must be off | shadow | active")
    if PROACTIVE_MODE not in ("off", "shadow", "active"):
        problems.append("PROACTIVE_MODE must be off | shadow | active")
    if WEBHOOK_HMAC_MODE not in ("off", "log", "enforce"):
        problems.append("WEBHOOK_HMAC_MODE must be off | log | enforce")
    if WEBHOOK_HMAC_MODE == "enforce" and not (WEBHOOK_HMAC_TOKEN or GREENLAKE_WEBHOOK_SECRET):
        problems.append("WEBHOOK_HMAC_MODE=enforce but WEBHOOK_HMAC_TOKEN / GREENLAKE_WEBHOOK_SECRET is empty")
    return problems
