#!/usr/bin/env bash
# Install or update Central Hub on Ubuntu 22.04 / 24.04.
# Run from the copied project folder:  sudo bash deploy/install.sh
# Re-running it updates the code; the env file and the database are kept.
set -euo pipefail

APP_DIR=/opt/central-hub
DATA_DIR=/var/lib/central-hub
ENV_DIR=/etc/central-hub
ENV_FILE=$ENV_DIR/central-hub.env
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WITH_WA=${WITH_WA:-1}   # WITH_WA=0 skips the WhatsApp gateway

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo"; exit 1; }

echo "==> System packages"
apt-get update -y
apt-get install -y python3 python3-venv python3-pip rsync openssl curl

if [ "$WITH_WA" = "1" ]; then
  NODE_MAJOR=$( (command -v node >/dev/null && node -v | cut -d. -f1 | tr -d v) || echo 0)
  if [ "${NODE_MAJOR:-0}" -lt 20 ]; then
    echo "!! Node.js >= 20 is not installed. Install it first (see the README, Node.js section), or run with WITH_WA=0."
    exit 1
  fi
fi

echo "==> User and folders"
id centralhub >/dev/null 2>&1 || useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin centralhub
mkdir -p "$APP_DIR" "$DATA_DIR" "$ENV_DIR"
# Local secrets (*.env), databases and caches are never copied to the server.
rsync -a --delete --exclude .venv --exclude data --exclude node_modules --exclude 'wa-gateway/auth' \
  --exclude '*.env' --exclude logs --exclude run --exclude .git --exclude .DS_Store --exclude __pycache__ --exclude .claude \
  "$SRC_DIR"/ "$APP_DIR"/
chown -R centralhub:centralhub "$DATA_DIR"
chmod 750 "$DATA_DIR"

echo "==> Python venv"
[ -x "$APP_DIR/.venv/bin/python" ] || python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install --upgrade pip -q
"$APP_DIR/.venv/bin/pip" install -r "$APP_DIR/requirements.txt" -q

if [ ! -f "$ENV_FILE" ]; then
  echo "==> Creating $ENV_FILE with random secrets"
  cp "$APP_DIR/.env.example" "$ENV_FILE"
  sed -i "s|^SECRET_KEY=.*|SECRET_KEY=$(openssl rand -hex 32)|" "$ENV_FILE"
  sed -i "s|^WEBHOOK_PATH_TOKEN=.*|WEBHOOK_PATH_TOKEN=$(openssl rand -hex 24)|" "$ENV_FILE"
  sed -i "s|^WA_GATEWAY_TOKEN=.*|WA_GATEWAY_TOKEN=$(openssl rand -hex 24)|" "$ENV_FILE"
  sed -i "s|^ADMIN_PASSWORD=.*|ADMIN_PASSWORD=$(openssl rand -base64 18 | tr -d '/+=')|" "$ENV_FILE"
  [ "$WITH_WA" = "1" ] || sed -i "s|^WA_GATEWAY_URL=.*|WA_GATEWAY_URL=|" "$ENV_FILE"
  NEW_ENV=1
fi
chown root:centralhub "$ENV_FILE"
chmod 640 "$ENV_FILE"

echo "==> Helper commands (central-hub-set-secret, central-hub-set-anthropic-key, central-hub-webhook-url)"
for f in central-hub-set-secret central-hub-set-anthropic-key central-hub-webhook-url; do
  install -m 755 "$APP_DIR/deploy/$f" "/usr/local/sbin/$f"
done

echo "==> systemd"
install -m 644 "$APP_DIR/deploy/central-hub.service" /etc/systemd/system/central-hub.service
if [ "$WITH_WA" = "1" ]; then
  (cd "$APP_DIR/wa-gateway" && { npm ci --omit=dev --no-audit --no-fund 2>/dev/null || npm install --omit=dev --no-audit --no-fund; })
  install -m 644 "$APP_DIR/deploy/wa-gateway.service" /etc/systemd/system/wa-gateway.service
fi
systemctl daemon-reload
systemctl enable central-hub
systemctl restart central-hub
if [ "$WITH_WA" = "1" ]; then
  systemctl enable wa-gateway
  systemctl restart wa-gateway
fi

sleep 3
systemctl --no-pager --lines=5 status central-hub || true
curl -fsS http://127.0.0.1:8000/healthz && echo " <- central-hub OK"

if [ "${NEW_ENV:-0}" = "1" ]; then
  echo
  echo "=================================================================="
  echo " Done. Next steps:"
  echo "  1. Edit $ENV_FILE  (PUBLIC_BASE_URL, Central API credentials, Telegram/WhatsApp)"
  echo "     or set them later in the dashboard (Settings)."
  if [ "$WITH_WA" = "1" ]; then echo "  2. sudo systemctl restart central-hub wa-gateway"; else echo "  2. sudo systemctl restart central-hub"; fi
  echo "  3. The initial admin password is in $ENV_FILE (ADMIN_PASSWORD); change it in Settings."
  echo "  4. Webhook URL for Central:"
  echo "     https://<domain>/webhook/central/$(grep ^WEBHOOK_PATH_TOKEN= "$ENV_FILE" | cut -d= -f2)"
  echo "=================================================================="
fi
