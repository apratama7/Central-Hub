# Getting started

## 1. Start

```bash
git clone <repository-url> central-hub
```
```bash
cd central-hub && ./run.sh
```

On the first run `./run.sh`:

1. finds Python 3.10+ (installs it with apt, dnf, yum or Homebrew when missing; asks for `sudo` on Linux),
2. creates `.venv/` and installs the pinned dependencies from `requirements.txt`,
3. creates `.env` from `.env.example` with random secrets (`SECRET_KEY`, `WEBHOOK_PATH_TOKEN`, `WA_GATEWAY_TOKEN`,
   `ADMIN_PASSWORD`), `chmod 600`,
4. installs and starts the WhatsApp QR gateway when Node.js 20+ is available (optional),
5. starts Central Hub in the background on `127.0.0.1:8000` and waits until `/healthz` answers.

Later runs skip what is already done; dependencies are reinstalled only when `requirements.txt` or
`wa-gateway/package-lock.json` change.

Output of every step goes to the console and `logs/run.log`. If something fails, the message names the log to read.

## 2. Sign in

Open **http://127.0.0.1:8000**. User `admin`, password = `ADMIN_PASSWORD` in `.env`. Change it under
**Settings → General → Change admin password** (stored as a scrypt hash; the `.env` value is then ignored).

To reach the dashboard from other machines on the LAN set `HOST=0.0.0.0` in `.env` and `./run.sh restart`. For
anything beyond a trusted LAN put HTTPS in front (see [production.md](production.md)).

## 3. Connect Aruba Central

1. In **HPE GreenLake → Manage Workspace → Personal API clients**, create a client for the **Central instance**
   (not GLP). Copy the client ID and secret.
2. In Central Hub open **Settings → Aruba Central API** and enter:
   - **API base URL**: your region's API gateway, e.g. `https://in1.api.central.arubanetworks.com`
   - **Client ID** and **Client secret**
3. Click **Save**, then **Test Central connection**. It lists your sites.

Within two minutes the **Alerts** page fills from API polling, and **Events** within five. A read-only API client is
enough for everything except applying fix plans.

## 4. Notifications

Open **Notifications**:

- **Telegram**: create a bot with @BotFather, paste the token in **Settings → Telegram & WhatsApp**, send the bot a
  message, then use **find chat id** and add the chat as a recipient.
- **WhatsApp (QR login)**: scan the QR code shown on the page with a dedicated WhatsApp number (*Linked devices →
  Link a device*), then add recipients.
- **WhatsApp Cloud API**: see [notifications.md](notifications.md).

Turn on **Auto-notify** and pick the minimum severity (default Major). Send a test message from the page.

## 5. Optional features

| Feature | Where | Notes |
|---|---|---|
| AI incident analysis | Settings → AI agent | Needs an Anthropic API key (separate from a Claude.ai subscription). Start with `shadow`. |
| Proactive troubleshooting | Settings → Proactive troubleshooting | On by default in `shadow` (dashboard only). Switch to `active` to send findings. |
| Fix plans | Settings → Proactive troubleshooting | Proposals are on; applying is off until you enable *Allow applying plans to Central*. |
| Chat commands | Settings → Chat commands & API | Add approver numbers / Telegram chat ids. |
| Real-time webhooks | [publishing.md](publishing.md) | Optional: polling already delivers every alert. |

## 6. Everyday commands

```bash
./run.sh status
```
```bash
./run.sh logs
```
```bash
./run.sh restart
```
```bash
./run.sh stop
```
