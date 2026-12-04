# Notifications

## Channels

### Telegram (simplest, official, free)

1. Talk to **@BotFather** → `/newbot` → copy the token.
2. **Settings → Telegram & WhatsApp → Telegram bot token**, save.
3. Send any message to the bot (or add it to a group and post there).
4. **Notifications → find chat id**, add the chat as a recipient (channel Telegram).

### WhatsApp Cloud API (official, recommended for production)

1. developers.facebook.com → create an app → add the WhatsApp product → register a business number.
2. Create a permanent **System User token** and note the **Phone Number ID**.
3. Create a **message template** (category *Utility*) whose body has one variable, e.g. `Network alert: {{1}}`, and
   wait for approval.
4. **Settings → Telegram & WhatsApp**: token, phone number id, template name and language.

Without a template, WhatsApp only allows free text to numbers that wrote to you in the last 24 hours, so automatic
alerts need the template. Template parameters cannot contain newlines; they are joined with ` | `.

### WhatsApp QR login (`wa-gateway`, unofficial)

`./run.sh` starts the gateway when Node.js 20+ is installed. Open **Notifications → WhatsApp QR login** and scan the
code from the phone (*Linked devices → Link a device*).

- It uses the WhatsApp Web protocol through the Baileys library, which **is against WhatsApp's terms**; the number can
  be blocked. **Use a dedicated number**, never a personal one.
- The session is stored in `data/wa-auth/` (systemd install: `/var/lib/central-hub/wa-auth`). Deleting it, or
  **Log out** on the page, requires a new scan.
- The gateway listens on `127.0.0.1` only and every call needs `WA_GATEWAY_TOKEN`.
- It also receives direct messages for the chat commands (see [features.md](features.md#chat-commands)).

## Recipients

**Notifications → Recipients**: add a Telegram chat id or a WhatsApp number (`08…` or `628…`; the country code from
`DEFAULT_COUNTRY_CODE` is added to numbers with a leading 0). Recipients can be disabled without deleting them. Use
**Send test** to check a channel.

## Rules

| Rule | Meaning |
|---|---|
| Auto-notify | Send new alerts automatically. Off = dashboard only (manual send still works). |
| Minimum severity | Default Major. |
| Name filter / site filter | Only alerts whose name / site contains one of the comma separated terms. |
| Also when cleared | Send a message when an alert clears. |

Alerts are collected for `NOTIFY_FLUSH_SECONDS`; more than `NOTIFY_DIGEST_THRESHOLD` in one batch become one digest
message, which protects against alert storms. With `AGENT_MODE=active`, one message per incident replaces per-alert
messages. Findings (proactive mode) and the daily summary go to all enabled recipients.

The **delivery log** on the Notifications page shows every message, its channel, target and result.
