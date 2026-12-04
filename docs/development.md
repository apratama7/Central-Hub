# Development

## Setup

```bash
./run.sh
```

creates `.venv`, installs the pinned dependencies and starts the app. For development run it in the foreground:

```bash
./run.sh stop && ./run.sh foreground
```

Code changes need a restart (`Ctrl+C`, run again). Templates are in `app/templates/` (Jinja2), styles in
`app/static/style.css`.

## Tests

```bash
./run.sh test
```

| Suite | Covers |
|---|---|
| `tests/test_phase2.py` | Detectors on a replayed real-world incident, findings lifecycle (dedup, recovery, reopen), messages |
| `tests/test_plans.py` | Plan building, agent guardrails, apply + rollback, expiry, daily summary |
| `tests/test_notify.py` | Consolidated outbox (window, grouping, critical), license state, offline verdict |
| `tests/test_report.py` | STATUS report: offline/license per site, client issues, recurrence, correlation rules |
| `tests/test_chat_api.py` | Chat commands and allowlist, `/api/v1` auth, network guard, security headers, login redirect safety |

Tests use a temporary database, ignore `.env` (`ENV_FILE=`) and use a fake Central client: nothing is sent anywhere.

## Conventions

- All user-facing text and code comments in English.
- Secrets never in logs or templates; use `plans.redact()` for anything that may contain them.
- The Central API client is read-only outside `plans.apply()`.
- New settings: add to `config.py`, `.env.example`, `docs/configuration.md`, and `settings_store.FIELDS` when they
  should be editable in the dashboard.
- Keep `requirements.txt` pinned; update the pins after testing.

## Releasing

1. `./run.sh test`
2. Update `VERSION_STR` in `app/main.py` and `CHANGELOG.md`.
3. Tag the release.
