"""Logging: console + rotating files in LOG_DIR.

- central-hub.log  everything at LOG_LEVEL and above (app, uvicorn access and errors)
- error.log        warnings and errors only, so problems are easy to find
Files rotate at 10 MB, 5 old files are kept.
"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

from . import config

FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"
_done = False


def setup() -> None:
    global _done
    if _done:
        return
    _done = True
    level = getattr(logging, config.LOG_LEVEL, logging.INFO)
    fmt = logging.Formatter(FORMAT)
    handlers: list[logging.Handler] = []

    console = logging.StreamHandler(sys.stderr)
    console.setFormatter(fmt)
    handlers.append(console)

    if config.LOG_DIR:
        try:
            log_dir = Path(config.LOG_DIR)
            log_dir.mkdir(parents=True, exist_ok=True)
            main_file = RotatingFileHandler(log_dir / "central-hub.log", maxBytes=10_000_000, backupCount=5,
                                            encoding="utf-8")
            main_file.setFormatter(fmt)
            errors = RotatingFileHandler(log_dir / "error.log", maxBytes=10_000_000, backupCount=5,
                                         encoding="utf-8")
            errors.setFormatter(fmt)
            errors.setLevel(logging.WARNING)
            handlers += [main_file, errors]
        except OSError as e:  # read-only filesystem, permissions: keep running with console logging
            print(f"central-hub: cannot write logs to {config.LOG_DIR}: {e}", file=sys.stderr)

    root = logging.getLogger()
    root.setLevel(level)
    for h in list(root.handlers):
        root.removeHandler(h)
    for h in handlers:
        root.addHandler(h)

    # uvicorn installs its own handlers; route its loggers through ours instead (one format, same files).
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        lg = logging.getLogger(name)
        lg.handlers.clear()
        lg.propagate = True
    # Third-party request logs are noisy at INFO; keep them at WARNING unless DEBUG was asked for.
    if level > logging.DEBUG:
        for name in ("httpx", "httpcore", "anthropic"):
            logging.getLogger(name).setLevel(logging.WARNING)

    def _excepthook(exc_type, exc, tb):  # uncaught errors outside request handling end up in error.log too
        logging.getLogger("central-hub").critical("uncaught exception", exc_info=(exc_type, exc, tb))

    sys.excepthook = _excepthook
