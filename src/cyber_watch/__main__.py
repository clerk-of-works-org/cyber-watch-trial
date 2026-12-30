"""Command line entry point: python -m cyber_watch."""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Sequence
from datetime import datetime
from functools import partial
from pathlib import Path

from .app import run_once
from .config import ConfigError, load_config
from .health import Heartbeat
from .http import Http
from .notify import ConsoleNotifier, Notifier, NtfyNotifier
from .sources import fetch_all
from .sources.apis import epss_lookup
from .store import Store
from .summary import claude_summariser, no_summary

log = logging.getLogger("cyber_watch")


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="cyber-watch", description=__doc__)
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(os.environ.get("CYBERWATCH_CONFIG", "config")),
        help="folder holding settings.toml and sources.toml (default: ./config)",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=Path(os.environ.get("CYBERWATCH_DB", "seen.db")),
        help="state database (default: ./seen.db)",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="print notifications instead of sending them"
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="show debug logging")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        config = load_config(args.config)
    except ConfigError as e:
        log.error("configuration: %s", e)
        return 2

    http = Http()
    secrets = config.secrets
    heartbeat = Heartbeat(http, secrets.healthcheck_url)
    notifier: Notifier
    if secrets.ntfy_topic and not args.dry_run:
        notifier = NtfyNotifier(http, secrets.ntfy_server, secrets.ntfy_topic)
    else:
        notifier = ConsoleNotifier()
    summarise = (
        claude_summariser(http, secrets.anthropic_api_key)
        if secrets.anthropic_api_key
        else no_summary
    )

    store = Store(args.db)
    try:
        now_dt = datetime.now(config.alerts.tz)
        fetched = fetch_all(config, http, int(now_dt.timestamp()))
        result = run_once(
            config,
            store,
            fetched,
            notifier,
            now_dt,
            epss=partial(epss_lookup, http),
            summarise=summarise,
        )
    except Exception as e:
        log.exception("run failed")
        heartbeat.failure(f"{type(e).__name__}: {e}")
        return 1
    finally:
        store.close()
    log.info("%s", result)
    heartbeat.success(str(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
