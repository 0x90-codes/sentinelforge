"""SentinelForge command-line entry point."""

from __future__ import annotations

import argparse
import asyncio
import sys

from sentinelforge.config import VERSION, get_settings
from sentinelforge.core.logging import configure_logging


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    settings = get_settings()
    configure_logging(settings.log_level)
    uvicorn.run(
        "sentinelforge.main:app",
        host=args.host or settings.host,
        port=args.port or settings.port,
        log_config=None,
        proxy_headers=True,
    )
    return 0


def _init_db() -> int:
    from sentinelforge.db.init import ensure_database

    settings = get_settings()
    settings.ensure_directories()
    asyncio.run(ensure_database(settings))
    print(f"Database ready: {settings.resolved_database_url}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sentinelforge", description="SentinelForge security assessment platform"
    )
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command")

    serve = sub.add_parser("serve", help="run the API and dashboard")
    serve.add_argument("--host", help="bind address (default from settings)")
    serve.add_argument("--port", type=int, help="bind port (default from settings)")
    serve.set_defaults(func=lambda args: _serve(args))

    init = sub.add_parser("init-db", help="apply database migrations")
    init.set_defaults(func=lambda _args: _init_db())

    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 2
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
