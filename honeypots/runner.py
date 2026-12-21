"""Unified launcher to run all three Phase 2 honeypot services on 127.0.0.1."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

import uvicorn

from config import SentinelSettings, get_settings
from honeypots.common import HoneypotEventLogger
from honeypots.fake_api import create_fake_api_app
from honeypots.http_login import create_http_login_app
from honeypots.ssh_honeypot import start_ssh_honeypot


class _EmbeddedUvicornServer(uvicorn.Server):
    """Uvicorn server variant that leaves signal handling to the parent loop."""

    def install_signal_handlers(self) -> None:
        return


async def run_all_honeypots(
    settings: SentinelSettings | None = None,
    *,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Start SSH, HTTP fake login, and Fake Cloud API services on 127.0.0.1."""
    cfg = settings or get_settings()
    logger = HoneypotEventLogger.from_settings(cfg)

    http_app = create_http_login_app(cfg, logger)
    api_app = create_fake_api_app(cfg, logger)

    http_server = _EmbeddedUvicornServer(
        uvicorn.Config(
            http_app,
            host=cfg.bind_host,
            port=cfg.http_honeypot_port,
            log_level="warning",
            access_log=False,
            limit_concurrency=cfg.max_http_connections,
            timeout_keep_alive=cfg.http_keepalive_timeout_seconds,
        )
    )
    api_server = _EmbeddedUvicornServer(
        uvicorn.Config(
            api_app,
            host=cfg.bind_host,
            port=cfg.api_honeypot_port,
            log_level="warning",
            access_log=False,
            limit_concurrency=cfg.max_http_connections,
            timeout_keep_alive=cfg.http_keepalive_timeout_seconds,
        )
    )

    ssh_server = await start_ssh_honeypot(cfg, logger)
    print(
        f"BaitScribe Honeypots listening on {cfg.bind_host} only:\n"
        f"  - SSH Honeypot    : {cfg.bind_host}:{cfg.ssh_honeypot_port}\n"
        f"  - HTTP Fake Login : http://{cfg.bind_host}:{cfg.http_honeypot_port}\n"
        f"  - Fake Cloud API  : http://{cfg.bind_host}:{cfg.api_honeypot_port}\n"
        f"  - JSONL Event Log : {logger.log_path}",
        flush=True,
    )

    http_task = asyncio.create_task(http_server.serve())
    api_task = asyncio.create_task(api_server.serve())

    try:
        if stop_event is not None:
            await stop_event.wait()
            http_server.should_exit = True
            api_server.should_exit = True
            await asyncio.gather(http_task, api_task, return_exceptions=True)
        else:
            await asyncio.gather(http_task, api_task)
    finally:
        http_server.should_exit = True
        api_server.should_exit = True
        ssh_server.close()
        await ssh_server.wait_closed()
        for task in (http_task, api_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(http_task, api_task, return_exceptions=True)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run BaitScribe honeypots (127.0.0.1 only)."
    )
    parser.add_argument("--ssh-port", type=int, default=None)
    parser.add_argument("--http-port", type=int, default=None)
    parser.add_argument("--api-port", type=int, default=None)
    parser.add_argument("--logs-dir", type=Path, default=None)
    return parser.parse_args()


def main() -> None:
    """CLI entry point for launching all three honeypots with one command."""
    args = _parse_args()
    base = get_settings()
    overrides: dict[str, object] = {}
    if args.ssh_port is not None:
        overrides["ssh_honeypot_port"] = args.ssh_port
    if args.http_port is not None:
        overrides["http_honeypot_port"] = args.http_port
    if args.api_port is not None:
        overrides["api_honeypot_port"] = args.api_port
    if args.logs_dir is not None:
        overrides["logs_dir"] = args.logs_dir

    cfg = (
        SentinelSettings(**{**base.model_dump(), **overrides})
        if overrides
        else base
    )
    try:
        asyncio.run(run_all_honeypots(cfg))
    except KeyboardInterrupt:
        print("\nBaitScribe honeypots stopped cleanly.")


if __name__ == "__main__":
    main()
