"""One-command launcher for BaitScribe (honeypots + continuous collector + API/dashboard).

Binds strictly to 127.0.0.1 and keeps the JSONL collector running continuously.
Use `--dev` to also start the Vite development server on 127.0.0.1:5173.
"""

from __future__ import annotations

import argparse
import asyncio
import shutil
import subprocess
from pathlib import Path

import uvicorn

from ai_service.app import create_app
from collector.log_collector import LogCollector
from config import SentinelSettings, get_settings
from honeypots.runner import _EmbeddedUvicornServer, run_all_honeypots


async def _collector_loop(
    settings: SentinelSettings,
    *,
    interval_seconds: float,
    stop_event: asyncio.Event,
) -> None:
    """Continuously ingest new lines from logs/events.jsonl into SQLite."""
    collector = LogCollector.from_settings(settings)
    while not stop_event.is_set():
        try:
            await asyncio.to_thread(collector.collect_once)
        except Exception as exc:
            print(f"[collector] warning during poll: {exc}", flush=True)
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_seconds)
        except TimeoutError:
            continue


async def run_full_stack(
    settings: SentinelSettings | None = None,
    *,
    collect_interval: float = 2.0,
    with_vite_dev: bool = False,
    stop_event: asyncio.Event | None = None,
) -> None:
    """Start honeypots, continuous collector, FastAPI SOC API/dashboard, and optional Vite dev server."""
    cfg = settings or get_settings()
    local_stop = stop_event or asyncio.Event()

    api_app = create_app(cfg)
    api_server = _EmbeddedUvicornServer(
        uvicorn.Config(
            api_app,
            host=cfg.bind_host,
            port=cfg.api_port,
            log_level="warning",
            access_log=False,
        )
    )

    vite_proc: subprocess.Popen[bytes] | None = None
    if with_vite_dev:
        npm_bin = shutil.which("npm.cmd") or shutil.which("npm")
        dashboard_dir = Path(__file__).resolve().parent / "dashboard"
        if npm_bin and (dashboard_dir / "package.json").is_file():
            vite_proc = subprocess.Popen(
                [npm_bin, "run", "dev"],
                cwd=str(dashboard_dir),
            )
        else:
            print(
                "[launcher] Vite dev skipped: npm or dashboard/package.json not found.",
                flush=True,
            )

    print(
        f"BaitScribe SOC Stack listening on {cfg.bind_host} only:\n"
        f"  - SOC API & Built Dashboard : http://{cfg.bind_host}:{cfg.api_port}/\n"
        f"  - Collector Poll Interval   : {collect_interval:.1f}s -> {cfg.sqlite_db_path}\n"
        + (
            f"  - Vite Dev Server           : http://{cfg.bind_host}:{cfg.dashboard_port}/\n"
            if vite_proc is not None
            else ""
        ),
        flush=True,
    )

    honeypot_task = asyncio.create_task(
        run_all_honeypots(cfg, stop_event=local_stop)
    )
    collector_task = asyncio.create_task(
        _collector_loop(cfg, interval_seconds=collect_interval, stop_event=local_stop)
    )
    api_task = asyncio.create_task(api_server.serve())

    try:
        if stop_event is not None:
            await stop_event.wait()
        else:
            await asyncio.gather(honeypot_task, collector_task, api_task)
    finally:
        local_stop.set()
        api_server.should_exit = True
        if vite_proc is not None and vite_proc.poll() is None:
            vite_proc.terminate()
            try:
                vite_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                vite_proc.kill()
        await asyncio.gather(
            honeypot_task, collector_task, api_task, return_exceptions=True
        )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run BaitScribe honeypots, continuous collector, and SOC dashboard."
    )
    parser.add_argument(
        "--dev",
        action="store_true",
        help="Also start Vite dev server on http://127.0.0.1:5173.",
    )
    parser.add_argument(
        "--collect-interval",
        type=float,
        default=2.0,
        help="Collector polling interval in seconds (default: 2.0).",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    try:
        asyncio.run(
            run_full_stack(
                collect_interval=max(0.5, args.collect_interval),
                with_vite_dev=args.dev,
            )
        )
    except KeyboardInterrupt:
        print("\nBaitScribe stack stopped cleanly.")


if __name__ == "__main__":
    main()
