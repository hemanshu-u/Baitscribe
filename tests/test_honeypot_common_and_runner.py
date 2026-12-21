"""Tests for log rotation, HTTP concurrency limits, and the unified runner."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from collector.schema import ServiceName
from config import SentinelSettings
from honeypots.common import HoneypotEventLogger
from honeypots.runner import run_all_honeypots


def test_log_file_rotation_caps_size(tmp_path: Path) -> None:
    """Logger rotates JSONL files cleanly when exceeding max_file_bytes."""
    log_path = tmp_path / "logs" / "events.jsonl"
    logger = HoneypotEventLogger(
        log_path=log_path,
        max_file_bytes=600,
        max_backups=2,
    )

    for i in range(12):
        logger.emit(
            source_ip="127.0.0.1",
            service=ServiceName.API,
            event_type="rotation_test",
            session_id=f"sess-{i}",
            raw_input="R" * 120,
        )

    assert log_path.exists()
    assert (tmp_path / "logs" / "events.jsonl.1").exists()
    assert log_path.stat().st_size <= 600


@pytest.mark.anyio
async def test_unified_runner_starts_all_three_services_on_loopback(
    tmp_path: Path,
) -> None:
    """One runner starts SSH, HTTP login, and Fake Cloud API on 127.0.0.1."""
    settings = SentinelSettings(
        _env_file=None,
        logs_dir=tmp_path / "logs",
        ssh_honeypot_port=22222,
        http_honeypot_port=18080,
        api_honeypot_port=18081,
    )
    stop_event = asyncio.Event()
    runner_task = asyncio.create_task(
        run_all_honeypots(settings, stop_event=stop_event)
    )

    try:
        # Poll until HTTP login and Fake API respond.
        async with httpx.AsyncClient(timeout=2.0) as client:
            for _ in range(30):
                try:
                    r_http = await client.get(
                        f"http://127.0.0.1:{settings.http_honeypot_port}/login"
                    )
                    r_api = await client.get(
                        f"http://127.0.0.1:{settings.api_honeypot_port}/latest/meta-data/"
                    )
                    if r_http.status_code == 200 and r_api.status_code == 200:
                        break
                except httpx.ConnectError:
                    await asyncio.sleep(0.1)
            else:
                pytest.fail("Honeypot HTTP/API ports did not become ready in time")

        # Verify SSH banner on the runner's SSH port too.
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", settings.ssh_honeypot_port
        )
        banner = (await asyncio.wait_for(reader.readline(), timeout=2.0)).decode("utf-8")
        writer.close()
        await writer.wait_closed()
        assert banner.startswith("SSH-2.0-OpenSSH_")
    finally:
        stop_event.set()
        await asyncio.wait_for(runner_task, timeout=5.0)
