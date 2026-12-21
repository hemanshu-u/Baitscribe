"""Loopback-only safe attack traffic simulator for Phase 7."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any

import asyncssh
import httpx

from config import SentinelSettings
from tests.attack_simulation.scenarios import ActionStep, ScenarioSpec


def validate_loopback_host(host: str) -> str:
    """Strictly permit ONLY 127.0.0.1 targets and refuse all other hosts."""
    normalized = (host or "").strip()
    if normalized != "127.0.0.1":
        raise ValueError(
            f"Refused non-loopback target host {host!r}: simulator targets ONLY 127.0.0.1."
        )
    return normalized


@dataclass(frozen=True)
class TargetEndpoints:
    """Validated 127.0.0.1 honeypot endpoints for a simulation run."""

    host: str
    ssh_port: int
    http_port: int
    api_port: int

    def __post_init__(self) -> None:
        validate_loopback_host(self.host)

    @property
    def http_base_url(self) -> str:
        return f"http://{self.host}:{self.http_port}"

    @property
    def api_base_url(self) -> str:
        return f"http://{self.host}:{self.api_port}"


async def _execute_ssh_step(
    step: ActionStep,
    *,
    endpoints: TargetEndpoints,
    dummy_user: str,
    dummy_password: str,
) -> None:
    validate_loopback_host(endpoints.host)
    if step.kind == "ssh_failed_login":
        username = str(step.payload.get("username", dummy_user))
        password = str(step.payload.get("password", "decoy-bad-password"))
        try:
            async with asyncssh.connect(
                endpoints.host,
                port=endpoints.ssh_port,
                username=username,
                password=password,
                known_hosts=None,
            ):
                pass
        except (asyncssh.PermissionDenied, asyncssh.DisconnectError, OSError):
            pass
        return

    if step.kind == "ssh_session_commands":
        commands = [str(cmd) for cmd in step.payload.get("commands", [])]
        async with asyncssh.connect(
            endpoints.host,
            port=endpoints.ssh_port,
            username=dummy_user,
            password=dummy_password,
            known_hosts=None,
        ) as conn:
            for cmd in commands:
                await conn.run(cmd)


async def _execute_http_or_api_step(
    step: ActionStep,
    *,
    client: httpx.AsyncClient,
    base_url: str,
) -> None:
    p: dict[str, Any] = step.payload
    if step.kind == "api_upload":
        filename = str(p.get("filename", "decoy.txt"))
        content = p.get("content", "decoy upload content")
        raw_bytes = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        await client.post(
            f"{base_url}/api/v1/upload",
            files={"file": (filename, raw_bytes, "application/octet-stream")},
            timeout=5.0,
        )
        return

    method = str(p.get("method", "GET")).upper()
    path = str(p.get("path", "/"))
    url = f"{base_url}{path}"
    kwargs: dict[str, Any] = {"timeout": 5.0}
    if "params" in p:
        kwargs["params"] = p["params"]
    if "json" in p:
        kwargs["json"] = p["json"]
    if "data" in p:
        kwargs["data"] = p["data"]
    if "headers" in p:
        kwargs["headers"] = p["headers"]
    await client.request(method, url, **kwargs)


async def run_scenario_traffic(
    scenario: ScenarioSpec,
    *,
    endpoints: TargetEndpoints,
    settings: SentinelSettings,
) -> None:
    """Execute one scenario's harmless steps strictly against 127.0.0.1 honeypots."""
    validate_loopback_host(endpoints.host)
    decoy = settings.dummy_accounts[0]

    async with httpx.AsyncClient() as client:
        for step in scenario.steps:
            if step.delay_seconds > 0:
                await asyncio.sleep(step.delay_seconds)
            if step.target == "ssh":
                await _execute_ssh_step(
                    step,
                    endpoints=endpoints,
                    dummy_user=decoy.username,
                    dummy_password=decoy.password,
                )
            elif step.target == "http":
                await _execute_http_or_api_step(
                    step, client=client, base_url=endpoints.http_base_url
                )
            elif step.target == "api":
                await _execute_http_or_api_step(
                    step, client=client, base_url=endpoints.api_base_url
                )
            else:
                raise ValueError(f"Unsupported simulation target: {step.target}")
