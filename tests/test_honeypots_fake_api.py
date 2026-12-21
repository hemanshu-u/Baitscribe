"""Tests for the Phase 2 Fake Cloud API honeypot."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from collector.schema import SentinelEvent, ServiceName
from config import SentinelSettings
from honeypots.common import HoneypotEventLogger, hash_secret
from honeypots.fake_api import create_fake_api_app


def _read_events(log_path: Path) -> list[SentinelEvent]:
    lines = log_path.read_text(encoding="utf-8").splitlines()
    return [SentinelEvent.model_validate_json(line) for line in lines if line.strip()]


def test_fake_api_endpoints_record_probes_without_execution(tmp_path: Path) -> None:
    """/api/v1/auth, /api/v1/users, and /latest/meta-data/ safely capture attack probes."""
    log_path = tmp_path / "logs" / "events.jsonl"
    settings = SentinelSettings(
        _env_file=None,
        logs_dir=tmp_path / "logs",
        max_upload_bytes=1024,
    )
    logger = HoneypotEventLogger(log_path=log_path)
    client = TestClient(create_fake_api_app(settings, logger))

    secret_token = "ApiSuperSecretToken123!"
    marker_file = tmp_path / "api_pwned.txt"

    # Auth fails and redacts secret.
    r_auth = client.post(
        "/api/v1/auth",
        json={"username": "svc-bot", "token": secret_token},
    )
    assert r_auth.status_code == 401

    # SQLi, command injection, and path traversal recorded inertly.
    r_sqli = client.get("/api/v1/users", params={"id": "1' OR '1'='1"})
    assert r_sqli.status_code == 200
    assert r_sqli.json()["source"] == "hardcoded_stub"

    r_cmdi = client.post(
        "/api/v1/users",
        json={"filter": f"$(python -c \"open(r'{marker_file}','w').write('x')\")"},
    )
    assert r_cmdi.status_code == 200

    r_trav = client.get("/latest/meta-data/../../etc/passwd")
    assert r_trav.status_code in (200, 404)

    r_meta = client.get("/latest/meta-data/iam/security-credentials/decoy-readonly-role")
    assert r_meta.status_code == 200
    assert "FAKE-HONEYPOT-DECOY" in r_meta.text

    assert not marker_file.exists()

    raw_log = log_path.read_text(encoding="utf-8")
    assert secret_token not in raw_log

    events = _read_events(log_path)
    assert all(e.service is ServiceName.API for e in events)
    auth_ev = next(e for e in events if e.event_type == "api_auth_attempt")
    t_len, t_sha = hash_secret(secret_token)
    assert auth_ev.metadata["secret_length"] == t_len
    assert auth_ev.metadata["secret_sha256"] == t_sha
    assert any("1' OR '1'='1" in e.raw_input for e in events)


def test_fake_api_upload_hashes_discards_and_enforces_size_limit(tmp_path: Path) -> None:
    """Uploads sanitize filename, compute SHA-256 + size, discard bytes, and cap size."""
    log_path = tmp_path / "logs" / "events.jsonl"
    settings = SentinelSettings(
        _env_file=None,
        logs_dir=tmp_path / "logs",
        max_upload_bytes=512,
    )
    logger = HoneypotEventLogger(log_path=log_path)
    client = TestClient(create_fake_api_app(settings, logger))

    payload = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-FAKE-TEST$"
    expected_sha = hashlib.sha256(payload).hexdigest()

    r_ok = client.post(
        "/api/v1/upload",
        files={"file": ("../../evil/dropper?.sh", payload, "application/x-sh")},
    )
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["sha256"] == expected_sha
    assert body["size_bytes"] == len(payload)
    assert body["stored"] is False
    assert ".." not in body["filename"]
    assert "/" not in body["filename"]

    # Confirm no uploaded payload file was saved anywhere under tmp_path.
    saved_files = [p.name for p in tmp_path.rglob("*") if p.is_file()]
    assert saved_files == ["events.jsonl"]

    # Oversized upload (> 512 bytes) must be rejected with 413.
    too_big = b"M" * 513
    r_big = client.post(
        "/api/v1/upload",
        files={"file": ("huge.bin", too_big, "application/octet-stream")},
    )
    assert r_big.status_code == 413

    events = _read_events(log_path)
    upload_ev = next(e for e in events if e.event_type == "api_file_upload")
    assert upload_ev.metadata["payload_sha256"] == expected_sha
    assert upload_ev.metadata["size_bytes"] == len(payload)
    assert upload_ev.metadata["stored_on_disk"] is False

    rejected_ev = next(e for e in events if e.event_type == "api_upload_rejected")
    assert rejected_ev.metadata["rejected_too_large"] is True
    assert rejected_ev.metadata["truncated"] is True
