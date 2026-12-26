"""Tests for the Phase 2 HTTP fake login portal honeypot."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from collector.schema import SentinelEvent, ServiceName
from config import SentinelSettings
from honeypots.common import HoneypotEventLogger, hash_secret
from honeypots.http_login import create_http_login_app


def _read_events(log_path: Path) -> list[SentinelEvent]:
    lines = log_path.read_text(encoding="utf-8").splitlines()
    return [SentinelEvent.model_validate_json(line) for line in lines if line.strip()]


def test_http_login_routes_always_fail_and_redact_secrets(tmp_path: Path) -> None:
    """/login, /admin, /wp-login.php always fail; /.env serves fake values; secrets hashed."""
    log_path = tmp_path / "logs" / "events.jsonl"
    settings = SentinelSettings(
        _env_file=None,
        logs_dir=tmp_path / "logs",
        max_http_request_bytes=8192,
    )
    logger = HoneypotEventLogger(log_path=log_path)
    client = TestClient(create_http_login_app(settings, logger))

    decoy = settings.dummy_accounts[0]
    secret_pw = "Hunter2SecretPassword!"
    bearer_secret = "TopSecretBearerXYZ987"

    # Even valid dummy credentials must fail on the fake HTTP login portal.
    resp_login = client.post(
        "/login",
        data={"username": decoy.username, "password": decoy.password},
        headers={"User-Agent": "TestScanner/1.0"},
    )
    assert resp_login.status_code == 401

    resp_admin = client.post(
        "/admin",
        json={"username": "admin", "password": secret_pw},
        headers={"Authorization": f"Bearer {bearer_secret}"},
    )
    assert resp_admin.status_code == 401

    resp_wp = client.post(
        "/wp-login.php",
        data={"log": "wpadmin", "pwd": secret_pw},
    )
    assert resp_wp.status_code == 401

    resp_env = client.get("/.env")
    assert resp_env.status_code == 200
    assert "FAKE_HONEYPOT_TRAP" in resp_env.text

    resp_scan = client.get("/phpmyadmin/setup.php", headers={"User-Agent": "Nikto"})
    assert resp_scan.status_code == 404

    raw_log = log_path.read_text(encoding="utf-8")
    assert decoy.password not in raw_log
    assert secret_pw not in raw_log
    assert bearer_secret not in raw_log

    events = _read_events(log_path)
    assert all(e.service is ServiceName.HTTP_LOGIN for e in events)

    pw_len, pw_sha = hash_secret(secret_pw)
    admin_ev = next(e for e in events if e.event_type == "http_admin_login_attempt")
    assert admin_ev.metadata["password_length"] == pw_len
    assert admin_ev.metadata["password_sha256"] == pw_sha

    tok_len, tok_sha = hash_secret(bearer_secret)
    assert admin_ev.metadata["auth_token_length"] == tok_len
    assert admin_ev.metadata["auth_token_sha256"] == tok_sha


def test_http_login_truncation_size_cap_and_bad_payload_resilience(tmp_path: Path) -> None:
    """Oversized input truncates safely; payloads over request limit return 413; garbage survives."""
    log_path = tmp_path / "logs" / "events.jsonl"
    settings = SentinelSettings(
        _env_file=None,
        logs_dir=tmp_path / "logs",
        max_http_request_bytes=8192,
    )
    logger = HoneypotEventLogger(log_path=log_path)
    client = TestClient(create_http_login_app(settings, logger))

    # 1. Body between 4096 and 8192 bytes -> accepted, logged truncated=True.
    mid_payload = "probe=" + ("B" * 5500)
    resp_mid = client.post("/scan-probe", content=mid_payload.encode("utf-8"))
    assert resp_mid.status_code == 404

    # 2. Body exceeding max_http_request_bytes (8192) -> rejected 413 cleanly.
    huge_payload = b"Z" * 10000
    resp_big = client.post("/login", content=huge_payload)
    assert resp_big.status_code == 413

    # 3. Invalid UTF-8 bytes & malformed JSON must not crash service.
    resp_bad = client.post(
        "/login",
        content=b"\xff\xfe\x00{bad-json",
        headers={"Content-Type": "application/json"},
    )
    assert resp_bad.status_code == 401

    events = _read_events(log_path)
    truncated_events = [e for e in events if e.metadata.get("truncated") is True]
    assert len(truncated_events) >= 2
    assert any(e.event_type == "request_too_large" for e in events)


def test_http_login_shows_attempts_remaining_countdown(tmp_path: Path) -> None:
    """Login page shows 3 attempts left -> 2 -> 1 -> 0 attempts left while always returning 401."""
    log_path = tmp_path / "logs" / "events.jsonl"
    settings = SentinelSettings(_env_file=None, logs_dir=tmp_path / "logs")
    assert settings.detection_thresholds.brute_force_min_attempts == 3
    logger = HoneypotEventLogger(log_path=log_path)
    client = TestClient(create_http_login_app(settings, logger))

    get_resp = client.get("/login")
    assert get_resp.status_code == 200
    assert "3 attempts left before security lockout." in get_resp.text

    p1 = client.post("/login", data={"username": "alice", "password": "wrong1"})
    assert p1.status_code == 401
    assert "2 attempts left before security lockout." in p1.text

    p2 = client.post("/login", data={"username": "alice", "password": "wrong2"})
    assert p2.status_code == 401
    assert "1 attempt left before security lockout." in p2.text

    p3 = client.post("/login", data={"username": "alice", "password": "wrong3"})
    assert p3.status_code == 401
    assert "0 attempts left of 3" in p3.text

    # 4th attempt still logs and responds 401 safely without crashing
    p4 = client.post("/login", data={"username": "alice", "password": "wrong4"})
    assert p4.status_code == 401
    assert "0 attempts left of 3" in p4.text


def test_http_login_includes_tri_light_theme_toggle_and_gridded_themes(tmp_path: Path) -> None:
    """Fake login portal includes the Tri-Prism 3-light switcher and keeps grids in all 3 modes."""
    log_path = tmp_path / "logs" / "events.jsonl"
    settings = SentinelSettings(_env_file=None, logs_dir=tmp_path / "logs")
    client = TestClient(create_http_login_app(settings, HoneypotEventLogger(log_path=log_path)))

    for path in ("/", "/login", "/admin", "/wp-login.php"):
        resp = client.get(path)
        assert resp.status_code == 200
        html = resp.text
        assert 'id="triLightToggle"' in html
        assert 'type="button"' in html
        assert 'id="triRotorSvg"' in html
        assert '[data-theme="dark"]' in html
        assert '[data-theme="light"]' in html
        assert '[data-theme="cyber"]' in html
        assert "--grid-major" in html
        assert "--grid-minor" in html
        assert "localStorage" not in html
        assert "sessionStorage" not in html
