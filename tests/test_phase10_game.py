"""Comprehensive tests for Phase 10: SOC Detective guest sessions, generator, and answer engine."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from ai_service.app import create_app
from config import GameSettings, SentinelSettings
from game.answer_key import (
    _ANSWER_KEY,
    AnswerValidationError,
    evaluate_answer,
)
from game.generator import DOCUMENTATION_NETWORKS, generate_mission_logs, is_documentation_ip
from game.schemas import MissionDefinition
from game.sessions import GameService
from storage.sqlite_store import SQLiteEventStore

_HEADERS = {"X-Sentinel-Request": "1"}
_T0 = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _make_settings(tmp_path: Path, **game_overrides: object) -> SentinelSettings:
    return SentinelSettings(
        _env_file=None,
        sqlite_db_path=tmp_path / "game_test.db",
        logs_dir=tmp_path / "logs",
        game=GameSettings(**game_overrides),
    )


def test_guest_session_cookie_security_hash_only_storage_and_status(tmp_path: Path) -> None:
    """POST /game/session issues >=128-bit random HttpOnly SameSite=Strict cookie; DB stores hash only."""
    cfg = _make_settings(tmp_path, session_ttl_hours=24.0)
    store = SQLiteEventStore(cfg.sqlite_db_path)
    app = create_app(cfg, store=store)
    client = TestClient(app, headers=_HEADERS)

    resp = client.post("/game/session")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "active"
    assert set(body.keys()) == {"status", "created_at_utc", "expires_at_utc"}

    set_cookie = resp.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie
    assert "samesite=strict" in set_cookie.lower()
    assert "no-store" in resp.headers.get("cache-control", "")

    raw_cookie = client.cookies.get(cfg.game.cookie_name)
    assert raw_cookie is not None
    assert len(raw_cookie) >= 22  # >= 128 bits URL-safe base64 (256-bit default)
    assert raw_cookie not in resp.text

    expected_hash = hashlib.sha256(raw_cookie.encode("ascii")).hexdigest()
    assert expected_hash not in resp.text

    with sqlite3.connect(cfg.sqlite_db_path) as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(game_guest_sessions);").fetchall()]
        assert cols == ["session_hash", "created_at", "last_seen_at", "expires_at"]
        attempt_cols = [r[1] for r in conn.execute("PRAGMA table_info(game_answer_attempts);").fetchall()]
        assert attempt_cols == ["session_hash", "mission_id", "total_attempts", "last_attempt_at"]
        for bad_pii_col in ("email", "password", "username", "ip", "source_ip", "user_agent", "answer"):
            assert bad_pii_col not in cols
            assert bad_pii_col not in attempt_cols
        rows = conn.execute("SELECT session_hash FROM game_guest_sessions;").fetchall()
        assert rows == [(expected_hash,)]

    raw_db_bytes = cfg.sqlite_db_path.read_bytes()
    assert raw_cookie.encode("ascii") not in raw_db_bytes

    status_resp = client.get("/game/session")
    assert status_resp.status_code == 200
    assert status_resp.json()["status"] == "active"


def test_session_isolation_between_two_guests_and_delete(tmp_path: Path) -> None:
    """Two guests maintain strictly isolated attempt limits and DELETE erases only caller's session."""
    cfg = _make_settings(tmp_path, answer_max_attempts_per_minute=2, max_active_guests=10)
    store = SQLiteEventStore(cfg.sqlite_db_path)
    app = create_app(cfg, store=store)

    client_a = TestClient(app, headers=_HEADERS)
    client_b = TestClient(app, headers=_HEADERS)

    assert client_a.post("/game/session").status_code == 200
    assert client_b.post("/game/session").status_code == 200
    hash_a = hashlib.sha256(client_a.cookies[cfg.game.cookie_name].encode("ascii")).hexdigest()
    hash_b = hashlib.sha256(client_b.cookies[cfg.game.cookie_name].encode("ascii")).hexdigest()
    assert hash_a != hash_b

    # Guest A exhausts attempt rate limit on level-01-meet-the-logs
    assert (
        client_a.post(
            "/game/answer",
            json={"mission_id": "level-01-meet-the-logs", "answer": 99},
        ).status_code
        == 200
    )
    assert (
        client_a.post(
            "/game/answer",
            json={"mission_id": "level-01-meet-the-logs", "answer": 98},
        ).status_code
        == 200
    )
    limited_a = client_a.post(
        "/game/answer",
        json={"mission_id": "level-01-meet-the-logs", "answer": 97},
    )
    assert limited_a.status_code == 429

    # Guest B's quota is completely unaffected
    ok_b = client_b.post(
        "/game/answer",
        json={"mission_id": "level-01-meet-the-logs", "answer": 7},
    )
    assert ok_b.status_code == 200
    assert ok_b.json()["result"] == "correct"
    assert store.get_mission_attempt_count(hash_a, "level-01-meet-the-logs") == 2
    assert store.get_mission_attempt_count(hash_b, "level-01-meet-the-logs") == 1

    # Guest A deletes own session -> Guest A gets 401; Guest B stays intact
    del_a = client_a.delete("/game/session")
    assert del_a.status_code == 200
    assert del_a.json() == {"status": "deleted", "session_erased": True}
    assert store.get_mission_attempt_count(hash_a, "level-01-meet-the-logs") == 0

    assert client_a.get("/game/session").status_code == 401
    assert client_a.get("/game/missions").status_code == 401
    assert client_b.get("/game/session").status_code == 200
    assert store.get_mission_attempt_count(hash_b, "level-01-meet-the-logs") == 1


def test_session_expiry_and_cascading_cleanup(tmp_path: Path) -> None:
    """Expired guest sessions and cascaded attempt rows are purged cleanly and return generic 401."""
    cfg = _make_settings(tmp_path, session_ttl_hours=1.0)
    store = SQLiteEventStore(cfg.sqlite_db_path)
    svc = GameService(cfg, store)

    raw_tok, sess = svc.create_guest_session(client_key="127.0.0.1", now=_T0)
    assert (
        svc.submit_answer(
            session=sess,
            mission_id="level-01-meet-the-logs",
            raw_answer=99,
            now=_T0 + timedelta(seconds=10),
        ).result
        == "incorrect"
    )
    assert store.get_mission_attempt_count(sess.session_hash, "level-01-meet-the-logs") == 1
    assert store.count_active_guest_sessions(now=_T0 + timedelta(minutes=30)) == 1

    # Past 1h TTL -> authentication fails with generic 401 and purges expired guest + attempts
    expired_time = _T0 + timedelta(hours=1, seconds=5)
    with pytest.raises(Exception, match="Invalid or expired guest session"):
        svc.authenticate_guest_session(raw_tok, now=expired_time)

    assert store.count_active_guest_sessions(now=expired_time) == 0
    assert store.get_mission_attempt_count(sess.session_hash, "level-01-meet-the-logs") == 0

    # Explicit cleanup also deletes stale guests cleanly
    raw_tok2, sess2 = svc.create_guest_session(client_key="127.0.0.1", now=_T0)
    assert svc.cleanup_expired_sessions(now=_T0 + timedelta(hours=2)) == 1
    assert store.count_active_guest_sessions(now=_T0 + timedelta(hours=2)) == 0
    assert raw_tok2 != ""


def test_session_cap_and_creation_rate_limit(tmp_path: Path) -> None:
    """Enforce max_active_guests cap (until expired/deleted) and session creation rate limit."""
    cfg_cap = _make_settings(
        tmp_path / "cap",
        max_active_guests=2,
        session_create_rate_limit_per_minute=20,
    )
    app_cap = create_app(cfg_cap, store=SQLiteEventStore(cfg_cap.sqlite_db_path))
    c1 = TestClient(app_cap, headers=_HEADERS)
    c2 = TestClient(app_cap, headers=_HEADERS)
    c3 = TestClient(app_cap, headers=_HEADERS)

    assert c1.post("/game/session").status_code == 200
    assert c2.post("/game/session").status_code == 200
    blocked = c3.post("/game/session")
    assert blocked.status_code == 503

    # Once guest 1 deletes their session, capacity opens cleanly for guest 3
    assert c1.delete("/game/session").status_code == 200
    assert c3.post("/game/session").status_code == 200

    # Also verify expired sessions are purged automatically to free capacity
    with sqlite3.connect(cfg_cap.sqlite_db_path) as conn:
        conn.execute("UPDATE game_guest_sessions SET expires_at = ?;", ("2000-01-01T00:00:00.000000Z",))
        conn.commit()
    c4 = TestClient(app_cap, headers=_HEADERS)
    assert c4.post("/game/session").status_code == 200

    # Test per-minute session creation rate limit
    cfg_rate = _make_settings(
        tmp_path / "rate",
        max_active_guests=50,
        session_create_rate_limit_per_minute=3,
    )
    app_rate = create_app(cfg_rate, store=SQLiteEventStore(cfg_rate.sqlite_db_path))
    rc = TestClient(app_rate, headers=_HEADERS)
    for _ in range(3):
        rc.cookies.clear()
        assert rc.post("/game/session").status_code == 200
    rc.cookies.clear()
    rate_hit = rc.post("/game/session")
    assert rate_hit.status_code == 429
    assert "retry-after" in {k.lower() for k in rate_hit.headers}


def test_missing_forged_malformed_and_expired_cookies_return_identical_401(tmp_path: Path) -> None:
    """Missing, forged, malformed, and expired cookies return the exact same generic 401."""
    cfg = _make_settings(tmp_path)
    store = SQLiteEventStore(cfg.sqlite_db_path)
    app = create_app(cfg, store=store)
    client = TestClient(app, headers=_HEADERS)

    # Create and immediately expire a session row in SQLite
    client.post("/game/session")
    expired_token = client.cookies[cfg.game.cookie_name]
    expired_hash = hashlib.sha256(expired_token.encode("ascii")).hexdigest()
    with sqlite3.connect(cfg.sqlite_db_path) as conn:
        conn.execute(
            "UPDATE game_guest_sessions SET expires_at = ? WHERE session_hash = ?;",
            ("2000-01-01T00:00:00.000000Z", expired_hash),
        )
        conn.commit()

    endpoints = [
        ("GET", "/game/session", None),
        ("GET", "/game/missions", None),
        ("GET", "/game/missions/level-01-meet-the-logs", None),
        ("GET", "/game/progress", None),
        ("POST", "/game/hint", {"mission_id": "level-01-meet-the-logs"}),
        ("POST", "/game/answer", {"mission_id": "level-01-meet-the-logs", "answer": 7}),
        ("DELETE", "/game/session", None),
    ]

    cookie_variants = [
        None,                                   # missing
        "forged_valid_shape_token_0000000001",  # forged (valid format, absent from DB)
        "tiny",                                 # malformed (too short)
        "bad token; <script>alert(1)</script>", # malformed (unsafe chars)
        expired_token,                          # expired
    ]

    seen_details: set[str] = set()
    for method, path, payload in endpoints:
        for cookie_val in cookie_variants:
            client.cookies.clear()
            if cookie_val is not None:
                client.cookies.set(cfg.game.cookie_name, cookie_val)
            resp = client.request(method, path, json=payload)
            assert resp.status_code == 401
            seen_details.add(resp.json()["detail"])

    assert seen_details == {"Invalid or expired guest session."}


def test_security_middleware_blocks_wrong_host_origin_and_missing_csrf_on_game_routes(
    tmp_path: Path,
) -> None:
    """Host allowlist, Origin/Referer check, and custom CSRF header guard all game routes."""
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = TestClient(app)

    # Missing X-Sentinel-Request rejected on POST and DELETE
    assert client.post("/game/session").status_code == 403
    assert client.post("/game/answer", json={"mission_id": "level-01-meet-the-logs", "answer": 7}).status_code == 403
    assert client.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"}).status_code == 403
    assert client.delete("/game/session").status_code == 403

    # Bad Host rejected
    assert client.post("/game/session", headers={"Host": "evil.example", **_HEADERS}).status_code == 403
    assert client.get("/game/missions", headers={"Host": "evil.example", **_HEADERS}).status_code == 403

    # Foreign Origin and Referer rejected
    assert (
        client.post(
            "/game/session",
            headers={"Origin": "https://evil.example", **_HEADERS},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            "/game/session",
            headers={"Referer": "https://evil.example/game.html", **_HEADERS},
        ).status_code
        == 403
    )


def test_answer_key_never_appears_in_responses_errors_logs_db_or_frontend_dist(
    tmp_path: Path,
) -> None:
    """Answer key strings never leak into API responses, 422 errors, logs, SQLite, or frontend dist."""
    cfg = _make_settings(tmp_path)
    store = SQLiteEventStore(cfg.sqlite_db_path)
    app = create_app(cfg, store=store)
    client = TestClient(app, headers=_HEADERS)

    r_sess = client.post("/game/session")
    r_list = client.get("/game/missions")
    r_one = client.get("/game/missions/level-01-meet-the-logs")
    r_bad_ans = client.post(
        "/game/answer",
        json={"mission_id": "level-01-meet-the-logs", "answer": 99},
    )
    r_good_ans = client.post(
        "/game/answer",
        json={"mission_id": "level-01-meet-the-logs", "answer": 7},
    )
    # Unlocking level 2 still never reveals level 2's answer string
    r_list2 = client.get("/game/missions")
    r_one2 = client.get("/game/missions/level-02-earliest-contact")
    r_err = client.post(
        "/game/answer",
        json={"mission_id": "level-02-earliest-contact", "answer": ["wrong_type_probe"]},
    )
    assert r_list.status_code == 200
    assert len(r_list.json()["missions"]) == 50
    assert r_one.status_code == 200
    assert r_bad_ans.json()["result"] == "incorrect"
    assert r_good_ans.json()["result"] == "correct"
    assert r_list2.status_code == 200 and r_one2.status_code == 200
    assert r_err.status_code == 422
    assert "wrong_type_probe" not in r_err.text  # 422 never echoes submitted answer

    # Ensure mission response never leaks hints, xp/seed/expected, or what_you_learned
    for mission_json in (r_one.json(), r_one2.json()):
        for hidden_field in ("answer", "expected", "hints", "xp", "seed", "what_you_learned"):
            assert hidden_field not in mission_json

    root_dir = Path(__file__).resolve().parent.parent
    dist_dir = root_dir / "dashboard" / "dist"
    missions_src = (root_dir / "game" / "missions.py").read_text(encoding="utf-8")
    scan_corpus: list[str] = [
        missions_src,
        r_sess.text,
        r_list.text,
        r_one.text,
        r_list2.text,
        r_one2.text,
        r_bad_ans.text,
        r_good_ans.text,
        r_err.text,
        cfg.sqlite_db_path.read_bytes().decode("latin-1", errors="ignore"),
    ]
    logs_file = cfg.logs_dir / cfg.events_log_filename
    if logs_file.is_file():
        scan_corpus.append(logs_file.read_text(encoding="utf-8", errors="ignore"))
    if dist_dir.is_dir():
        for built_file in dist_dir.rglob("*"):
            if built_file.is_file() and built_file.suffix.lower() in {".html", ".js", ".css"}:
                scan_corpus.append(built_file.read_text(encoding="utf-8", errors="ignore"))

    joined = "\n".join(scan_corpus).lower()
    for mid, entry in _ANSWER_KEY.items():
        if entry.question_type == "text":
            ans = str(entry.expected).lower()
            assert ans not in joined, f"Leaked text answer for {mid}"


def test_seeded_generator_determinism_and_documentation_ip_ranges_only() -> None:
    """Seeded generator produces byte-identical files using only RFC 5737 doc IPs and fake actors."""
    first = generate_mission_logs(mission_id="level-01-meet-the-logs", seed=20261201)
    second = generate_mission_logs(mission_id="level-01-meet-the-logs", seed=20261201)
    other_seed = generate_mission_logs(mission_id="other-mission", seed=99999)

    assert set(first.keys()) == {"auth.log", "web.log"}
    assert first == second
    assert first["web.log"] != other_seed["web.log"]

    for files in (first, other_seed):
        for fname, content in files.items():
            assert "127.0.0.1" not in content
            ips = _IPV4_RE.findall(content)
            assert len(ips) >= 1, f"Expected synthetic doc IPs in {fname}"
            for ip_text in ips:
                assert is_documentation_ip(ip_text)
                addr = ipaddress.ip_address(ip_text)
                assert any(addr in net for net in DOCUMENTATION_NETWORKS)


def test_mission_schema_validation_and_answer_normalization_across_types(
    tmp_path: Path,
) -> None:
    """Schema enforces constraints; normalization handles text, number, choice, and ordered_list."""
    # Mission schema rejects bad filename traversal and missing choices
    with pytest.raises(ValidationError):
        MissionDefinition(
            id="bad-file-mission",
            level=1,
            title="Bad File Path",
            story="A valid story length for schema test.",
            task="A valid task description for test.",
            question_type="text",
            allowed_files=("../secret.txt",),
            allowed_commands=("ls",),
            xp=50,
            seed=10,
        )
    with pytest.raises(ValidationError):
        MissionDefinition(
            id="bad-choice-mission",
            level=1,
            title="Missing Choices",
            story="A valid story length for schema test.",
            task="A valid task description for test.",
            question_type="choice",
            choices=None,
            allowed_files=("auth.log",),
            allowed_commands=("ls",),
            xp=50,
            seed=10,
        )

    custom_key = {
        "m-text": ("text", "Credential Stuffing"),
        "m-num": ("number", 42),
        "m-choice": ("choice", "Option B"),
        "m-list": ("ordered_list", ["192.0.2.10", "198.51.100.77", "203.0.113.5"]),
    }

    assert evaluate_answer("m-text", "  credential   STUFFING ", custom_key=custom_key) is True
    assert evaluate_answer("m-text", "brute force", custom_key=custom_key) is False
    assert evaluate_answer("m-num", 42, custom_key=custom_key) is True
    assert evaluate_answer("m-num", 42.0, custom_key=custom_key) is True
    assert evaluate_answer("m-num", 41, custom_key=custom_key) is False
    assert evaluate_answer("m-choice", " option   b ", custom_key=custom_key) is True
    assert (
        evaluate_answer(
            "m-list",
            [" 192.0.2.10 ", "198.51.100.77", "203.0.113.5 "],
            custom_key=custom_key,
        )
        is True
    )
    # Ordered list must reject swapped order
    assert (
        evaluate_answer(
            "m-list",
            ["198.51.100.77", "192.0.2.10", "203.0.113.5"],
            custom_key=custom_key,
        )
        is False
    )

    # Wrong types, oversize inputs, control chars, and booleans fail validation safely
    with pytest.raises(AnswerValidationError):
        evaluate_answer("m-num", "42", custom_key=custom_key)
    with pytest.raises(AnswerValidationError):
        evaluate_answer("m-num", True, custom_key=custom_key)
    with pytest.raises(AnswerValidationError):
        evaluate_answer("m-text", ["list-not-text"], custom_key=custom_key)
    with pytest.raises(AnswerValidationError):
        evaluate_answer("m-text", "A" * 257, max_chars=256, custom_key=custom_key)
    with pytest.raises(AnswerValidationError):
        evaluate_answer("m-list", "not-a-list", custom_key=custom_key)
    with pytest.raises(AnswerValidationError):
        evaluate_answer("m-list", [str(i) for i in range(21)], max_items=20, custom_key=custom_key)


def test_answer_endpoint_oversize_wrong_type_rate_limit_no_raw_storage_and_timing(
    tmp_path: Path,
) -> None:
    """POST /game/answer rejects oversize/wrong-type, limits attempts, stores zero raw answers, and pads timing."""
    cfg = _make_settings(
        tmp_path,
        answer_max_attempts_per_minute=4,
        max_answer_chars=64,
        answer_check_min_duration_ms=20.0,
    )
    store = SQLiteEventStore(cfg.sqlite_db_path)
    app = create_app(cfg, store=store)
    client = TestClient(app, headers=_HEADERS)
    assert client.post("/game/session").status_code == 200

    # Oversize and wrong-type fail 422 without echoing canary text or consuming attempt quota
    # Use level 2 (after unlocking level 1) to test string oversize canary cleanly as well
    assert (
        client.post(
            "/game/answer",
            json={"mission_id": "level-01-meet-the-logs", "answer": 7},
        ).json()["result"]
        == "correct"
    )
    canary_oversize = "CANARY_SECRET_RAW_ANSWER_" + ("x" * 70)
    r_big = client.post(
        "/game/answer",
        json={"mission_id": "level-02-earliest-contact", "answer": canary_oversize},
    )
    assert r_big.status_code == 422
    assert canary_oversize not in r_big.text

    r_wrong_type = client.post(
        "/game/answer",
        json={"mission_id": "level-02-earliest-contact", "answer": {"bad": "object"}},
    )
    assert r_wrong_type.status_code == 422

    # Unknown mission -> 404
    r_unknown = client.post(
        "/game/answer",
        json={"mission_id": "does-not-exist", "answer": "test"},
    )
    assert r_unknown.status_code == 404

    # Both correct and incorrect have identical response keys and minimum timing floor
    t_inc_start = time.perf_counter()
    r_inc = client.post(
        "/game/answer",
        json={"mission_id": "level-02-earliest-contact", "answer": "CANARY_GUESS_NO_STORE_1"},
    )
    t_inc_ms = (time.perf_counter() - t_inc_start) * 1000.0

    t_cor_start = time.perf_counter()
    r_cor = client.post(
        "/game/answer",
        json={"mission_id": "level-02-earliest-contact", "answer": "  2026-12-01T01:05:11Z  "},
    )
    t_cor_ms = (time.perf_counter() - t_cor_start) * 1000.0

    assert r_inc.status_code == 200 and r_cor.status_code == 200
    assert set(r_inc.json().keys()) == set(r_cor.json().keys()) == {
        "mission_id",
        "result",
        "xp_earned",
        "total_xp",
        "stars_earned",
        "what_you_learned",
        "next_unlocked_level",
    }
    assert r_inc.json()["result"] == "incorrect"
    assert r_cor.json()["result"] == "correct"
    assert t_inc_ms >= 15.0 and t_cor_ms >= 15.0

    # Remaining 2 attempts hit limit -> 5th returns 429
    assert (
        client.post(
            "/game/answer",
            json={"mission_id": "level-02-earliest-contact", "answer": "192.0.2.15"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/game/answer",
            json={"mission_id": "level-02-earliest-contact", "answer": "192.0.2.16"},
        ).status_code
        == 200
    )
    r_limit = client.post(
        "/game/answer",
        json={"mission_id": "level-02-earliest-contact", "answer": "2026-12-01T01:05:11Z"},
    )
    assert r_limit.status_code == 429
    assert "retry-after" in {k.lower() for k in r_limit.headers}

    # Verify zero submitted raw answers exist in SQLite
    raw_db_text = cfg.sqlite_db_path.read_bytes().decode("latin-1", errors="ignore")
    assert "CANARY_GUESS_NO_STORE_1" not in raw_db_text
    assert canary_oversize not in raw_db_text

    # Verify per-mission isolation & sliding window reset after 60s
    _, sess2 = GameService(cfg, store).create_guest_session(client_key="127.0.0.1", now=_T0)
    for _ in range(4):
        allowed, _, _ = store.record_mission_attempt_if_allowed(
            session_hash=sess2.session_hash,
            mission_id="sample-detective-01",
            max_attempts_per_minute=4,
            now=_T0,
        )
        assert allowed is True
    blocked, retry_after, _ = store.record_mission_attempt_if_allowed(
        session_hash=sess2.session_hash,
        mission_id="sample-detective-01",
        max_attempts_per_minute=4,
        now=_T0 + timedelta(seconds=10),
    )
    assert blocked is False and retry_after >= 1
    # Separate mission quota stays untouched
    other_ok, _, _ = store.record_mission_attempt_if_allowed(
        session_hash=sess2.session_hash,
        mission_id="future-mission-02",
        max_attempts_per_minute=4,
        now=_T0 + timedelta(seconds=10),
    )
    assert other_ok is True
    # Original mission unlocks cleanly after the 60s window passes
    after_window_ok, _, _ = store.record_mission_attempt_if_allowed(
        session_hash=sess2.session_hash,
        mission_id="sample-detective-01",
        max_attempts_per_minute=4,
        now=_T0 + timedelta(seconds=61),
    )
    assert after_window_ok is True
