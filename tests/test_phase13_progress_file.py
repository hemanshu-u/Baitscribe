"""Comprehensive backend tests for Phase 13: export, strict import, unverified separation, demo saves, and leak checks."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ai_service.app import create_app
from config import GameSettings, SentinelSettings
from game.answer_key import _ANSWER_KEY
from game.missions import list_raw_missions_ordered
from storage.sqlite_store import SQLiteEventStore

_HEADERS = {"X-Sentinel-Request": "1"}


def _make_settings(tmp_path: Path, **game_overrides: object) -> SentinelSettings:
    return SentinelSettings(
        _env_file=None,
        sqlite_db_path=tmp_path / "phase13.db",
        logs_dir=tmp_path / "logs",
        game=GameSettings(**game_overrides),
    )


def _new_guest(app) -> TestClient:
    c = TestClient(app, headers=_HEADERS)
    assert c.post("/game/session").status_code == 200
    return c


def _solve(client: TestClient, mission_id: str) -> dict[str, object]:
    r = client.post(
        "/game/answer",
        json={"mission_id": mission_id, "answer": _ANSWER_KEY[mission_id].expected},
    )
    assert r.status_code == 200 and r.json()["result"] == "correct"
    return r.json()


def test_export_contains_no_sensitive_fields_and_round_trips_as_unverified(
    tmp_path: Path,
) -> None:
    """GET /game/export excludes tokens/hashes/timestamps/answers/commands and imports cleanly as UNVERIFIED."""
    cfg = _make_settings(tmp_path, answer_check_min_duration_ms=0.0)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))

    g1 = _new_guest(app)
    cookie_g1 = g1.cookies[cfg.game.cookie_name]
    g1.post("/game/terminal", json={"mission_id": "level-01-meet-the-logs", "command": "grep CANARY_TERM auth.log"})
    _solve(g1, "level-01-meet-the-logs")
    _solve(g1, "level-02-earliest-contact")
    g1.post("/game/hint", json={"mission_id": "level-03-latest-access"})
    _solve(g1, "level-03-latest-access")

    exp_resp = g1.get("/game/export")
    assert exp_resp.status_code == 200
    assert "no-store" in exp_resp.headers.get("cache-control", "")
    exported = exp_resp.json()

    assert set(exported.keys()) == {"format_version", "game_id", "total_xp", "levels"}
    assert exported["format_version"] == 1
    assert exported["game_id"] == "baitscribe-soc-detective"
    assert exported["total_xp"] == 300
    assert len(exported["levels"]) == 3
    for lvl in exported["levels"]:
        assert set(lvl.keys()) == {"mission_id", "completed", "best_stars", "hints_used"}

    exp_text = exp_resp.text
    assert cookie_g1 not in exp_text
    assert "CANARY_TERM" not in exp_text
    assert "session" not in exp_text.lower()
    assert "created_at" not in exp_text.lower()
    assert "expires_at" not in exp_text.lower()
    assert "2026-" not in exp_text  # zero timestamps or text answers in export

    # Import into brand-new Guest 2 -> strictly UNVERIFIED, zero verified XP!
    g2 = _new_guest(app)
    imp_resp = g2.post(
        "/game/import",
        content=exp_text,
        headers={**_HEADERS, "Content-Type": "application/json"},
    )
    assert imp_resp.status_code == 200
    assert "no-store" in imp_resp.headers.get("cache-control", "")
    imp = imp_resp.json()
    assert imp["verification_status"] == "unverified"
    assert imp["imported_levels_count"] == 3
    assert imp["skipped_verified_count"] == 0
    assert imp["unverified_unlocked_level"] == 4
    assert imp["effective_unlocked_level"] == 4
    assert imp["verified_total_xp"] == 0
    assert imp["unverified_total_xp"] == 300

    p2 = g2.get("/game/progress").json()
    assert p2["total_xp"] == 0
    assert p2["verified_total_xp"] == 0
    assert p2["unverified_total_xp"] == 300
    assert p2["completed_levels"] == []
    assert p2["unverified_completed_levels"] == [1, 2, 3]
    assert p2["current_unlocked_level"] == 4
    assert p2["has_unverified_progress"] is True

    # Guest 2 can now play Level 4 legitimately and earn verified XP for Level 4 only!
    s4 = _solve(g2, "level-04-case-insensitive-failures")
    assert s4["xp_earned"] == 105
    p2_after = g2.get("/game/progress").json()
    assert p2_after["verified_total_xp"] == 105
    assert p2_after["unverified_total_xp"] == 300
    assert p2_after["completed_levels"] == [4]
    assert p2_after["unverified_completed_levels"] == [1, 2, 3]

    # Solving unverified Level 1 later promotes it out of unverified cleanly (no double-count)
    _solve(g2, "level-01-meet-the-logs")
    p2_promo = g2.get("/game/progress").json()
    assert p2_promo["verified_total_xp"] == 205
    assert p2_promo["unverified_total_xp"] == 200
    assert p2_promo["completed_levels"] == [1, 4]
    assert p2_promo["unverified_completed_levels"] == [2, 3]


def _base_valid_file() -> dict[str, object]:
    return {
        "format_version": 1,
        "game_id": "baitscribe-soc-detective",
        "total_xp": 200,
        "levels": [
            {"mission_id": "level-01-meet-the-logs", "completed": True, "best_stars": 3, "hints_used": 0},
            {"mission_id": "level-02-earliest-contact", "completed": True, "best_stars": 2, "hints_used": 1},
        ],
    }


@pytest.mark.parametrize(
    "bad_raw, expected_status",
    [
        (b"", 400),
        (b"not json CANARY_RAW_VALUE", 400),
        (b"\xff\xfe\xfd", 400),
        (b"[]", 400),
        (json.dumps({**_base_valid_file(), "format_version": 2}).encode(), 400),
        (json.dumps({**_base_valid_file(), "format_version": True}).encode(), 400),
        (json.dumps({**_base_valid_file(), "format_version": "1"}).encode(), 400),
        (json.dumps({**_base_valid_file(), "game_id": "wrong-game"}).encode(), 400),
        (json.dumps({**_base_valid_file(), "extra_top": "CANARY_EXTRA"}).encode(), 400),
        (json.dumps({**_base_valid_file(), "total_xp": -10}).encode(), 400),
        (json.dumps({**_base_valid_file(), "total_xp": 99999}).encode(), 400),
        (json.dumps({**_base_valid_file(), "total_xp": 201}).encode(), 400),
        (json.dumps({**_base_valid_file(), "total_xp": True}).encode(), 400),
        (json.dumps({**_base_valid_file(), "total_xp": "200"}).encode(), 400),
        (json.dumps({**_base_valid_file(), "levels": {}}).encode(), 400),
        # Unknown mission ID
        (json.dumps({**_base_valid_file(), "levels": [{"mission_id": "unknown-99-CANARY", "completed": True, "best_stars": 3, "hints_used": 0}]}).encode(), 400),
        # Duplicate mission ID
        (json.dumps({**_base_valid_file(), "levels": [
            {"mission_id": "level-01-meet-the-logs", "completed": True, "best_stars": 3, "hints_used": 0},
            {"mission_id": "level-01-meet-the-logs", "completed": True, "best_stars": 3, "hints_used": 0},
        ]}).encode(), 400),
        # Completion gap (Level 1 + Level 3 without Level 2)
        (json.dumps({**_base_valid_file(), "total_xp": 200, "levels": [
            {"mission_id": "level-01-meet-the-logs", "completed": True, "best_stars": 3, "hints_used": 0},
            {"mission_id": "level-03-latest-access", "completed": True, "best_stars": 3, "hints_used": 0},
        ]}).encode(), 400),
        # Starts at Level 2 (skips Level 1)
        (json.dumps({**_base_valid_file(), "total_xp": 100, "levels": [
            {"mission_id": "level-02-earliest-contact", "completed": True, "best_stars": 3, "hints_used": 0},
        ]}).encode(), 400),
        # Stars above 3 / negative / on incomplete level
        (json.dumps({**_base_valid_file(), "levels": [{"mission_id": "level-01-meet-the-logs", "completed": True, "best_stars": 4, "hints_used": 0}], "total_xp": 100}).encode(), 400),
        (json.dumps({**_base_valid_file(), "levels": [{"mission_id": "level-01-meet-the-logs", "completed": True, "best_stars": -1, "hints_used": 0}], "total_xp": 100}).encode(), 400),
        (json.dumps({**_base_valid_file(), "levels": [{"mission_id": "level-01-meet-the-logs", "completed": False, "best_stars": 1, "hints_used": 0}], "total_xp": 0}).encode(), 400),
        # Hints out of bounds
        (json.dumps({**_base_valid_file(), "levels": [{"mission_id": "level-01-meet-the-logs", "completed": True, "best_stars": 1, "hints_used": 4}], "total_xp": 100}).encode(), 400),
        # Extra field inside level entry
        (json.dumps({**_base_valid_file(), "levels": [{"mission_id": "level-01-meet-the-logs", "completed": True, "best_stars": 3, "hints_used": 0, "answer": "CANARY_ANS"}], "total_xp": 100}).encode(), 400),
        # completed int instead of bool
        (json.dumps({**_base_valid_file(), "levels": [{"mission_id": "level-01-meet-the-logs", "completed": 1, "best_stars": 3, "hints_used": 0}], "total_xp": 100}).encode(), 400),
        # Duplicate JSON key
        (b'{"format_version":1,"format_version":1,"game_id":"baitscribe-soc-detective","total_xp":0,"levels":[]}', 400),
        # Non-finite NaN constant
        (b'{"format_version":1,"game_id":"baitscribe-soc-detective","total_xp":NaN,"levels":[]}', 400),
        # Oversize (>16 KB)
        (b'{"pad":"' + (b"A" * 17000) + b'"}', 413),
    ],
)
def test_import_rejects_bad_files_without_echoing_content(
    tmp_path: Path, bad_raw: bytes, expected_status: int
) -> None:
    """Every malformed, tampered, duplicate, gapped, or oversize import fails cleanly with zero echo."""
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = _new_guest(app)

    resp = client.post(
        "/game/import",
        content=bad_raw,
        headers={**_HEADERS, "Content-Type": "application/json"},
    )
    assert resp.status_code == expected_status
    for canary in ("CANARY_RAW_VALUE", "CANARY_EXTRA", "unknown-99-CANARY", "CANARY_ANS", "AAAA"):
        assert canary not in resp.text
    assert client.get("/game/progress").json()["current_unlocked_level"] == 1


def test_import_never_overwrites_verified_progress_and_guests_stay_isolated(
    tmp_path: Path,
) -> None:
    """Verified progress and XP stay untouched on import; smaller re-imports never lower unlocks."""
    cfg = _make_settings(tmp_path, answer_check_min_duration_ms=0.0)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))

    g1 = _new_guest(app)
    g2 = _new_guest(app)
    _solve(g1, "level-01-meet-the-logs")  # 100 XP, 3 stars
    _solve(g1, "level-02-earliest-contact")  # 100 XP, 3 stars

    # Import claims Level 1 (1 star) & Level 2 (0 stars) & Level 3 (2 stars)
    tampered = {
        "format_version": 1,
        "game_id": "baitscribe-soc-detective",
        "total_xp": 300,
        "levels": [
            {"mission_id": "level-01-meet-the-logs", "completed": True, "best_stars": 1, "hints_used": 3},
            {"mission_id": "level-02-earliest-contact", "completed": True, "best_stars": 0, "hints_used": 3},
            {"mission_id": "level-03-latest-access", "completed": True, "best_stars": 2, "hints_used": 1},
        ],
    }
    imp = g1.post(
        "/game/import",
        content=json.dumps(tampered),
        headers={**_HEADERS, "Content-Type": "application/json"},
    ).json()
    assert imp["skipped_verified_count"] == 2
    assert imp["imported_levels_count"] == 1
    assert imp["verified_total_xp"] == 200
    assert imp["unverified_total_xp"] == 100

    p1 = g1.get("/game/progress").json()
    assert p1["levels"][0]["completed"] is True and p1["levels"][0]["best_stars"] == 3
    assert p1["levels"][1]["completed"] is True and p1["levels"][1]["best_stars"] == 3
    assert p1["levels"][2]["completed"] is False and p1["levels"][2]["unverified_completed"] is True

    # Smaller import never lowers unlocks
    smaller = {"format_version": 1, "game_id": "baitscribe-soc-detective", "total_xp": 0, "levels": []}
    g1.post("/game/import", content=json.dumps(smaller), headers={**_HEADERS, "Content-Type": "application/json"})
    assert g1.get("/game/progress").json()["current_unlocked_level"] == 4

    # Guest 2 remains completely isolated
    p2 = g2.get("/game/progress").json()
    assert p2["current_unlocked_level"] == 1
    assert p2["verified_total_xp"] == 0
    assert p2["unverified_total_xp"] == 0


def test_demo_saves_rate_limits_security_and_zero_answer_leaks(tmp_path: Path) -> None:
    """All 5 built-in Act demo saves pass strict import validation and contain zero answers; rate limits hold."""
    cfg = _make_settings(
        tmp_path,
        progress_export_rate_limit_per_minute=2,
        progress_import_rate_limit_per_minute=5,
    )
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))

    # Auth / CSRF / Host checks
    unauth = TestClient(app, headers=_HEADERS)
    assert unauth.get("/game/export").status_code == 401
    assert unauth.get("/game/demo-saves").status_code == 401
    assert unauth.post("/game/import", content="{}").status_code == 401
    no_csrf = TestClient(app)
    assert no_csrf.post("/game/import", content="{}").status_code == 403

    client = _new_guest(app)
    ds_resp = client.get("/game/demo-saves")
    assert ds_resp.status_code == 200
    assert "no-store" in ds_resp.headers.get("cache-control", "")
    saves = ds_resp.json()["saves"]
    assert [s["opens_level"] for s in saves] == [1, 11, 21, 31, 41]
    assert all(s["unverified"] is True for s in saves)

    # Every built-in demo save passes strict POST /game/import validation
    for save in saves:
        r_imp = client.post(
            "/game/import",
            content=json.dumps(save["progress_file"]),
            headers={**_HEADERS, "Content-Type": "application/json"},
        )
        assert r_imp.status_code == 200
        assert r_imp.json()["verification_status"] == "unverified"
        assert r_imp.json()["verified_total_xp"] == 0

    # 6th import hits 429 with Retry-After
    r_imp_lim = client.post(
        "/game/import",
        content=json.dumps(saves[0]["progress_file"]),
        headers={**_HEADERS, "Content-Type": "application/json"},
    )
    assert r_imp_lim.status_code == 429
    assert "retry-after" in {k.lower() for k in r_imp_lim.headers}

    # Export rate limit (2/min -> 3rd returns 429)
    assert client.get("/game/export").status_code == 200
    assert client.get("/game/export").status_code == 200
    r_exp_lim = client.get("/game/export")
    assert r_exp_lim.status_code == 429
    assert "retry-after" in {k.lower() for k in r_exp_lim.headers}

    # Zero text answers inside demo saves or export
    joined = (ds_resp.text + "\n" + client.get("/game/missions").text).lower()
    for mid, rec in _ANSWER_KEY.items():
        if rec.question_type == "text":
            assert str(rec.expected).lower() not in joined, f"Leaked text answer for {mid}"


def test_level_1_allows_all_safe_sandbox_commands_and_recommends_subset(
    tmp_path: Path,
) -> None:
    """Players are never restricted to a mission's recommended command subset; shell stays blocked."""
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = _new_guest(app)

    # Level 1 recommends only help/ls/cat/head/tail/grep/wc, yet cut/sort/uniq all work cleanly
    r_pipe = client.post(
        "/game/terminal",
        json={
            "mission_id": "level-01-meet-the-logs",
            "command": 'grep "Failed password" auth.log | cut -d " " -f 1 | sort | uniq -c',
        },
    )
    assert r_pipe.status_code == 200
    assert r_pipe.json()["ok"] is True
    assert len(r_pipe.json()["output"].strip()) > 0

    # help labels recommended vs extra log & simulated lab commands clearly
    r_help = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "help"},
    )
    assert r_help.status_code == 200
    h_out = r_help.json()["output"]
    assert "Recommended for this mission:" in h_out
    assert "More log analysis commands" in h_out
    assert "Simulated read-only lab commands:" in h_out
    assert "cut" in h_out and "sort" in h_out and "uniq" in h_out
    assert "systemctl" in h_out and "ls" in h_out

    # Realistic fake read-only lab commands work cleanly without touching the host
    for cmd, expected_sub in (
        ("ls -ltr", "-rw-r--r--"),
        ("ls -lh", "auth.log"),
        ("pwd", "/home/detective/lab"),
        ("whoami", "detective"),
        ("id", "uid=1001"),
        ("uname -a", "6.8.0-virtual"),
        ("systemctl", "sshd.service"),
        ("systemctl status sshd", "active (running)"),
        ("ps aux", "fake_cloud_api.py"),
        ("ip a", "192.0.2.10/24"),
        ("echo hello lab", "hello lab"),
        ("file auth.log", "ASCII text"),
    ):
        rs = client.post(
            "/game/terminal",
            json={"mission_id": "level-01-meet-the-logs", "command": cmd},
        )
        assert rs.status_code == 200
        assert rs.json()["ok"] is True, f"{cmd} failed: {rs.json()}"
        assert expected_sub in rs.json()["output"], f"{cmd} missing {expected_sub}"

    # Fake Kali-style root switching, cd navigation, and read-only tools (zero real host/net access)
    for cmd, expected_sub in (
        ("sudo su", "fake root session"),
        ("sudo id", "uid=0(root)"),
        ("sudo whoami", "root"),
        ("sudo ls -ltr", "-rw-r--r--"),
        ("su -", "fake root login shell (/root)"),
        ("exit", "Returned to detective"),
        ("lsb_release -a", "Kali"),
        ("neofetch", "BaitScribe"),
        ("nmap 192.0.2.10", "SIMULATED"),
        ("ping 192.0.2.10", "SIMULATED"),
        ("touch fake.txt", "read-only in-memory lab"),
        ("which grep", "/usr/bin/grep"),
    ):
        rk = client.post(
            "/game/terminal",
            json={"mission_id": "level-01-meet-the-logs", "command": cmd},
        )
        assert rk.status_code == 200
        assert rk.json()["ok"] is True, f"{cmd} failed: {rk.json()}"
        assert expected_sub in rk.json()["output"], f"{cmd} missing {expected_sub}"

    # cd .. succeeds inside simulated virtual directory tree
    r_cd = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "cd .."},
    )
    assert r_cd.json()["ok"] is True

    # Unknown fake directory fails cleanly
    r_cd_bad = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "cd /does_not_exist"},
    )
    assert r_cd_bad.json()["ok"] is False

    # Typo / unknown command points to help
    r_typo = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "cat auth.log | wc-1"},
    )
    assert r_typo.json()["ok"] is False
    assert "Type 'help'" in r_typo.json()["output"]

    # Globbing error points user to fixed text / quotes
    r_glob = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "grep failed* auth.log"},
    )
    assert r_glob.json()["ok"] is False
    assert 'grep "failed" auth.log' in r_glob.json()["output"]

    # Real OS/shell commands remain strictly blocked even under sudo (fresh guest avoids 30/min limit)
    client_blocked = _new_guest(app)
    for bad in (
        "rm -rf /",
        "sudo rm -rf /",
        "python -c '1'",
        "sudo python -c '1'",
        "bash",
        "sudo bash",
        "cat /etc/passwd",
        "sudo cat /etc/passwd",
        "cat ../game/answer_key.py",
    ):
        rb = client_blocked.post(
            "/game/terminal",
            json={"mission_id": "level-01-meet-the-logs", "command": bad},
        )
        assert rb.status_code == 200
        assert rb.json()["ok"] is False
