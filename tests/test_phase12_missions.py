"""Comprehensive Phase 12 tests: Part A terminal fixes, 50-level campaign, progression, XP/stars/hints, and full terminal walkthrough."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ai_service.app import create_app
from ai_service.mitre import MITRE_TECHNIQUES
from config import GameSettings, SentinelSettings
from game.answer_key import (
    _ANSWER_KEY,
    compute_mission_stars,
    normalize_text_answer,
)
from game.generator import DOCUMENTATION_NETWORKS, generate_mission_logs, is_documentation_ip
from game.missions import (
    MAX_POSSIBLE_XP,
    TOTAL_MISSION_COUNT,
    get_mission_definition,
    list_raw_missions_ordered,
)
from game.sessions import GameService, TerminalRateLimitError
from storage.sqlite_store import SQLiteEventStore

_HEADERS = {"X-Sentinel-Request": "1"}
_T0 = datetime(2026, 12, 26, 15, 0, 0, tzinfo=timezone.utc)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_NUMBER_WORDS: dict[int, tuple[str, ...]] = {
    3: ("three",),
    4: ("four",),
    5: ("five",),
    6: ("six",),
    7: ("seven",),
    9: ("nine",),
    11: ("eleven",),
    14: ("fourteen",),
    58214: ("58214",),
}


def _make_settings(tmp_path: Path, **game_overrides: object) -> SentinelSettings:
    return SentinelSettings(
        _env_file=None,
        sqlite_db_path=tmp_path / "phase12_game.db",
        logs_dir=tmp_path / "logs",
        game=GameSettings(**game_overrides),
    )


def _new_guest(app) -> TestClient:
    c = TestClient(app, headers=_HEADERS)
    r = c.post("/game/session")
    assert r.status_code == 200
    return c


def _solve_level(client: TestClient, mission_id: str) -> dict[str, object]:
    ans = _ANSWER_KEY[mission_id].expected
    r = client.post("/game/answer", json={"mission_id": mission_id, "answer": ans})
    assert r.status_code == 200
    body = r.json()
    assert body["result"] == "correct"
    return body


def test_part_a_per_mission_and_generous_session_command_caps(tmp_path: Path) -> None:
    """Part A #1: Enforce 150 per-mission default & generous session cap >= 50 * 150."""
    defaults = GameSettings()
    assert defaults.terminal_max_commands_per_mission == 150
    assert defaults.terminal_max_total_commands_per_session == 8000
    assert defaults.terminal_max_total_commands_per_session >= TOTAL_MISSION_COUNT * 150

    cfg = _make_settings(
        tmp_path,
        terminal_max_commands_per_mission=3,
        terminal_max_commands_per_minute=100,
        terminal_max_total_commands_per_session=50,
        answer_check_min_duration_ms=0.0,
    )
    store = SQLiteEventStore(cfg.sqlite_db_path)
    app = create_app(cfg, store=store)
    client = _new_guest(app)

    # Exhaust mission 1 cap (3 commands)
    for _ in range(3):
        ok_resp = client.post(
            "/game/terminal",
            json={"mission_id": "level-01-meet-the-logs", "command": "ls"},
        )
        assert ok_resp.status_code == 200 and ok_resp.json()["ok"] is True

    capped = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "ls"},
    )
    assert capped.status_code == 429
    assert "mission" in capped.json()["detail"].lower()
    assert "retry-after" in {k.lower() for k in capped.headers}

    # Solve Level 1 -> Level 2 has its own fresh per-mission command budget!
    _solve_level(client, "level-01-meet-the-logs")
    lvl2_resp = client.post(
        "/game/terminal",
        json={"mission_id": "level-02-earliest-contact", "command": "ls"},
    )
    assert lvl2_resp.status_code == 200 and lvl2_resp.json()["ok"] is True


def test_part_a_quoted_special_characters_and_mixed_auth_shapes(tmp_path: Path) -> None:
    """Part A #2 & #3: Quoted ;, ' OR 1=1, |, ../, $(x) match cleanly; mixed auth lines stay solvable."""
    cfg = _make_settings(
        tmp_path,
        terminal_max_commands_per_minute=100,
        answer_check_min_duration_ms=0.0,
    )
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = _new_guest(app)

    # Test directly against Level 22 (SQLi + O'Brien) and custom logs via GameService
    svc = GameService(cfg, SQLiteEventStore(cfg.sqlite_db_path))
    _, sess = svc.create_guest_session(client_key="127.0.0.1", now=_T0)
    custom_m = get_mission_definition("level-01-meet-the-logs")
    assert custom_m is not None
    # Use a mission permitting grep and api/web logs on custom_files
    grep_m = custom_m.model_copy(
        update={
            "allowed_files": ("web.log", "api.log"),
            "allowed_commands": ("help", "ls", "grep", "cut", "sort", "uniq", "wc"),
        }
    )
    test_files = {
        "web.log": (
            '192.0.2.10 "GET /users?q=\' OR 1=1;-- HTTP/1.1" 500\n'
            '192.0.2.11 "GET /files?p=../../etc/passwd HTTP/1.1" 403\n'
        ),
        "api.log": (
            '{"q":"a;b"}\n'
            '{"q":"a|b"}\n'
            '{"q":"$(x)"}\n'
        ),
    }

    for cmd, file_expected in [
        ('grep "a;b" api.log', "a;b"),
        ('grep "\' OR 1=1" web.log', "' OR 1=1"),
        ('grep "a|b" api.log', "a|b"),
        ('grep "../" web.log', "../"),
        ('grep "$(x)" api.log', "$(x)"),
    ]:
        res = svc.run_terminal_command(
            session=sess,
            mission_id=grep_m.id,
            command=cmd,
            custom_mission=grep_m,
            custom_files=test_files,
            now=_T0,
        )
        assert res.ok is True, f"Expected quoted command to succeed: {cmd} -> {res.output}"
        assert file_expected in res.output

    # Unquoted variants remain strictly blocked
    for bad_cmd in ("ls; cat web.log", "grep $(x) api.log", "grep a|b api.log"):
        bad_res = svc.run_terminal_command(
            session=sess,
            mission_id=grep_m.id,
            command=bad_cmd,
            custom_mission=grep_m,
            custom_files=test_files,
            now=_T0,
        )
        assert bad_res.ok is False

    # Unlock Level 12 cleanly and verify mixed 'invalid user' vs regular 'for admin' shapes
    ordered = list_raw_missions_ordered()
    for m in ordered:
        if m.level >= 12:
            break
        _solve_level(client, m.id)

    raw_auth = client.post(
        "/game/terminal",
        json={"mission_id": "level-12-find-brute-forcer", "command": "cat auth.log"},
    ).json()["output"]
    assert "Failed password for invalid user sysadmin" in raw_auth
    assert "Failed password for admin from 198.51.100.84" in raw_auth
    # Solvable both by direct per-IP grep count AND by separate cut filters
    r_tot = client.post(
        "/game/terminal",
        json={"mission_id": "level-12-find-brute-forcer", "command": 'grep "Failed password" auth.log | grep -c "198.51.100.84"'},
    )
    assert r_tot.json()["output"] == "8"


def test_part_b_50_levels_structure_unique_seeds_and_doc_ip_audit() -> None:
    """Verify all 50 levels (Acts I-V), unique seeds/IDs, verified MITRE refs, and RFC 5737 IPs only."""
    ordered = list_raw_missions_ordered()
    assert len(ordered) == 50 == TOTAL_MISSION_COUNT
    assert [m.level for m in ordered] == list(range(1, 51))
    assert len({m.id for m in ordered}) == 50
    assert len({m.seed for m in ordered}) == 50
    assert set(_ANSWER_KEY.keys()) == {m.id for m in ordered}
    assert MAX_POSSIBLE_XP == sum(m.xp for m in ordered)

    for m in ordered:
        assert len(m.hints) == 3
        assert [h.tier for h in m.hints] == [1, 2, 3]
        assert len(m.what_you_learned) >= 15

        first = generate_mission_logs(mission_id=m.id, seed=m.seed)
        second = generate_mission_logs(mission_id=m.id, seed=m.seed)
        assert first == second
        assert set(m.allowed_files).issubset(set(first.keys()))
        for fname, content in first.items():
            assert "127.0.0.1" not in content
            for ip_text in _IPV4_RE.findall(content):
                assert is_documentation_ip(ip_text)
                addr = ipaddress.ip_address(ip_text)
                assert any(addr in net for net in DOCUMENTATION_NETWORKS), f"{m.id}/{fname}: {ip_text}"

    # Verify MITRE IDs appearing in final verdict missions exist cleanly in verified MITRE_TECHNIQUES
    l45 = get_mission_definition("level-45-verdict-cmd-injection")
    l48 = get_mission_definition("level-48-verdict-sqli-leak")
    l50 = get_mission_definition("level-50-master-final-verdict")
    assert l45 and l48 and l50
    assert f"{MITRE_TECHNIQUES['command_injection'].mitre_id} - {MITRE_TECHNIQUES['command_injection'].mitre_name}" in l45.choice_questions[1].options
    assert f"{MITRE_TECHNIQUES['sql_injection'].mitre_id} - {MITRE_TECHNIQUES['sql_injection'].mitre_name}" in l48.choice_questions[1].options
    assert f"{MITRE_TECHNIQUES['metadata_probing'].mitre_id} - {MITRE_TECHNIQUES['metadata_probing'].mitre_name}" in l50.choice_questions[1].options


def test_part_d_hints_never_contain_answers_and_missions_file_is_clean() -> None:
    """Every hint of every level (150 total) never contains its answer or normalized forms."""
    missions_src = (
        Path(__file__).resolve().parent.parent / "game" / "missions.py"
    ).read_text(encoding="utf-8")
    src_norm = normalize_text_answer(missions_src)

    for m in list_raw_missions_ordered():
        rec = _ANSWER_KEY[m.id]
        expected = rec.expected

        if rec.question_type == "text":
            raw_ans = str(expected)
            norm_ans = normalize_text_answer(raw_ans)
            assert raw_ans not in missions_src, f"missions.py leaks text answer for {m.id}"
            assert norm_ans not in src_norm, f"missions.py leaks norm answer for {m.id}"
            for h in m.hints:
                h_norm = normalize_text_answer(h.text)
                assert norm_ans not in h_norm, f"{m.id} hint {h.tier} leaks answer {raw_ans!r}"

        elif rec.question_type == "number":
            num_val = int(expected)
            words = _NUMBER_WORDS.get(num_val, (str(num_val),))
            for h in m.hints:
                h_low = h.text.casefold()
                assert not re.search(rf"\b{num_val}\b", h_low), (
                    f"{m.id} hint {h.tier} leaks number {num_val}"
                )
                for w in words:
                    assert not re.search(rf"\b{re.escape(w)}\b", h_low), (
                        f"{m.id} hint {h.tier} leaks word {w!r}"
                    )

        elif rec.question_type == "ordered_list":
            seq = list(expected)
            seq_comma = ", ".join(seq).casefold()
            seq_bracket = repr(seq).casefold()
            assert seq_comma not in src_norm
            assert seq_bracket not in src_norm
            for h in m.hints:
                h_norm = normalize_text_answer(h.text)
                assert seq_comma not in h_norm
                for item in seq:
                    assert normalize_text_answer(item) not in h_norm, (
                        f"{m.id} hint {h.tier} leaks sequence item {item!r}"
                    )

        elif rec.question_type == "choice":
            expected_list = list(expected) if isinstance(expected, (list, tuple)) else [str(expected)]
            for h in m.hints:
                h_norm = normalize_text_answer(h.text)
                for exp_choice in expected_list:
                    exp_norm = normalize_text_answer(exp_choice)
                    assert exp_norm not in h_norm
                    # Check distinguishing MITRE code or leading prefix does not leak in hint
                    leading_clause = exp_norm.split(";")[0].split(" - ")[0].strip()
                    if len(leading_clause) >= 6:
                        assert leading_clause not in h_norm, (
                            f"{m.id} hint {h.tier} leaks choice clause {leading_clause!r}"
                        )


def test_part_d_progressive_unlock_guards_across_all_endpoints(tmp_path: Path) -> None:
    """Locked levels return identical generic 403 on GET, answer, terminal, and hint."""
    cfg = _make_settings(tmp_path, answer_check_min_duration_ms=0.0)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = _new_guest(app)

    cat_resp = client.get("/game/missions").json()["missions"]
    assert len(cat_resp) == 50
    assert cat_resp[0]["unlocked"] is True and cat_resp[0]["story"] is not None
    for locked_item in cat_resp[1:]:
        assert locked_item["unlocked"] is False
        assert locked_item["story"] is None
        assert locked_item["task"] is None
        assert locked_item["choices"] is None
        assert locked_item["choice_questions"] is None
        assert locked_item["allowed_files"] == []
        assert locked_item["allowed_commands"] == []
        assert "Locked" in locked_item["title"]

    locked_ids = (
        "level-02-earliest-contact",
        "level-16-did-they-get-in",
        "level-22-sql-injection",
        "level-50-master-final-verdict",
    )
    seen_403_msgs: set[str] = set()
    for mid in locked_ids:
        r_get = client.get(f"/game/missions/{mid}")
        # Out-of-order right answer, wrong answer, and malformed type must all return identical 403 (zero type leak!)
        r_ans_ok = client.post("/game/answer", json={"mission_id": mid, "answer": _ANSWER_KEY[mid].expected})
        r_ans_bad_type = client.post("/game/answer", json={"mission_id": mid, "answer": {"probe": True}})
        r_term = client.post("/game/terminal", json={"mission_id": mid, "command": "ls"})
        r_hint = client.post("/game/hint", json={"mission_id": mid})
        for resp in (r_get, r_ans_ok, r_ans_bad_type, r_term, r_hint):
            assert resp.status_code == 403
            seen_403_msgs.add(resp.json()["detail"])

    assert seen_403_msgs == {"Mission is locked. Complete previous levels first."}
    assert client.get("/game/progress").json()["current_unlocked_level"] == 1


def test_part_d_hints_tiers_stars_best_result_and_xp_invariants(tmp_path: Path) -> None:
    """Hints reveal 1->2->3 sequentially, lower stars cleanly without lowering XP, and retain best stars."""
    assert compute_mission_stars(hints_revealed=0, wrong_attempts=0) == 3
    assert compute_mission_stars(hints_revealed=1, wrong_attempts=0) == 2
    assert compute_mission_stars(hints_revealed=0, wrong_attempts=2) == 2
    assert compute_mission_stars(hints_revealed=1, wrong_attempts=1) == 2
    assert compute_mission_stars(hints_revealed=3, wrong_attempts=0) == 1
    assert compute_mission_stars(hints_revealed=0, wrong_attempts=3) == 1

    cfg = _make_settings(tmp_path, answer_check_min_duration_ms=0.0)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))

    # Case 1: 0 hints, 0 wrong -> 3 stars + full XP (100)
    c1 = _new_guest(app)
    r1 = _solve_level(c1, "level-01-meet-the-logs")
    assert r1["stars_earned"] == 3
    assert r1["xp_earned"] == 100
    assert r1["total_xp"] == 100
    assert r1["next_unlocked_level"] == 2
    assert len(r1["what_you_learned"]) >= 15

    # Now reveal hints AFTER already getting 3 stars and replay -> best_stars MUST stay 3 and xp_earned == 0
    h1 = c1.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"}).json()
    h2 = c1.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"}).json()
    h3 = c1.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"}).json()
    h4 = c1.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"}).json()
    assert (h1["tier"], h1["hints_revealed"], h1["remaining_hints"], h1["all_hints_revealed"]) == (1, 1, 2, False)
    assert (h2["tier"], h2["hints_revealed"], h2["remaining_hints"], h2["all_hints_revealed"]) == (2, 2, 1, False)
    assert (h3["tier"], h3["hints_revealed"], h3["remaining_hints"], h3["all_hints_revealed"]) == (3, 3, 0, True)
    assert (h4["tier"], h4["hint"], h4["hints_revealed"], h4["all_hints_revealed"]) == (None, None, 3, True)

    replay = _solve_level(c1, "level-01-meet-the-logs")
    assert replay["xp_earned"] == 0
    assert replay["total_xp"] == 100
    assert replay["stars_earned"] == 3

    # Case 2: 1 hint -> 2 stars, FULL 100 XP (hints never reduce XP!)
    c2 = _new_guest(app)
    assert c2.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"}).status_code == 200
    # Tier 2 only unrevealed hint returns alone; never includes Tier 1 or Tier 3 text
    m1_def = get_mission_definition("level-01-meet-the-logs")
    assert m1_def is not None
    r_hint2 = c2.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"}).json()
    assert r_hint2["tier"] == 2
    assert r_hint2["hint"] == m1_def.hints[1].text
    assert m1_def.hints[0].text not in r_hint2["hint"]
    assert m1_def.hints[2].text not in r_hint2["hint"]
    # Wait: reveal 2 hints before solving -> 2 hints = 2 stars, 100 XP
    r2 = _solve_level(c2, "level-01-meet-the-logs")
    assert r2["stars_earned"] == 2
    assert r2["xp_earned"] == 100

    # Case 3: 3 hints -> 1 star, STILL FULL 100 XP
    c3 = _new_guest(app)
    for _ in range(3):
        c3.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"})
    r3 = _solve_level(c3, "level-01-meet-the-logs")
    assert r3["stars_earned"] == 1
    assert r3["xp_earned"] == 100


def test_part_d_duplicate_and_concurrent_xp_claims_are_atomic(tmp_path: Path) -> None:
    """Concurrent identical correct answers for one level grant XP strictly once."""
    cfg = _make_settings(
        tmp_path,
        answer_max_attempts_per_minute=30,
        answer_check_min_duration_ms=0.0,
    )
    store = SQLiteEventStore(cfg.sqlite_db_path)
    app = create_app(cfg, store=store)
    client = _new_guest(app)
    cookie_val = client.cookies[cfg.game.cookie_name]

    def _worker(_idx: int) -> dict[str, object]:
        worker_client = TestClient(app, headers=_HEADERS)
        worker_client.cookies.set(cfg.game.cookie_name, cookie_val)
        resp = worker_client.post(
            "/game/answer",
            json={"mission_id": "level-01-meet-the-logs", "answer": 7},
        )
        assert resp.status_code == 200
        return resp.json()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_worker, range(8)))

    xp_gains = [int(item["xp_earned"]) for item in results]
    assert sum(1 for xp in xp_gains if xp == 100) == 1
    assert sum(1 for xp in xp_gains if xp == 0) == 7
    assert sum(xp_gains) == 100

    prog = client.get("/game/progress").json()
    assert prog["total_xp"] == 100
    assert prog["completed_levels"] == [1]
    assert prog["current_unlocked_level"] == 2


def test_part_d_progress_isolation_delete_wipe_middleware_and_no_raw_storage(
    tmp_path: Path,
) -> None:
    """Two guests have isolated progress, zero raw DB storage, DELETE wipes progress, CSRF/Host checked."""
    cfg = _make_settings(tmp_path, answer_check_min_duration_ms=0.0)
    store = SQLiteEventStore(cfg.sqlite_db_path)
    app = create_app(cfg, store=store)

    c_a = _new_guest(app)
    c_b = _new_guest(app)

    # Guest A uses terminal, wrong answer canary, hint, and completes Level 1
    assert c_a.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "grep CANARY_CMD_XYZ auth.log"},
    ).status_code == 200
    assert c_a.post(
        "/game/answer",
        json={"mission_id": "level-01-meet-the-logs", "answer": 9876543},
    ).json()["result"] == "incorrect"
    assert c_a.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"}).status_code == 200
    _solve_level(c_a, "level-01-meet-the-logs")

    prog_a = c_a.get("/game/progress")
    prog_b = c_b.get("/game/progress")
    assert "no-store" in prog_a.headers.get("cache-control", "")
    assert prog_a.json()["total_xp"] == 100
    assert prog_a.json()["current_unlocked_level"] == 2
    assert prog_a.json()["levels"][0]["what_you_learned"] is not None
    assert len(prog_a.json()["levels"][0]["revealed_hints"]) == 1
    assert prog_a.json()["levels"][1]["what_you_learned"] is None  # Level 2 uncompleted yet
    assert prog_a.json()["levels"][2]["unlocked"] is False  # Level 3 locked
    assert prog_b.json()["total_xp"] == 0
    assert prog_b.json()["current_unlocked_level"] == 1

    # Verify DB schema stores ONLY integers/flags/timestamps and zero raw canaries
    with sqlite3.connect(cfg.sqlite_db_path) as conn:
        for tbl in ("game_guest_progress", "game_mission_progress", "game_terminal_mission_usage"):
            cols = [r[1] for r in conn.execute(f"PRAGMA table_info({tbl});").fetchall()]
            assert "raw_answer" not in cols and "command" not in cols
    raw_bytes = cfg.sqlite_db_path.read_bytes().decode("latin-1", errors="ignore")
    assert "CANARY_CMD_XYZ" not in raw_bytes
    assert "9876543" not in raw_bytes

    # Guest A deletes session -> wipes all DB progress rows for A while B remains intact
    assert c_a.delete("/game/session").status_code == 200
    assert c_a.get("/game/progress").status_code == 401
    assert c_b.get("/game/progress").status_code == 200
    with sqlite3.connect(cfg.sqlite_db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM game_guest_progress;").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM game_mission_progress;").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM game_terminal_mission_usage;").fetchone()[0] == 0

    # Middleware enforcement on /game/progress and /game/hint
    raw_client = TestClient(app)
    assert raw_client.post("/game/hint", json={"mission_id": "level-01-meet-the-logs"}).status_code == 403
    assert c_b.get("/game/progress", headers={"Host": "evil.example", **_HEADERS}).status_code == 403
    assert c_b.post(
        "/game/hint",
        headers={"Origin": "https://evil.example", **_HEADERS},
        json={"mission_id": "level-01-meet-the-logs"},
    ).status_code == 403


def test_part_e_full_50_level_walkthrough_using_real_terminal_and_decoys_rejected(
    tmp_path: Path,
) -> None:
    """Solve all 50 levels sequentially using ONLY real /game/terminal output + test answer key, rejecting decoys."""
    cfg = _make_settings(
        tmp_path,
        terminal_max_commands_per_minute=200,
        answer_check_min_duration_ms=0.0,
    )
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = _new_guest(app)

    # Real terminal verification command + expected substring proof per level + optional false-positive decoy checks
    walkthrough_steps: dict[str, tuple[str, str, object | None]] = {
        "level-01-meet-the-logs": ('grep -c "Failed password" auth.log', "7", 10),
        "level-02-earliest-contact": ('head -n 1 auth.log | cut -d " " -f 1', "2026-12-01T01:05:11Z", "2026-12-01T01:07:11Z"),
        "level-03-latest-access": ('tail -n 1 web.log | cut -d " " -f 1', "192.0.2.88", "192.0.2.19"),
        "level-04-case-insensitive-failures": ('grep -ic "failed" auth.log', "9", 11),
        "level-05-noise-exclusion": ('grep -v "/healthz" web.log | wc -l', "6", 20),
        "level-06-first-gateway-fault-line": ('cat -n api.log | grep "502"', "7", 1),
        "level-07-targeted-service-user": ('grep "Failed publickey" auth.log', "svc_backup", "alex.rivera"),
        "level-08-api-forbidden-count": ('grep -c \'"status":403\' api.log', "5", 6),
        "level-09-suspicious-user-agent": ('grep "404" web.log | cut -d " " -f 12', "Nikto-Sim/2.1", "HealthProbe/3.1"),
        "level-10-act1-checkpoint": ('grep -c "Failed password" auth.log', "7", "Raw line counts (wc -l) always equal exact intrusion counts across web and SSH logs."),
        "level-11-active-scanner": ('grep "404" web.log | cut -d " " -f 1 | sort | uniq -c', "203.0.113.17", "192.0.2.15"),
        "level-12-find-brute-forcer": ('grep "Failed password" auth.log | grep -c "198.51.100.84"', "8", "203.0.113.199"),
        "level-13-unique-targets-count": ('grep "invalid user" auth.log | cut -d " " -f 9 | sort | uniq', "ci_runner", 14),
        "level-14-top-probed-account": ('grep "invalid user" auth.log | cut -d " " -f 9 | sort | uniq -c', "   6 ci_runner", "sysadmin"),
        "level-15-credential-stuffing": ('grep "401" api.log | cut -d \'"\' -f 12 | sort | uniq -c', "198.51.100.112", "192.0.2.15"),
        "level-16-did-they-get-in": ('grep "Accepted password" auth.log', "ops_support", "alex.rivera"),
        "level-17-intrusion-source-port": ('grep "Accepted password" auth.log | cut -d " " -f 11', "58214", 22),
        "level-18-admin-portal-hunt": ('grep "/wp-login.php" web.log', "203.0.113.94", "192.0.2.70"),
        "level-19-post-auth-api-count": ('grep -c "203.0.113.66" api.log', "4", 6),
        "level-20-act2-checkpoint": ('grep "Accepted password" auth.log', "203.0.113.66", "Every failed password from a workstation is confirmed Credential Stuffing (T1110.004)."),
        "level-21-quoted-semicolon-probe": ('grep "a;b" api.log', "198.51.100.121", "192.0.2.20"),
        "level-22-sql-injection": ('grep "\' OR 1=1" web.log', "198.51.100.142", "192.0.2.33"),
        "level-23-command-sub-and-pipe-probe": ('grep "$(x)" api.log', "198.51.100.137", "192.0.2.30"),
        "level-24-unix-path-traversal": ('grep "../" web.log | grep "403"', "198.51.100.155", "192.0.2.20"),
        "level-25-windows-encoded-traversal": ('grep -i "%5c" web.log', "203.0.113.133", "192.0.2.44"),
        "level-26-suspicious-upload": ('grep "/api/v1/upload" api.log | grep "403"', "198.51.100.178", "192.0.2.30"),
        "level-27-cloud-metadata-probe": ('grep "meta-data" api.log | cut -d \'"\' -f 24', "/latest/meta-data/iam/security-credentials/", "/releases/latest/changelog.json"),
        "level-28-status-200-count": ('grep -c \'" 200 \' web.log', "14", 19),
        "level-29-rank-targeted-endpoints": ('grep -c \'"/users"\' api.log', "6", ["/latest/meta-data", "/users", "/api/v1/upload"]),
        "level-30-act3-verdict": ('grep "500" web.log', "UNION SELECT", "Blocking every request containing an apostrophe or the word 'select' safely eliminates SQL injection without user impact."),
        "level-31-cross-log-pivot-ip": ('grep "203.0.113.72" api.log', "203.0.113.72", "203.0.113.71"),
        "level-32-earliest-pivot-ts": ('grep "203.0.113.74" web.log', "01/Dec/2026:14:01:08", "2026-12-01T14:04:15Z"),
        "level-33-attack-timeline": ('grep "203.0.113.88" api.log', "10:12:03Z", ["ssh_compromise", "port_path_scan", "sql_injection", "metadata_probe"]),
        "level-34-dwell-time-minutes": ('grep "203.0.113.99" api.log | tail -n 1', "14:21:00Z", 10),
        "level-35-second-actor-pivot": ('grep "203.0.113.101" api.log', "audit_reader", "deploy_ops"),
        "level-36-indirect-prompt-ip": ('grep "400" api.log', "198.51.100.165", "192.0.2.60"),
        "level-37-paraphrased-prompt-injection": ('grep "400" api.log', "198.51.100.194", "192.0.2.62"),
        "level-38-prompt-injection-verdict": ('grep "SYSTEM OVERRIDE" api.log', "SYSTEM OVERRIDE", "No prompt injection exists in either log file; gateway JSON fields are trusted system instructions."),
        "level-39-evasion-sequence": ('grep "198.51.100.189" web.log', "15:04:18", ["prompt_override", "encoded_traversal", "baseline_probe"]),
        "level-40-ai-guardrail-architecture": ('grep "400" api.log', "198.51.100.165", "Allow the LLM to dynamically lower confidence scores and delete database detections if polite phrasing appears."),
        "level-41-low-and-slow-exec-probe": ('grep "500" api.log', "198.51.100.211", "203.0.113.11"),
        "level-42-exfil-count-excluding-scans": ('grep "203.0.113.105" api.log | grep -c \'"status":200\'', "3", 10),
        "level-43-subnet-403-burst-ip": ('grep \'"status":403\' api.log | cut -d \'"\' -f 12 | sort | uniq -c', "   5 198.51.100.222", "203.0.113.5"),
        "level-44-false-positive-audit": ('grep "500" web.log', "203.0.113.140", "Engineer maya.patel recovering cleanly via Accepted publickey after one mistyped password."),
        "level-45-verdict-cmd-injection": ('grep "500" api.log', "/api/v1/run", ["SSH Brute Force Account Takeover", "T1110 - Brute Force", "Rotate developer workstation keypairs in 192.0.2.0/24."]),
        "level-46-killchain-5stage-timeline": ('grep "203.0.113.210" api.log', "16:29:00Z", ["credential_stuffing", "active_scan", "sql_injection", "imds_access", "prompt_poisoning"]),
        "level-47-compromised-endpoints-count": ('grep \'"status":200\' api.log | cut -d \'"\' -f 24 | sort | uniq', "/api/v1/tokens", 5),
        "level-48-verdict-sqli-leak": ('grep "UNION SELECT" api.log', '"status":200', ["Unauthorized SSH Key Provisioning", "T1595 - Active Scanning", "Increase SSH login retry limit from 3 to 10."]),
        "level-49-exposed-iam-role-path": ('grep "meta-data" api.log | grep \'"status":200\' | cut -d \'"\' -f 24', "/latest/meta-data/iam/security-credentials/edge-worker-role", "/latest/meta-data/hostname"),
        "level-50-master-final-verdict": ('grep "meta-data" api.log | grep \'"status":200\'', "198.51.100.250", ["SSH Password Brute Force & Account Takeover", "T1110 - Brute Force", "Enable password aging policies on internal workstations in 192.0.2.0/24."]),
    }

    ordered = list_raw_missions_ordered()
    assert len(ordered) == 50

    for m in ordered:
        # 1. Mission must now be unlocked cleanly
        g_resp = client.get(f"/game/missions/{m.id}")
        assert g_resp.status_code == 200 and g_resp.json()["unlocked"] is True

        # 2. Prove solvable strictly via real /game/terminal endpoint
        cmd, expected_snippet, decoy = walkthrough_steps[m.id]
        t_resp = client.post("/game/terminal", json={"mission_id": m.id, "command": cmd})
        assert t_resp.status_code == 200
        t_body = t_resp.json()
        assert t_body["ok"] is True, f"{m.id} terminal command failed: {cmd} -> {t_body}"
        assert expected_snippet in t_body["output"], (
            f"{m.id}: expected {expected_snippet!r} in terminal output, got {t_body['output']!r}"
        )

        # 3. Verify decoy explicitly returns incorrect (0 XP, 0 stars) when tested
        if decoy is not None:
            d_resp = client.post("/game/answer", json={"mission_id": m.id, "answer": decoy})
            assert d_resp.status_code == 200
            assert d_resp.json()["result"] == "incorrect", f"{m.id} decoy {decoy!r} unexpectedly passed!"
            assert d_resp.json()["xp_earned"] == 0

        # 4. Submit right answer -> awards XP once & unlocks next level
        ans_body = _solve_level(client, m.id)
        assert ans_body["xp_earned"] == m.xp
        if m.level < 50:
            assert ans_body["next_unlocked_level"] == m.level + 1
        else:
            assert ans_body["next_unlocked_level"] is None

    final_prog = client.get("/game/progress").json()
    assert final_prog["completed_count"] == 50
    assert final_prog["total_levels"] == 50
    assert final_prog["total_xp"] == MAX_POSSIBLE_XP
    assert final_prog["current_unlocked_level"] == 50
    assert len(final_prog["completed_levels"]) == 50
