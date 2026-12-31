"""Comprehensive safety, parser, command, limit, endpoint, and fuzz tests for Phase 11."""

from __future__ import annotations

import ast
import random
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ai_service.app import create_app
from config import GameSettings, SentinelSettings
from game.answer_key import _ANSWER_KEY
from game.schemas import MissionDefinition
from game.sessions import GameService, TerminalRateLimitError
from game.terminal import TerminalLimits, execute_terminal_command
from storage.sqlite_store import SQLiteEventStore

_HEADERS = {"X-Sentinel-Request": "1"}
_T0 = datetime(2026, 12, 26, 14, 0, 0, tzinfo=timezone.utc)


def _make_settings(tmp_path: Path, **game_overrides: object) -> SentinelSettings:
    return SentinelSettings(
        _env_file=None,
        sqlite_db_path=tmp_path / "term_test.db",
        logs_dir=tmp_path / "logs",
        game=GameSettings(**game_overrides),
    )


def _new_authed_client(app) -> TestClient:
    client = TestClient(app, headers=_HEADERS)
    r = client.post("/game/session")
    assert r.status_code == 200
    return client


def test_terminal_package_ast_contains_zero_dangerous_imports_or_calls() -> None:
    """Part A Rule 1: AST scan ensures zero process, shell, filesystem, regex, or eval usage."""
    term_dir = Path(__file__).resolve().parent.parent / "game" / "terminal"
    py_files = sorted(term_dir.glob("*.py"))
    assert len(py_files) >= 3

    forbidden_modules = {
        "subprocess",
        "os",
        "shlex",
        "pty",
        "fcntl",
        "socket",
        "http",
        "httpx",
        "urllib",
        "pathlib",
        "shutil",
        "tempfile",
        "glob",
        "re",
        "ctypes",
        "importlib",
    }
    forbidden_calls = {"eval", "exec", "compile", "open", "__import__", "system", "popen", "Popen"}

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    assert root_mod not in forbidden_modules, f"{py_file.name}: forbidden import {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").split(".")[0]
                assert mod not in forbidden_modules, f"{py_file.name}: forbidden import-from {node.module}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, f"{py_file.name}: forbidden call {node.func.id}"
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, f"{py_file.name}: forbidden attr call {node.func.attr}"


def test_all_allowed_commands_flags_quotes_and_1_to_3_pipes(tmp_path: Path) -> None:
    """Part B: Every allowed command, flag, quote variant, and 1-3 pipe chain works cleanly."""
    from game.missions import list_raw_missions_ordered

    cfg = _make_settings(tmp_path, answer_check_min_duration_ms=0.0)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = _new_authed_client(app)

    # Complete Levels 1..11 so Level 12 (all 10 whitelisted commands) is unlocked.
    for m in list_raw_missions_ordered():
        if m.level >= 12:
            break
        res = client.post(
            "/game/answer",
            json={"mission_id": m.id, "answer": _ANSWER_KEY[m.id].expected},
        )
        assert res.status_code == 200 and res.json()["result"] == "correct"

    def run(cmd: str) -> dict[str, object]:
        resp = client.post("/game/terminal", json={"mission_id": "level-12-find-brute-forcer", "command": cmd})
        assert resp.status_code == 200
        body = resp.json()
        assert set(body.keys()) == {"output", "truncated", "ok"}
        return body

    # help & ls
    h = run("help")
    assert h["ok"] is True and "grep" in h["output"]
    ls_res = run("ls")
    assert ls_res["ok"] is True and ls_res["output"].splitlines() == ["auth.log", "web.log"]

    # cat & cat -n
    c1 = run("cat auth.log")
    assert c1["ok"] is True and len(c1["output"].splitlines()) == 11
    c2 = run("cat -n auth.log")
    assert c2["ok"] is True and c2["output"].splitlines()[0].strip().startswith("1 ")

    # head & tail with -n
    hd = run("head -n 2 auth.log")
    tl = run("tail -n 2 auth.log")
    assert hd["ok"] is True and len(hd["output"].splitlines()) == 2
    assert tl["ok"] is True and len(tl["output"].splitlines()) == 2

    # grep with quotes, -i, -v, -c
    gi = run("grep -i 'FAILED PASSWORD' auth.log")
    gv = run('grep -v "Failed password" auth.log')
    gc = run('grep -c "invalid user" auth.log')
    assert gi["ok"] is True and len(gi["output"].splitlines()) == 10
    assert gv["ok"] is True and len(gv["output"].splitlines()) == 1
    assert gc["ok"] is True and gc["output"] == "5"

    # wc -l, -w, -c
    assert run("wc -l auth.log")["output"] == "11"
    w_res = run("wc -w auth.log")
    c_bytes = run("wc -c auth.log")
    w_all = run("wc auth.log")
    assert w_res["ok"] and int(w_res["output"]) > 10
    assert c_bytes["ok"] and int(c_bytes["output"]) > 100
    assert len(w_all["output"].split()) == 3

    # cut -d with single char and -f list / range + sort (-r/-n) + uniq (-c) + 1 to 3 pipes
    p1 = run("cat auth.log | wc -l")  # 1 pipe
    assert p1["ok"] is True and p1["output"] == "11"

    p2 = run('grep "invalid user" auth.log | cut -d " " -f 11 | wc -l')  # 2 pipes
    assert p2["ok"] is True and p2["output"] == "5"

    # 3 pipes (max allowed): grep -> cut -> sort -> uniq -c
    p3 = run('grep "invalid user" auth.log | cut -d " " -f 11 | sort | uniq -c')
    assert p3["ok"] is True
    assert "5 198.51.100.84" in p3["output"]

    # cut -f range and comma list + sort -r + sort -n
    cut_range = run('cat web.log | cut -d " " -f 1,6-7')
    assert cut_range["ok"] is True and "GET" in cut_range["output"]
    sort_rev = run("ls | sort -r")
    assert sort_rev["ok"] is True and sort_rev["output"].splitlines() == ["web.log", "auth.log"]

    # Unit check numeric sort (-n and -rn)
    num_res = execute_terminal_command(
        "sort -rn nums.log",
        virtual_files={"nums.log": "2 beta\n10 alpha\n1 gamma\n"},
        allowed_files=("nums.log",),
        allowed_commands=("sort",),
    )
    assert num_res.ok is True
    assert num_res.output.splitlines()[0].startswith("10 ")


def test_helpful_errors_on_missing_args_and_unknown_flags(tmp_path: Path) -> None:
    """Missing operands and unknown flags return ok=False with helpful guidance."""
    from game.missions import list_raw_missions_ordered

    cfg = _make_settings(tmp_path, answer_check_min_duration_ms=0.0)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = _new_authed_client(app)
    for m in list_raw_missions_ordered():
        if m.level >= 12:
            break
        assert client.post("/game/answer", json={"mission_id": m.id, "answer": _ANSWER_KEY[m.id].expected}).json()["result"] == "correct"

    bad_invocations = [
        "cat",
        "head",
        "tail",
        "grep",
        "grep Failed",
        "grep -E Failed auth.log",
        "cat -z auth.log",
        "head -n 0 auth.log",
        "head -n abc auth.log",
        "wc -x auth.log",
        "sort -u auth.log",
        "uniq -z auth.log",
        "cut -d '::' -f 1 auth.log",
        "cut -d ' ' auth.log",
        "cut -d ' ' -f 0 auth.log",
        "ls -Z",
        "ls /etc",
        "   ",
    ]
    for cmd in bad_invocations:
        resp = client.post("/game/terminal", json={"mission_id": "level-12-find-brute-forcer", "command": cmd})
        assert resp.status_code == 200
        body = resp.json()
        assert body["ok"] is False
        assert body["truncated"] is False
        assert len(body["output"]) > 0


@pytest.mark.parametrize(
    "blocked_cmd",
    [
        "rm -rf /",
        "python -c 'print(1)'",
        "bash",
        "sh",
        "curl http://127.0.0.1:8000",
        "cat /etc/passwd",
        "cat ../game/answer_key.py",
        r"cat ..\config.py",
        "cat C:\\Windows\\win.ini",
        "cat .env",
        "cat $(whoami)",
        "grep $(id) auth.log",
        "grep `whoami` auth.log",
        "grep $HOME auth.log",
        "grep ${PATH} auth.log",
        "ls; cat auth.log",
        "ls && cat auth.log",
        "ls || cat auth.log",
        "cat auth.log > dump.txt",
        "cat < auth.log",
        "cat auth.log\nid",
        "cat auth.log\x1b[2J",
        "cat *.log",
        "(ls)",
        "ls &",
        "ls | cat | head -n 5 | sort | wc -l",  # 4 pipes (> max 3)
        "cat 'unclosed",
    ],
)
def test_blocked_commands_paths_injections_and_4_pipes(tmp_path: Path, blocked_cmd: str) -> None:
    """Every shell escape, path traversal, blocked binary, redirect, newline, and 4-pipe chain fails cleanly."""
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = _new_authed_client(app)

    resp = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": blocked_cmd},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is False
    assert body["truncated"] is False
    # Never echo answer key or host directory names
    assert "SentinelCloud" not in body["output"]
    for entry in _ANSWER_KEY.values():
        if entry.question_type == "text":
            assert str(entry.expected) not in body["output"]


def test_regex_looking_pattern_treated_strictly_as_plain_text_and_fast() -> None:
    """Patterns like (a+)+$ act strictly as literal substring searches with zero regex engine."""
    evil_re = "(a+)+$"
    files = {
        "sample.log": "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!\nline with literal (a+)+$ marker\nother\n"
    }
    t0 = time.perf_counter()
    res = execute_terminal_command(
        f'grep "{evil_re}" sample.log',
        virtual_files=files,
        allowed_files=("sample.log",),
        allowed_commands=("grep",),
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert res.ok is True
    assert res.output == "line with literal (a+)+$ marker"
    assert elapsed_ms < 50.0


def test_mission_level_file_and_command_allowlists_enforced(tmp_path: Path) -> None:
    """Commands or files outside a specific mission's allowed lists are blocked cleanly."""
    cfg = _make_settings(tmp_path)
    store = SQLiteEventStore(cfg.sqlite_db_path)
    svc = GameService(cfg, store)
    _, sess = svc.create_guest_session(client_key="127.0.0.1", now=_T0)

    custom_mission = MissionDefinition(
        id="restricted-mission",
        level=1,
        title="Restricted Shell Mission",
        story="Only auth.log and ls/grep/help are allowed in this test mission.",
        task="Inspect auth.log with grep only.",
        question_type="text",
        allowed_files=("auth.log",),
        allowed_commands=("help", "ls", "grep"),
        xp=50,
        seed=42,
    )
    files = {"auth.log": "ok line\n", "web.log": "secret web line\n"}

    # Allowed command + allowed file works
    r_ok = svc.run_terminal_command(
        session=sess,
        mission_id="restricted-mission",
        command="grep ok auth.log",
        custom_mission=custom_mission,
        custom_files=files,
        now=_T0,
    )
    assert r_ok.ok is True and r_ok.output == "ok line"

    # help omits blocked commands
    r_help = svc.run_terminal_command(
        session=sess,
        mission_id="restricted-mission",
        command="help",
        custom_mission=custom_mission,
        custom_files=files,
        now=_T0,
    )
    assert r_help.ok is True and "cat" not in r_help.output

    # Whitelisted globally ('cat') but disallowed for this mission
    r_no_cmd = svc.run_terminal_command(
        session=sess,
        mission_id="restricted-mission",
        command="cat auth.log",
        custom_mission=custom_mission,
        custom_files=files,
        now=_T0,
    )
    assert r_no_cmd.ok is False and "not permitted" in r_no_cmd.output

    # File outside mission's allowed_files ('web.log') rejected
    r_no_file = svc.run_terminal_command(
        session=sess,
        mission_id="restricted-mission",
        command="grep secret web.log",
        custom_mission=custom_mission,
        custom_files=files,
        now=_T0,
    )
    assert r_no_file.ok is False and "secret" not in r_no_file.output


def test_huge_input_huge_output_sort_cap_and_time_budget(tmp_path: Path) -> None:
    """Oversized HTTP commands return scrubbed 422; huge outputs truncate visibly; caps hold."""
    cfg = _make_settings(
        tmp_path,
        terminal_max_command_chars=256,
        terminal_max_output_lines=3,
        terminal_max_output_bytes=160,
    )
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    client = _new_authed_client(app)

    huge_cmd = "CANARY_OVERSIZE_TERMINAL_" + ("x" * 300)
    r_big = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": huge_cmd},
    )
    assert r_big.status_code == 422
    assert huge_cmd not in r_big.text
    assert "CANARY_OVERSIZE_TERMINAL" not in r_big.text

    # Huge output via small line/byte limit shows visible [output truncated] marker
    r_trunc = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "cat auth.log"},
    )
    assert r_trunc.status_code == 200
    body = r_trunc.json()
    assert body["ok"] is True
    assert body["truncated"] is True
    assert body["output"].endswith("[output truncated]")

    # Unit check on 5,000-line virtual file -> line cap, sort byte cap, and budget cap
    big_log = "\n".join(f"2026-12-01 line-{i:05d} payload=data" for i in range(5000)) + "\n"
    res_lines = execute_terminal_command(
        "cat big.log",
        virtual_files={"big.log": big_log},
        allowed_files=("big.log",),
        allowed_commands=("cat",),
        limits=TerminalLimits(max_lines_read=50, max_output_lines=20, max_output_bytes=2048),
    )
    assert res_lines.ok is True and res_lines.truncated is True and "[output truncated]" in res_lines.output

    res_sort_cap = execute_terminal_command(
        "sort big.log",
        virtual_files={"big.log": big_log},
        allowed_files=("big.log",),
        allowed_commands=("sort",),
        limits=TerminalLimits(max_lines_read=500, max_sort_bytes=512),
    )
    assert res_sort_cap.ok is False and "maximum size" in res_sort_cap.output

    res_timeout = execute_terminal_command(
        "cat big.log",
        virtual_files={"big.log": big_log},
        allowed_files=("big.log",),
        allowed_commands=("cat",),
        limits=TerminalLimits(timeout_ms=0.0001),
    )
    assert res_timeout.ok is False and "timed out" in res_timeout.output


def test_terminal_rate_limit_session_cap_zero_raw_storage_and_isolation(
    tmp_path: Path,
) -> None:
    """Enforce per-minute limit + session total cap (429 + Retry-After), guest isolation, and zero command logging."""
    cfg = _make_settings(
        tmp_path,
        terminal_max_commands_per_minute=3,
        terminal_max_commands_per_mission=10,
        terminal_max_total_commands_per_session=5,
        terminal_window_seconds=60,
    )
    store = SQLiteEventStore(cfg.sqlite_db_path)
    svc = GameService(cfg, store)
    t_base = datetime.now(timezone.utc) - timedelta(minutes=5)

    tok_a, sess_a = svc.create_guest_session(client_key="127.0.0.1", now=t_base)
    tok_b, sess_b = svc.create_guest_session(client_key="127.0.0.1", now=t_base)

    # Distinct per-guest virtual file mappings
    from game.missions import get_mission_definition

    mission = get_mission_definition("level-01-meet-the-logs")
    assert mission is not None
    files_a = svc.get_guest_virtual_files(sess_a, mission)
    files_b = svc.get_guest_virtual_files(sess_b, mission)
    assert files_a is not files_b

    # Guest A uses 3 commands in minute 1 -> 4th hits per-minute rate limit
    for idx in range(3):
        res = svc.run_terminal_command(
            session=sess_a,
            mission_id="level-01-meet-the-logs",
            command=f"grep CANARY_TERM_CMD_{idx} web.log",
            now=t_base + timedelta(seconds=idx),
        )
        assert res.ok is True

    with pytest.raises(TerminalRateLimitError) as exc_info:
        svc.run_terminal_command(
            session=sess_a,
            mission_id="level-01-meet-the-logs",
            command="ls",
            now=t_base + timedelta(seconds=10),
        )
    assert exc_info.value.reason == "rate_limit"
    assert exc_info.value.retry_after_seconds >= 1

    # Guest B is completely unaffected by Guest A hitting limits
    res_b = svc.run_terminal_command(
        session=sess_b,
        mission_id="level-01-meet-the-logs",
        command="ls",
        now=t_base + timedelta(seconds=10),
    )
    assert res_b.ok is True
    assert store.get_terminal_command_count(sess_a.session_hash) == 3
    assert store.get_terminal_command_count(sess_b.session_hash) == 1

    # After 60s window resets, Guest A can run 2 more commands before hitting session cap = 5
    for idx in range(2):
        res = svc.run_terminal_command(
            session=sess_a,
            mission_id="level-01-meet-the-logs",
            command="ls",
            now=t_base + timedelta(seconds=70 + idx),
        )
        assert res.ok is True

    with pytest.raises(TerminalRateLimitError) as cap_exc:
        svc.run_terminal_command(
            session=sess_a,
            mission_id="level-01-meet-the-logs",
            command="ls",
            now=t_base + timedelta(seconds=140),
        )
    assert cap_exc.value.reason == "session_cap"

    # Zero raw commands stored in SQLite
    raw_db_text = cfg.sqlite_db_path.read_bytes().decode("latin-1", errors="ignore")
    assert "CANARY_TERM_CMD_0" not in raw_db_text

    # HTTP 429 + Retry-After check & DELETE cleanup
    app = create_app(cfg, store=store, game_service=svc)
    client_a = TestClient(app, headers=_HEADERS)
    client_a.cookies.set(cfg.game.cookie_name, tok_a)
    r429 = client_a.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "ls"},
    )
    assert r429.status_code == 429
    assert "retry-after" in {k.lower() for k in r429.headers}

    assert client_a.delete("/game/session").status_code == 200
    assert store.get_terminal_command_count(sess_a.session_hash) == 0
    assert store.get_terminal_command_count(sess_b.session_hash) == 1
    assert tok_b != ""


def test_terminal_endpoint_auth_middleware_and_no_answer_leak(tmp_path: Path) -> None:
    """Endpoint enforces cookies (401), Host/Origin/CSRF (403), no-store, and zero answer key leaks."""
    cfg = _make_settings(tmp_path)
    store = SQLiteEventStore(cfg.sqlite_db_path)
    app = create_app(cfg, store=store)

    client_no_csrf = TestClient(app)
    assert (
        client_no_csrf.post(
            "/game/terminal",
            json={"mission_id": "level-01-meet-the-logs", "command": "ls"},
        ).status_code
        == 403
    )

    client = TestClient(app, headers=_HEADERS)
    # Bad Host / Origin
    assert (
        client.post(
            "/game/terminal",
            headers={"Host": "evil.example", **_HEADERS},
            json={"mission_id": "level-01-meet-the-logs", "command": "ls"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/game/terminal",
            headers={"Origin": "https://evil.example", **_HEADERS},
            json={"mission_id": "level-01-meet-the-logs", "command": "ls"},
        ).status_code
        == 403
    )

    # Missing, forged, and expired cookie -> identical generic 401
    assert (
        client.post(
            "/game/terminal",
            json={"mission_id": "level-01-meet-the-logs", "command": "ls"},
        ).status_code
        == 401
    )
    client.cookies.set(cfg.game.cookie_name, "forged_valid_shape_token_0000000001")
    r_forged = client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "ls"},
    )
    assert r_forged.status_code == 401
    assert r_forged.json()["detail"] == "Invalid or expired guest session."

    client.cookies.clear()
    assert client.post("/game/session").status_code == 200
    assert "no-store" in client.post(
        "/game/terminal",
        json={"mission_id": "level-01-meet-the-logs", "command": "ls"},
    ).headers.get("cache-control", "")

    # Non-evidence endpoints/errors must NEVER contain answer key values or internal paths
    for cmd in ("help", "ls", "cat web.log", "cat api.log", "cat ../game/answer_key.py", "cat /etc/passwd", "python"):
        resp = client.post(
            "/game/terminal",
            json={"mission_id": "level-01-meet-the-logs", "command": cmd},
        )
        assert resp.status_code == 200
        out = resp.json()["output"]
        assert "answer_key" not in out
        for entry in _ANSWER_KEY.values():
            if entry.question_type == "text":
                assert str(entry.expected) not in out

    assert (
        client.post(
            "/game/terminal",
            json={"mission_id": "unknown-mission", "command": "ls"},
        ).status_code
        == 404
    )


def test_terminal_fuzz_3000_random_and_mutated_inputs_never_crash_hang_or_escape() -> None:
    """Part E Rule 16: Fuzz 3,000 adversarial, mutated, and Unicode inputs under strict timing budget."""
    rng = random.Random(20261111)
    files = {
        "auth.log": "2026-12-01 Failed password for invalid user admin from 198.51.100.77\n",
        "web.log": '192.0.2.10 "GET /healthz HTTP/1.1" 200\n',
        "api.log": '{"src_ip":"192.0.2.12","path":"/api/v1/status"}\n',
    }
    allowed_files = ("auth.log", "web.log", "api.log")
    allowed_cmds = ("help", "ls", "cat", "head", "tail", "grep", "wc", "sort", "uniq", "cut")

    seeds = [
        "cat auth.log",
        "grep -ic failed auth.log",
        'grep "Failed" auth.log | cut -d " " -f 11 | sort | uniq -c',
        "wc -lwc web.log",
        "head -n 5 api.log | tail -n 2",
        "$(whoami)",
        "`id`",
        "cat /etc/passwd",
        "rm -rf ../*",
        "ls; echo hi && ls || wc",
    ]
    alphabet = (
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        " '\"|;&><`$(){}[]*?~\\/\n\r\t\x00\x1b._-:=+,"
        "é中🔥\u0085\u202e"
    )

    t_start = time.perf_counter()
    for i in range(3000):
        if i % 3 == 0:
            base = rng.choice(seeds)
            pos = rng.randint(0, len(base))
            mut = rng.choice(alphabet) * rng.randint(1, 5)
            cmd = base[:pos] + mut + base[pos:]
        else:
            length = rng.randint(0, 320)
            cmd = "".join(rng.choice(alphabet) for _ in range(length))

        res = execute_terminal_command(
            cmd,
            virtual_files=files,
            allowed_files=allowed_files,
            allowed_commands=allowed_cmds,
            limits=TerminalLimits(timeout_ms=50.0),
        )
        assert isinstance(res.ok, bool)
        assert isinstance(res.truncated, bool)
        assert isinstance(res.output, str)
        assert "SentinelCloud" not in res.output
        assert "root:x:0:0" not in res.output

    total_seconds = time.perf_counter() - t_start
    assert total_seconds < 10.0
