"""End-to-end tests for Game 2: Kali Linux Lab (16 levels, password gates, encoding, root vault, safety)."""

from __future__ import annotations

import ast
from pathlib import Path

from fastapi.testclient import TestClient

from ai_service.app import create_app
from config import GameSettings, SentinelSettings
from game.kali_lab import (
    _KALI_ANSWERS,
    MAX_KALI_XP,
    TOTAL_KALI_LEVELS,
    execute_kali_command,
    list_kali_levels_ordered,
)
from storage.sqlite_store import SQLiteEventStore

_HEADERS = {"X-Sentinel-Request": "1"}


def _make_settings(tmp_path: Path, **game_overrides: object) -> SentinelSettings:
    return SentinelSettings(
        _env_file=None,
        sqlite_db_path=tmp_path / "kali.db",
        logs_dir=tmp_path / "logs",
        game=GameSettings(answer_check_min_duration_ms=0.0, **game_overrides),
    )


def _new_guest(app) -> TestClient:
    c = TestClient(app, headers=_HEADERS)
    assert c.post("/game/session").status_code == 200
    return c


def test_kali_module_has_zero_dangerous_imports_or_calls() -> None:
    """AST guard ensures game/kali_lab.py and kali_levels_ext.py stay 100% pure in-memory Python."""
    forbidden_mods = {"subprocess", "os", "shlex", "pathlib", "re", "socket", "urllib", "httpx"}
    for mod_path in ("game/kali_lab.py", "game/kali_levels_ext.py"):
        tree = ast.parse(Path(mod_path).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_mods
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden_mods
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec", "compile", "open", "__import__"}


def test_kali_answers_never_leak_in_public_api_or_hints(tmp_path: Path) -> None:
    """Expected unlock passwords and flags never appear in levels API or hints across all 50 levels."""
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))
    c = _new_guest(app)

    resp = c.get("/game/kali/levels")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_levels"] == TOTAL_KALI_LEVELS == 50
    assert data["max_possible_xp"] == MAX_KALI_XP == 8690

    ordered = list_kali_levels_ordered()
    assert [l.level for l in ordered] == list(range(1, 51))
    assert len({l.id for l in ordered}) == 50
    for tier in ("Beginner", "Intermediate", "Advanced", "Expert", "Master"):
        assert sum(1 for l in ordered if l.tier == tier) == 10

    all_hints = " ".join(" ".join(lvl.hints) for lvl in ordered).lower()
    blob = (resp.text + " " + all_hints).lower()
    for lid, secret in _KALI_ANSWERS.items():
        if len(secret) >= 6:
            assert secret.lower() not in blob, f"Leaked answer for {lid}"


def test_kali_all_16_levels_solvable_and_root_isolation_enforced() -> None:
    """Every single level works end-to-end inside the pure-Python virtual Kali engine."""
    lvls = {l.id: l for l in list_kali_levels_ordered()}

    # L1 hidden file
    assert "gate01-shadow-dotfile" not in execute_kali_command(lvls["kali-01-hidden-dotfile"], "ls").output
    assert ".welcome" in execute_kali_command(lvls["kali-01-hidden-dotfile"], "ls -la").output
    assert "gate01-shadow-dotfile" in execute_kali_command(lvls["kali-01-hidden-dotfile"], "cat .welcome").output

    # L2 nested vault
    assert "gate02-nested-vault" in execute_kali_command(lvls["kali-02-nested-vault"], "cat vault/inner/note.txt").output

    # L3 deep path
    r3 = execute_kali_command(lvls["kali-03-deep-path"], "cd projects/alpha/logs")
    assert r3.ok and r3.cwd == "/home/kali/projects/alpha/logs"
    assert execute_kali_command(lvls["kali-03-deep-path"], "pwd", cwd=r3.cwd).output == _KALI_ANSWERS["kali-03-deep-path"]

    # L4 line count
    assert execute_kali_command(lvls["kali-04-line-count"], "wc -l report.log").output == "14"

    # L5 unique token
    assert execute_kali_command(lvls["kali-05-unique-token"], "sort tokens.txt | uniq -u").output == "gate05-solo-needle"

    # L6 grep -i
    assert "gate06-mixed-case" in execute_kali_command(lvls["kali-06-grep-case"], "grep -i passkey server.log").output

    # L7 cut CSV
    assert execute_kali_command(lvls["kali-07-cut-csv"], 'grep backup-daemon accounts.csv | cut -d ":" -f 3').output == "svc_vault_07"

    # L8 top talker
    r8 = execute_kali_command(lvls["kali-08-top-talker"], 'cut -d " " -f 2 traffic.log | sort | uniq -c | sort -rn')
    assert "203.0.113.77" in r8.output.splitlines()[0]

    # L9 base64, L10 rot13, L11 hex
    assert execute_kali_command(lvls["kali-09-base64-decode"], "base64 -d secret.b64").output == "gate09-b64-decoded"
    assert execute_kali_command(lvls["kali-10-rot13-cipher"], "rot13 cipher.txt").output == "gate10-rot13-clear"
    assert execute_kali_command(lvls["kali-11-hex-reverse"], "xxd -r encoded.hex").output == "gate11-hex-unpacked"

    # L12 /root strictly blocked until elevated via sudo su -
    l12 = lvls["kali-12-sudo-root-vault"]
    assert not execute_kali_command(l12, "cd /root").ok
    assert not execute_kali_command(l12, "cat /root/.root_key").ok
    elev = execute_kali_command(l12, "sudo su -")
    assert elev.ok and elev.is_root is True and elev.cwd == "/root"
    assert "gate12-root-access" in execute_kali_command(l12, "cat .root_key", cwd=elev.cwd, is_root=elev.is_root).output

    # L13 sha256 manifest mismatch on fw_b.bin
    l13 = lvls["kali-13-sha256-tamper"]
    man = execute_kali_command(l13, "cat hashes/manifest.sha256").output
    ha = execute_kali_command(l13, "sha256sum hashes/fw_a.bin").output.split()[0]
    hb = execute_kali_command(l13, "sha256sum hashes/fw_b.bin").output.split()[0]
    hc = execute_kali_command(l13, "sha256sum hashes/fw_c.bin").output.split()[0]
    assert ha in man and hc in man and hb not in man

    # L14 strings
    assert execute_kali_command(lvls["kali-14-strings-dump"], 'strings dump.dat | grep "FLAG{"').output == "FLAG{gate14-strings-win}"

    # L15 service triage
    l15 = lvls["kali-15-service-triage"]
    assert "rev_proxy" in execute_kali_command(l15, "ps aux").output
    assert "4444" in execute_kali_command(l15, "ss -tulnp").output

    # L16 chained secret
    l16 = lvls["kali-16-final-chain"]
    p1 = execute_kali_command(l16, "base64 -d /opt/case/blob.b64").output
    p2 = execute_kali_command(l16, "cat /root/.final_part", is_root=True).output
    assert p1 + p2 == _KALI_ANSWERS["kali-16-final-chain"]

    # Sample key new levels across Intermediate/Advanced/Expert/Master (17-50)
    assert "gate17-first-line" in execute_kali_command(lvls["kali-17-head-banner"], "head -n 1 banner.log").output
    assert "gate18-last-entry" in execute_kali_command(lvls["kali-18-tail-latest"], "tail -n 1 deploy.log").output
    assert execute_kali_command(lvls["kali-19-wc-bytes"], "wc -c payload.txt").output == "41"
    assert execute_kali_command(lvls["kali-20-grep-count"], "grep -c CRITICAL app.log").output == "7"
    assert execute_kali_command(lvls["kali-21-reverse-note"], "rev mirror.txt").output == "gate21-flipped-back"
    assert execute_kali_command(lvls["kali-22-duplicate-key"], "sort list.txt | uniq -d").output == "gate22-twin-token"
    assert execute_kali_command(lvls["kali-23-double-base64"], "base64 -d double.b64 | base64 -d").output == "gate23-double-b64"
    assert execute_kali_command(lvls["kali-27-tr-dashes"], 'tr -d "-" dashed.txt').output == "gate27scrubbedtoken"
    assert "gate28-line-marker" in execute_kali_command(lvls["kali-28-nl-target"], "nl notes.txt").output
    md5_man = execute_kali_command(lvls["kali-29-md5-legacy"], "cat imgs/checksums.md5").output
    assert execute_kali_command(lvls["kali-29-md5-legacy"], "md5sum imgs/backup_c.img").output.split()[0] not in md5_man
    assert "198.51.100.77" in execute_kali_command(lvls["kali-35-ssh-offender"], 'cut -d " " -f 8 auth.log | sort | uniq -c | sort -rn').output.splitlines()[0]
    assert execute_kali_command(lvls["kali-41-triple-decode"], "xxd -r layer3.dat | rot13 | base64 -d").output == "gate41-triple-layer"
    assert "/wp-login.php" in execute_kali_command(lvls["kali-44-web-top-path"], 'cut -d " " -f 3 web.log | sort | uniq -c | sort -rn').output.splitlines()[0]
    assert execute_kali_command(lvls["kali-47-tr-cipher"], 'rev obf.txt | tr "_" "-"').output == "gate47-clean-flag"
    f1 = execute_kali_command(lvls["kali-50-master-finale"], "xxd -r /opt/final/artifact.hex | rev | base64 -d").output
    f2 = execute_kali_command(lvls["kali-50-master-finale"], "sudo cat /root/.seal").output
    assert f1 + f2 == _KALI_ANSWERS["kali-50-master-finale"]


def test_kali_progression_xp_hints_isolation_and_delete_wipe(tmp_path: Path) -> None:
    """Locks, XP once-only, hints, guest isolation, and DELETE /game/session work identically to Game 1."""
    cfg = _make_settings(tmp_path)
    app = create_app(cfg, store=SQLiteEventStore(cfg.sqlite_db_path))

    g1 = _new_guest(app)
    g2 = _new_guest(app)

    # Locked level 2 rejected across detail/terminal/hint/submit
    assert g1.get("/game/kali/levels/kali-02-nested-vault").status_code == 403
    assert g1.post("/game/kali/terminal", json={"level_id": "kali-02-nested-vault", "command": "ls"}).status_code == 403
    assert g1.post("/game/kali/hint", json={"level_id": "kali-02-nested-vault"}).status_code == 403
    assert g1.post("/game/kali/submit", json={"level_id": "kali-02-nested-vault", "answer": "wrong"}).status_code == 403

    # Hint + wrong try + solve Level 1 -> unlocks Level 2, awards 100 XP once, 1-2 stars
    assert g1.post("/game/kali/hint", json={"level_id": "kali-01-hidden-dotfile"}).json()["tier"] == 1
    assert g1.post("/game/kali/submit", json={"level_id": "kali-01-hidden-dotfile", "answer": "nope"}).json()["result"] == "incorrect"
    s1 = g1.post("/game/kali/submit", json={"level_id": "kali-01-hidden-dotfile", "answer": "gate01-shadow-dotfile"}).json()
    assert s1["result"] == "correct" and s1["xp_earned"] == 100 and s1["next_unlocked_level"] == 2 and s1["stars_earned"] == 2

    # Duplicate submit gives 0 XP
    dup = g1.post("/game/kali/submit", json={"level_id": "kali-01-hidden-dotfile", "answer": "gate01-shadow-dotfile"}).json()
    assert dup["result"] == "correct" and dup["xp_earned"] == 0 and dup["total_xp"] == 100

    # Guest 2 remains at Level 1 with 0 XP
    p2 = g2.get("/game/kali/levels").json()
    assert p2["current_unlocked_level"] == 1 and p2["total_xp"] == 0

    # Shell escape blocked inside Kali terminal and command count persists accurately in SQLite
    bad = g1.post("/game/kali/terminal", json={"level_id": "kali-01-hidden-dotfile", "command": "ls; whoami"}).json()
    assert bad["ok"] is False

    # Run a valid Kali command -> total_commands_run increments persistently
    ok_cmd = g1.post("/game/kali/terminal", json={"level_id": "kali-01-hidden-dotfile", "command": "ls -la"})
    assert ok_cmd.status_code == 200
    assert g1.get("/game/kali/levels").json()["total_commands_run"] == 2

    # DELETE /game/session wipes Kali progress completely
    assert g1.delete("/game/session").status_code == 200
    assert g1.get("/game/kali/levels").status_code == 401
