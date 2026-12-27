"""In-memory Kali Linux wargame (Game 2) with 16 progressive levels (Beginner -> Expert).

Safety & privacy invariants:
- 100% pure Python in-memory virtual filesystems (zero subprocess, os, re, eval/exec, disk, or network).
- Expected unlock passwords and outputs live strictly in backend-only `_KALI_ANSWERS` (never returned
  by public descriptors, hints, errors, or logs).
- All passwords are dummy fictional lab strings (`gateXX-...`), never real credentials or secret prefixes.
- Reuses `parse_command_pipeline` so shell escapes, redirects, chaining, and substitutions stay blocked.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import hmac
import math
import time
from dataclasses import dataclass, replace
from typing import Literal

from game.kali_levels_ext import EXT_KALI_ANSWERS, build_extended_levels
from game.terminal.parser import TerminalSyntaxError, parse_command_pipeline

ChallengeType = Literal["password_gate", "output_match", "command_puzzle"]
KaliTier = Literal["Beginner", "Intermediate", "Advanced", "Expert", "Master"]

_KALI_HOME = "/home/kali"
_ROOT_HOME = "/root"
_MAX_OUTPUT_LINES = 100
_MAX_OUTPUT_BYTES = 8192
_MAX_LINES_READ = 500
_TIMEOUT_SECONDS = 0.25


def _safe_tok(raw: str, max_len: int = 24) -> str:
    cleaned = "".join(ch for ch in str(raw)[:max_len] if 32 <= ord(ch) <= 126 and ch not in ("\r", "\n"))
    return cleaned or "input"


@dataclass(frozen=True)
class KaliLevelDef:
    """Safe public specification + virtual filesystem (answer stored separately)."""

    id: str
    level: int
    tier: KaliTier
    title: str
    challenge_type: ChallengeType
    story: str
    task: str
    recommended_commands: tuple[str, ...]
    hints: tuple[str, str, str]
    xp_reward: int
    what_you_learned: str
    files: dict[str, str]
    dirs: tuple[str, ...]
    ps_output: tuple[str, ...] = ()
    ss_output: tuple[str, ...] = ()
    svc_output: tuple[str, ...] = ()


@dataclass(frozen=True)
class KaliTerminalResult:
    """Response from executing one simulated Kali command."""

    output: str
    truncated: bool
    ok: bool
    cwd: str
    is_root: bool


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _rot13(text: str) -> str:
    return codecs.encode(text, "rot_13")


def _hex(text: str) -> str:
    return text.encode("utf-8").hex()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# Backend-only expected answers (never sent in API descriptors, hints, or frontend bundle).
_KALI_ANSWERS: dict[str, str] = {
    "kali-01-hidden-dotfile": "gate01-shadow-dotfile",
    "kali-02-nested-vault": "gate02-nested-vault",
    "kali-03-deep-path": "/home/kali/projects/alpha/logs",
    "kali-04-line-count": "14",
    "kali-05-unique-token": "gate05-solo-needle",
    "kali-06-grep-case": "gate06-mixed-case",
    "kali-07-cut-csv": "svc_vault_07",
    "kali-08-top-talker": "203.0.113.77",
    "kali-09-base64-decode": "gate09-b64-decoded",
    "kali-10-rot13-cipher": "gate10-rot13-clear",
    "kali-11-hex-reverse": "gate11-hex-unpacked",
    "kali-12-sudo-root-vault": "gate12-root-access",
    "kali-13-sha256-tamper": "fw_b.bin",
    "kali-14-strings-dump": "FLAG{gate14-strings-win}",
    "kali-15-service-triage": "rev_proxy:4444",
    "kali-16-final-chain": "gate16-chain-master",
}


def _build_levels() -> tuple[KaliLevelDef, ...]:
    fw_a = "firmware-image-alpha-v1.0-ok\n"
    fw_b_good = "firmware-image-beta-v1.0-ok\n"
    fw_b_bad = "firmware-image-beta-v1.0-TAMPERED\n"
    fw_c = "firmware-image-gamma-v1.0-ok\n"
    manifest = "\n".join(
        [
            f"{_sha256_text(fw_a)}  fw_a.bin",
            f"{_sha256_text(fw_b_good)}  fw_b.bin",
            f"{_sha256_text(fw_c)}  fw_c.bin",
        ]
    )

    report_lines = [
        f"2026-12-01T00:{idx:02d}:00Z worker=node-{(idx % 3) + 1} status=OK"
        for idx in range(1, 15)
    ]

    tokens = [
        "bravo-88",
        "delta-12",
        "echo-45",
        "delta-12",
        "charlie-09",
        "alpha-33",
        "echo-45",
        "bravo-88",
        "gate05-solo-needle",
        "alpha-33",
        "charlie-09",
        "foxtrot-71",
        "foxtrot-71",
    ]

    traffic_ips = (
        ["192.0.2.15"] * 3
        + ["198.51.100.22"] * 4
        + ["203.0.113.77"] * 9
        + ["192.0.2.44"] * 2
        + ["198.51.100.90"] * 5
    )
    traffic_lines = [
        f"2026-12-01T03:{i:02d}:10Z {ip} GET /api/v1/status 200"
        for i, ip in enumerate(traffic_ips)
    ]

    return (
        KaliLevelDef(
            id="kali-01-hidden-dotfile",
            level=1,
            tier="Beginner",
            title="Hidden Note in Home",
            challenge_type="password_gate",
            story="Your Kali sandbox home looks almost empty, but Linux hides files starting with a dot (.).",
            task="Find the hidden dotfile in /home/kali and paste the unlock password inside it to unlock Level 2.",
            recommended_commands=("ls -la", "cat"),
            hints=(
                "Plain 'ls' hides files whose names begin with a dot.",
                "Run 'ls -la' to reveal dotfiles inside /home/kali.",
                "Read the hidden welcome file with 'cat .welcome'.",
            ),
            xp_reward=100,
            what_you_learned="Linux hides dotfiles from standard 'ls'; defenders and attackers both inspect them with 'ls -la'.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/readme.txt": "Welcome to Kali Linux Lab! Check for hidden files in this directory.",
                "/home/kali/.welcome": "Level 2 unlock password: gate01-shadow-dotfile",
            },
        ),
        KaliLevelDef(
            id="kali-02-nested-vault",
            level=2,
            tier="Beginner",
            title="The Nested Vault",
            challenge_type="password_gate",
            story="An analyst left the next gate password inside a subdirectory while leaving a decoy note outside.",
            task="Navigate into the nested directories under /home/kali (avoid decoys) and paste the password for Level 3.",
            recommended_commands=("cd", "ls", "find", "cat"),
            hints=(
                "Use 'ls' or 'find' to explore subdirectories under /home/kali.",
                "Change into 'vault/inner' with 'cd vault/inner'.",
                "Read 'note.txt' using 'cat note.txt'.",
            ),
            xp_reward=100,
            what_you_learned="Combining 'find', 'cd', and 'ls' quickly maps nested folders without guessing paths.",
            dirs=("/", "/home", "/home/kali", "/home/kali/vault", "/home/kali/vault/inner", "/root"),
            files={
                "/home/kali/readme.txt": "The real password is stored deeper inside vault/.",
                "/home/kali/vault/decoy.txt": "Decoy only — keep looking deeper inside vault/.",
                "/home/kali/vault/inner/note.txt": "Level 3 unlock password: gate02-nested-vault",
            },
        ),
        KaliLevelDef(
            id="kali-03-deep-path",
            level=3,
            tier="Beginner",
            title="Where Is app.log?",
            challenge_type="output_match",
            story="You need to report the exact absolute folder path holding a production log file.",
            task="Locate 'app.log', enter its directory, run 'pwd', and paste the exact absolute path.",
            recommended_commands=("find", "cd", "pwd"),
            hints=(
                "Run 'find' to list files inside /home/kali.",
                "Change into the directory containing 'app.log' using 'cd projects/alpha/logs'.",
                "Run 'pwd' and submit its output path verbatim.",
            ),
            xp_reward=110,
            what_you_learned="'pwd' prints your exact working directory — vital when documenting incident paths unambiguously.",
            dirs=(
                "/",
                "/home",
                "/home/kali",
                "/home/kali/projects",
                "/home/kali/projects/alpha",
                "/home/kali/projects/alpha/logs",
                "/home/kali/projects/beta",
                "/root",
            ),
            files={
                "/home/kali/readme.txt": "Locate app.log and submit the exact folder path shown by pwd.",
                "/home/kali/projects/beta/notes.txt": "Nothing here — check alpha.",
                "/home/kali/projects/alpha/logs/app.log": "2026-12-01T01:00:00Z service=alpha state=healthy",
            },
        ),
        KaliLevelDef(
            id="kali-04-line-count",
            level=4,
            tier="Beginner",
            title="Measure the Log",
            challenge_type="output_match",
            story="Before grepping a log file, you should know how many entries it holds.",
            task="Count the total number of lines in 'report.log' and submit only the integer count.",
            recommended_commands=("wc -l", "cat -n"),
            hints=(
                "Use the word/line count utility 'wc'.",
                "Pass '-l' to count lines: 'wc -l report.log'.",
                "Submit only the number printed before the filename.",
            ),
            xp_reward=110,
            what_you_learned="'wc -l' measures volume fast so you know if you are looking at tens or millions of events.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/report.log": "\n".join(report_lines),
            },
        ),
        KaliLevelDef(
            id="kali-05-unique-token",
            level=5,
            tier="Intermediate",
            title="Find the Unique Token",
            challenge_type="password_gate",
            story="Every token in 'tokens.txt' appears twice — except the one unlock password.",
            task="Sort and isolate the single line appearing only once, then paste it to unlock Level 6.",
            recommended_commands=("sort", "uniq -u", "uniq -c"),
            hints=(
                "'uniq' only compares adjacent lines, so sort the file first.",
                "Pipe 'sort tokens.txt' into 'uniq -c' or 'uniq -u'.",
                "Copy the lone token whose count is 1.",
            ),
            xp_reward=125,
            what_you_learned="Piping 'sort | uniq -u' immediately exposes rare outliers buried inside repetitive telemetry.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/tokens.txt": "\n".join(tokens),
            },
        ),
        KaliLevelDef(
            id="kali-06-grep-case",
            level=6,
            tier="Intermediate",
            title="Case-Insensitive Search",
            challenge_type="password_gate",
            story="A debug log accidentally printed a passkey using mixed uppercase/lowercase lettering.",
            task="Search 'server.log' ignoring letter case for the word 'passkey' and paste the found password.",
            recommended_commands=("grep -i", "head"),
            hints=(
                "A plain lowercase search can miss 'PassKey' or 'PASSKEY'.",
                "Use the '-i' flag with grep: 'grep -i passkey server.log'.",
                "Submit only the password token after the colon.",
            ),
            xp_reward=125,
            what_you_learned="'grep -i' prevents case mismatches from hiding indicators in messy application logs.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/server.log": "\n".join(
                    [f"INFO request_id={i} path=/health status=200" for i in range(1, 16)]
                    + ["WARN config_debug PaSsKeY: gate06-mixed-case"]
                    + [f"INFO request_id={i} path=/status status=200" for i in range(16, 26)]
                ),
            },
        ),
        KaliLevelDef(
            id="kali-07-cut-csv",
            level=7,
            tier="Intermediate",
            title="Delimited Field Extraction",
            challenge_type="output_match",
            story="Service accounts are stored in colon-separated format inside 'accounts.csv' (uid:role:account:status).",
            task="Extract the account name (column 3) for the row whose role is 'backup-daemon' and paste it.",
            recommended_commands=("grep", "cut -d : -f 3"),
            hints=(
                "First filter for 'backup-daemon' using grep.",
                'Pipe into cut using ":" as delimiter: cut -d ":" -f 3.',
                "Submit only the third field value.",
            ),
            xp_reward=130,
            what_you_learned="'cut -d -f' cleanly slices structured CSV/colon records into targeted columns.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/accounts.csv": "\n".join(
                    [
                        "1001:analyst:maya_lin:active",
                        "1002:monitoring:svc_metrics_01:active",
                        "1003:backup-daemon:svc_vault_07:active",
                        "1004:viewer:guest_ro:disabled",
                    ]
                ),
            },
        ),
        KaliLevelDef(
            id="kali-08-top-talker",
            level=8,
            tier="Intermediate",
            title="Top Talker Pipe Chain",
            challenge_type="command_puzzle",
            story="One documentation IP is flooding '/api/v1/status' inside 'traffic.log'.",
            task="Chain cut, sort, uniq -c, and sort -rn to identify the single IP address with the most requests.",
            recommended_commands=("cut", "sort", "uniq -c", "sort -rn"),
            hints=(
                "Column 2 (space-separated) holds the source IP address.",
                'Try: cut -d " " -f 2 traffic.log | sort | uniq -c',
                "Add '| sort -rn' or inspect the highest count and submit that IP.",
            ),
            xp_reward=140,
            what_you_learned="The classic SOC one-liner 'cut | sort | uniq -c | sort -rn' ranks noisy sources instantly.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/traffic.log": "\n".join(traffic_lines),
            },
        ),
        KaliLevelDef(
            id="kali-09-base64-decode",
            level=9,
            tier="Advanced",
            title="Base64 Decode",
            challenge_type="password_gate",
            story="Attackers routinely obfuscate tokens with Base64 before exfiltrating them.",
            task="Decode 'secret.b64' with 'base64 -d' and paste the plaintext password to unlock Level 10.",
            recommended_commands=("cat", "base64 -d"),
            hints=(
                "Inspect 'secret.b64' first with 'cat secret.b64'.",
                "Use the '-d' decode flag on base64.",
                "Run 'base64 -d secret.b64' and paste the decoded string.",
            ),
            xp_reward=150,
            what_you_learned="Base64 is encoding, not encryption — anyone with 'base64 -d' can reverse it immediately.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/secret.b64": _b64("gate09-b64-decoded"),
            },
        ),
        KaliLevelDef(
            id="kali-10-rot13-cipher",
            level=10,
            tier="Advanced",
            title="ROT13 Cipher Note",
            challenge_type="password_gate",
            story="A message in 'cipher.txt' shifts every English letter 13 places forward.",
            task="Decode 'cipher.txt' using 'rot13' and paste the recovered unlock password.",
            recommended_commands=("cat", "rot13"),
            hints=(
                "Inspect 'cipher.txt' with 'cat cipher.txt'.",
                "Applying ROT13 twice restores the original letters.",
                "Run 'rot13 cipher.txt' to reveal the password.",
            ),
            xp_reward=150,
            what_you_learned="Simple substitution ciphers like ROT13 hide words from casual glances only — never real secrets.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/cipher.txt": _rot13("gate10-rot13-clear"),
            },
        ),
        KaliLevelDef(
            id="kali-11-hex-reverse",
            level=11,
            tier="Advanced",
            title="Hex Payload Reversal",
            challenge_type="password_gate",
            story="Raw hexadecimal strings often show up inside packet captures and encoded shell commands.",
            task="Convert 'encoded.hex' back into ASCII text using 'xxd -r' and paste the unlock password.",
            recommended_commands=("cat", "xxd -r"),
            hints=(
                "View the hex bytes with 'cat encoded.hex'.",
                "Use 'xxd -r' to reverse hex back into readable text.",
                "Run 'xxd -r encoded.hex'.",
            ),
            xp_reward=160,
            what_you_learned="Reversing hex representations with 'xxd -r' reveals embedded commands, URLs, and indicators.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/encoded.hex": _hex("gate11-hex-unpacked"),
            },
        ),
        KaliLevelDef(
            id="kali-12-sudo-root-vault",
            level=12,
            tier="Advanced",
            title="Privilege Check & Root Vault",
            challenge_type="password_gate",
            story="The Tier 4 unlock key sits inside '/root/.root_key'. Standard user 'kali' cannot open /root.",
            task="Check your sudo privileges, elevate to root inside the fake sandbox, read '/root/.root_key', and paste the password.",
            recommended_commands=("sudo -l", "sudo su -", "ls -la", "cat"),
            hints=(
                "Run 'sudo -l' to see simulated elevation permissions.",
                "Use 'sudo su -' to enter '/root' (or 'sudo ls -la /root').",
                "Read the hidden file '.root_key' inside /root.",
            ),
            xp_reward=175,
            what_you_learned="Always audit 'sudo -l' and protect root-only dotfiles — overly broad sudo rights instantly grant full control.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/readme.txt": "Check sudo -l, then inspect /root for the hidden vault key.",
                "/root/.root_key": "Tier 4 unlock password: gate12-root-access",
            },
        ),
        KaliLevelDef(
            id="kali-13-sha256-tamper",
            level=13,
            tier="Expert",
            title="Firmware Integrity Audit",
            challenge_type="output_match",
            story="One of three firmware images in 'hashes/' no longer matches its published SHA-256 checksum.",
            task="Run 'sha256sum' on each .bin file inside 'hashes/', compare against 'manifest.sha256', and submit the tampered filename.",
            recommended_commands=("cd hashes", "cat manifest.sha256", "sha256sum"),
            hints=(
                "Change into 'hashes' and print 'manifest.sha256'.",
                "Run 'sha256sum' on each .bin file listed in 'hashes/'.",
                "Submit only the filename whose hash does NOT match manifest.sha256.",
            ),
            xp_reward=180,
            what_you_learned="Cryptographic hashes detect even a single-byte modification in binaries or downloaded updates.",
            dirs=("/", "/home", "/home/kali", "/home/kali/hashes", "/root"),
            files={
                "/home/kali/hashes/manifest.sha256": manifest,
                "/home/kali/hashes/fw_a.bin": fw_a,
                "/home/kali/hashes/fw_b.bin": fw_b_bad,
                "/home/kali/hashes/fw_c.bin": fw_c,
            },
        ),
        KaliLevelDef(
            id="kali-14-strings-dump",
            level=14,
            tier="Expert",
            title="Strings Inside Noisy Dump",
            challenge_type="password_gate",
            story="Binary-style dumps mix unreadable noise with short ASCII strings left behind by malware.",
            task="Extract readable strings from 'dump.dat', filter for 'FLAG{', and paste the full flag/password.",
            recommended_commands=("strings", "grep"),
            hints=(
                "Avoid dumping raw noise directly — run 'strings dump.dat'.",
                'Pipe the result into grep: strings dump.dat | grep "FLAG{"',
                "Paste the full FLAG{...} string exactly.",
            ),
            xp_reward=185,
            what_you_learned="'strings' pulls hardcoded URLs, keys, and flags out of noisy or binary forensic artifacts.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/dump.dat": "\n".join(
                    [
                        "\x01\x02\x03\x04\x05\x06",
                        "hdr",
                        "x\x00y\x00z\x00",
                        "artifact_blob_header_v4",
                        "\x07\x08\x09\x0a\x0b",
                        "FLAG{gate14-strings-win}",
                        "\x0c\x0d\x0e",
                    ]
                ),
            },
        ),
        KaliLevelDef(
            id="kali-15-service-triage",
            level=15,
            tier="Expert",
            title="Rogue Process & Socket Triage",
            challenge_type="output_match",
            story="An unexpected listener opened on this simulated Kali host.",
            task="Use 'ps aux' and 'ss -tulnp' to find the rogue process listening on a non-standard port, then submit '<process>:<port>'.",
            recommended_commands=("ps aux", "ss -tulnp", "systemctl"),
            hints=(
                "Compare standard lab ports (2222, 8080, 8081) against 'ss -tulnp'.",
                "Look at the unusual port in the 4000s and its owning process name.",
                "Format your answer strictly as processname:port.",
            ),
            xp_reward=190,
            what_you_learned="Correlating 'ps aux' with 'ss -tulnp' quickly exposes unauthorized backdoors or reverse proxies.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/readme.txt": "Inspect running processes (ps aux) and listening sockets (ss -tulnp).",
            },
            ps_output=(
                "USER       PID %CPU %MEM STAT COMMAND (simulated)",
                "root         1  0.0  0.1 Ss   /sbin/systemd",
                "root       412  0.0  0.2 Ss   sshd: /usr/sbin/sshd [listener]",
                "www-data   518  0.0  0.3 S    nginx: worker process",
                "kali       889  0.4  0.5 Sl   /tmp/rev_proxy --listen 4444",
            ),
            ss_output=(
                "Proto  State   Local Address        Process (simulated RFC 5737)",
                "tcp    LISTEN  192.0.2.10:2222      sshd",
                "tcp    LISTEN  192.0.2.10:8080      nginx",
                "tcp    LISTEN  192.0.2.10:4444      rev_proxy",
            ),
            svc_output=(
                "UNIT                LOAD   ACTIVE SUB     DESCRIPTION (simulated)",
                "sshd.service        loaded active running Simulated OpenSSH",
                "nginx.service       loaded active running Simulated HTTP Portal",
            ),
        ),
        KaliLevelDef(
            id="kali-16-final-chain",
            level=16,
            tier="Expert",
            title="Full Kali Chain Finale",
            challenge_type="password_gate",
            story="Two split password halves guard completion: Part 1 is Base64-encoded inside a path cited by 'audit.log'; Part 2 is inside root's hidden vault.",
            task="Read 'audit.log', decode the referenced Base64 file, elevate with 'sudo' to read '/root/.final_part', join Part 1 + Part 2, and paste the final passphrase.",
            recommended_commands=("grep", "base64 -d", "sudo su -", "cat"),
            hints=(
                "Search 'audit.log' for 'blob.b64' to find Part 1's directory.",
                "Decode '/opt/case/blob.b64' with 'base64 -d' (keep the trailing hyphen).",
                "Elevate with 'sudo su -' and read '/root/.final_part', then join both strings.",
            ),
            xp_reward=250,
            what_you_learned="Real investigations chain log triage, path navigation, decoding, and privilege awareness together.",
            dirs=("/", "/home", "/home/kali", "/opt", "/opt/case", "/root"),
            files={
                "/home/kali/audit.log": "\n".join(
                    [
                        "2026-12-01T04:00:00Z status=ok note=routine_check",
                        "2026-12-01T04:02:14Z alert=split_secret path=/opt/case/blob.b64",
                        "2026-12-01T04:02:55Z hint=second_half_stored_in_root_vault",
                    ]
                ),
                "/opt/case/blob.b64": _b64("gate16-chain-"),
                "/root/.final_part": "master",
            },
        ),
    )


def _tier_for_level(level_num: int) -> KaliTier:
    if level_num <= 10:
        return "Beginner"
    if level_num <= 20:
        return "Intermediate"
    if level_num <= 30:
        return "Advanced"
    if level_num <= 40:
        return "Expert"
    return "Master"


_KALI_ANSWERS.update(EXT_KALI_ANSWERS)
_RAW_ALL_LEVELS: tuple[KaliLevelDef, ...] = _build_levels() + build_extended_levels(KaliLevelDef)
_KALI_LEVELS: tuple[KaliLevelDef, ...] = tuple(
    replace(lvl, tier=_tier_for_level(lvl.level)) for lvl in _RAW_ALL_LEVELS
)
_KALI_BY_ID: dict[str, KaliLevelDef] = {lvl.id: lvl for lvl in _KALI_LEVELS}
TOTAL_KALI_LEVELS = len(_KALI_LEVELS)
MAX_KALI_XP = sum(lvl.xp_reward for lvl in _KALI_LEVELS)


def list_kali_levels_ordered() -> tuple[KaliLevelDef, ...]:
    return _KALI_LEVELS


def get_kali_level(level_id: str) -> KaliLevelDef | None:
    return _KALI_BY_ID.get(level_id)


def evaluate_kali_submission(level_id: str, raw_answer: str) -> bool:
    """Constant-time normalized comparison against backend-only expected password/output."""
    expected = _KALI_ANSWERS.get(level_id)
    if expected is None or not isinstance(raw_answer, str):
        return False
    norm_sub = " ".join(raw_answer.strip().split())
    norm_exp = " ".join(expected.strip().split())
    return hmac.compare_digest(norm_sub.encode("utf-8"), norm_exp.encode("utf-8"))


def _norm_path(raw: str, cwd: str, is_root: bool) -> str:
    home = _ROOT_HOME if is_root else _KALI_HOME
    if not raw or raw == "~":
        expanded = home
    elif raw.startswith("~/"):
        expanded = home + "/" + raw[2:]
    elif raw.startswith("/"):
        expanded = raw
    else:
        expanded = ("" if cwd == "/" else cwd) + "/" + raw

    parts: list[str] = []
    for seg in expanded.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts:
                parts.pop()
        else:
            parts.append(seg)
    return "/" if not parts else "/" + "/".join(parts)


def _children_of(level: KaliLevelDef, directory: str, *, show_all: bool) -> list[tuple[str, bool, int]]:
    """Return sorted (name, is_dir, size_bytes) entries inside a virtual directory."""
    prefix = "/" if directory == "/" else directory + "/"
    seen: dict[str, tuple[bool, int]] = {}
    for d in level.dirs:
        if d.startswith(prefix) and d != directory:
            rest = d[len(prefix) :]
            name = rest.split("/")[0]
            if name and (show_all or not name.startswith(".")):
                seen[name] = (True, 4096)
    for fpath, content in level.files.items():
        if fpath.startswith(prefix):
            rest = fpath[len(prefix) :]
            if "/" not in rest:
                if show_all or not rest.startswith("."):
                    seen[rest] = (False, len(content.encode("utf-8")))
    return [(k, v[0], v[1]) for k, v in sorted(seen.items())]


def _read_virtual_file(
    level: KaliLevelDef,
    arg: str,
    cwd: str,
    is_root: bool,
) -> tuple[str | None, str | None]:
    """Return (content, error_message) enforcing /root isolation strictly."""
    target = _norm_path(arg, cwd, is_root)
    if (target == _ROOT_HOME or target.startswith(_ROOT_HOME + "/")) and not is_root:
        return None, f"Permission denied: {arg} (use 'sudo' or 'sudo su -')"
    if target not in level.files:
        return None, f"{arg}: No such file in current sandbox level"
    return level.files[target], None


def _truncate_kali(lines: list[str]) -> tuple[str, bool]:
    truncated = len(lines) > _MAX_OUTPUT_LINES
    if truncated:
        lines = lines[:_MAX_OUTPUT_LINES]
    text = "\n".join(lines)
    encoded = text.encode("utf-8")
    if len(encoded) > _MAX_OUTPUT_BYTES:
        truncated = True
        sliced = encoded[: _MAX_OUTPUT_BYTES - 24].decode("utf-8", errors="ignore")
        return f"{sliced}\n[output truncated]", True
    if truncated:
        return f"{text}\n[output truncated]", True
    return text, False


def execute_kali_command(
    level: KaliLevelDef,
    raw_command: str,
    *,
    cwd: str = _KALI_HOME,
    is_root: bool = False,
) -> KaliTerminalResult:
    """Execute a safe simulated Kali command pipeline strictly inside one level's RAM tree."""
    safe_cwd = cwd if cwd in level.dirs else _KALI_HOME
    safe_root = bool(is_root)
    if safe_cwd.startswith(_ROOT_HOME) and not safe_root:
        safe_cwd = _KALI_HOME

    try:
        pipeline = parse_command_pipeline(
            raw_command,
            max_chars=256,
            max_pipes=3,
            max_args_per_stage=16,
            max_total_args=32,
        )
    except TerminalSyntaxError as exc:
        return KaliTerminalResult(str(exc), False, False, safe_cwd, safe_root)

    stdin_lines: list[str] | None = None
    cur_cwd = safe_cwd
    cur_root = safe_root
    deadline = time.perf_counter() + _TIMEOUT_SECONDS

    def _run_one(stage: tuple[str, ...], inp: list[str] | None, eff_root: bool) -> tuple[list[str], bool, str | None]:
        nonlocal cur_cwd, cur_root
        if time.perf_counter() > deadline:
            return [], False, "Command execution timed out inside simulated Kali sandbox."
        cmd = stage[0]
        args = stage[1:]

        if cmd == "clear":
            return [], True, None
        if cmd == "help":
            return [
                "Kali Lab Sandbox Commands (100% in-memory, zero host access):",
                "  Navigation: ls [-la|-lh|-ltr], cd <dir>, pwd, find [path]",
                "  Inspect:    cat [-n], nl, head [-n N], tail [-n N], wc [-l|-w|-c], file, stat",
                "  Filter:     grep [-i|-v|-c], cut -d <C> -f <N>, sort [-r|-n], uniq [-c|-u|-d], rev, tr",
                "  Decode/Sec: base64 -d, rot13, xxd -r, sha256sum, md5sum, strings",
                "  Privilege:  whoami, id, env, sudo -l, sudo su -, sudo <cmd>, su -, exit",
                "  System/Net: ps aux, ss -tulnp, systemctl, ip a, uname -a, neofetch, lsb_release",
            ], True, None
        if cmd == "pwd":
            return [cur_cwd], True, None
        if cmd == "whoami":
            return ["root" if eff_root else "kali"], True, None
        if cmd == "id":
            return (
                ["uid=0(root) gid=0(root) groups=0(root) (simulated)"]
                if eff_root
                else ["uid=1000(kali) gid=1000(kali) groups=1000(kali)"],
                True,
                None,
            )
        if cmd == "hostname":
            return ["kali-sandbox"], True, None
        if cmd == "uname":
            return ["Linux kali-sandbox 6.8.0-kali-virtual x86_64 GNU/Linux (simulated)"], True, None
        if cmd == "lsb_release":
            return [
                "Distributor ID: Kali (simulated)",
                "Description:    Kali GNU/Linux Rolling — BaitScribe Lab",
                "Release:        2026.lab",
            ], True, None
        if cmd == "neofetch":
            user_lbl = "root" if eff_root else "kali"
            return [
                f"  {user_lbl}@kali-sandbox (simulated)",
                "  ----------------------------------",
                "  OS:       Kali GNU/Linux Rolling (in-memory lab)",
                "  Kernel:   6.8.0-kali-virtual x86_64",
                "  Host IP:  192.0.2.10/24 (RFC 5737 dummy)",
                "  Shell:    virtual-readonly-sh",
            ], True, None
        if cmd == "env":
            u = "root" if eff_root else "kali"
            h = _ROOT_HOME if eff_root else _KALI_HOME
            return [
                f"USER={u}",
                f"HOME={h}",
                f"PWD={cur_cwd}",
                "SHELL=/virtual/readonly-sh",
                "LAB_MODE=read-only-simulated",
            ], True, None
        if cmd == "exit" or cmd == "logout":
            if cur_root:
                cur_root = False
                cur_cwd = _KALI_HOME
                return ["[simulated] Returned to kali user (/home/kali)."], True, None
            return ["[simulated] Already in kali session."], True, None
        if cmd == "sudo":
            if not args:
                return [], False, "usage: sudo [-l | -i | su - | <command>]"
            if args[0] == "-l":
                return [
                    "User kali may run the following simulated commands on kali-sandbox:",
                    "    (ALL : ALL) NOPASSWD: SIMULATED_LAB_ONLY",
                ], True, None
            if args[0] == "-i" or (args[0] == "su" and len(args) >= 2 and args[1] == "-"):
                cur_root = True
                cur_cwd = _ROOT_HOME
                return ["[simulated] Switched to root login shell (/root). Type 'exit' to return."], True, None
            if args[0] in ("-s", "su"):
                cur_root = True
                return [f"[simulated] Switched to root (staying in {cur_cwd}). Use 'sudo su -' or 'cd /root' for /root."], True, None
            return _run_one(tuple(args), inp, True)
        if cmd == "su":
            is_login = len(args) >= 1 and args[0] == "-"
            target = args[1] if (len(args) >= 2 and args[0] == "-") else (args[0] if args else "root")
            if target in ("-", "root"):
                cur_root = True
                if is_login:
                    cur_cwd = _ROOT_HOME
                    return ["[simulated] Switched to root login shell (/root). Type 'exit' to return."], True, None
                return [f"[simulated] Switched to root (staying in {cur_cwd}). Type 'exit' to return."], True, None
            if target == "kali":
                cur_root = False
                cur_cwd = _KALI_HOME
                return ["[simulated] Returned to kali session."], True, None
            return [], False, f"su: unknown simulated user '{_safe_tok(target, 20)}'"
        if cmd == "cd":
            target = _norm_path(args[0] if args else "", cur_cwd, eff_root)
            if target not in level.dirs:
                return [], False, f"cd: {_safe_tok(args[0] if args else target)}: No such directory"
            if (target == _ROOT_HOME or target.startswith(_ROOT_HOME + "/")) and not eff_root:
                return [], False, "cd: /root: Permission denied (use 'sudo su -')"
            cur_cwd = target
            return [], True, None
        if cmd == "ls":
            flags = ""
            target_arg = ""
            for a in args:
                if a.startswith("-") and len(a) > 1:
                    flags += a[1:]
                elif not target_arg:
                    target_arg = a
            target_dir = _norm_path(target_arg, cur_cwd, eff_root) if target_arg else cur_cwd
            if target_dir not in level.dirs:
                return [], False, f"ls: cannot access '{target_arg or target_dir}': No such file or directory"
            if (target_dir == _ROOT_HOME or target_dir.startswith(_ROOT_HOME + "/")) and not eff_root:
                return [], False, f"ls: cannot open directory '{target_dir}': Permission denied"
            show_all = "a" in flags
            long_fmt = "l" in flags
            reverse = "r" in flags
            children = _children_of(level, target_dir, show_all=show_all)
            if reverse:
                children.reverse()
            if not long_fmt:
                return ["  ".join(name for name, _, _ in children)] if children else [], True, None
            rows = [f"total {len(children)} (simulated)"]
            owner = "root" if target_dir.startswith(_ROOT_HOME) else "kali"
            for name, is_dir, sz in children:
                mode = "drwx------" if (name == "root" and target_dir == "/") else ("drwxr-xr-x" if is_dir else "-rw-r--r--")
                rows.append(f"{mode} 1 {owner} {owner} {sz:>6} Dec 01 02:30 {name}")
            return rows, True, None
        if cmd == "find":
            start = _norm_path(args[0] if args and not args[0].startswith("-") else "", cur_cwd, eff_root) if (args and not args[0].startswith("-")) else cur_cwd
            if (start == _ROOT_HOME or start.startswith(_ROOT_HOME + "/")) and not eff_root:
                return [], False, f"find: '{start}': Permission denied"
            if start not in level.dirs:
                return [], False, f"find: '{start}': No such directory"
            prefix = "/" if start == "/" else start + "/"
            found: list[str] = []
            for p in sorted(set(level.dirs) | set(level.files.keys())):
                if (p == start or p.startswith(prefix)) and not (not eff_root and p.startswith(_ROOT_HOME + "/")):
                    found.append(p)
            return found, True, None
        if cmd == "ps":
            if level.ps_output:
                return list(level.ps_output), True, None
            return [
                "USER       PID %CPU %MEM STAT COMMAND (simulated)",
                "root         1  0.0  0.1 Ss   /sbin/systemd",
                "root       412  0.0  0.2 Ss   sshd: /usr/sbin/sshd [listener]",
                "www-data   518  0.0  0.3 S    nginx: worker process",
            ], True, None
        if cmd in ("ss", "netstat"):
            if level.ss_output:
                return list(level.ss_output), True, None
            return [
                "Proto  State   Local Address        Process (simulated RFC 5737)",
                "tcp    LISTEN  192.0.2.10:2222      sshd",
                "tcp    LISTEN  192.0.2.10:8080      nginx",
            ], True, None
        if cmd == "systemctl":
            if level.svc_output:
                return list(level.svc_output), True, None
            return [
                "UNIT          LOAD   ACTIVE SUB     DESCRIPTION (simulated)",
                "sshd.service  loaded active running Simulated OpenSSH",
                "nginx.service loaded active running Simulated HTTP Portal",
            ], True, None
        if cmd in ("ip", "ifconfig"):
            return ["eth0: inet 192.0.2.10/24 (simulated RFC 5737)"], True, None
        if cmd == "echo":
            return [" ".join(args)], True, None
        if cmd in ("touch", "mkdir", "cp", "mv", "chmod", "chown", "apt", "apt-get"):
            return [f"[simulated] {cmd}: read-only in-memory lab (no files modified or packages installed)."], True, None
        if cmd in ("nmap", "ping", "dig", "nslookup", "whois"):
            return [f"[simulated] {cmd}: offline lab sandbox (zero network packets sent)."], True, None

        # Helper to pull lines from file operand or stdin
        def _load_lines(file_operand: str | None) -> tuple[list[str] | None, str | None]:
            if time.perf_counter() > deadline:
                return None, "Command execution timed out inside simulated Kali sandbox."
            if file_operand is not None:
                text, err = _read_virtual_file(level, file_operand, cur_cwd, eff_root)
                if err is not None or text is None:
                    return None, _safe_tok(err or "file read error", 80)
                return text.splitlines()[:_MAX_LINES_READ], None
            if inp is not None:
                return list(inp[:_MAX_LINES_READ]), None
            return None, f"{cmd}: missing file operand (or piped input)"

        if cmd == "cat":
            num_lines = "-n" in args
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            return ([f"{i:>4}  {l}" for i, l in enumerate(lines, 1)] if num_lines else lines), True, None
        if cmd in ("head", "tail"):
            n_val = 10
            f_arg = None
            i = 0
            while i < len(args):
                if args[i] == "-n" and i + 1 < len(args) and args[i + 1].isdigit():
                    n_val = max(1, min(200, int(args[i + 1])))
                    i += 2
                    continue
                if args[i].startswith("-n") and args[i][2:].isdigit():
                    n_val = max(1, min(200, int(args[i][2:])))
                    i += 1
                    continue
                if not args[i].startswith("-"):
                    f_arg = args[i]
                i += 1
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            return (lines[:n_val] if cmd == "head" else lines[-n_val:]), True, None
        if cmd == "wc":
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            joined = "\n".join(lines)
            words = sum(len(l.split()) for l in lines)
            nbytes = len(joined.encode("utf-8"))
            if "-l" in args:
                return [str(len(lines))], True, None
            if "-w" in args:
                return [str(words)], True, None
            if "-c" in args:
                return [str(nbytes)], True, None
            return [f"{len(lines)} {words} {nbytes}"], True, None
        if cmd == "grep":
            icase = False
            invert = False
            count_only = False
            pos_args: list[str] = []
            for a in args:
                if a.startswith("-") and len(a) > 1 and not pos_args:
                    for fl in a[1:]:
                        if fl == "i":
                            icase = True
                        elif fl == "v":
                            invert = True
                        elif fl == "c":
                            count_only = True
                        else:
                            return [], False, f"grep: unsupported option '-{_safe_tok(fl, 1)}'"
                else:
                    pos_args.append(a)
            if not pos_args:
                return [], False, "grep: usage: grep [-i|-v|-c] <text> [file]"
            needle = pos_args[0].lower() if icase else pos_args[0]
            f_arg = pos_args[1] if len(pos_args) >= 2 else None
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            matched = [
                l for l in lines if ((needle in (l.lower() if icase else l)) != invert)
            ]
            return ([str(len(matched))] if count_only else matched), True, None
        if cmd == "sort":
            rev = "-r" in args or "-rn" in args or "-nr" in args
            num = "-n" in args or "-rn" in args or "-nr" in args
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            if num:
                def _num_key(s: str) -> float:
                    tok = s.strip().split(" ", 1)[0][:32]
                    try:
                        val = float(tok)
                        return val if math.isfinite(val) else 0.0
                    except ValueError:
                        return 0.0
                return sorted(lines, key=_num_key, reverse=rev), True, None
            return sorted(lines, reverse=rev), True, None
        if cmd == "uniq":
            show_count = "-c" in args
            only_unique = "-u" in args
            only_dups = "-d" in args
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            groups: list[tuple[str, int]] = []
            for l in lines:
                if groups and groups[-1][0] == l:
                    groups[-1] = (l, groups[-1][1] + 1)
                else:
                    groups.append((l, 1))
            if only_dups:
                return [l for l, c in groups if c > 1], True, None
            if only_unique:
                return [l for l, c in groups if c == 1], True, None
            if show_count:
                return [f"{c:>4} {l}" for l, c in groups], True, None
            return [l for l, _ in groups], True, None
        if cmd == "nl":
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            out_nl: list[str] = []
            num = 0
            for l in lines:
                if l.strip():
                    num += 1
                    out_nl.append(f"{num:>6}  {l}")
                else:
                    out_nl.append("")
            return out_nl, True, None
        if cmd == "rev":
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            return [l[::-1] for l in lines], True, None
        if cmd == "tr":
            if not args:
                return [], False, 'tr: usage: tr -d "<chars>" [file]  OR  tr "<from>" "<to>" [file]'
            if args[0] == "-d":
                if len(args) < 2:
                    return [], False, 'tr: usage: tr -d "<chars>" [file]'
                drop_chars = set(args[1])
                f_arg = args[2] if len(args) >= 3 else None
                lines, err = _load_lines(f_arg)
                if err is not None or lines is None:
                    return [], False, err
                return ["".join(ch for ch in l if ch not in drop_chars) for l in lines], True, None
            if len(args) >= 2:
                src_s = args[0]
                dst_s = args[1]
                f_arg = args[2] if len(args) >= 3 else None
                if len(src_s) != len(dst_s) or not src_s:
                    return [], False, "tr: source and replacement sets must be equal non-empty length"
                trans = str.maketrans(src_s, dst_s)
                lines, err = _load_lines(f_arg)
                if err is not None or lines is None:
                    return [], False, err
                return [l.translate(trans) for l in lines], True, None
            return [], False, 'tr: usage: tr -d "<chars>" [file]  OR  tr "<from>" "<to>" [file]'
        if cmd == "cut":
            delim = "\t"
            field_spec = ""
            f_arg = None
            i = 0
            while i < len(args):
                if args[i] == "-d" and i + 1 < len(args):
                    delim = args[i + 1]
                    i += 2
                    continue
                if args[i] == "-f" and i + 1 < len(args):
                    field_spec = args[i + 1]
                    i += 2
                    continue
                if not args[i].startswith("-"):
                    f_arg = args[i]
                i += 1
            if not field_spec or len(delim) != 1:
                return [], False, 'cut: usage: cut -d "<char>" -f <col> [file]'
            cols = [int(c) for c in field_spec.split(",") if c.isdigit() and 1 <= int(c) <= 64][:20]
            if not cols:
                return [], False, "cut: invalid field index"
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            out_cut = []
            for l in lines:
                parts = l.split(delim)
                out_cut.append(delim.join(parts[c - 1] for c in cols if c - 1 < len(parts)))
            return out_cut, True, None
        if cmd == "base64":
            decode = "-d" in args or "--decode" in args
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            raw_joined = "".join(lines).strip()
            if decode:
                try:
                    decoded = base64.b64decode(raw_joined, validate=True).decode("utf-8", errors="replace")
                except Exception:
                    return [], False, "base64: invalid input"
                return decoded.splitlines(), True, None
            return [_b64("\n".join(lines))], True, None
        if cmd == "rot13":
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            return [_rot13(l) for l in lines], True, None
        if cmd == "xxd":
            reverse = "-r" in args
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            joined = "".join(lines).replace(" ", "").strip()
            if reverse:
                try:
                    decoded = bytes.fromhex(joined).decode("utf-8", errors="replace")
                except ValueError:
                    return [], False, "xxd: invalid hex input"
                return decoded.splitlines(), True, None
            return [("\n".join(lines)).encode("utf-8").hex()], True, None
        if cmd == "sha256sum":
            f_arg = next((a for a in args if not a.startswith("-")), None)
            if not f_arg:
                return [], False, "sha256sum: usage: sha256sum <file>"
            text, err = _read_virtual_file(level, f_arg, cur_cwd, eff_root)
            if err is not None or text is None:
                return [], False, err
            return [f"{_sha256_text(text)}  {f_arg}"], True, None
        if cmd == "md5sum":
            f_arg = next((a for a in args if not a.startswith("-")), None)
            if not f_arg:
                return [], False, "md5sum: usage: md5sum <file>"
            text, err = _read_virtual_file(level, f_arg, cur_cwd, eff_root)
            if err is not None or text is None:
                return [], False, err
            return [f"{hashlib.md5(text.encode('utf-8')).hexdigest()}  {f_arg}"], True, None
        if cmd == "strings":
            f_arg = next((a for a in args if not a.startswith("-")), None)
            lines, err = _load_lines(f_arg)
            if err is not None or lines is None:
                return [], False, err
            found_str: list[str] = []
            for l in lines:
                buf: list[str] = []
                for ch in l:
                    if 32 <= ord(ch) <= 126:
                        buf.append(ch)
                    else:
                        if len(buf) >= 4:
                            found_str.append("".join(buf))
                        buf.clear()
                if len(buf) >= 4:
                    found_str.append("".join(buf))
            return found_str, True, None
        if cmd in ("file", "stat"):
            if len(args) != 1:
                return [], False, f"{cmd}: usage: {cmd} <filename>"
            text, err = _read_virtual_file(level, args[0], cur_cwd, eff_root)
            if err is not None or text is None:
                return [], False, err
            sz = len(text.encode("utf-8"))
            if cmd == "file":
                return [f"{args[0]}: ASCII text (simulated in-memory file, {sz} bytes)"], True, None
            return [f"  File: {args[0]} (simulated)", f"  Size: {sz} bytes"], True, None

        return [], False, f"command not found: {_safe_tok(cmd)}. Type 'help' to list Kali Lab commands."

    for stage in pipeline.stages:
        out_lines, ok, err_msg = _run_one(stage, stdin_lines, cur_root)
        if not ok:
            return KaliTerminalResult(err_msg or "command failed", False, False, cur_cwd, cur_root)
        stdin_lines = out_lines

    final_out, was_trunc = _truncate_kali(stdin_lines or [])
    return KaliTerminalResult(final_out, was_trunc, True, cur_cwd, cur_root)


__all__ = [
    "ChallengeType",
    "KaliLevelDef",
    "KaliTerminalResult",
    "KaliTier",
    "MAX_KALI_XP",
    "TOTAL_KALI_LEVELS",
    "evaluate_kali_submission",
    "execute_kali_command",
    "get_kali_level",
    "list_kali_levels_ordered",
]
