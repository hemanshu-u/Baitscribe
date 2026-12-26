"""Extended Kali Linux Lab levels 17-50 (Advanced, Expert & Master tiers).

All passwords/flags are dummy fictional strings (`gateXX-...`, `FLAG{...}`), never real secrets.
Zero imports of subprocess, os, re, pathlib, sockets, or network libraries.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
from typing import Any


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _rot13(text: str) -> str:
    return codecs.encode(text, "rot_13")


def _hex(text: str) -> str:
    return text.encode("utf-8").hex()


def _rev(text: str) -> str:
    return text[::-1]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _md5(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


EXT_KALI_ANSWERS: dict[str, str] = {
    "kali-17-head-banner": "gate17-first-line",
    "kali-18-tail-latest": "gate18-last-entry",
    "kali-19-wc-bytes": "41",
    "kali-20-grep-count": "7",
    "kali-21-reverse-note": "gate21-flipped-back",
    "kali-22-duplicate-key": "gate22-twin-token",
    "kali-23-double-base64": "gate23-double-b64",
    "kali-24-hex-then-b64": "gate24-hex-to-b64",
    "kali-25-rot13-then-b64": "gate25-rot-to-b64",
    "kali-26-strip-noise": "gate26-clean-signal",
    "kali-27-tr-dashes": "gate27scrubbedtoken",
    "kali-28-nl-target": "gate28-line-marker",
    "kali-29-md5-legacy": "backup_c.img",
    "kali-30-multi-hidden": "gate30-deep-secret",
    "kali-31-sort-numeric": "9042",
    "kali-32-rev-b64": "gate32-rev-b64",
    "kali-33-cut-colon-pipe": "svc_deploy_33",
    "kali-34-grep-invert-count": "5",
    "kali-35-ssh-offender": "198.51.100.77",
    "kali-36-strings-offset": "FLAG{gate36-carved-ok}",
    "kali-37-root-config": "gate37-root-conf",
    "kali-38-opt-service": "gate38-opt-agent",
    "kali-39-ps-rogue-pid": "914",
    "kali-40-ss-backdoor": "beacon_d:9443",
    "kali-41-triple-decode": "gate41-triple-layer",
    "kali-42-sha256-chain": "patch_2.bin",
    "kali-43-split-opt-var": "gate43-two-halves",
    "kali-44-web-top-path": "/wp-login.php",
    "kali-45-unique-alert": "FLAG{gate45-lone-err}",
    "kali-46-root-hex-b64": "gate46-root-hex",
    "kali-47-tr-cipher": "gate47-clean-flag",
    "kali-48-multi-log-ip": "203.0.113.199",
    "kali-49-dual-vault": "gate49-alpha-omega",
    "kali-50-master-finale": "FLAG{gate50-kali-master}",
}


def build_extended_levels(cls: type[Any]) -> tuple[Any, ...]:
    """Construct Levels 17-50 using KaliLevelDef passed in to avoid circular imports."""
    b_a = "backup-image-a-clean\n"
    b_b = "backup-image-b-clean\n"
    b_c_ok = "backup-image-c-clean\n"
    b_c_bad = "backup-image-c-MODIFIED\n"
    md5_manifest = "\n".join(
        [
            f"{_md5(b_a)}  backup_a.img",
            f"{_md5(b_b)}  backup_b.img",
            f"{_md5(b_c_ok)}  backup_c.img",
        ]
    )

    p1 = "patch-v1-ok\n"
    p2_ok = "patch-v2-ok\n"
    p2_bad = "patch-v2-CORRUPTED\n"
    p3 = "patch-v3-ok\n"
    sha_manifest = "\n".join(
        [
            f"{_sha256(p1)}  patch_1.bin",
            f"{_sha256(p2_ok)}  patch_2.bin",
            f"{_sha256(p3)}  patch_3.bin",
        ]
    )

    wc_text = "alpha beta gamma delta epsilon zeta eta!!\n"  # exactly 42 bytes UTF-8

    dup_list = [
        "node-01",
        "node-02",
        "node-03",
        "node-04",
        "gate22-twin-token",
        "node-05",
        "gate22-twin-token",
        "node-06",
    ]

    ssh_lines = (
        ["2026-12-01T05:00:01Z sshd: Failed password for root from 192.0.2.10 port 51001 ssh2"] * 2
        + ["2026-12-01T05:00:02Z sshd: Failed password for admin from 198.51.100.77 port 51002 ssh2"] * 6
        + ["2026-12-01T05:00:03Z sshd: Failed password for ops from 203.0.113.12 port 51003 ssh2"] * 3
    )

    web_lines = (
        ["192.0.2.11 GET /healthz 200"] * 3
        + ["198.51.100.14 GET /index.html 200"] * 4
        + ["203.0.113.45 POST /wp-login.php 401"] * 7
        + ["192.0.2.19 GET /robots.txt 200"] * 2
    )

    multi_auth = [
        "2026-12-01T06:01:00Z src=192.0.2.20 user=maya action=login_ok",
        "2026-12-01T06:02:00Z src=203.0.113.199 user=root action=bruteforce",
        "2026-12-01T06:03:00Z src=198.51.100.5 user=ci action=login_ok",
    ]
    multi_web = [
        "2026-12-01T06:02:30Z src=203.0.113.199 path=/admin status=401",
        "2026-12-01T06:02:45Z src=192.0.2.30 path=/about status=200",
    ]
    multi_api = [
        "2026-12-01T06:02:55Z src=203.0.113.199 path=/latest/meta-data/ status=403",
        "2026-12-01T06:03:10Z src=192.0.2.40 path=/api/v1/health status=200",
    ]

    return (
        # --- Intermediate (17-20) ---
        cls(
            id="kali-17-head-banner",
            level=17,
            tier="Intermediate",
            title="Top of the Stream",
            challenge_type="password_gate",
            story="Only the very first line of 'banner.log' contains the active passphrase before routine output starts.",
            task="Inspect only the first line of 'banner.log' using 'head -n 1' and paste the passphrase.",
            recommended_commands=("head -n 1",),
            hints=(
                "Use 'head' instead of printing the whole file.",
                "Run 'head -n 1 banner.log'.",
                "Paste the token after 'KEY='.",
            ),
            xp_reward=120,
            what_you_learned="'head -n 1' reads only the opening record of huge files safely.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/banner.log": "\n".join(
                    ["KEY=gate17-first-line"] + [f"noise_entry_{i}" for i in range(1, 35)]
                )
            },
        ),
        cls(
            id="kali-18-tail-latest",
            level=18,
            tier="Intermediate",
            title="End of the Trail",
            challenge_type="password_gate",
            story="A rolling deployment log recorded the latest unlock key on its very last line.",
            task="Read only the final line of 'deploy.log' using 'tail -n 1' and submit the key.",
            recommended_commands=("tail -n 1",),
            hints=(
                "Use 'tail' to inspect the end of a file.",
                "Run 'tail -n 1 deploy.log'.",
                "Paste the token after 'TOKEN='.",
            ),
            xp_reward=120,
            what_you_learned="'tail -n' quickly exposes the newest events during live incident triage.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/deploy.log": "\n".join(
                    [f"deploy_step_{i}=ok" for i in range(1, 35)] + ["TOKEN=gate18-last-entry"]
                )
            },
        ),
        cls(
            id="kali-19-wc-bytes",
            level=19,
            tier="Intermediate",
            title="Exact Byte Count",
            challenge_type="output_match",
            story="Verify the exact UTF-8 byte length of 'payload.txt' (lines trimmed cleanly).",
            task="Run 'wc -c payload.txt' and submit only the integer byte count.",
            recommended_commands=("wc -c",),
            hints=(
                "Pass '-c' to 'wc' for byte count.",
                "Run 'wc -c payload.txt'.",
                "Submit only the integer printed by wc.",
            ),
            xp_reward=125,
            what_you_learned="'wc -c' checks exact file payload sizes when comparing suspicious artifacts.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/payload.txt": wc_text},
        ),
        cls(
            id="kali-20-grep-count",
            level=20,
            tier="Intermediate",
            title="Count Matching Errors",
            challenge_type="output_match",
            story="Alerts spiked inside 'app.log'. Leadership wants the exact number of CRITICAL events.",
            task="Use 'grep -c CRITICAL app.log' and submit only the count.",
            recommended_commands=("grep -c",),
            hints=(
                "Use grep's count flag instead of counting lines by eye.",
                "Run 'grep -c CRITICAL app.log'.",
                "Submit only the number.",
            ),
            xp_reward=130,
            what_you_learned="'grep -c' counts exact pattern matches directly inside noisy telemetry.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/app.log": "\n".join(
                    ["INFO ok"] * 8 + ["CRITICAL disk_alert"] * 7 + ["WARN retry"] * 5
                )
            },
        ),
        # --- Advanced (21-30) ---
        cls(
            id="kali-21-reverse-note",
            level=21,
            tier="Advanced",
            title="Mirrored Message",
            challenge_type="password_gate",
            story="An attacker stored a note backwards in 'mirror.txt' to evade naive string matching.",
            task="Flip each line with 'rev mirror.txt' and paste the recovered unlock password.",
            recommended_commands=("cat", "rev"),
            hints=(
                "Read 'mirror.txt' first and notice the characters appear reversed.",
                "Use the 'rev' command.",
                "Run 'rev mirror.txt'.",
            ),
            xp_reward=140,
            what_you_learned="'rev' reverses text line-by-line, defeating reversed indicators.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/mirror.txt": _rev("gate21-flipped-back")},
        ),
        cls(
            id="kali-22-duplicate-key",
            level=22,
            tier="Advanced",
            title="The Duplicate Token",
            challenge_type="password_gate",
            story="Unlike unique outliers, this time only ONE token in 'list.txt' was repeated twice.",
            task="Sort 'list.txt' and filter with 'uniq -d' to isolate the duplicated token.",
            recommended_commands=("sort", "uniq -d"),
            hints=(
                "Sort the lines before running uniq.",
                "Pipe 'sort list.txt | uniq -d'.",
                "Paste the repeated line.",
            ),
            xp_reward=140,
            what_you_learned="'sort | uniq -d' catches replayed nonces, duplicate logins, and repeated keys.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/list.txt": "\n".join(dup_list)},
        ),
        cls(
            id="kali-23-double-base64",
            level=23,
            tier="Advanced",
            title="Double Base64",
            challenge_type="password_gate",
            story="Multi-pass encoding wraps payloads more than once to slip past single-pass decoders.",
            task="Decode 'double.b64' twice using a pipe ('base64 -d double.b64 | base64 -d').",
            recommended_commands=("base64 -d",),
            hints=(
                "One decode pass produces another Base64 string.",
                "Pipe the first decode output into a second 'base64 -d'.",
                "Run 'base64 -d double.b64 | base64 -d'.",
            ),
            xp_reward=150,
            what_you_learned="Chaining decoders via pipes unwraps nested encodings quickly.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/double.b64": _b64(_b64("gate23-double-b64"))},
        ),
        cls(
            id="kali-24-hex-then-b64",
            level=24,
            tier="Advanced",
            title="Hex Wrapping Base64",
            challenge_type="password_gate",
            story="The blob in 'wrapped.hex' is hex-encoded Base64.",
            task="Unwrap hex first with 'xxd -r', then pipe into 'base64 -d'.",
            recommended_commands=("xxd -r", "base64 -d"),
            hints=(
                "Decode the outer hex layer first.",
                "Run 'xxd -r wrapped.hex | base64 -d'.",
                "Paste the decoded plaintext.",
            ),
            xp_reward=155,
            what_you_learned="Inspecting intermediate output tells you which encoding layer to peel next.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/wrapped.hex": _hex(_b64("gate24-hex-to-b64"))},
        ),
        cls(
            id="kali-25-rot13-then-b64",
            level=25,
            tier="Advanced",
            title="ROT13 Over Base64",
            challenge_type="password_gate",
            story="A ciphered payload in 'twist.txt' was Base64-encoded and then rotated with ROT13.",
            task="Pipe 'rot13 twist.txt' into 'base64 -d' and paste the unlock password.",
            recommended_commands=("rot13", "base64 -d"),
            hints=(
                "Reverse the outer ROT13 shift first.",
                "Pipe 'rot13 twist.txt | base64 -d'.",
                "Submit the readable output.",
            ),
            xp_reward=155,
            what_you_learned="Recognizing mixed cipher + encoding patterns is a core malware triage skill.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/twist.txt": _rot13(_b64("gate25-rot-to-b64"))},
        ),
        cls(
            id="kali-26-strip-noise",
            level=26,
            tier="Advanced",
            title="Invert the Noise",
            challenge_type="password_gate",
            story="Hundreds of lines start with 'NOISE' inside 'stream.log', hiding one real record.",
            task="Exclude noise lines using 'grep -v NOISE stream.log' and paste the hidden password.",
            recommended_commands=("grep -v",),
            hints=(
                "Use grep's inverted match option '-v'.",
                "Run 'grep -v NOISE stream.log'.",
                "Paste the lone token printed.",
            ),
            xp_reward=155,
            what_you_learned="'grep -v' strips high-volume chatter so rare signals stand out immediately.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/stream.log": "\n".join(
                    [f"NOISE heartbeat={i}" for i in range(1, 20)]
                    + ["gate26-clean-signal"]
                    + [f"NOISE heartbeat={i}" for i in range(20, 40)]
                )
            },
        ),
        cls(
            id="kali-27-tr-dashes",
            level=27,
            tier="Advanced",
            title="Strip Separators With tr",
            challenge_type="password_gate",
            story="A token in 'dashed.txt' has decoy hyphens inserted between segments.",
            task="Delete all hyphens using 'tr -d \"-\" dashed.txt' and paste the clean string.",
            recommended_commands=("cat", "tr -d"),
            hints=(
                "Use 'tr -d' to remove unwanted characters.",
                'Run: cat dashed.txt | tr -d "-"',
                "Paste the hyphen-free token.",
            ),
            xp_reward=160,
            what_you_learned="'tr -d' normalizes obfuscated indicators by stripping filler characters.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/dashed.txt": "ga-te-27-sc-rub-bed-to-ken"},
        ),
        cls(
            id="kali-28-nl-target",
            level=28,
            tier="Advanced",
            title="Numbered Line Lookup",
            challenge_type="password_gate",
            story="A ticket cites line #6 inside 'notes.txt' (ignoring blank lines).",
            task="Run 'nl notes.txt' (or 'cat -n'), read line 6, and paste the key.",
            recommended_commands=("nl", "grep"),
            hints=(
                "Use 'nl notes.txt' to number non-empty lines.",
                "Look at numbered entry 6.",
                "Paste the token value.",
            ),
            xp_reward=160,
            what_you_learned="'nl' numbers meaningful lines cleanly when cross-referencing forensic reports.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/notes.txt": "\n".join(
                    [
                        "line alpha",
                        "line bravo",
                        "",
                        "line charlie",
                        "line delta",
                        "line echo",
                        "gate28-line-marker",
                        "line golf",
                    ]
                )
            },
        ),
        cls(
            id="kali-29-md5-legacy",
            level=29,
            tier="Advanced",
            title="Legacy MD5 Integrity Check",
            challenge_type="output_match",
            story="An older archive stores MD5 digests in 'checksums.md5' for three backup images.",
            task="Run 'md5sum' on each .img file in 'imgs/', find the mismatched file, and submit its filename.",
            recommended_commands=("cd imgs", "cat checksums.md5", "md5sum"),
            hints=(
                "Open 'imgs/checksums.md5' first.",
                "Run 'md5sum' on each .img file inside 'imgs/'.",
                "Submit only the mismatched filename.",
            ),
            xp_reward=165,
            what_you_learned="MD5 catches accidental tampering, though SHA-256 is required for collision resistance.",
            dirs=("/", "/home", "/home/kali", "/home/kali/imgs", "/root"),
            files={
                "/home/kali/imgs/checksums.md5": md5_manifest,
                "/home/kali/imgs/backup_a.img": b_a,
                "/home/kali/imgs/backup_b.img": b_b,
                "/home/kali/imgs/backup_c.img": b_c_bad,
            },
        ),
        cls(
            id="kali-30-multi-hidden",
            level=30,
            tier="Advanced",
            title="Hidden Folder Inside Hidden Folder",
            challenge_type="password_gate",
            story="A sneaky script hid the Tier 4 key inside nested dotfiles.",
            task="Use 'find' or 'ls -la' recursively to discover the hidden file and paste its password.",
            recommended_commands=("find", "ls -la", "cat"),
            hints=(
                "Run 'find' inside /home/kali to expose hidden paths.",
                "Look under '.cache/.cfg/'.",
                "Read '.token' inside that directory.",
            ),
            xp_reward=175,
            what_you_learned="'find' reveals hidden directories and dotfiles that plain 'ls' skips.",
            dirs=("/", "/home", "/home/kali", "/home/kali/.cache", "/home/kali/.cache/.cfg", "/root"),
            files={
                "/home/kali/readme.txt": "Nothing visible here — check dotfiles deeply.",
                "/home/kali/.cache/.cfg/.token": "gate30-deep-secret",
            },
        ),
        # --- Expert (31-40) ---
        cls(
            id="kali-31-sort-numeric",
            level=31,
            tier="Expert",
            title="Highest Numeric Metric",
            challenge_type="output_match",
            story="Text sorting gets '100' before '20'. Find the genuinely largest numeric score inside 'metrics.txt'.",
            task="Use 'sort -rn metrics.txt | head -n 1' and submit only that largest number.",
            recommended_commands=("sort -rn", "head -n 1"),
            hints=(
                "Alphabetical sort orders strings, not values.",
                "Combine reverse + numeric sort: 'sort -rn metrics.txt'.",
                "Take the top line.",
            ),
            xp_reward=180,
            what_you_learned="Always use '-n' with 'sort' when ranking ports, bytes, counts, or scores.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/metrics.txt": "\n".join(
                    ["99", "1024", "450", "88", "9042", "312", "950"]
                )
            },
        ),
        cls(
            id="kali-32-rev-b64",
            level=32,
            tier="Expert",
            title="Reversed Base64 Blob",
            challenge_type="password_gate",
            story="Notice the '=' padding at the start of 'flip.b64' — it's reversed before saving!",
            task="Reverse with 'rev flip.b64', pipe into 'base64 -d', and paste the password.",
            recommended_commands=("rev", "base64 -d"),
            hints=(
                "Padding '=' belongs at the end of Base64, not the start.",
                "Run 'rev flip.b64 | base64 -d'.",
                "Submit the decoded string.",
            ),
            xp_reward=180,
            what_you_learned="Padding characters like '=' or '==' immediately betray reversed Base64 strings.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/flip.b64": _rev(_b64("gate32-rev-b64"))},
        ),
        cls(
            id="kali-33-cut-colon-pipe",
            level=33,
            tier="Expert",
            title="Active Privileged Account",
            challenge_type="output_match",
            story="Find the active account name holding role 'deployer' inside 'iam.db'.",
            task="Filter 'iam.db' for 'deployer' AND 'active', extract column 2 (colon-delimited), and paste it.",
            recommended_commands=("grep", "cut -d : -f 2"),
            hints=(
                "One deployer row is disabled — filter for 'active' too.",
                'Try: grep deployer iam.db | grep active | cut -d ":" -f 2',
                "Submit only the account name.",
            ),
            xp_reward=185,
            what_you_learned="Stacking filters prevents disabled accounts from tricking your triage.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/iam.db": "\n".join(
                    [
                        "deployer:svc_old_33:disabled",
                        "viewer:guest_ro:active",
                        "deployer:svc_deploy_33:active",
                    ]
                )
            },
        ),
        cls(
            id="kali-34-grep-invert-count",
            level=34,
            tier="Expert",
            title="Non-Healthz Request Count",
            challenge_type="output_match",
            story="Load-balancer probes drown out real user hits inside 'edge.log'.",
            task="Count lines in 'edge.log' that do NOT contain '/healthz' and submit the integer.",
            recommended_commands=("grep -v", "wc -l"),
            hints=(
                "Invert grep to drop '/healthz' probes.",
                "Pipe 'grep -v /healthz edge.log | wc -l'.",
                "Submit only the number.",
            ),
            xp_reward=185,
            what_you_learned="'grep -v | wc -l' instantly measures true traffic behind health-check floods.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/edge.log": "\n".join(
                    ["GET /healthz 200"] * 12
                    + ["GET /login 200", "POST /login 401", "GET /admin 403", "GET /api/v1 200", "POST /upload 413"]
                )
            },
        ),
        cls(
            id="kali-35-ssh-offender",
            level=35,
            tier="Expert",
            title="Rank SSH Brute-Force Source",
            challenge_type="output_match",
            story="Multiple RFC 5737 hosts failed SSH authentication in 'auth.log'.",
            task="Slice out the source IP (space column 8) and rank it with sort/uniq -c/sort -rn; submit the top IP.",
            recommended_commands=("cut", "sort", "uniq -c", "sort -rn"),
            hints=(
                "Space-delimited field 8 contains the source IP address.",
                'Try: cut -d " " -f 8 auth.log | sort | uniq -c | sort -rn',
                "Submit the IP with the highest count.",
            ),
            xp_reward=190,
            what_you_learned="Combining 'cut | sort | uniq -c | sort -rn' isolates SSH brute-force leaders fast.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/auth.log": "\n".join(ssh_lines)},
        ),
        cls(
            id="kali-36-strings-offset",
            level=36,
            tier="Expert",
            title="Carve Flag From Blob",
            challenge_type="password_gate",
            story="Binary-style garbage masks a readable flag inside 'firmware.raw'.",
            task="Run 'strings firmware.raw | grep FLAG' and submit the full flag.",
            recommended_commands=("strings", "grep"),
            hints=(
                "Run 'strings firmware.raw' to strip control bytes.",
                "Filter the output with 'grep FLAG'.",
                "Paste the complete FLAG{...}.",
            ),
            xp_reward=190,
            what_you_learned="'strings | grep' extracts readable indicators from raw memory or firmware blobs.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/firmware.raw": "\x00\x01\x02no\x03\x04\n\x05\x06FLAG{gate36-carved-ok}\x07\x08\n"
            },
        ),
        cls(
            id="kali-37-root-config",
            level=37,
            tier="Expert",
            title="Protected Daemon Config",
            challenge_type="password_gate",
            story="A service credential note lives under '/root/configs/daemon.conf'.",
            task="Elevate with 'sudo su -' (or use 'sudo cat'), read '/root/configs/daemon.conf', and paste the key.",
            recommended_commands=("sudo su -", "cd", "cat"),
            hints=(
                "Non-root 'kali' gets Permission denied on /root.",
                "Use 'sudo su -' or 'sudo cat /root/configs/daemon.conf'.",
                "Paste the passphrase value.",
            ),
            xp_reward=195,
            what_you_learned="Protecting daemon configs inside root-only folders limits blast radius after user compromise.",
            dirs=("/", "/home", "/home/kali", "/root", "/root/configs"),
            files={"/root/configs/daemon.conf": "DAEMON_KEY=gate37-root-conf"},
        ),
        cls(
            id="kali-38-opt-service",
            level=38,
            tier="Expert",
            title="Third-Party Opt Agent",
            challenge_type="password_gate",
            story="A custom agent dropped a note somewhere under '/opt'.",
            task="Explore '/opt' with 'find /opt', read the config file found, and submit its secret.",
            recommended_commands=("find /opt", "cat"),
            hints=(
                "Run 'find /opt' from anywhere in the sandbox.",
                "Inspect '/opt/agent/conf/key.txt'.",
                "Paste the token string.",
            ),
            xp_reward=195,
            what_you_learned="Defenders routinely audit '/opt' for unauthorized third-party binaries and secrets.",
            dirs=("/", "/home", "/home/kali", "/opt", "/opt/agent", "/opt/agent/conf", "/root"),
            files={"/opt/agent/conf/key.txt": "gate38-opt-agent"},
        ),
        cls(
            id="kali-39-ps-rogue-pid",
            level=39,
            tier="Expert",
            title="Spot the Rogue PID",
            challenge_type="output_match",
            story="A suspicious miner process started from '/tmp' inside this simulated host.",
            task="Run 'ps aux', locate the process executing from '/tmp/', and submit only its PID.",
            recommended_commands=("ps aux",),
            hints=(
                "Inspect the COMMAND column in 'ps aux'.",
                "Look for a binary running out of '/tmp/'.",
                "Submit only its numeric PID.",
            ),
            xp_reward=200,
            what_you_learned="Binaries launched from '/tmp' are a classic indicator of post-exploitation persistence.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/readme.txt": "Run 'ps aux' and identify the PID launched from /tmp."},
            ps_output=(
                "USER       PID %CPU %MEM STAT COMMAND (simulated)",
                "root         1  0.0  0.1 Ss   /sbin/systemd",
                "root       310  0.0  0.2 Ss   /usr/sbin/sshd",
                "kali       914 91.2  2.4 Rl   /tmp/xmr_sim --quiet",
            ),
        ),
        cls(
            id="kali-40-ss-backdoor",
            level=40,
            tier="Expert",
            title="Correlate Backdoor Socket",
            challenge_type="output_match",
            story="An unauthorized beacon bound to a high TCP port.",
            task="Run 'ss -tulnp', identify the non-standard beacon process & port, and submit '<process>:<port>'.",
            recommended_commands=("ss -tulnp", "ps aux"),
            hints=(
                "Ignore standard sshd (2222) and nginx (8080).",
                "Look at port 9443.",
                "Format strictly as process:port.",
            ),
            xp_reward=200,
            what_you_learned="Cross-checking 'ss -tulnp' against expected ports catches covert listeners fast.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/readme.txt": "Inspect 'ss -tulnp' for the unexpected listener."},
            ss_output=(
                "Proto  State   Local Address        Process (simulated RFC 5737)",
                "tcp    LISTEN  192.0.2.10:2222      sshd",
                "tcp    LISTEN  192.0.2.10:8080      nginx",
                "tcp    LISTEN  192.0.2.10:9443      beacon_d",
            ),
        ),
        # --- Master (41-50) ---
        cls(
            id="kali-41-triple-decode",
            level=41,
            tier="Master",
            title="Triple-Layer Decode",
            challenge_type="password_gate",
            story="The blob in 'layer3.dat' applies Base64 → ROT13 → Hex.",
            task="Chain 'xxd -r layer3.dat | rot13 | base64 -d' and submit the recovered passphrase.",
            recommended_commands=("xxd -r", "rot13", "base64 -d"),
            hints=(
                "Peel outer hex first with 'xxd -r'.",
                "Pipe into 'rot13', then into 'base64 -d'.",
                "Submit the final plaintext.",
            ),
            xp_reward=210,
            what_you_learned="Unix pipes cleanly chain multi-stage de-obfuscation without temporary files.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/layer3.dat": _hex(_rot13(_b64("gate41-triple-layer")))},
        ),
        cls(
            id="kali-42-sha256-chain",
            level=42,
            tier="Master",
            title="Patch Bundle Audit",
            challenge_type="output_match",
            story="Three release patches sit inside '/opt/patches/'. One failed integrity verification.",
            task="Compare 'sha256sum' of each .bin file in '/opt/patches/' against 'manifest.sha256' and submit the corrupt filename.",
            recommended_commands=("cd /opt/patches", "cat manifest.sha256", "sha256sum"),
            hints=(
                "Navigate to '/opt/patches' first.",
                "Verify every '.bin' against 'manifest.sha256'.",
                "Submit only the mismatched filename.",
            ),
            xp_reward=210,
            what_you_learned="Validating release manifests detects supply-chain tampering before rollout.",
            dirs=("/", "/home", "/home/kali", "/opt", "/opt/patches", "/root"),
            files={
                "/opt/patches/manifest.sha256": sha_manifest,
                "/opt/patches/patch_1.bin": p1,
                "/opt/patches/patch_2.bin": p2_bad,
                "/opt/patches/patch_3.bin": p3,
            },
        ),
        cls(
            id="kali-43-split-opt-var",
            level=43,
            tier="Master",
            title="Two-Part Breadcrumb Hunt",
            challenge_type="password_gate",
            story="Half A hides in '/opt/drop/a.txt' (reversed); Half B hides in '/var/tmp/b.b64' (Base64).",
            task="Decode both halves, join Half A + Half B, and paste the full passphrase.",
            recommended_commands=("rev", "base64 -d"),
            hints=(
                "Read '/opt/drop/a.txt' using 'rev'.",
                "Decode '/var/tmp/b.b64' using 'base64 -d'.",
                "Concatenate Part A immediately followed by Part B.",
            ),
            xp_reward=215,
            what_you_learned="Investigators often reconstruct split staging payloads scattered across '/opt' and '/var/tmp'.",
            dirs=("/", "/home", "/home/kali", "/opt", "/opt/drop", "/var", "/var/tmp", "/root"),
            files={
                "/opt/drop/a.txt": _rev("gate43-two-"),
                "/var/tmp/b.b64": _b64("halves"),
            },
        ),
        cls(
            id="kali-44-web-top-path",
            level=44,
            tier="Master",
            title="Most Attacked Web Route",
            challenge_type="command_puzzle",
            story="Web logs recorded mixed GET/POST hits across several routes.",
            task="Extract column 3 (path) from 'web.log', rank frequencies, and submit the most targeted route.",
            recommended_commands=("cut", "sort", "uniq -c", "sort -rn"),
            hints=(
                "Space-separated column 3 is the request path.",
                'Run: cut -d " " -f 3 web.log | sort | uniq -c | sort -rn',
                "Submit only the top route path (starting with '/').",
            ),
            xp_reward=220,
            what_you_learned="Frequency-ranking HTTP paths quickly spots credential-stuffing and scanning targets.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/web.log": "\n".join(web_lines)},
        ),
        cls(
            id="kali-45-unique-alert",
            level=45,
            tier="Master",
            title="Unique Error Signature",
            challenge_type="password_gate",
            story="One unique error signature sits inside repeated telemetry bursts.",
            task="Run 'sort errors.log | uniq -u' and submit the single unique flag.",
            recommended_commands=("sort", "uniq -u"),
            hints=(
                "Use 'sort' before 'uniq -u'.",
                "Run 'sort errors.log | uniq -u'.",
                "Paste the full FLAG{...}.",
            ),
            xp_reward=220,
            what_you_learned="Deduplicating bulk error floods surfaces the single anomalous event that triggered the incident.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/errors.log": "\n".join(
                    ["ERR_TIMEOUT_504"] * 4
                    + ["ERR_CONN_RESET"] * 3
                    + ["FLAG{gate45-lone-err}"]
                    + ["ERR_RETRY_429"] * 5
                )
            },
        ),
        cls(
            id="kali-46-root-hex-b64",
            level=46,
            tier="Master",
            title="Elevated Hex Vault",
            challenge_type="password_gate",
            story="A root-only vault holds a hex-wrapped Base64 key inside '/root/.secret.hex'.",
            task="Use 'sudo' to unwrap '/root/.secret.hex' via 'xxd -r' piped to 'base64 -d'.",
            recommended_commands=("sudo su -", "xxd -r", "base64 -d"),
            hints=(
                "Elevate to root first (or prefix with 'sudo').",
                "Run 'sudo xxd -r /root/.secret.hex | base64 -d'.",
                "Paste the plaintext key.",
            ),
            xp_reward=225,
            what_you_learned="Even privileged vaults sometimes stack simple encodings rather than strong encryption.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/root/.secret.hex": _hex(_b64("gate46-root-hex"))},
        ),
        cls(
            id="kali-47-tr-cipher",
            level=47,
            tier="Master",
            title="Obfuscated Underscore Flag",
            challenge_type="password_gate",
            story="An exfil beacon replaced every '-' with '_' inside 'obf.txt' — wait, actually reversed it too.",
            task="Reverse 'obf.txt' with 'rev' and replace '_' with '-' using 'tr \"_\" \"-\"'.",
            recommended_commands=("rev", "tr"),
            hints=(
                "Flip the line first using 'rev'.",
                'Then translate underscores to hyphens: | tr "_" "-"',
                "Paste the clean result.",
            ),
            xp_reward=230,
            what_you_learned="Combining 'rev' + 'tr' cleans common string-substitution evasions in seconds.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={"/home/kali/obf.txt": _rev("gate47_clean_flag")},
        ),
        cls(
            id="kali-48-multi-log-ip",
            level=48,
            tier="Master",
            title="Cross-Log Pivot Actor",
            challenge_type="output_match",
            story="Three logs ('auth.log', 'web.log', 'api.log') sit in '/home/kali'. Only ONE IP appears across all three.",
            task="Inspect all three logs for the shared malicious RFC 5737 IP and submit it.",
            recommended_commands=("cat", "grep"),
            hints=(
                "Check 'auth.log' for 'bruteforce' first.",
                "Verify the same IP appears in 'web.log' and 'api.log'.",
                "Submit only that IP address.",
            ),
            xp_reward=235,
            what_you_learned="Cross-log correlation ties brute force, scanning, and cloud probing back to a single actor.",
            dirs=("/", "/home", "/home/kali", "/root"),
            files={
                "/home/kali/auth.log": "\n".join(multi_auth),
                "/home/kali/web.log": "\n".join(multi_web),
                "/home/kali/api.log": "\n".join(multi_api),
            },
        ),
        cls(
            id="kali-49-dual-vault",
            level=49,
            tier="Master",
            title="Dual Root + Opt Keyring",
            challenge_type="password_gate",
            story="Part 1 is ROT13-encoded in '/opt/keyring/.alpha'; Part 2 is inside '/root/.omega'.",
            task="Decode Part 1 with 'rot13', read Part 2 with 'sudo', join them together, and submit.",
            recommended_commands=("rot13", "sudo cat"),
            hints=(
                "Decode '/opt/keyring/.alpha' with 'rot13'.",
                "Read '/root/.omega' using 'sudo cat /root/.omega'.",
                "Join Part 1 + Part 2 with no space.",
            ),
            xp_reward=245,
            what_you_learned="Split-key recovery simulates multi-source forensic evidence assembly.",
            dirs=("/", "/home", "/home/kali", "/opt", "/opt/keyring", "/root"),
            files={
                "/opt/keyring/.alpha": _rot13("gate49-alpha-"),
                "/root/.omega": "omega",
            },
        ),
        cls(
            id="kali-50-master-finale",
            level=50,
            tier="Master",
            title="Kali Master Finale",
            challenge_type="password_gate",
            story="Final graduation test: follow 'manifest.log' -> decode the reversed double-encoded token in '/opt/final/artifact.hex' -> read '/root/.seal' -> wrap together!",
            task="Decode '/opt/final/artifact.hex' (xxd -r | rev | base64 -d), join with '/root/.seal' via sudo, and paste the complete FLAG{...}.",
            recommended_commands=("cat", "xxd -r", "rev", "base64 -d", "sudo cat"),
            hints=(
                "Check 'manifest.log' for the final artifact location.",
                "Run: xxd -r /opt/final/artifact.hex | rev | base64 -d",
                "Read '/root/.seal' with 'sudo cat /root/.seal' and append it right after Part 1.",
            ),
            xp_reward=350,
            what_you_learned="Mastering navigation, pipes, encoding layers, hashing, and privilege boundaries makes you effective across both offense and defense.",
            dirs=("/", "/home", "/home/kali", "/opt", "/opt/final", "/root"),
            files={
                "/home/kali/manifest.log": "FINAL_PART_1=/opt/final/artifact.hex (hex -> rev -> b64)\nFINAL_PART_2=/root/.seal (sudo)",
                "/opt/final/artifact.hex": _hex(_rev(_b64("FLAG{gate50-kali-"))),
                "/root/.seal": "master}",
            },
        ),
    )
