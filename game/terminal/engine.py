"""In-memory, process-free simulated Unix log inspection commands for SOC Detective.

Safety invariants:
- Never executes OS commands, shells, subprocesses, eval/exec, or regular expressions.
- Never opens or inspects real filesystem paths; operates strictly on read-only virtual files.
- Enforces command whitelists, mission file/command allowlists, strict line/byte/time caps,
  and readable '[output truncated]' boundaries.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from types import MappingProxyType

from game.terminal.parser import TerminalSyntaxError, parse_command_pipeline

_CORE_LOG_COMMANDS: tuple[str, ...] = (
    "help",
    "ls",
    "cat",
    "head",
    "tail",
    "grep",
    "wc",
    "sort",
    "uniq",
    "cut",
)

_SIMULATED_LAB_COMMANDS: tuple[str, ...] = (
    "pwd",
    "whoami",
    "id",
    "hostname",
    "uname",
    "date",
    "uptime",
    "df",
    "free",
    "env",
    "ps",
    "systemctl",
    "ss",
    "netstat",
    "ip",
    "ifconfig",
    "echo",
    "cd",
    "clear",
    "history",
    "man",
    "file",
    "stat",
    "sudo",
    "su",
    "exit",
    "logout",
    "lsb_release",
    "neofetch",
    "which",
    "type",
    "lscpu",
    "lsblk",
    "nmap",
    "ping",
    "dig",
    "nslookup",
    "whois",
    "apt",
    "apt-get",
    "touch",
    "mkdir",
    "cp",
    "mv",
    "chmod",
    "chown",
)

ALLOWED_GLOBAL_COMMANDS: frozenset[str] = frozenset(_CORE_LOG_COMMANDS + _SIMULATED_LAB_COMMANDS)

_COMMAND_HELP: dict[str, str] = {
    "help": "help [cmd]                 List available commands or show usage for one command",
    "ls": "ls [-l|-t|-r|-h|-a|-1]     List simulated mission log files",
    "cat": "cat [-n] <file>            Print file or piped lines (-n adds line numbers)",
    "head": "head [-n N] [file]         Show first N lines (default 10)",
    "tail": "tail [-n N] [file]         Show last N lines (default 10)",
    "grep": "grep [-i|-v|-c] <text> [f] Fixed-string match (-i ignore case, -v invert, -c count)",
    "wc": "wc [-l|-w|-c] [file]       Count lines, words, and UTF-8 bytes",
    "sort": "sort [-r] [-n] [file]      Sort lines (-r reverse, -n numeric)",
    "uniq": "uniq [-c] [file]           Collapse adjacent duplicates (-c counts repeats)",
    "cut": "cut -d <C> -f <list> [f]   Extract fields split by single delimiter char C",
    "pwd": "pwd                        Print simulated working directory",
    "whoami": "whoami                     Print simulated user name",
    "id": "id                         Print simulated user/group IDs",
    "hostname": "hostname                   Print simulated host name",
    "uname": "uname [-a]                 Print simulated kernel details",
    "date": "date                       Print simulated lab UTC timestamp",
    "uptime": "uptime                     Print simulated host uptime",
    "df": "df [-h]                    Print simulated disk usage",
    "free": "free [-h]                  Print simulated memory usage",
    "env": "env                        Print safe dummy lab environment variables",
    "ps": "ps [aux|-ef]               List simulated lab processes",
    "systemctl": "systemctl [status] [svc]   Inspect simulated lab services",
    "ss": "ss [-tulnp]                List simulated listening sockets",
    "netstat": "netstat [-tulnp]           List simulated listening sockets",
    "ip": "ip [a|addr|r|route]        Show simulated RFC 5737 network address",
    "ifconfig": "ifconfig                   Show simulated RFC 5737 interface details",
    "echo": "echo <text>                Print plain literal text",
    "cd": "cd [dir]                   Stay inside simulated read-only lab directory",
    "clear": "clear                      Clear terminal display",
    "history": "history                    Reminder to use ArrowUp/ArrowDown for local history",
    "man": "man <cmd>                  Show quick reference for a command",
    "file": "file <file>                Identify simulated mission file type",
    "stat": "stat <file>                Show simulated metadata for a mission file",
    "sudo": "sudo [su|-i|-s|-l|<cmd>]   Simulate elevated command inside fake sandbox",
    "su": "su [-|root|detective]      Switch fake sandbox shell user prompt",
    "exit": "exit                       Return from fake root prompt to detective",
    "logout": "logout                     Return from fake root prompt to detective",
    "lsb_release": "lsb_release [-a]           Print simulated Kali Linux release info",
    "neofetch": "neofetch                   Print simulated BaitScribe lab banner",
    "which": "which <cmd>                Locate simulated command path",
    "type": "type <cmd>                 Describe simulated command type",
    "lscpu": "lscpu                      Print simulated CPU info",
    "lsblk": "lsblk                      Print simulated virtual block devices",
    "nmap": "nmap <host>                Simulated RFC 5737 port summary (no packets sent)",
    "ping": "ping <host>                Simulated ping output (no packets sent)",
    "dig": "dig <domain>               Simulated DNS answer (no network access)",
    "nslookup": "nslookup <domain>          Simulated DNS lookup (no network access)",
    "whois": "whois <target>             Simulated WHOIS placeholder (no network access)",
    "apt": "apt <action>               Offline read-only lab notice",
    "apt-get": "apt-get <action>           Offline read-only lab notice",
    "touch": "touch <name>               Read-only lab notice (no changes saved)",
    "mkdir": "mkdir <name>               Read-only lab notice (no changes saved)",
    "cp": "cp <src> <dst>             Read-only lab notice (no changes saved)",
    "mv": "mv <src> <dst>             Read-only lab notice (no changes saved)",
    "chmod": "chmod <mode> <file>        Read-only lab notice (no changes saved)",
    "chown": "chown <owner> <file>       Read-only lab notice (no changes saved)",
}

_FAKE_SERVICES: dict[str, str] = {
    "sshd": "● sshd.service - Simulated OpenSSH Honeypot\n   Loaded: loaded (lab-virtual)\n   Active: active (running) since 2026-12-01 00:00:00 UTC\n   Listen: 192.0.2.10:2222 (simulated)",
    "nginx": "● nginx.service - Simulated HTTP Login Portal\n   Loaded: loaded (lab-virtual)\n   Active: active (running) since 2026-12-01 00:00:00 UTC\n   Listen: 192.0.2.10:8080 (simulated)",
    "bait-api": "● bait-api.service - Simulated Cloud API Trap\n   Loaded: loaded (lab-virtual)\n   Active: active (running) since 2026-12-01 00:00:00 UTC\n   Listen: 192.0.2.10:8081 (simulated)",
    "baitscribe-collector": "● baitscribe-collector.service - Simulated Log Collector\n   Loaded: loaded (lab-virtual)\n   Active: active (running) since 2026-12-01 00:00:00 UTC",
}

_FAKE_TIMESTAMPS: tuple[tuple[str, int], ...] = (
    ("Dec 01 02:10", 10),
    ("Dec 01 02:14", 14),
    ("Dec 01 02:19", 19),
    ("Dec 01 02:23", 23),
)


def _format_human_size(byte_count: int) -> str:
    if byte_count < 1024:
        return f"{byte_count}B"
    return f"{byte_count / 1024.0:.1f}K"

_FILENAME_SAFE_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-"
)


@dataclass(frozen=True)
class TerminalLimits:
    """Bounds enforced during command parsing and pipeline execution."""

    max_command_chars: int = 256
    max_args_per_stage: int = 16
    max_total_args: int = 32
    max_pipes: int = 3
    max_lines_read: int = 500
    max_sort_bytes: int = 65536
    max_output_lines: int = 80
    max_output_bytes: int = 8192
    timeout_ms: float = 250.0


@dataclass(frozen=True)
class TerminalExecutionResult:
    """Structured output returned from simulated terminal execution."""

    output: str
    truncated: bool
    ok: bool


class _CommandExecutionError(ValueError):
    """Expected user/command error mapped cleanly to ok=False."""


class _BudgetExceededError(RuntimeError):
    """Triggered cleanly when wall-clock budget is reached."""


def is_safe_virtual_filename(name: str) -> bool:
    """Accept plain mission filenames only; reject paths, traversal, hidden files, odd chars."""
    if not name or len(name) > 64:
        return False
    if name.startswith(".") or ".." in name:
        return False
    if "/" in name or "\\" in name:
        return False
    return all(ch in _FILENAME_SAFE_CHARS for ch in name)


def _safe_error_label(raw: str, max_len: int = 24) -> str:
    """Format an unknown command token safely without echoing unsafe chars or long input."""
    cleaned = "".join(
        ch for ch in raw[:max_len] if 32 <= ord(ch) <= 126 and ch not in ("\r", "\n")
    )
    return cleaned or "input"


def _check_deadline(deadline: float) -> None:
    if time.perf_counter() > deadline:
        raise _BudgetExceededError("Command execution timed out inside simulated terminal.")


def _read_lines_source(
    virtual_files: MappingProxyType[str, str],
    file_arg: str | None,
    stdin_lines: list[str] | None,
    *,
    cmd_name: str,
    limits: TerminalLimits,
    deadline: float,
) -> tuple[list[str], str, bool]:
    """Load bounded lines from one allowed virtual file or piped stdin."""
    _check_deadline(deadline)
    if file_arg is not None:
        if not is_safe_virtual_filename(file_arg):
            raise _CommandExecutionError(
                f"{cmd_name}: invalid filename (paths, '..', hidden files, and slashes are not allowed)."
            )
        if file_arg not in virtual_files:
            raise _CommandExecutionError(
                f"{cmd_name}: file not found or not allowed for this mission."
            )
        raw_text = virtual_files[file_arg]
        capped: list[str] = []
        truncated = False
        pos = 0
        raw_len = len(raw_text)
        line_num = 0
        while pos < raw_len:
            if line_num % 128 == 0:
                _check_deadline(deadline)
            nl_idx = raw_text.find("\n", pos)
            if nl_idx == -1:
                line = raw_text[pos:]
                if line.endswith("\r"):
                    line = line[:-1]
                if line_num >= limits.max_lines_read:
                    truncated = True
                    break
                capped.append(line)
                pos = raw_len
            else:
                line = raw_text[pos:nl_idx]
                if line.endswith("\r"):
                    line = line[:-1]
                if line_num >= limits.max_lines_read:
                    truncated = True
                    break
                capped.append(line)
                pos = nl_idx + 1
            line_num += 1
        capped_raw = (
            raw_text
            if not truncated
            else ("\n".join(capped) + ("\n" if capped else ""))
        )
        return capped, capped_raw, truncated

    if stdin_lines is None:
        raise _CommandExecutionError(
            f"{cmd_name}: missing file operand (or piped input)."
        )
    truncated = len(stdin_lines) > limits.max_lines_read
    capped = list(stdin_lines[: limits.max_lines_read])
    capped_raw = "\n".join(capped) + ("\n" if capped else "")
    return capped, capped_raw, truncated


def _parse_positive_int(token: str, *, cmd_name: str) -> int:
    if not token or not token.isdigit():
        raise _CommandExecutionError(f"{cmd_name}: expected a positive integer after '-n'.")
    val = int(token)
    if val <= 0:
        raise _CommandExecutionError(f"{cmd_name}: line count must be >= 1.")
    return val


def _parse_field_list(spec: str) -> list[int]:
    """Parse cut -f list (e.g. '1', '1,3', '1-3') safely without regex."""
    if not spec or len(spec) > 64:
        raise _CommandExecutionError("cut: invalid field list (-f).")
    fields: list[int] = []
    for part in spec.split(","):
        if not part:
            raise _CommandExecutionError("cut: invalid empty element in field list (-f).")
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2 or not bounds[0].isdigit() or not bounds[1].isdigit():
                raise _CommandExecutionError("cut: field range must look like 1-3.")
            start_i = int(bounds[0])
            end_i = int(bounds[1])
            if start_i < 1 or end_i < start_i or end_i > 64 or (end_i - start_i) >= 20:
                raise _CommandExecutionError("cut: field range out of allowed bounds (1..64).")
            fields.extend(range(start_i, end_i + 1))
        else:
            if not part.isdigit():
                raise _CommandExecutionError("cut: fields must be positive integers.")
            idx = int(part)
            if idx < 1 or idx > 64:
                raise _CommandExecutionError("cut: field index must be between 1 and 64.")
            fields.append(idx)
        if len(fields) > 20:
            raise _CommandExecutionError("cut: too many selected fields (max 20).")
    # Deduplicate while preserving ascending Unix cut field order
    return sorted(set(fields))


def _numeric_sort_key(line: str) -> float:
    """Extract leading signed decimal prefix safely like POSIX sort -n without regex."""
    s = line.lstrip(" ")
    if not s:
        return 0.0
    sign = 1.0
    pos = 0
    if s[0] in ("-", "+"):
        if s[0] == "-":
            sign = -1.0
        pos = 1
    digits: list[str] = []
    seen_dot = False
    while pos < len(s) and pos < 32:
        ch = s[pos]
        if ch.isdigit():
            digits.append(ch)
        elif ch == "." and not seen_dot:
            seen_dot = True
            digits.append(ch)
        else:
            break
        pos += 1
    num_str = "".join(digits)
    if not num_str or num_str == ".":
        return 0.0
    try:
        return sign * float(num_str)
    except ValueError:
        return 0.0


def _run_stage(
    stage: tuple[str, ...],
    stdin_lines: list[str] | None,
    *,
    virtual_files: MappingProxyType[str, str],
    allowed_files: tuple[str, ...],
    allowed_commands: frozenset[str],
    recommended_commands: frozenset[str] | None = None,
    limits: TerminalLimits,
    deadline: float,
) -> tuple[list[str], bool]:
    _check_deadline(deadline)
    cmd = stage[0]
    args = stage[1:]

    if cmd not in ALLOWED_GLOBAL_COMMANDS:
        raise _CommandExecutionError(
            f"command not found: {_safe_error_label(cmd)}. Type 'help' to list simulated lab commands."
        )
    if cmd not in allowed_commands:
        raise _CommandExecutionError(
            f"Command '{cmd}' is not permitted in this mission."
        )

    # 1. help / man
    if cmd in ("help", "man"):
        if args:
            for arg in args:
                if arg.startswith("-"):
                    raise _CommandExecutionError(
                        f"{cmd}: unsupported option '{_safe_error_label(arg)}'."
                    )
            if len(args) == 1 and args[0] in allowed_commands and args[0] in _COMMAND_HELP:
                return [_COMMAND_HELP[args[0]]], False
            raise _CommandExecutionError(f"{cmd}: usage: {cmd} [command]")
        if recommended_commands is not None and recommended_commands != allowed_commands:
            rec_ordered = [c for c in sorted(recommended_commands & allowed_commands) if c in _COMMAND_HELP]
            extra_core = [c for c in _CORE_LOG_COMMANDS if c in allowed_commands and c not in recommended_commands]
            lab_cmds = [c for c in _SIMULATED_LAB_COMMANDS if c in allowed_commands]
            out_lines = ["Recommended for this mission:"]
            out_lines.extend(_COMMAND_HELP[c] for c in rec_ordered)
            if extra_core:
                out_lines.append("")
                out_lines.append("More log analysis commands (available on every level):")
                out_lines.extend(_COMMAND_HELP[c] for c in extra_core)
            if lab_cmds:
                out_lines.append("")
                out_lines.append("Simulated read-only lab commands:")
                out_lines.append("  " + ", ".join(lab_cmds))
            return out_lines, False
        ordered = [c for c in sorted(allowed_commands) if c in _COMMAND_HELP]
        header = ["Allowed commands for this mission:"]
        return header + [_COMMAND_HELP[c] for c in ordered], False

    # 2. ls [-l|-t|-r|-h|-a|-1]
    if cmd == "ls":
        long_fmt = False
        sort_time = False
        reverse = False
        human = False
        for arg in args:
            if arg.startswith("-") and len(arg) > 1:
                for flag in arg[1:]:
                    if flag == "l":
                        long_fmt = True
                    elif flag == "t":
                        sort_time = True
                    elif flag == "r":
                        reverse = True
                    elif flag == "h":
                        human = True
                    elif flag in ("a", "1"):
                        continue
                    else:
                        raise _CommandExecutionError(
                            f"ls: unsupported option '-{_safe_error_label(flag)}'."
                        )
            else:
                raise _CommandExecutionError(
                    "ls: path arguments are not supported; lists simulated mission files only."
                )
        items: list[tuple[int, str, str, int]] = []
        for idx, fname in enumerate(allowed_files):
            raw = virtual_files.get(fname, "")
            bsize = len(raw.encode("utf-8"))
            ts_label, ts_rank = _FAKE_TIMESTAMPS[idx % len(_FAKE_TIMESTAMPS)]
            items.append((ts_rank, ts_label, fname, bsize))
        if sort_time:
            items.sort(key=lambda row: row[0], reverse=True)
        if reverse:
            items.reverse()
        if not long_fmt:
            return [row[2] for row in items], False
        out_ls = [f"total {len(items)} (simulated read-only lab)"]
        for _, ts_label, fname, bsize in items:
            sz = _format_human_size(bsize) if human else f"{bsize:>6}"
            out_ls.append(f"-rw-r--r-- 1 detective detective {sz:>6} {ts_label} {fname}")
        return out_ls, False

    # Safe fake read-only host/lab commands (zero real host access)
    if cmd == "pwd":
        return ["/home/detective/lab"], False
    if cmd == "whoami":
        return ["detective"], False
    if cmd == "id":
        return ["uid=1001(detective) gid=1001(detective) groups=1001(detective)"], False
    if cmd == "hostname":
        return ["lab-workstation-01"], False
    if cmd == "uname":
        if args and args != ("-a",):
            if any(a.startswith("-") for a in args):
                return ["Linux lab-workstation-01 6.8.0-virtual x86_64 GNU/Linux"], False
        if args == ("-a",):
            return ["Linux lab-workstation-01 6.8.0-virtual #1 SMP x86_64 GNU/Linux (simulated)"], False
        return ["Linux"], False
    if cmd == "date":
        return ["Tue Dec  1 02:30:00 UTC 2026 (simulated lab clock)"], False
    if cmd == "uptime":
        return [" 02:30:00 up 4 days,  3:12,  1 user,  load average: 0.08, 0.05, 0.02 (simulated)"], False
    if cmd == "df":
        return [
            "Filesystem      Size  Used Avail Use% Mounted on (simulated)",
            "virtual-ramfs    16M  1.2M   15M   8% /home/detective/lab",
        ], False
    if cmd == "free":
        return [
            "               total        used        free      shared   available (simulated)",
            "Mem:           8.0Gi       2.1Gi       5.9Gi       0.0Ki       5.9Gi",
        ], False
    if cmd == "env":
        return [
            "USER=detective",
            "HOME=/home/detective",
            "SHELL=/virtual/readonly-sh",
            "LAB_MODE=read-only-simulated",
            "HOST_IP=192.0.2.10",
        ], False
    if cmd == "ps":
        return [
            "USER       PID %CPU %MEM STAT COMMAND (simulated)",
            "root         1  0.0  0.1 Ss   /sbin/systemd",
            "root       412  0.0  0.2 Ss   sshd: /usr/sbin/sshd [listener]",
            "www-data   518  0.0  0.3 S    nginx: worker process (honeypot)",
            "detective  640  0.1  0.4 S    python3 fake_cloud_api.py",
            "detective  702  0.0  0.1 R+   ps (virtual sandbox)",
        ], False
    if cmd == "systemctl":
        if not args or args[0] in ("list-units", "list-unit-files"):
            return [
                "UNIT                           LOAD   ACTIVE SUB     DESCRIPTION (simulated)",
                "sshd.service                   loaded active running Simulated OpenSSH Honeypot",
                "nginx.service                  loaded active running Simulated HTTP Login Portal",
                "bait-api.service               loaded active running Simulated Cloud API Trap",
                "baitscribe-collector.service   loaded active running Simulated Log Collector",
            ], False
        action = args[0]
        if action == "status":
            if len(args) == 1:
                return [
                    "● lab-workstation-01 (simulated)",
                    "   State: running (read-only sandbox)",
                    "   Units: sshd.service, nginx.service, bait-api.service, baitscribe-collector.service",
                ], False
            svc_key = args[1].removesuffix(".service")
            if svc_key in _FAKE_SERVICES:
                return _FAKE_SERVICES[svc_key].splitlines(), False
            raise _CommandExecutionError(
                f"Unit {_safe_error_label(args[1])} not found in simulated lab."
            )
        if action in ("start", "stop", "restart", "reload", "enable", "disable"):
            raise _CommandExecutionError(
                f"systemctl {action}: read-only simulated lab (services cannot be modified)."
            )
        raise _CommandExecutionError(
            "systemctl: try 'systemctl', 'systemctl status', or 'systemctl status sshd'."
        )
    if cmd in ("ss", "netstat"):
        return [
            "Proto  State   Local Address        Process (simulated RFC 5737)",
            "tcp    LISTEN  192.0.2.10:2222      sshd (honeypot)",
            "tcp    LISTEN  192.0.2.10:8080      nginx (login-trap)",
            "tcp    LISTEN  192.0.2.10:8081      bait-api (imds-trap)",
        ], False
    if cmd in ("ip", "ifconfig"):
        return [
            "eth0: flags=4163<UP,BROADCAST,RUNNING>  mtu 1500 (simulated RFC 5737)",
            "    inet 192.0.2.10/24  scope global eth0",
            "default via 192.0.2.1 dev eth0",
        ], False
    if cmd == "echo":
        return [" ".join(args)], False
    if cmd == "cd":
        allowed_fake_dirs = {
            ".",
            "..",
            "../..",
            "-",
            "~",
            "~/lab",
            "/",
            "/bin",
            "/etc",
            "/home",
            "/home/detective",
            "/home/detective/lab",
            "/var",
            "/var/log",
            "/var/log/nginx",
            "/tmp",
            "/root",
            "bin",
            "etc",
            "home",
            "detective",
            "lab",
            "var",
            "log",
            "nginx",
            "tmp",
            "root",
        }
        if not args or args[0] in allowed_fake_dirs:
            return [], False
        raise _CommandExecutionError(
            f"cd: {_safe_error_label(args[0])}: No such directory in simulated lab."
        )
    if cmd == "sudo":
        if not args:
            raise _CommandExecutionError("usage: sudo [-l | -i | -s | su | <command>]")
        if args[0] == "-l":
            return [
                "User detective may run the following simulated commands on lab-workstation-01:",
                "    (ALL : ALL) NOPASSWD: SIMULATED_SANDBOX_ONLY",
            ], False
        if args[0] == "-i" or (args[0] == "su" and len(args) >= 2 and args[1] == "-"):
            return [
                "[simulated] Switched to fake root login shell (/root). Mission logs are in /home/detective/lab. Type 'exit' to return."
            ], False
        if args[0] in ("-s", "su"):
            return [
                "[simulated] Switched to fake root session (working directory unchanged). Use 'sudo su -' or 'cd /root' to enter /root. Type 'exit' to return."
            ], False
        if args[0] == "id":
            return ["uid=0(root) gid=0(root) groups=0(root) (simulated)"], False
        if args[0] == "whoami":
            return ["root"], False
        return _run_stage(
            tuple(args),
            stdin_lines,
            virtual_files=virtual_files,
            allowed_files=allowed_files,
            allowed_commands=allowed_commands,
            recommended_commands=recommended_commands,
            limits=limits,
            deadline=deadline,
        )
    if cmd == "su":
        is_login = len(args) >= 1 and args[0] == "-"
        target_user = (
            args[1]
            if (len(args) >= 2 and args[0] == "-")
            else (args[0] if args else "root")
        )
        if target_user in ("-", "root"):
            if is_login:
                return [
                    "[simulated] Switched to fake root login shell (/root). Mission logs are in /home/detective/lab. Type 'exit' to return."
                ], False
            return [
                "[simulated] Switched to fake root session (working directory unchanged). Use 'su -' or 'cd /root' to enter /root. Type 'exit' to return."
            ], False
        if target_user == "detective":
            return ["[simulated] Returned to detective session."], False
        raise _CommandExecutionError(f"su: user {_safe_error_label(target_user)} does not exist in simulated lab.")
    if cmd in ("exit", "logout"):
        return ["[simulated] Returned to detective session."], False
    if cmd == "lsb_release":
        return [
            "Distributor ID: Kali (simulated)",
            "Description:    Kali GNU/Linux Rolling — BaitScribe Sandbox (fake)",
            "Release:        2026.lab",
            "Codename:       kali-sandbox",
        ], False
    if cmd == "neofetch":
        return [
            "  detective@lab-workstation-01 (simulated)",
            "  ----------------------------------------",
            "  OS:       Kali GNU/Linux Rolling — BaitScribe Sandbox (fake)",
            "  Kernel:   6.8.0-virtual x86_64",
            "  Host IP:  192.0.2.10/24 (RFC 5737 dummy)",
            "  Shell:    virtual-readonly-sh",
            "  Memory:   2.1GiB / 8.0GiB (simulated)",
            "  Storage:  read-only RAM lab",
        ], False
    if cmd in ("which", "type"):
        if len(args) != 1:
            raise _CommandExecutionError(f"{cmd}: usage: {cmd} <command>")
        target_cmd = _safe_error_label(args[0])
        if target_cmd in ALLOWED_GLOBAL_COMMANDS:
            if cmd == "which":
                return [f"/usr/bin/{target_cmd}"], False
            return [f"{target_cmd} is a simulated sandbox builtin"], False
        raise _CommandExecutionError(f"{cmd}: {target_cmd}: not found in simulated lab")
    if cmd == "lscpu":
        return [
            "Architecture:        x86_64 (simulated)",
            "CPU(s):              4",
            "Model name:          BaitScribe Virtual Lab vCPU",
        ], False
    if cmd == "lsblk":
        return [
            "NAME   MAJ:MIN RM SIZE RO TYPE MOUNTPOINTS (simulated)",
            "vda    253:0    0  16M  1 disk /home/detective/lab",
        ], False
    if cmd == "nmap":
        return [
            "Starting Nmap (SIMULATED — zero network packets sent)",
            "Nmap scan report for 192.0.2.10 (RFC 5737 dummy)",
            "PORT     STATE SERVICE",
            "2222/tcp open  ssh-honeypot",
            "8080/tcp open  http-login-trap",
            "8081/tcp open  fake-cloud-api",
        ], False
    if cmd == "ping":
        target_host = _safe_error_label(args[0]) if args else "192.0.2.10"
        return [
            f"PING {target_host} (192.0.2.10) 56(84) bytes of data. (SIMULATED — zero packets sent)",
            "64 bytes from 192.0.2.10: icmp_seq=1 ttl=64 time=0.42 ms",
            "64 bytes from 192.0.2.10: icmp_seq=2 ttl=64 time=0.39 ms",
        ], False
    if cmd in ("dig", "nslookup", "whois"):
        return [
            f"[simulated {cmd}] Offline lab sandbox — no external DNS/WHOIS queries are sent.",
            "Example documentation address: 192.0.2.10 (TEST-NET-1, RFC 5737).",
        ], False
    if cmd in ("apt", "apt-get"):
        return ["[simulated] Offline read-only sandbox: package installs and updates are disabled."], False
    if cmd in ("touch", "mkdir", "cp", "mv", "chmod", "chown"):
        return [f"[simulated] {cmd}: read-only in-memory lab (no files were modified or created)."], False
    if cmd == "clear":
        return [], False
    if cmd == "history":
        return ["Command history is not stored on the server. Use ArrowUp / ArrowDown locally."], False
    if cmd in ("file", "stat"):
        if len(args) != 1:
            raise _CommandExecutionError(f"{cmd}: usage: {cmd} <filename>")
        target = args[0]
        if not is_safe_virtual_filename(target) or target not in virtual_files:
            raise _CommandExecutionError(f"{cmd}: file not found or not allowed for this mission.")
        raw = virtual_files[target]
        bsize = len(raw.encode("utf-8"))
        if cmd == "file":
            return [f"{target}: ASCII text (simulated in-memory log, {bsize} bytes)"], False
        return [
            f"  File: {target} (simulated)",
            f"  Size: {bsize} bytes    Type: regular read-only virtual file",
            "Access: (0644/-rw-r--r--)  Uid: (1001/detective)  Gid: (1001/detective)",
        ], False

    # 3. cat [-n] [file]
    if cmd == "cat":
        number_lines = False
        file_arg: str | None = None
        for arg in args:
            if arg == "-n":
                number_lines = True
            elif arg.startswith("-"):
                raise _CommandExecutionError(
                    f"cat: unsupported option '{_safe_error_label(arg)}'."
                )
            elif file_arg is None:
                file_arg = arg
            else:
                raise _CommandExecutionError("cat: expected at most one filename.")
        lines, _, truncated = _read_lines_source(
            virtual_files, file_arg, stdin_lines, cmd_name="cat", limits=limits, deadline=deadline
        )
        if not number_lines:
            return lines, truncated
        numbered: list[str] = []
        for idx, line in enumerate(lines, 1):
            if idx % 64 == 0:
                _check_deadline(deadline)
            numbered.append(f"{idx:>4}  {line}")
        return numbered, truncated

    # 4 & 5. head / tail [-n COUNT] [file]
    if cmd in ("head", "tail"):
        count = 10
        file_arg = None
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "-n":
                if i + 1 >= len(args):
                    raise _CommandExecutionError(f"{cmd}: option '-n' requires a number.")
                count = _parse_positive_int(args[i + 1], cmd_name=cmd)
                i += 2
                continue
            if arg.startswith("-n") and len(arg) > 2:
                count = _parse_positive_int(arg[2:], cmd_name=cmd)
                i += 1
                continue
            if arg.startswith("-"):
                raise _CommandExecutionError(
                    f"{cmd}: unsupported option '{_safe_error_label(arg)}'."
                )
            if file_arg is None:
                file_arg = arg
            else:
                raise _CommandExecutionError(f"{cmd}: expected at most one filename.")
            i += 1

        lines, _, src_trunc = _read_lines_source(
            virtual_files, file_arg, stdin_lines, cmd_name=cmd, limits=limits, deadline=deadline
        )
        effective_n = min(count, limits.max_lines_read)
        out = lines[:effective_n] if cmd == "head" else lines[-effective_n:]
        return out, src_trunc

    # 6. grep [-i] [-v] [-c] [-F] <pattern> [file]
    if cmd == "grep":
        ignore_case = False
        invert = False
        count_only = False
        positional: list[str] = []
        for arg in args:
            if arg.startswith("-") and len(arg) > 1 and not positional:
                for flag_ch in arg[1:]:
                    if flag_ch == "i":
                        ignore_case = True
                    elif flag_ch == "v":
                        invert = True
                    elif flag_ch == "c":
                        count_only = True
                    elif flag_ch == "F":
                        continue
                    else:
                        raise _CommandExecutionError(
                            f"grep: unsupported option '-{_safe_error_label(flag_ch, 1)}' (only fixed-string -i, -v, -c are allowed)."
                        )
            else:
                positional.append(arg)

        if not positional:
            raise _CommandExecutionError("grep: missing search pattern.")
        if len(positional) > 2:
            raise _CommandExecutionError("grep: expected <pattern> and at most one [file].")
        pattern = positional[0]
        file_arg = positional[1] if len(positional) == 2 else None

        lines, _, src_trunc = _read_lines_source(
            virtual_files, file_arg, stdin_lines, cmd_name="grep", limits=limits, deadline=deadline
        )
        needle = pattern.casefold() if ignore_case else pattern
        matched: list[str] = []
        for idx, line in enumerate(lines):
            if idx % 64 == 0:
                _check_deadline(deadline)
            haystack = line.casefold() if ignore_case else line
            hit = needle in haystack
            if invert:
                hit = not hit
            if hit:
                matched.append(line)

        if count_only:
            return [str(len(matched))], src_trunc
        return matched, src_trunc

    # 7. wc [-l] [-w] [-c] [file]
    if cmd == "wc":
        show_l = False
        show_w = False
        show_c = False
        file_arg = None
        for arg in args:
            if arg.startswith("-") and len(arg) > 1:
                for flag_ch in arg[1:]:
                    if flag_ch == "l":
                        show_l = True
                    elif flag_ch == "w":
                        show_w = True
                    elif flag_ch == "c":
                        show_c = True
                    else:
                        raise _CommandExecutionError(
                            f"wc: unsupported option '-{_safe_error_label(flag_ch, 1)}' (allowed: -l, -w, -c)."
                        )
            elif file_arg is None:
                file_arg = arg
            else:
                raise _CommandExecutionError("wc: expected at most one filename.")

        if not (show_l or show_w or show_c):
            show_l = show_w = show_c = True

        lines, raw_text, src_trunc = _read_lines_source(
            virtual_files, file_arg, stdin_lines, cmd_name="wc", limits=limits, deadline=deadline
        )
        l_count = len(lines)
        w_count = sum(len(line.split()) for line in lines)
        c_count = len(raw_text.encode("utf-8"))
        parts: list[str] = []
        if show_l:
            parts.append(str(l_count))
        if show_w:
            parts.append(str(w_count))
        if show_c:
            parts.append(str(c_count))
        return [" ".join(parts)], src_trunc

    # 8. sort [-r] [-n] [file]
    if cmd == "sort":
        reverse = False
        numeric = False
        file_arg = None
        for arg in args:
            if arg.startswith("-") and len(arg) > 1:
                for flag_ch in arg[1:]:
                    if flag_ch == "r":
                        reverse = True
                    elif flag_ch == "n":
                        numeric = True
                    else:
                        raise _CommandExecutionError(
                            f"sort: unsupported option '-{_safe_error_label(flag_ch, 1)}' (allowed: -r, -n)."
                        )
            elif file_arg is None:
                file_arg = arg
            else:
                raise _CommandExecutionError("sort: expected at most one filename.")

        lines, raw_text, src_trunc = _read_lines_source(
            virtual_files, file_arg, stdin_lines, cmd_name="sort", limits=limits, deadline=deadline
        )
        if len(raw_text.encode("utf-8")) > limits.max_sort_bytes:
            raise _CommandExecutionError(
                f"sort: input exceeds maximum size of {limits.max_sort_bytes} bytes."
            )
        _check_deadline(deadline)
        if numeric:
            out = sorted(lines, key=_numeric_sort_key, reverse=reverse)
        else:
            out = sorted(lines, reverse=reverse)
        return out, src_trunc

    # 9. uniq [-c] [file]
    if cmd == "uniq":
        show_count = False
        file_arg = None
        for arg in args:
            if arg == "-c":
                show_count = True
            elif arg.startswith("-"):
                raise _CommandExecutionError(
                    f"uniq: unsupported option '{_safe_error_label(arg)}' (allowed: -c)."
                )
            elif file_arg is None:
                file_arg = arg
            else:
                raise _CommandExecutionError("uniq: expected at most one filename.")

        lines, _, src_trunc = _read_lines_source(
            virtual_files, file_arg, stdin_lines, cmd_name="uniq", limits=limits, deadline=deadline
        )
        out_uniq: list[str] = []
        if lines:
            prev = lines[0]
            run_count = 1
            for idx, cur in enumerate(lines[1:], 1):
                if idx % 64 == 0:
                    _check_deadline(deadline)
                if cur == prev:
                    run_count += 1
                else:
                    out_uniq.append(f"{run_count:>4} {prev}" if show_count else prev)
                    prev = cur
                    run_count = 1
            out_uniq.append(f"{run_count:>4} {prev}" if show_count else prev)
        return out_uniq, src_trunc

    # 10. cut -d <SINGLE_CHAR> -f <FIELDS> [file]
    if cmd == "cut":
        delim = "\t"
        fields_spec: str | None = None
        file_arg = None
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "-d":
                if i + 1 >= len(args):
                    raise _CommandExecutionError("cut: option '-d' requires a delimiter character.")
                delim = args[i + 1]
                if len(delim) != 1:
                    raise _CommandExecutionError("cut: delimiter (-d) must be a single character.")
                i += 2
                continue
            if arg.startswith("-d") and len(arg) > 2:
                delim = arg[2:]
                if len(delim) != 1:
                    raise _CommandExecutionError("cut: delimiter (-d) must be a single character.")
                i += 1
                continue
            if arg == "-f":
                if i + 1 >= len(args):
                    raise _CommandExecutionError("cut: option '-f' requires a field list.")
                fields_spec = args[i + 1]
                i += 2
                continue
            if arg.startswith("-f") and len(arg) > 2:
                fields_spec = arg[2:]
                i += 1
                continue
            if arg.startswith("-"):
                raise _CommandExecutionError(
                    f"cut: unsupported option '{_safe_error_label(arg)}' (allowed: -d, -f)."
                )
            if file_arg is None:
                file_arg = arg
            else:
                raise _CommandExecutionError("cut: expected at most one filename.")
            i += 1

        if fields_spec is None:
            raise _CommandExecutionError("cut: field list (-f) is required.")
        indices = _parse_field_list(fields_spec)

        lines, _, src_trunc = _read_lines_source(
            virtual_files, file_arg, stdin_lines, cmd_name="cut", limits=limits, deadline=deadline
        )
        out_cut: list[str] = []
        for idx, line in enumerate(lines):
            if idx % 64 == 0:
                _check_deadline(deadline)
            if delim not in line:
                out_cut.append(line)
            else:
                parts = line.split(delim)
                selected = [parts[col - 1] for col in indices if col - 1 < len(parts)]
                out_cut.append(delim.join(selected))
        return out_cut, src_trunc

    raise _CommandExecutionError(f"command not found: {_safe_error_label(cmd)}")


def _truncate_output(
    lines: list[str],
    *,
    already_truncated: bool,
    limits: TerminalLimits,
) -> tuple[str, bool]:
    """Enforce output line and UTF-8 byte caps cleanly with [output truncated] marker."""
    truncated = already_truncated
    working_lines = lines
    if len(working_lines) > limits.max_output_lines:
        working_lines = working_lines[: limits.max_output_lines]
        truncated = True

    text = "\n".join(working_lines)
    marker = "\n[output truncated]"
    encoded = text.encode("utf-8")

    if len(encoded) > limits.max_output_bytes:
        truncated = True
        budget = max(0, limits.max_output_bytes - len(marker.encode("utf-8")))
        sliced = encoded[:budget].decode("utf-8", errors="ignore")
        return f"{sliced}{marker}" if sliced else "[output truncated]", True

    if truncated:
        marker_bytes = len(marker.encode("utf-8"))
        if len(encoded) + marker_bytes <= limits.max_output_bytes:
            return (f"{text}{marker}" if text else "[output truncated]"), True
        budget = max(0, limits.max_output_bytes - marker_bytes)
        sliced = encoded[:budget].decode("utf-8", errors="ignore")
        return f"{sliced}{marker}" if sliced else "[output truncated]", True

    return text, False


def execute_terminal_command(
    raw_command: str,
    *,
    virtual_files: dict[str, str] | MappingProxyType[str, str],
    allowed_files: tuple[str, ...],
    allowed_commands: tuple[str, ...],
    recommended_commands: tuple[str, ...] | None = None,
    limits: TerminalLimits | None = None,
) -> TerminalExecutionResult:
    """Parse and execute a command pipeline against isolated read-only virtual files."""
    cfg_limits = limits or TerminalLimits()
    deadline = time.perf_counter() + (cfg_limits.timeout_ms / 1000.0)

    # Read-only view scoped strictly to this mission's allowed files.
    readonly_files = MappingProxyType(
        {name: str(virtual_files[name]) for name in allowed_files if name in virtual_files}
    )
    allowed_cmd_set = frozenset(allowed_commands) & ALLOWED_GLOBAL_COMMANDS
    recommended_cmd_set = (
        (frozenset(recommended_commands) & allowed_cmd_set)
        if recommended_commands is not None
        else None
    )

    try:
        pipeline = parse_command_pipeline(
            raw_command,
            max_chars=cfg_limits.max_command_chars,
            max_pipes=cfg_limits.max_pipes,
            max_args_per_stage=cfg_limits.max_args_per_stage,
            max_total_args=cfg_limits.max_total_args,
        )
        current_stdin: list[str] | None = None
        any_truncated = False
        for stage in pipeline.stages:
            current_stdin, stage_truncated = _run_stage(
                stage,
                current_stdin,
                virtual_files=readonly_files,
                allowed_files=allowed_files,
                allowed_commands=allowed_cmd_set,
                recommended_commands=recommended_cmd_set,
                limits=cfg_limits,
                deadline=deadline,
            )
            if stage_truncated:
                any_truncated = True

        output, was_truncated = _truncate_output(
            current_stdin or [],
            already_truncated=any_truncated,
            limits=cfg_limits,
        )
        return TerminalExecutionResult(output=output, truncated=was_truncated, ok=True)
    except (TerminalSyntaxError, _CommandExecutionError) as exc:
        return TerminalExecutionResult(output=str(exc), truncated=False, ok=False)
    except _BudgetExceededError as exc:
        return TerminalExecutionResult(output=str(exc), truncated=False, ok=False)
