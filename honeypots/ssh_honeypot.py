"""Simulated SSH honeypot using asyncssh (loopback only, fake responses only).

Safety invariants:
- Never executes attacker input or passes input to any OS shell.
- Accepts only configured dummy credentials and hashes all password attempts.
- Emits Cowrie-style metadata tags inside validated SentinelEvent JSON lines.
- Enforces connection, input-size, command-count, and session-timeout limits.
"""

from __future__ import annotations

import asyncio
import re
import time
from typing import Callable
from uuid import uuid4

import asyncssh

from collector.schema import ServiceName
from config import SentinelSettings, get_settings
from honeypots.common import (
    HoneypotEventLogger,
    hash_secret,
    redact_secrets_in_text,
    sanitize_metadata_str,
)

FAKE_SSH_BANNER = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"

_FAKE_UNAME = (
    "Linux sentinel-node-01 5.15.0-91-generic #101-Ubuntu SMP "
    "PREEMPT_DYNAMIC x86_64 GNU/Linux\n"
)

_FAKE_ETC_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "admin:x:1000:1000:admin:/home/admin:/bin/bash\n"
    "guest:x:1001:1001:guest:/home/guest:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)

_FAKE_LS_OUTPUT = "bin  boot  deploy.sh  notes.txt  secrets.bak\n"
_FAKE_LS_LONG_OUTPUT = (
    "total 24\n"
    "drwxr-xr-x 2 root root 4096 Dec 10 08:15 bin\n"
    "drwxr-xr-x 2 root root 4096 Dec 10 08:15 boot\n"
    "-rwxr-x--- 1 root root  412 Dec 18 11:20 deploy.sh\n"
    "-rw-r--r-- 1 root root  128 Dec 19 09:05 notes.txt\n"
    "-rw------- 1 root root  256 Dec 20 14:00 secrets.bak\n"
)

_URL_IN_CMD_RE = re.compile(r"https?://[^\s\"']+", re.IGNORECASE)


def evaluate_fake_command(username: str, raw_command: str) -> tuple[str, bool, bool]:
    """Return (hardcoded_output, should_exit, is_download_attempt).

    Never executes commands or makes network calls.
    """
    cmd = raw_command.strip()
    if not cmd:
        return "", False, False

    safe_user = re.sub(r"[^a-zA-Z0-9_-]", "", username) or "user"
    parts = cmd.split()
    prog = parts[0]

    if prog in {"exit", "logout", "quit"}:
        return "logout\n", True, False
    if cmd == "whoami":
        return f"{safe_user}\n", False, False
    if cmd == "id":
        if safe_user == "root":
            return "uid=0(root) gid=0(root) groups=0(root)\n", False, False
        return (
            f"uid=1000({safe_user}) gid=1000({safe_user}) groups=1000({safe_user})\n",
            False,
            False,
        )
    if cmd == "pwd":
        return ("/root\n" if safe_user == "root" else f"/home/{safe_user}\n"), False, False
    if prog == "ls":
        if any(flag in parts[1:] for flag in ("-l", "-la", "-al")):
            return _FAKE_LS_LONG_OUTPUT, False, False
        return _FAKE_LS_OUTPUT, False, False
    if cmd == "uname -a":
        return _FAKE_UNAME, False, False
    if cmd == "cat /etc/passwd":
        return _FAKE_ETC_PASSWD, False, False
    if prog in {"wget", "curl"}:
        target = parts[1] if len(parts) > 1 else "unknown"
        safe_target = sanitize_metadata_str(target, max_bytes=128)
        if prog == "wget":
            return (
                f"--2026-12-21 00:00:00--  {safe_target}\n"
                f"wget: unable to resolve host address\n",
                False,
                True,
            )
        return "curl: (6) Could not resolve host\n", False, True

    safe_prog = sanitize_metadata_str(prog, max_bytes=64)
    return f"bash: {safe_prog}: command not found\n", False, False


class _SentinelSSHServer(asyncssh.SSHServer):
    """Per-connection asyncssh SSHServer handler enforcing dummy auth & limits."""

    def __init__(
        self,
        *,
        settings: SentinelSettings,
        event_logger: HoneypotEventLogger,
        state: _SSHServerState,
        sessions_by_conn: dict[int, _SentinelSSHServer],
    ) -> None:
        self._settings = settings
        self._logger = event_logger
        self._state = state
        self._sessions_by_conn = sessions_by_conn
        self._conn: asyncssh.SSHServerConnection | None = None
        self.session_id = f"ssh-{uuid4().hex[:16]}"
        self.source_ip = "127.0.0.1"
        self.username = "unknown"
        self._auth_attempts = 0
        self._accepted = False
        self._rejected_capacity = False

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        self._sessions_by_conn[id(conn)] = self
        peer = conn.get_extra_info("peername")
        self.source_ip = str(peer[0]) if peer else "127.0.0.1"

        if not self._state.try_acquire():
            self._rejected_capacity = True
            self._logger.emit(
                source_ip=self.source_ip,
                service=ServiceName.SSH,
                event_type="ssh_connection_rejected",
                session_id=self.session_id,
                raw_input="connection rejected: max_ssh_connections reached",
                metadata={
                    "cowrie_event": "cowrie.session.rejected",
                    "max_connections": self._settings.max_ssh_connections,
                },
            )
            conn.close()
            return

        self._accepted = True
        self._logger.emit(
            source_ip=self.source_ip,
            service=ServiceName.SSH,
            event_type="ssh_session_connect",
            session_id=self.session_id,
            raw_input="ssh_connect",
            metadata={"cowrie_event": "cowrie.session.connect"},
        )

    def connection_lost(self, exc: Exception | None) -> None:
        if self._conn is not None:
            self._sessions_by_conn.pop(id(self._conn), None)
        if self._accepted:
            self._state.release()
            self._logger.emit(
                source_ip=self.source_ip,
                service=ServiceName.SSH,
                event_type="ssh_session_closed",
                session_id=self.session_id,
                raw_input="ssh_disconnect",
                metadata={
                    "cowrie_event": "cowrie.session.closed",
                    "username": self.username,
                    "had_error": exc is not None,
                },
            )

    def password_auth_supported(self) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return False

    def kbdint_auth_supported(self) -> bool:
        return False

    def validate_password(self, username: str, password: str) -> bool:
        if self._rejected_capacity:
            return False

        self._auth_attempts += 1
        if self._auth_attempts > self._settings.ssh_max_auth_attempts:
            if self._conn is not None:
                self._conn.disconnect(
                    asyncssh.DISC_BY_APPLICATION, "Too many authentication failures"
                )
            return False

        self.username = sanitize_metadata_str(username, max_bytes=64) or "unknown"
        pw_len, pw_sha256 = hash_secret(password)
        matched = any(
            acct.username == username and acct.password == password
            for acct in self._settings.dummy_accounts
        )

        self._logger.emit(
            source_ip=self.source_ip,
            service=ServiceName.SSH,
            event_type="ssh_login_success" if matched else "ssh_login_failed",
            session_id=self.session_id,
            raw_input=f"auth_attempt user={self.username} auth_type=password",
            metadata={
                "cowrie_event": (
                    "cowrie.login.success" if matched else "cowrie.login.failed"
                ),
                "username": self.username,
                "password_length": pw_len,
                "password_sha256": pw_sha256,
                "attempt": self._auth_attempts,
            },
        )
        return matched


class _SSHServerState:
    """Tracks active SSH connections against max_ssh_connections."""

    def __init__(self, max_connections: int) -> None:
        self.max_connections = max_connections
        self.active_connections = 0

    def try_acquire(self) -> bool:
        if self.active_connections >= self.max_connections:
            return False
        self.active_connections += 1
        return True

    def release(self) -> None:
        self.active_connections = max(0, self.active_connections - 1)


async def _read_bounded_line(
    stdin: asyncssh.SSHReader[str],
    *,
    max_chars: int,
    timeout: float,
) -> tuple[str | None, bool, int]:
    """Read one line up to max_chars within timeout without unbounded buffering."""
    chars: list[str] = []
    total_seen = 0
    truncated_line = False
    deadline = time.monotonic() + max(0.1, timeout)

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError

        chunk = await asyncio.wait_for(stdin.read(1), timeout=remaining)
        if not chunk:
            if total_seen == 0:
                return None, False, 0
            break
        if chunk in ("\n", "\r"):
            break
        total_seen += 1
        if total_seen <= max_chars:
            chars.append(chunk)
        else:
            truncated_line = True

    return "".join(chars), truncated_line, total_seen


def _build_process_factory(
    settings: SentinelSettings,
    event_logger: HoneypotEventLogger,
    sessions_by_conn: dict[int, _SentinelSSHServer],
) -> Callable[[asyncssh.SSHServerProcess[str]], asyncio.Future[None] | None]:
    """Create the asyncssh process_factory bound to settings and logger."""

    async def handle_ssh_process(process: asyncssh.SSHServerProcess[str]) -> None:
        conn = process.channel.get_connection()
        peer = conn.get_extra_info("peername")
        source_ip = str(peer[0]) if peer else "127.0.0.1"
        username = sanitize_metadata_str(
            process.get_extra_info("username") or "unknown", max_bytes=64
        )
        server_session = sessions_by_conn.get(id(conn))
        session_id = (
            server_session.session_id
            if server_session is not None
            else f"ssh-proc-{uuid4().hex[:14]}"
        )

        def record_command(
            raw_cmd: str, *, line_truncated: bool = False, raw_len: int | None = None
        ) -> tuple[str, bool]:
            redacted_cmd = redact_secrets_in_text(raw_cmd)
            output, should_exit, is_download = evaluate_fake_command(username, raw_cmd)
            meta: dict[str, str | int | float | bool | None] = {
                "cowrie_event": "cowrie.command.input",
                "username": username,
                "cowrie_download_attempt": is_download,
            }
            url_match = _URL_IN_CMD_RE.search(raw_cmd)
            if url_match:
                meta["target_url"] = sanitize_metadata_str(
                    redact_secrets_in_text(url_match.group(0)), max_bytes=256
                )
            event_logger.emit(
                source_ip=source_ip,
                service=ServiceName.SSH,
                event_type="ssh_command_input",
                session_id=session_id,
                raw_input=redacted_cmd,
                metadata=meta,
                extra_truncated=line_truncated,
                original_input_bytes_override=raw_len,
            )
            return output, should_exit

        try:
            if process.command is not None:
                output, _ = record_command(process.command)
                if output:
                    process.stdout.write(output)
                process.exit(0)
                return

            prompt = (
                "root@sentinel-node-01:~# "
                if username == "root"
                else f"{username}@sentinel-node-01:~$ "
            )
            process.stdout.write(
                "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n"
            )

            session_deadline = (
                time.monotonic() + settings.ssh_session_timeout_seconds
            )
            commands_run = 0
            line_cap = settings.max_http_request_bytes

            while commands_run < settings.ssh_max_commands_per_session:
                remaining = session_deadline - time.monotonic()
                if remaining <= 0:
                    process.stdout.write("\nSession timed out.\n")
                    break

                process.stdout.write(prompt)
                try:
                    line, line_truncated, raw_len = await _read_bounded_line(
                        process.stdin, max_chars=line_cap, timeout=remaining
                    )
                except asyncio.TimeoutError:
                    process.stdout.write("\nSession timed out.\n")
                    break

                if line is None:
                    break

                commands_run += 1
                if not line.strip():
                    continue

                output, should_exit = record_command(
                    line, line_truncated=line_truncated, raw_len=raw_len
                )
                if output:
                    process.stdout.write(output)
                if should_exit:
                    break

            process.exit(0)
        except Exception:
            try:
                process.exit(1)
            except Exception:
                pass

    return handle_ssh_process


async def start_ssh_honeypot(
    settings: SentinelSettings | None = None,
    event_logger: HoneypotEventLogger | None = None,
) -> asyncssh.SSHAcceptor:
    """Start the loopback-only asyncssh honeypot and return its acceptor."""
    cfg = settings or get_settings()
    logger = event_logger or HoneypotEventLogger.from_settings(cfg)
    state = _SSHServerState(cfg.max_ssh_connections)
    sessions_by_conn: dict[int, _SentinelSSHServer] = {}

    # Ephemeral in-memory host key keeps zero private key files on disk.
    host_key = asyncssh.generate_private_key("ssh-ed25519")

    server = await asyncssh.create_server(
        lambda: _SentinelSSHServer(
            settings=cfg,
            event_logger=logger,
            state=state,
            sessions_by_conn=sessions_by_conn,
        ),
        cfg.bind_host,
        cfg.ssh_honeypot_port,
        server_host_keys=[host_key],
        server_version=FAKE_SSH_BANNER,
        process_factory=_build_process_factory(cfg, logger, sessions_by_conn),
        login_timeout=float(cfg.ssh_session_timeout_seconds),
    )
    return server
