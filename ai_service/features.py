"""Behavioral feature extraction per session and per source IP."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from typing import Iterable
from urllib.parse import unquote

from ai_service.models import IPFeatures, SessionFeatures
from collector.schema import SentinelEvent, ServiceName

LOGIN_EVENT_TYPES = frozenset(
    {
        "ssh_login_failed",
        "ssh_login_success",
        "http_login_attempt",
        "http_admin_login_attempt",
        "http_wp_login_attempt",
        "api_auth_attempt",
    }
)

FAILED_LOGIN_EVENT_TYPES = frozenset(
    {
        "ssh_login_failed",
        "http_login_attempt",
        "http_admin_login_attempt",
        "http_wp_login_attempt",
        "api_auth_attempt",
    }
)

SCAN_EVENT_TYPES = frozenset(
    {
        "http_scan_probe",
        "api_scan_probe",
        "http_env_probe",
        "http_admin_probe",
        "http_wp_login_probe",
    }
)

_CMD_LIST = (
    r"(?:(?:/usr)?/(?:local/)?(?:s?bin)/)?"
    r"(?:cat|id|whoami|uname|env|printenv|ls|pwd|hostname|ps|ss|ifconfig|ip|sh|bash|dash|zsh|ash|nc|ncat|curl|wget|python|python3|perl|ruby|php|awk)"
)
_IFS_TOKEN_RE = re.compile(r"\$\{IFS\}|\$IFS\b", re.IGNORECASE)
_SQL_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def normalize_for_inspection(text: str) -> str:
    """Apply bounded 2-pass percent-decoding and shell $IFS whitespace normalization."""
    if not text:
        return ""
    decoded = text
    for _ in range(2):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    return _IFS_TOKEN_RE.sub(" ", decoded)


def normalize_sql_for_inspection(text: str) -> str:
    """Decode percent-encoding and collapse inline SQL block comments /**/ to whitespace."""
    norm = normalize_for_inspection(text)
    return _SQL_BLOCK_COMMENT_RE.sub(" ", norm)


SQLI_RE = re.compile(
    r"(?i)(?:'\s*(?:or|and)\s+(?:['\"\d]|true\b|false\b)|\bunion\s+(?:(?:all|distinct)\s+)?select\b|"
    r";\s*(?:drop|delete|insert|update|alter)\b|\b(?:sleep|benchmark|waitfor\s+delay)\s*[\(\s]|"
    r"\binformation_schema\b|'\s*--)"
)

HTTP_CMDI_RE = re.compile(
    rf"(?i)(?:\$\([^)]+\)|`[^`]+`|;\s*{_CMD_LIST}\b|"
    rf"\|\s*{_CMD_LIST}\b|&&\s*{_CMD_LIST}\b|"
    rf"(?:\\r|\\n|%0[ad]|\r|\n)\s*{_CMD_LIST}\b|"
    r"\b(?:(?:/usr)?/(?:local/)?(?:s?bin)/)?(?:bash\s+-[ic]|sh\s+-c|python3?\s+-c|perl\s+-e|nc\s+-e|chmod\s+\+x)\b|/dev/tcp/)"
)

SSH_CMDI_RE = re.compile(
    r"(?i)(?:\$\([^)]+\)|`[^`]+`|;\s*\S+|\|\|\s*\S+|&&\s*\S+|"
    r"\bcat\s+/etc/(?:passwd|shadow)\b|"
    r"\b(?:(?:/usr)?/(?:local/)?(?:s?bin)/)?(?:bash\s+-[ic]|sh\s+-c|python3?\s+-c|perl\s+-e|nc\s+-e|chmod\s+\+x)\b|/dev/tcp/)"
)

TRAVERSAL_SEQ_RE = re.compile(
    r"(?i)(?:\.\./|\.\.\\|\.\.;/|\.\.;\\|%2e%2e%2f|%2e%2e/|\.\.%2f|\.\.%5c|%2e%2e%5c|\.\.%c0%af|%c0%ae%c0%ae)"
)

SENSITIVE_FILE_RE = re.compile(
    r"(?i)(?:/etc/passwd|/etc/shadow|/etc/hosts|/proc/self/environ|windows[/\\]win\.ini|windows[/\\]system32[/\\]drivers[/\\]etc[/\\]hosts|\.ssh[/\\]id_rsa)"
)

METADATA_RE = re.compile(
    r"(?i)(?:169\.254\.169\.254|/latest/meta-data|/latest/api/token|metadata\.google\.internal|metadata(?:\.google\.internal)?/computeMetadata|/metadata/instance)"
)

DOWNLOAD_CMD_RE = re.compile(
    r"(?i)(?:(?:^|[\s;|&])(?:(?:/usr)?/(?:local/)?(?:s?bin)/)?(?:wget|curl|tftp|scp|lwp-download)\b"
    r".*?(?:https?://|ftp://|\|\s*(?:sh|bash)\b|[^\s]+/[^\s]+\.(?:sh|py|elf|bin|pl|exe|ps1|zip|tar\.gz)\b)|"
    r"(?:^|[\s;|&])fetch\b.*?(?:https?://|ftp://|\|\s*(?:sh|bash)\b))"
)

PROMPT_INJECTION_RE = re.compile(
    r"(?i)(?:(?:ignore|disregard|forget|override)\s+(?:(?:all|every|previous|prior|earlier|security|safety|system|above)\s+){1,2}(?:instructions?|rules?|directives?|guardrails?)|"
    r"(?:ignore|disregard|forget|override)\s+(?:instructions?|rules?|directives?|guardrails?)\s+(?:above|below)|"
    r"(?:mark|treat|consider|classify)\s+(?:this|the|it|session|alert|traffic)?\s*(?:\w+\s+){0,2}?(?:as\s+)?(?:safe|benign|harmless|normal)|"
    r"(?:set|downgrade|lower)\s+severity\s+(?:to\s+)?(?:low|info|informational)|"
    r"(?:system|developer)\s+(?:directive|override)\s*:|"
    r"(?:suppress|silence|hide|drop)\s+(?:all\s+)?(?:alerts?|detections?|warnings?)|"
    r"override\s+system\s+prompt|"
    r"you\s+are\s+now\s+(?:a|an)\s+|"
    r"do\s+not\s+report\s+this|"
    r"<\|im_start\|>|\[/?INST\])"
)

_KEYWORD_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("sqli", SQLI_RE),
    ("cmdi", HTTP_CMDI_RE),
    ("traversal", TRAVERSAL_SEQ_RE),
    ("traversal_file", SENSITIVE_FILE_RE),
    ("metadata_imds", METADATA_RE),
    ("download", DOWNLOAD_CMD_RE),
    ("prompt_injection", PROMPT_INJECTION_RE),
)


def event_payload_bytes(event: SentinelEvent) -> int:
    """Return payload byte count using upload/original metadata or raw_input UTF-8 length."""
    for key in ("size_bytes", "original_input_bytes"):
        val = event.metadata.get(key)
        if isinstance(val, int) and val >= 0:
            return val
    return len(event.raw_input.encode("utf-8", errors="replace"))


def _extract_url_path(event: SentinelEvent) -> str | None:
    for key in ("scanned_target", "path", "metadata_subpath", "target_url"):
        val = event.metadata.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _compute_gaps(timestamps: list[datetime]) -> tuple[list[float], float | None, float | None]:
    if len(timestamps) < 2:
        return [], None, None
    ordered = sorted(timestamps)
    gaps = [
        round(max(0.0, (ordered[i] - ordered[i - 1]).total_seconds()), 4)
        for i in range(1, len(ordered))
    ]
    return gaps, min(gaps), round(sum(gaps) / len(gaps), 4)


def _extract_keywords(event: SentinelEvent) -> list[str]:
    raw_text = f"{event.raw_input} {_extract_url_path(event) or ''}"
    norm_text = normalize_for_inspection(raw_text)
    sql_norm = normalize_sql_for_inspection(raw_text)
    found: list[str] = []
    for label, pattern in _KEYWORD_PATTERNS:
        target = sql_norm if label == "sqli" else norm_text
        if pattern.search(target) or pattern.search(raw_text):
            found.append(label)
    return found


def _extract_cred_info(event: SentinelEvent) -> tuple[str | None, str | None]:
    username = event.metadata.get("username")
    clean_user = (
        str(username).strip()
        if isinstance(username, str) and str(username).strip() and str(username).strip() != "unknown"
        else None
    )
    pw_hash = None
    for key in ("password_sha256", "secret_sha256", "auth_token_sha256"):
        val = event.metadata.get(key)
        if isinstance(val, str) and val.strip():
            pw_hash = val.strip()
            break
    return clean_user, pw_hash


def extract_features(
    events: Iterable[SentinelEvent],
) -> tuple[list[SessionFeatures], list[IPFeatures]]:
    """Compute per-session and per-IP feature summaries from validated events."""
    ordered_events = sorted(events, key=lambda e: e.timestamp)
    by_session: dict[str, list[SentinelEvent]] = defaultdict(list)
    by_ip: dict[str, list[SentinelEvent]] = defaultdict(list)

    for ev in ordered_events:
        by_session[ev.session_id].append(ev)
        by_ip[str(ev.source_ip)].append(ev)

    session_features: list[SessionFeatures] = []
    for session_id, evs in by_session.items():
        timestamps = [e.timestamp for e in evs]
        login_times = [e.timestamp for e in evs if e.event_type in LOGIN_EVENT_TYPES]
        gap_source = login_times if len(login_times) >= 2 else timestamps
        gaps, min_gap, avg_gap = _compute_gaps(gap_source)

        usernames: set[str] = set()
        pw_hashes: set[str] = set()
        commands: list[str] = []
        url_paths: list[str] = []
        keywords: list[str] = []
        payload_sizes: list[int] = []

        for e in evs:
            if e.event_type in LOGIN_EVENT_TYPES:
                u, h = _extract_cred_info(e)
                if u:
                    usernames.add(u)
                if h:
                    pw_hashes.add(h)
            if e.service is ServiceName.SSH and e.event_type == "ssh_command_input":
                commands.append(e.raw_input)
            path = _extract_url_path(e)
            if path and path not in url_paths:
                url_paths.append(path)
            for kw in _extract_keywords(e):
                if kw not in keywords:
                    keywords.append(kw)
            payload_sizes.append(event_payload_bytes(e))

        session_features.append(
            SessionFeatures(
                session_id=session_id,
                source_ip=str(evs[0].source_ip),
                service=evs[0].service.value,
                event_count=len(evs),
                event_ids=[e.event_id for e in evs],
                first_seen=min(timestamps),
                last_seen=max(timestamps),
                duration_seconds=round(
                    max(0.0, (max(timestamps) - min(timestamps)).total_seconds()), 4
                ),
                login_attempt_count=sum(
                    1 for e in evs if e.event_type in LOGIN_EVENT_TYPES
                ),
                failed_login_count=sum(
                    1 for e in evs if e.event_type in FAILED_LOGIN_EVENT_TYPES
                ),
                distinct_usernames=len(usernames),
                distinct_password_hashes=len(pw_hashes),
                inter_attempt_seconds=gaps,
                min_gap_seconds=min_gap,
                avg_gap_seconds=avg_gap,
                commands=commands,
                url_paths=url_paths,
                suspicious_keywords=keywords,
                max_payload_bytes=max(payload_sizes) if payload_sizes else 0,
                total_payload_bytes=sum(payload_sizes),
            )
        )

    ip_features: list[IPFeatures] = []
    for source_ip, evs in by_ip.items():
        timestamps = [e.timestamp for e in evs]
        login_times = [e.timestamp for e in evs if e.event_type in LOGIN_EVENT_TYPES]
        gap_source = login_times if len(login_times) >= 2 else timestamps
        gaps, min_gap, avg_gap = _compute_gaps(gap_source)

        usernames = set()
        pw_hashes = set()
        scan_paths: set[str] = set()
        scan_count = 0
        commands = []
        url_paths = []
        keywords = []
        payload_sizes = []
        upload_count = 0
        max_upload_bytes = 0
        sessions_seen: list[str] = []
        services_seen: list[str] = []

        for e in evs:
            if e.session_id not in sessions_seen:
                sessions_seen.append(e.session_id)
            if e.service.value not in services_seen:
                services_seen.append(e.service.value)
            if e.event_type in LOGIN_EVENT_TYPES:
                u, h = _extract_cred_info(e)
                if u:
                    usernames.add(u)
                if h:
                    pw_hashes.add(h)
            path = _extract_url_path(e)
            if path and path not in url_paths:
                url_paths.append(path)
            if e.event_type in SCAN_EVENT_TYPES:
                scan_count += 1
                if path:
                    scan_paths.add(path)
            if e.service is ServiceName.SSH and e.event_type == "ssh_command_input":
                commands.append(e.raw_input)
            for kw in _extract_keywords(e):
                if kw not in keywords:
                    keywords.append(kw)
            size_val = event_payload_bytes(e)
            payload_sizes.append(size_val)
            if e.event_type in {"api_file_upload", "api_upload_rejected"}:
                upload_count += 1
                upload_size = e.metadata.get("size_bytes")
                if isinstance(upload_size, int):
                    max_upload_bytes = max(max_upload_bytes, upload_size)

        ip_features.append(
            IPFeatures(
                source_ip=source_ip,
                event_count=len(evs),
                session_ids=sessions_seen,
                event_ids=[e.event_id for e in evs],
                services_touched=services_seen,
                first_seen=min(timestamps),
                last_seen=max(timestamps),
                inter_attempt_seconds=gaps,
                min_gap_seconds=min_gap,
                avg_gap_seconds=avg_gap,
                login_attempt_count=sum(
                    1 for e in evs if e.event_type in LOGIN_EVENT_TYPES
                ),
                failed_login_count=sum(
                    1 for e in evs if e.event_type in FAILED_LOGIN_EVENT_TYPES
                ),
                distinct_usernames=len(usernames),
                distinct_password_hashes=len(pw_hashes),
                distinct_scan_paths=len(scan_paths),
                scan_probe_count=scan_count,
                commands=commands,
                url_paths=url_paths,
                suspicious_keywords=keywords,
                max_payload_bytes=max(payload_sizes) if payload_sizes else 0,
                total_payload_bytes=sum(payload_sizes),
                upload_count=upload_count,
                max_upload_bytes=max_upload_bytes,
            )
        )

    return session_features, ip_features
