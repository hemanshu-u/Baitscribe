"""Shared secret-redaction, hashing, and untrusted-input sanitization utilities.

Used at both the honeypot logging boundary (before writing logs/events.jsonl)
and the collector ingestion boundary (second-pass redaction before storage).
"""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import parse_qsl, unquote

from collector.schema import (
    MAX_METADATA_VALUE_BYTES,
    MAX_RAW_INPUT_BYTES,
    MetadataScalar,
    SentinelEvent,
)

_SAFE_FORENSIC_KEY_SUFFIXES = (
    "_length",
    "_sha256",
    "_scheme",
    "_sanitized",
    "_attempt",
    "_result",
    "_present",
    "_count",
    "_bytes",
    "_id",
    "_type",
)

_SENSITIVE_KEY_EXACT = frozenset(
    {
        "pass",
        "pwd",
        "auth",
        "cookie",
        "set_cookie",
        "jwt",
        "bearer",
        "secret",
        "token",
        "password",
        "passwd",
        "passphrase",
        "apikey",
        "api_key",
        "authorization",
        "proxy_authorization",
        "credential",
        "credentials",
    }
)

_SENSITIVE_SUBSTRINGS = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "access_key",
    "private_key",
    "signing_key",
    "auth_key",
    "authorization",
    "cookie",
    "credential",
    "bearer",
    "jwt",
)

_FILENAME_SAFE_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_URL_USERINFO_RE = re.compile(
    r"(?i)([a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)"
)
_USER_PASS_HOST_RE = re.compile(
    r"(?i)(^|\s|-u\s+)([a-zA-Z0-9._-]{1,64}:)([^\s:@/\"']+)((?:@|\s|$))"
)
_ALREADY_REDACTED = r"\[REDACTED\s+len=\d+\s+sha256=[0-9a-f]{64}\]"
_AUTH_SCHEME_RE = re.compile(
    r"(?i)((?:authorization|proxy-authorization)\s*[:=]\s*(?:bearer|basic|token)\s+)"
    rf"({_ALREADY_REDACTED}|[^\s,\"';\}}]+)"
)
_BEARER_STANDALONE_RE = re.compile(
    rf"(?i)(\bbearer\s+)({_ALREADY_REDACTED}|[A-Za-z0-9._~+/=-]{{4,}})"
)
_BASIC_STANDALONE_RE = re.compile(
    rf"(?i)(\bbasic\s+)({_ALREADY_REDACTED}|[A-Za-z0-9+/]{{8,}}={{0,2}})"
)
_CLI_SECRET_FLAG_RE = re.compile(
    r"(?i)(--?(?:password|passwd|pass|passphrase|token|secret|api[-_]?key|auth[-_]?token|private[-_]?key)"
    r"(?:\s*=|\s+)|sshpass\s+-p\s+)"
    rf"(?:({_ALREADY_REDACTED})|\"((?:\\.|[^\"\\])*)\"|'((?:\\.|[^'\\])*)'|([^\s;|&\"']+))"
)
_KV_SECRET_RE = re.compile(
    r"(?i)([\"']?([a-zA-Z0-9_.-]+)[\"']?\s*[=:]\s*)"
    rf"(?:({_ALREADY_REDACTED})|\"((?:\\.|[^\"\\])*)\"|'((?:\\.|[^'\\])*)'|([^\s&,\"';\}}]+))"
)
_PROVIDER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:sk-ant-[A-Za-z0-9._-]{8,}|sk-proj-[A-Za-z0-9._-]{8,}|"
    r"sk-svcacct-[A-Za-z0-9._-]{8,}|sk-admin-[A-Za-z0-9._-]{8,}|"
    r"sk-kimi-[A-Za-z0-9._-]{8,}|sk-[A-Za-z0-9._-]{16,}|"
    r"nvapi-[A-Za-z0-9._-]{8,}|AIza[0-9A-Za-z_-]{12,}|AQ\.[A-Za-z0-9._-]{12,})"
)


def is_sensitive_key(key: str) -> bool:
    """Return True when a field, header, or parameter key is likely to hold a secret."""
    norm = key.strip().lower().replace("-", "_")
    if not norm:
        return False
    if norm.endswith(_SAFE_FORENSIC_KEY_SUFFIXES):
        return False
    if norm in _SENSITIVE_KEY_EXACT:
        return True
    if norm.endswith(("_pwd", "_pass", "_key")):
        return True
    return any(sub in norm for sub in _SENSITIVE_SUBSTRINGS)


def hash_secret(secret: str | bytes) -> tuple[int, str]:
    """Return (length, sha256_hex) for a secret without ever returning plaintext."""
    if isinstance(secret, str):
        length = len(secret)
        raw_bytes = secret.encode("utf-8", errors="replace")
    else:
        length = len(secret)
        raw_bytes = secret
    return length, hashlib.sha256(raw_bytes).hexdigest()


def format_redacted_secret(secret: str | bytes) -> str:
    """Format a deterministic non-reversible placeholder for redacted secrets."""
    if isinstance(secret, str) and secret.startswith("[REDACTED len="):
        return secret
    length, digest = hash_secret(secret)
    return f"[REDACTED len={length} sha256={digest}]"


def sanitize_and_truncate_text(
    raw: str | bytes, max_bytes: int = MAX_RAW_INPUT_BYTES
) -> tuple[str, bool, int]:
    """Decode untrusted input safely, strip NUL bytes, and cap UTF-8 byte length."""
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = raw

    text = text.replace("\x00", "")
    encoded = text.encode("utf-8", errors="replace")
    original_bytes = len(encoded)
    if original_bytes <= max_bytes:
        return text, False, original_bytes

    truncated_text = encoded[:max_bytes].decode("utf-8", errors="ignore")
    return truncated_text, True, original_bytes


def sanitize_metadata_str(
    value: str, max_bytes: int = MAX_METADATA_VALUE_BYTES
) -> str:
    """Normalize a metadata string into single-line bounded UTF-8 text."""
    cleaned = value.replace("\x00", "").replace("\r", " ").replace("\n", " ")
    safe, _, _ = sanitize_and_truncate_text(cleaned, max_bytes=max_bytes)
    return safe


def sanitize_filename(filename: str | None) -> tuple[str, bool]:
    """Return a safe basename without path traversal and whether it was modified."""
    raw = (filename or "").strip()
    base = raw.replace("\\", "/").split("/")[-1]
    base = base.replace("..", "")
    cleaned = _FILENAME_SAFE_RE.sub("_", base).lstrip(".")
    if not cleaned:
        return "unnamed.bin", True
    if len(cleaned) > 128:
        cleaned = cleaned[:128]
    return cleaned, cleaned != raw


def _redact_single_url_userinfo(text: str) -> str:
    return _URL_USERINFO_RE.sub(
        lambda m: f"{m.group(1)}{format_redacted_secret(m.group(2))}{m.group(3)}",
        text,
    )


def redact_secrets_in_text(text: str) -> str:
    """Scrub secrets in SSH commands, URLs, headers, CLI flags, and inline payloads."""
    if not text:
        return text

    out = _redact_single_url_userinfo(text)

    # Scrub CLI patterns like `curl -u user:pass` or `ssh user:pass@host` (not 127.0.0.1:8080).
    def _replace_user_pass(match: re.Match[str]) -> str:
        lead, user_colon, secret_val, trail = (
            match.group(1),
            match.group(2),
            match.group(3),
            match.group(4),
        )
        # Only treat as user:pass if followed by @ OR preceded by -u flag.
        if trail != "@" and "-u" not in lead.lower():
            return match.group(0)
        if secret_val.startswith("[REDACTED"):
            return match.group(0)
        return f"{lead}{user_colon}{format_redacted_secret(secret_val)}{trail}"

    out = _USER_PASS_HOST_RE.sub(_replace_user_pass, out)

    out = _AUTH_SCHEME_RE.sub(
        lambda m: f"{m.group(1)}{format_redacted_secret(m.group(2))}",
        out,
    )
    out = _BEARER_STANDALONE_RE.sub(
        lambda m: f"{m.group(1)}{format_redacted_secret(m.group(2))}",
        out,
    )
    out = _BASIC_STANDALONE_RE.sub(
        lambda m: f"{m.group(1)}{format_redacted_secret(m.group(2))}",
        out,
    )

    def _replace_cli_flag(match: re.Match[str]) -> str:
        if match.group(2) is not None:
            return match.group(0)
        prefix = match.group(1)
        secret_val = match.group(3) or match.group(4) or match.group(5) or ""
        redacted = format_redacted_secret(secret_val)
        if match.group(3) is not None:
            return f'{prefix}"{redacted}"'
        if match.group(4) is not None:
            return f"{prefix}'{redacted}'"
        return f"{prefix}{redacted}"

    out = _CLI_SECRET_FLAG_RE.sub(_replace_cli_flag, out)

    def _replace_kv(match: re.Match[str]) -> str:
        if match.group(3) is not None:
            return match.group(0)
        prefix, key_name = match.group(1), match.group(2)
        if not is_sensitive_key(key_name):
            return match.group(0)
        secret_val = match.group(4) or match.group(5) or match.group(6) or ""
        if secret_val.startswith("[REDACTED len="):
            return match.group(0)
        # _AUTH_SCHEME_RE handles "Authorization: Bearer <token>" without scrubbing the scheme word.
        if key_name.lower() in {"authorization", "proxy-authorization"} and secret_val.lower() in {
            "bearer",
            "basic",
            "token",
        }:
            return match.group(0)
        redacted = format_redacted_secret(secret_val)
        if match.group(4) is not None:
            return f'{prefix}"{redacted}"'
        if match.group(5) is not None:
            return f"{prefix}'{redacted}'"
        return f"{prefix}{redacted}"

    out = _KV_SECRET_RE.sub(_replace_kv, out)
    out = _PROVIDER_TOKEN_RE.sub(
        lambda m: format_redacted_secret(m.group(0)),
        out,
    )
    return out


def redact_url_path(path: str) -> str:
    """Redact secrets embedded directly inside URL paths (including %-encoded tokens)."""
    if not path:
        return path
    decoded = unquote(path)
    redacted_decoded = redact_secrets_in_text(decoded)
    if redacted_decoded != decoded:
        return redacted_decoded
    return redact_secrets_in_text(path)


def redact_query_string(query: str) -> str:
    """Mask sensitive query parameters and inline secrets before logging."""
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    if not pairs:
        return redact_secrets_in_text(unquote(query))
    safe_parts: list[str] = []
    for key, val in pairs:
        if is_sensitive_key(key):
            safe_parts.append(f"{key}={format_redacted_secret(val)}")
        else:
            safe_parts.append(f"{key}={redact_secrets_in_text(val)}")
    return "&".join(safe_parts)


def redact_mapping(data: Any) -> Any:
    """Recursively redact sensitive keys across nested dicts and lists."""
    if isinstance(data, dict):
        redacted: dict[str, Any] = {}
        for key, value in data.items():
            key_str = str(key)
            if is_sensitive_key(key_str):
                redacted[key_str] = format_redacted_secret(str(value))
            elif isinstance(value, (dict, list, tuple)):
                redacted[key_str] = redact_mapping(value)
            elif isinstance(value, str):
                redacted[key_str] = redact_secrets_in_text(value)
            else:
                redacted[key_str] = value
        return redacted
    if isinstance(data, (list, tuple)):
        return [redact_mapping(item) for item in data]
    if isinstance(data, str):
        return redact_secrets_in_text(data)
    return data


def redact_event(event: SentinelEvent) -> tuple[SentinelEvent, bool]:
    """Apply second-pass redaction to an existing SentinelEvent.

    Returns (cleaned_event, changed_bool).
    """
    changed = False
    new_raw = redact_secrets_in_text(event.raw_input)
    if new_raw != event.raw_input:
        safe_raw, _, _ = sanitize_and_truncate_text(new_raw, max_bytes=MAX_RAW_INPUT_BYTES)
        new_raw = safe_raw
        changed = True

    new_meta: dict[str, MetadataScalar] = {}
    for key, value in event.metadata.items():
        if is_sensitive_key(key):
            if isinstance(value, str) and not value.startswith("[REDACTED len="):
                new_meta[key] = sanitize_metadata_str(format_redacted_secret(value))
                changed = True
            elif not isinstance(value, str) and value is not None:
                new_meta[key] = sanitize_metadata_str(format_redacted_secret(str(value)))
                changed = True
            else:
                new_meta[key] = value
        elif isinstance(value, str):
            scrubbed = sanitize_metadata_str(redact_secrets_in_text(value))
            if scrubbed != value:
                changed = True
            new_meta[key] = scrubbed
        else:
            new_meta[key] = value

    if not changed:
        return event, False

    cleaned = SentinelEvent(
        event_id=event.event_id,
        timestamp=event.timestamp,
        source_ip=event.source_ip,
        service=event.service,
        event_type=event.event_type,
        session_id=event.session_id,
        raw_input=new_raw,
        metadata=new_meta,
    )
    return cleaned, True
