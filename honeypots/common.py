"""Shared safety, sanitization, JSONL logging, and HTTP guardrails for honeypots."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import threading
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from collector.sanitizer import (
    format_redacted_secret,
    hash_secret,
    is_sensitive_key,
    redact_mapping,
    redact_query_string,
    redact_secrets_in_text,
    redact_url_path,
    sanitize_and_truncate_text,
    sanitize_filename,
    sanitize_metadata_str,
)
from collector.schema import (
    MAX_METADATA_KEYS,
    MAX_RAW_INPUT_BYTES,
    MetadataScalar,
    SentinelEvent,
    ServiceName,
)
from config import SentinelSettings

_SESSION_SAFE_RE = re.compile(r"[^a-zA-Z0-9._:-]+")
_EVENT_TYPE_SAFE_RE = re.compile(r"[^a-z0-9_.-]+")


def sanitize_session_id(session_id: str) -> str:
    """Coerce any session identifier into a safe schema-compliant slug."""
    cleaned = _SESSION_SAFE_RE.sub("_", session_id.replace("..", "_"))[:128]
    return cleaned or f"sess-{uuid4().hex[:12]}"


class HoneypotEventLogger:
    """Thread-safe JSONL writer that validates every event via SentinelEvent."""

    def __init__(
        self,
        log_path: Path,
        *,
        max_file_bytes: int = 5 * 1024 * 1024,
        max_backups: int = 3,
        max_raw_input_bytes: int = MAX_RAW_INPUT_BYTES,
    ) -> None:
        self.log_path = Path(log_path)
        self.max_file_bytes = max_file_bytes
        self.max_backups = max_backups
        self.max_raw_input_bytes = min(max_raw_input_bytes, MAX_RAW_INPUT_BYTES)
        self._lock = threading.Lock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_settings(cls, settings: SentinelSettings) -> HoneypotEventLogger:
        """Create a logger configured from central SentinelSettings."""
        return cls(
            log_path=settings.logs_dir / settings.events_log_filename,
            max_file_bytes=settings.max_log_file_bytes,
            max_backups=settings.max_log_backups,
            max_raw_input_bytes=settings.max_raw_input_bytes,
        )

    def _rotate_if_needed(self, incoming_bytes: int) -> None:
        """Rotate log file when adding incoming_bytes would exceed max_file_bytes."""
        if not self.log_path.exists():
            return
        if self.log_path.stat().st_size + incoming_bytes <= self.max_file_bytes:
            return

        oldest = self.log_path.with_name(f"{self.log_path.name}.{self.max_backups}")
        if oldest.exists():
            oldest.unlink()

        for idx in range(self.max_backups - 1, 0, -1):
            src = self.log_path.with_name(f"{self.log_path.name}.{idx}")
            dst = self.log_path.with_name(f"{self.log_path.name}.{idx + 1}")
            if src.exists():
                os.replace(src, dst)

        if self.max_backups >= 1 and self.log_path.exists():
            os.replace(
                self.log_path,
                self.log_path.with_name(f"{self.log_path.name}.1"),
            )

    def emit(
        self,
        *,
        source_ip: str,
        service: ServiceName,
        event_type: str,
        session_id: str,
        raw_input: str | bytes = "",
        metadata: dict[str, MetadataScalar] | None = None,
        extra_truncated: bool = False,
        original_input_bytes_override: int | None = None,
    ) -> SentinelEvent | None:
        """Validate and append one SentinelEvent JSON line without crashing callers."""
        try:
            raw_decoded, pre_truncated, pre_bytes = sanitize_and_truncate_text(
                raw_input, max_bytes=max(self.max_raw_input_bytes, 65536)
            )
            redacted_raw = redact_secrets_in_text(raw_decoded)
            safe_raw, truncated_after_redact, _ = sanitize_and_truncate_text(
                redacted_raw, max_bytes=self.max_raw_input_bytes
            )
            was_truncated = pre_truncated or truncated_after_redact or extra_truncated
            orig_bytes = (
                max(pre_bytes, original_input_bytes_override)
                if original_input_bytes_override is not None
                else pre_bytes
            )

            clean_event_type = _EVENT_TYPE_SAFE_RE.sub("_", event_type.lower())[:64]
            if not clean_event_type or not clean_event_type[0].isalnum():
                clean_event_type = "honeypot_event"

            safe_meta: dict[str, MetadataScalar] = {}
            for key, value in (metadata or {}).items():
                if len(safe_meta) >= MAX_METADATA_KEYS - 2:
                    break
                safe_key = re.sub(r"[^a-zA-Z0-9_.-]+", "_", str(key))[:64]
                if not safe_key:
                    continue
                if is_sensitive_key(safe_key):
                    if value is not None:
                        safe_meta[safe_key] = sanitize_metadata_str(
                            format_redacted_secret(str(value))
                        )
                    else:
                        safe_meta[safe_key] = None
                elif isinstance(value, str):
                    safe_meta[safe_key] = sanitize_metadata_str(
                        redact_secrets_in_text(value)
                    )
                elif isinstance(value, (int, float, bool)) or value is None:
                    safe_meta[safe_key] = value
                else:
                    safe_meta[safe_key] = sanitize_metadata_str(
                        redact_secrets_in_text(str(value))
                    )

            safe_meta["truncated"] = was_truncated
            safe_meta["original_input_bytes"] = orig_bytes

            candidate_ip = (source_ip or "").strip()
            try:
                ipaddress.ip_address(candidate_ip)
                safe_ip = candidate_ip
            except ValueError:
                safe_ip = "127.0.0.1"
                if candidate_ip and "client_label" not in safe_meta:
                    safe_meta["client_label"] = sanitize_metadata_str(
                        candidate_ip, max_bytes=64
                    )

            event = SentinelEvent(
                source_ip=safe_ip,
                service=service,
                event_type=clean_event_type,
                session_id=sanitize_session_id(session_id),
                raw_input=safe_raw,
                metadata=safe_meta,
            )

            line_bytes = (event.model_dump_json() + "\n").encode("utf-8")
            with self._lock:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                self._rotate_if_needed(len(line_bytes))
                with self.log_path.open("ab") as handle:
                    handle.write(line_bytes)
                    handle.flush()
            return event
        except Exception:
            # Never crash a honeypot service because of malformed event formatting.
            return None


class PayloadTooLargeError(Exception):
    """Signal raised when streamed HTTP body exceeds configured cap."""

    def __init__(self, limit_bytes: int, observed_bytes: int) -> None:
        super().__init__(f"Payload exceeds {limit_bytes} bytes")
        self.limit_bytes = limit_bytes
        self.observed_bytes = observed_bytes


class ConnectionAndSizeGuardMiddleware:
    """Pure ASGI middleware enforcing concurrency, body size, and timeout caps."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        service: ServiceName,
        logger: HoneypotEventLogger,
        max_connections: int,
        default_max_body_bytes: int,
        route_max_body_bytes: dict[str, int] | None = None,
        request_timeout_seconds: float = 15.0,
    ) -> None:
        self.app = app
        self.service = service
        self.logger = logger
        self.max_connections = max_connections
        self.default_max_body_bytes = default_max_body_bytes
        self.route_max_body_bytes = route_max_body_bytes or {}
        self.request_timeout_seconds = request_timeout_seconds
        self._active_connections = 0

    def _limit_for_path(self, path: str) -> int:
        return self.route_max_body_bytes.get(path, self.default_max_body_bytes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else "127.0.0.1"
        path = scope.get("path", "/")
        method = scope.get("method", "GET")

        if self._active_connections >= self.max_connections:
            self.logger.emit(
                source_ip=client_ip,
                service=self.service,
                event_type="connection_limit_exceeded",
                session_id=f"{self.service.value}-busy-{uuid4().hex[:10]}",
                raw_input=f"{method} {path}",
                metadata={"path": path, "method": method, "status_code": 503},
            )
            resp = JSONResponse(
                {"error": "service_busy", "detail": "Too many concurrent requests"},
                status_code=503,
            )
            await resp(scope, receive, send)
            return

        limit_bytes = self._limit_for_path(path)
        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        content_length_raw = headers.get("content-length")
        if content_length_raw is not None:
            try:
                content_length = int(content_length_raw)
            except ValueError:
                content_length = -1
            if content_length < 0:
                resp = JSONResponse(
                    {"error": "invalid_content_length"}, status_code=400
                )
                await resp(scope, receive, send)
                return
            if content_length > limit_bytes:
                self.logger.emit(
                    source_ip=client_ip,
                    service=self.service,
                    event_type="request_too_large",
                    session_id=f"{self.service.value}-413-{uuid4().hex[:10]}",
                    raw_input=f"{method} {path} content_length={content_length}",
                    metadata={
                        "path": path,
                        "method": method,
                        "limit_bytes": limit_bytes,
                        "status_code": 413,
                    },
                    extra_truncated=True,
                    original_input_bytes_override=content_length,
                )
                resp = JSONResponse(
                    {
                        "error": "payload_too_large",
                        "max_bytes": limit_bytes,
                    },
                    status_code=413,
                )
                await resp(scope, receive, send)
                return

        total_bytes = 0

        async def bounded_receive() -> Message:
            nonlocal total_bytes
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                total_bytes += len(chunk)
                if total_bytes > limit_bytes:
                    raise PayloadTooLargeError(limit_bytes, total_bytes)
            return message

        self._active_connections += 1
        try:
            await asyncio.wait_for(
                self.app(scope, bounded_receive, send),
                timeout=self.request_timeout_seconds,
            )
        except PayloadTooLargeError as exc:
            self.logger.emit(
                source_ip=client_ip,
                service=self.service,
                event_type="request_too_large",
                session_id=f"{self.service.value}-413-{uuid4().hex[:10]}",
                raw_input=f"{method} {path} streamed_bytes>{exc.limit_bytes}",
                metadata={
                    "path": path,
                    "method": method,
                    "limit_bytes": exc.limit_bytes,
                    "status_code": 413,
                },
                extra_truncated=True,
                original_input_bytes_override=exc.observed_bytes,
            )
            resp = JSONResponse(
                {"error": "payload_too_large", "max_bytes": exc.limit_bytes},
                status_code=413,
            )
            await resp(scope, receive, send)
        except asyncio.TimeoutError:
            self.logger.emit(
                source_ip=client_ip,
                service=self.service,
                event_type="request_timeout",
                session_id=f"{self.service.value}-408-{uuid4().hex[:10]}",
                raw_input=f"{method} {path}",
                metadata={"path": path, "method": method, "status_code": 408},
            )
            resp = JSONResponse({"error": "request_timeout"}, status_code=408)
            await resp(scope, receive, send)
        finally:
            self._active_connections = max(0, self._active_connections - 1)


def register_safe_exception_handlers(
    app: FastAPI, *, service: ServiceName, logger: HoneypotEventLogger
) -> None:
    """Ensure unhandled parsing or runtime exceptions return HTTP 400/500 safely."""

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        client_ip = request.client.host if request.client else "127.0.0.1"
        logger.emit(
            source_ip=client_ip,
            service=service,
            event_type="malformed_request_error",
            session_id=f"{service.value}-err-{uuid4().hex[:10]}",
            raw_input=f"{request.method} {request.url.path} error={type(exc).__name__}",
            metadata={"path": request.url.path, "method": request.method},
        )
        return JSONResponse(
            {"error": "bad_request", "detail": "Request could not be processed"},
            status_code=400,
        )


def extract_auth_metadata(request: Request) -> dict[str, MetadataScalar]:
    """Hash sensitive auth headers safely without retaining plaintext credentials."""
    meta: dict[str, MetadataScalar] = {}

    auth_header = request.headers.get("authorization")
    if auth_header:
        scheme = auth_header.split(" ", 1)[0].lower() if " " in auth_header else "raw"
        token_part = (
            auth_header.split(" ", 1)[1] if " " in auth_header else auth_header
        )
        length, digest = hash_secret(token_part)
        meta["auth_scheme"] = sanitize_metadata_str(scheme, max_bytes=32)
        meta["auth_token_length"] = length
        meta["auth_token_sha256"] = digest

    header_hash_fields = (
        ("x-api-key", "x_api_key"),
        ("x-auth-token", "x_auth_token"),
        ("proxy-authorization", "proxy_auth"),
        ("cookie", "cookie"),
    )
    for header_name, prefix in header_hash_fields:
        header_val = request.headers.get(header_name)
        if header_val:
            length, digest = hash_secret(header_val)
            meta[f"{prefix}_length"] = length
            meta[f"{prefix}_sha256"] = digest

    return meta


def build_http_raw_summary(
    request: Request,
    *,
    safe_body: str = "",
) -> str:
    """Format an inert, secret-redacted HTTP request summary for raw_input."""
    safe_path = redact_url_path(request.url.path)
    query_part = redact_query_string(request.url.query)
    target = f"{safe_path}?{query_part}" if query_part else safe_path

    redacted_body = ""
    if safe_body:
        stripped = safe_body.lstrip()
        if stripped.startswith("{") or stripped.startswith("["):
            try:
                parsed = json.loads(safe_body)
                redacted_body = json.dumps(redact_mapping(parsed))
            except Exception:
                redacted_body = redact_secrets_in_text(safe_body)
        else:
            redacted_body = redact_secrets_in_text(safe_body)

    if redacted_body:
        return f"{request.method} {target} | body={redacted_body}"
    return f"{request.method} {target}"
