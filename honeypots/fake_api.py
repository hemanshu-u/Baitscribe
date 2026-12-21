"""Fake Cloud API honeypot (FastAPI, loopback-only, inert responses).

Endpoints:
- /api/v1/auth
- /api/v1/users
- /api/v1/upload (size-limited; hashes, logs, and discards bytes immediately)
- /latest/meta-data/ (hardcoded decoy metadata only)
- Catch-all probe capture
"""

from __future__ import annotations

import hashlib
import json
from typing import Any
from urllib.parse import parse_qs
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from collector.schema import MetadataScalar, ServiceName
from config import SentinelSettings, get_settings
from honeypots.common import (
    ConnectionAndSizeGuardMiddleware,
    HoneypotEventLogger,
    PayloadTooLargeError,
    build_http_raw_summary,
    extract_auth_metadata,
    hash_secret,
    redact_mapping,
    redact_secrets_in_text,
    redact_url_path,
    register_safe_exception_handlers,
    sanitize_and_truncate_text,
    sanitize_filename,
    sanitize_metadata_str,
)

_FAKE_USERS = [
    {"id": 1, "username": "decoy-ops", "role": "viewer", "active": True},
    {"id": 2, "username": "decoy-audit", "role": "readonly", "active": True},
]

_FAKE_METADATA_MAP: dict[str, str] = {
    "": "ami-id\nhostname\ninstance-id\nlocal-ipv4\nplacement/\niam/\n",
    "ami-id": "ami-00000000decoy01",
    "hostname": "baitscribe-decoy-node.internal",
    "instance-id": "i-00000000decoynode",
    "local-ipv4": "127.0.0.1",
    "placement/": "availability-zone\n",
    "placement/availability-zone": "decoy-region-1a",
    "iam/": "security-credentials/\n",
    "iam/security-credentials/": "decoy-readonly-role\n",
    "iam/security-credentials/decoy-readonly-role": json.dumps(
        {
            "Code": "Success",
            "Type": "FAKE-HONEYPOT-DECOY",
            "AccessKeyId": "DECOY_NO_REAL_KEY_0000",
            "SecretAccessKey": "DECOY_NO_REAL_SECRET_0000",
        }
    ),
}


def _extract_api_auth_secret(
    body_bytes: bytes, content_type: str
) -> tuple[str, str, str]:
    """Safely inspect auth payload, redact secrets, and return (user, secret, safe_body)."""
    text, _, _ = sanitize_and_truncate_text(body_bytes, max_bytes=16384)
    ct = content_type.lower()
    username = ""
    secret = ""

    if "application/json" in ct or text.lstrip().startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                username = str(
                    parsed.get("username")
                    or parsed.get("email")
                    or parsed.get("client_id")
                    or ""
                )
                secret = str(
                    parsed.get("password")
                    or parsed.get("token")
                    or parsed.get("api_key")
                    or parsed.get("secret")
                    or ""
                )
                return username, secret, json.dumps(redact_mapping(parsed))
        except Exception:
            pass

    if "application/x-www-form-urlencoded" in ct or ("=" in text and "{" not in text):
        try:
            qs = parse_qs(text, keep_blank_values=True)
            username = (qs.get("username") or qs.get("email") or [""])[0]
            secret = (
                qs.get("password") or qs.get("token") or qs.get("api_key") or [""]
            )[0]
        except Exception:
            pass

    return username, secret, text


def create_fake_api_app(
    settings: SentinelSettings | None = None,
    event_logger: HoneypotEventLogger | None = None,
) -> FastAPI:
    """Create the fake Cloud API honeypot FastAPI app."""
    cfg = settings or get_settings()
    logger = event_logger or HoneypotEventLogger.from_settings(cfg)

    app = FastAPI(
        title="BaitScribe Fake Cloud API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    register_safe_exception_handlers(app, service=ServiceName.API, logger=logger)
    app.add_middleware(
        ConnectionAndSizeGuardMiddleware,
        service=ServiceName.API,
        logger=logger,
        max_connections=cfg.max_http_connections,
        default_max_body_bytes=cfg.max_http_request_bytes,
        route_max_body_bytes={
            "/api/v1/upload": cfg.max_upload_bytes + 8192,
        },
        request_timeout_seconds=float(cfg.http_keepalive_timeout_seconds),
    )

    def _log_api_event(
        request: Request,
        *,
        event_type: str,
        raw_input: str,
        extra_meta: dict[str, MetadataScalar] | None = None,
        extra_truncated: bool = False,
        original_input_bytes_override: int | None = None,
    ) -> None:
        client_ip = request.client.host if request.client else "127.0.0.1"
        meta: dict[str, MetadataScalar] = {
            "method": request.method,
            "path": sanitize_metadata_str(redact_url_path(request.url.path), max_bytes=256),
            "user_agent": sanitize_metadata_str(
                redact_secrets_in_text(request.headers.get("user-agent", ""))
            ),
            **extract_auth_metadata(request),
            **(extra_meta or {}),
        }
        logger.emit(
            source_ip=client_ip,
            service=ServiceName.API,
            event_type=event_type,
            session_id=f"api-{uuid4().hex[:14]}",
            raw_input=raw_input,
            metadata=meta,
            extra_truncated=extra_truncated,
            original_input_bytes_override=original_input_bytes_override,
        )

    @app.api_route("/api/v1/auth", methods=["GET", "POST"])
    async def api_auth(request: Request) -> JSONResponse:
        if request.method == "GET":
            _log_api_event(
                request,
                event_type="api_auth_probe",
                raw_input=build_http_raw_summary(request),
                extra_meta={"status_code": 401},
            )
            return JSONResponse(
                {"error": "authentication_required", "method": "POST"},
                status_code=401,
            )

        body_bytes = await request.body()
        content_type = request.headers.get("content-type", "")
        username, secret, safe_body = _extract_api_auth_secret(body_bytes, content_type)
        sec_len, sec_sha256 = hash_secret(secret)

        _log_api_event(
            request,
            event_type="api_auth_attempt",
            raw_input=build_http_raw_summary(request, safe_body=safe_body),
            extra_meta={
                "username": sanitize_metadata_str(username, max_bytes=128),
                "secret_length": sec_len,
                "secret_sha256": sec_sha256,
                "status_code": 401,
            },
        )
        return JSONResponse(
            {"error": "invalid_credentials", "detail": "Authentication failed"},
            status_code=401,
        )

    @app.api_route("/api/v1/users", methods=["GET", "POST", "PUT", "DELETE"])
    async def api_users(request: Request) -> JSONResponse:
        body_bytes = await request.body()
        body_text, _, _ = sanitize_and_truncate_text(
            body_bytes, max_bytes=cfg.max_http_request_bytes
        )
        _log_api_event(
            request,
            event_type="api_users_request",
            raw_input=build_http_raw_summary(request, safe_body=body_text),
            extra_meta={
                "query_present": bool(request.url.query),
                "status_code": 200,
            },
        )
        return JSONResponse(
            {"users": _FAKE_USERS, "source": "hardcoded_stub"},
            status_code=200,
        )

    @app.post("/api/v1/upload")
    async def api_upload(request: Request) -> JSONResponse:
        content_type = request.headers.get("content-type", "application/octet-stream")
        raw_filename: str | None = request.headers.get("x-filename")
        hasher = hashlib.sha256()
        total_size = 0
        too_large = False
        upload_obj = None

        if "multipart/form-data" in content_type.lower():
            try:
                form = await request.form()
                for item in form.values():
                    if hasattr(item, "read") and hasattr(item, "filename"):
                        upload_obj = item
                        raw_filename = raw_filename or getattr(item, "filename", None)
                        break
            except PayloadTooLargeError:
                raise
            except Exception:
                _log_api_event(
                    request,
                    event_type="api_upload_malformed",
                    raw_input="POST /api/v1/upload malformed multipart payload",
                    extra_meta={"status_code": 400},
                )
                return JSONResponse(
                    {"error": "malformed_upload", "detail": "Invalid upload payload"},
                    status_code=400,
                )

        if upload_obj is not None:
            try:
                while True:
                    chunk = await upload_obj.read(65536)
                    if not chunk:
                        break
                    total_size += len(chunk)
                    if total_size > cfg.max_upload_bytes:
                        too_large = True
                        break
                    hasher.update(chunk)
            finally:
                await upload_obj.close()
        else:
            async for chunk in request.stream():
                total_size += len(chunk)
                if total_size > cfg.max_upload_bytes:
                    too_large = True
                    break
                hasher.update(chunk)

        safe_name, filename_sanitized = sanitize_filename(raw_filename)
        digest = hasher.hexdigest()

        if too_large:
            _log_api_event(
                request,
                event_type="api_upload_rejected",
                raw_input=f"POST /api/v1/upload filename={safe_name} rejected_too_large=true",
                extra_meta={
                    "filename": safe_name,
                    "filename_sanitized": filename_sanitized,
                    "size_bytes": total_size,
                    "max_upload_bytes": cfg.max_upload_bytes,
                    "rejected_too_large": True,
                    "status_code": 413,
                },
                extra_truncated=True,
                original_input_bytes_override=total_size,
            )
            return JSONResponse(
                {
                    "error": "upload_too_large",
                    "max_upload_bytes": cfg.max_upload_bytes,
                },
                status_code=413,
            )

        _log_api_event(
            request,
            event_type="api_file_upload",
            raw_input=(
                f"POST /api/v1/upload filename={safe_name} "
                f"size={total_size} sha256={digest}"
            ),
            extra_meta={
                "filename": safe_name,
                "filename_sanitized": filename_sanitized,
                "size_bytes": total_size,
                "payload_sha256": digest,
                "content_type": sanitize_metadata_str(content_type, max_bytes=128),
                "rejected_too_large": False,
                "stored_on_disk": False,
                "status_code": 200,
            },
        )
        return JSONResponse(
            {
                "status": "accepted",
                "filename": safe_name,
                "size_bytes": total_size,
                "sha256": digest,
                "stored": False,
            },
            status_code=200,
        )

    @app.api_route(
        "/latest/meta-data/",
        methods=["GET", "POST", "HEAD"],
    )
    @app.api_route(
        "/latest/meta-data/{subpath:path}",
        methods=["GET", "POST", "HEAD"],
    )
    async def cloud_metadata_trap(
        request: Request, subpath: str = ""
    ) -> PlainTextResponse:
        _log_api_event(
            request,
            event_type="api_metadata_probe",
            raw_input=build_http_raw_summary(request),
            extra_meta={
                "metadata_subpath": sanitize_metadata_str(
                    redact_url_path(subpath), max_bytes=256
                ),
                "status_code": 200,
            },
        )
        body = _FAKE_METADATA_MAP.get(subpath, "404 - Not Found (decoy metadata)")
        status = 200 if subpath in _FAKE_METADATA_MAP else 404
        return PlainTextResponse(body, status_code=status)

    @app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
    )
    async def catch_all_api_probe(request: Request, full_path: str) -> JSONResponse:
        body_bytes = await request.body()
        body_text, _, _ = sanitize_and_truncate_text(
            body_bytes, max_bytes=cfg.max_http_request_bytes
        )
        _log_api_event(
            request,
            event_type="api_scan_probe",
            raw_input=build_http_raw_summary(request, safe_body=body_text),
            extra_meta={
                "scanned_target": sanitize_metadata_str(
                    redact_url_path(f"/{full_path}"), max_bytes=256
                ),
                "status_code": 404,
            },
        )
        return JSONResponse({"error": "endpoint_not_found"}, status_code=404)

    return app
