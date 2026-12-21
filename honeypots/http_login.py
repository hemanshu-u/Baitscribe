"""Fake HTTP login portal honeypot (FastAPI, loopback-only, inert responses).

Traps:
- /login, /admin, /wp-login.php (login always fails; passwords hashed only)
- /.env (returns obviously fake decoy values)
- Catch-all scanner/path probes
"""

from __future__ import annotations

import json
import time
from collections import defaultdict, deque
from typing import Any
from urllib.parse import parse_qs
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

from collector.schema import MetadataScalar, ServiceName
from config import SentinelSettings, get_settings
from honeypots.common import (
    ConnectionAndSizeGuardMiddleware,
    HoneypotEventLogger,
    build_http_raw_summary,
    extract_auth_metadata,
    hash_secret,
    redact_mapping,
    redact_secrets_in_text,
    redact_url_path,
    register_safe_exception_handlers,
    sanitize_and_truncate_text,
    sanitize_metadata_str,
)

_FAKE_LOGIN_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title}</title>
<style>
  :root {{
    color-scheme: dark;
    --bg: #04090c;
    --card: rgba(11, 24, 29, 0.88);
    --border: rgba(45, 212, 191, 0.25);
    --accent: #2dd4bf;
    --gold: #e5cf93;
    --text: #ecfeff;
    --muted: #8fb3be;
    --danger: #fb7185;
  }}
  * {{ box-sizing: border-box; }}
  *::-webkit-scrollbar {{ width: 5px; height: 5px; }}
  *::-webkit-scrollbar-track {{ background: #04090c; }}
  *::-webkit-scrollbar-thumb {{ background: rgba(45, 212, 191, 0.32); border-radius: 999px; }}
  *::-webkit-scrollbar-thumb:hover {{ background: rgba(229, 207, 147, 0.72); }}
  *::-webkit-scrollbar-button, *::-webkit-scrollbar-corner {{ display: none; background: #04090c; }}
  @supports (-moz-appearance: none) {{
    * {{ scrollbar-width: thin; scrollbar-color: rgba(45, 212, 191, 0.35) #04090c; }}
  }}
  body {{
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 20px;
    background-color: var(--bg);
    background-image:
      radial-gradient(circle at 22% 28%, rgba(20, 184, 166, 0.2), transparent 50%),
      radial-gradient(circle at 78% 76%, rgba(99, 102, 241, 0.14), transparent 48%),
      linear-gradient(rgba(45, 212, 191, 0.04) 1px, transparent 1px),
      linear-gradient(90deg, rgba(45, 212, 191, 0.04) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 28px 28px, 28px 28px;
    color: var(--text);
    font-family: "Geist", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }}
  .portal-card {{
    width: min(440px, 100%);
    background: var(--card);
    border: 1px solid var(--border);
    border-top: 2px solid var(--gold);
    border-radius: 16px;
    padding: 30px 28px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.65), 0 0 40px rgba(45, 212, 191, 0.08);
  }}
  .badge {{
    display: inline-block;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 0.72rem;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--accent);
    border: 1px solid rgba(45, 212, 191, 0.35);
    background: rgba(45, 212, 191, 0.09);
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    margin-bottom: 12px;
  }}
  h1 {{
    margin: 0 0 6px;
    font-family: "Instrument Serif", Georgia, "Times New Roman", serif;
    font-size: 2rem;
    font-weight: 400;
    letter-spacing: -0.01em;
  }}
  .subtitle {{
    margin: 0 0 20px;
    font-size: 0.86rem;
    color: var(--muted);
  }}
  .error-banner {{
    margin: 0 0 16px;
    padding: 10px 12px;
    border-radius: 10px;
    background: rgba(244, 63, 94, 0.14);
    border: 1px solid rgba(251, 113, 133, 0.55);
    color: #fecdd3;
    font-size: 0.88rem;
  }}
  .attempts-banner {{
    margin: 0 0 16px;
    padding: 9px 12px;
    border-radius: 10px;
    background: rgba(45, 212, 191, 0.08);
    border: 1px solid rgba(45, 212, 191, 0.35);
    color: #ccfbf1;
    font-size: 0.84rem;
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  form {{
    display: flex;
    flex-direction: column;
    gap: 14px;
  }}
  label {{
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: 0.82rem;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--muted);
  }}
  input {{
    width: 100%;
    padding: 10px 12px;
    border-radius: 9px;
    border: 1px solid rgba(143, 179, 190, 0.28);
    background: rgba(4, 10, 14, 0.85);
    color: var(--text);
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.94rem;
    outline: none;
  }}
  input:focus {{
    border-color: var(--accent);
    box-shadow: 0 0 0 2px rgba(45, 212, 191, 0.2);
  }}
  button {{
    margin-top: 6px;
    padding: 11px 16px;
    border-radius: 9px;
    border: 1px solid rgba(45, 212, 191, 0.55);
    background: linear-gradient(135deg, #0d9488 0%, #0f766e 100%);
    color: #ffffff;
    font-family: "Geist", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    font-size: 0.95rem;
    font-weight: 600;
    letter-spacing: 0.03em;
    cursor: pointer;
  }}
  button:hover {{
    background: linear-gradient(135deg, #14b8a6 0%, #0d9488 100%);
    border-color: var(--gold);
  }}
  .foot {{
    margin-top: 18px;
    font-size: 0.75rem;
    color: #6b8e9b;
    text-align: center;
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
</style>
</head>
<body>
  <main class="portal-card">
    <div class="badge">BAITSCRIBE // IDENTITY GATEWAY</div>
    <h1>{heading}</h1>
    <p class="subtitle">Authorized infrastructure operators only. Access events are monitored.</p>
    {error_block}
    {attempts_block}
    <form method="post" action="{action}">
      <label>Username <input type="text" name="username" autocomplete="off" /></label>
      <label>Password <input type="password" name="password" autocomplete="off" /></label>
      <button type="submit">Sign In</button>
    </form>
    <div class="foot">NODE: 127.0.0.1 // TLS-SIMULATED PORTAL</div>
  </main>
</body>
</html>
"""

_FAKE_DOTENV_BODY = (
    "# BaitScribe Decoy Environment (Fake Trap Values Only)\n"
    "APP_NAME=BaitScribe-Decoy-Portal\n"
    "APP_ENV=honeypot-fake-environment\n"
    "DB_HOST=127.0.0.1\n"
    "DB_PORT=5432\n"
    "DB_USER=decoy_readonly_user\n"
    "DB_PASS=FAKE_HONEYPOT_TRAP_NOT_A_REAL_PASSWORD\n"
    "ADMIN_API_TOKEN=FAKE_HONEYPOT_DECOY_TOKEN_00000000\n"
)


def _format_attempts_remaining(remaining: int, *, total_allowed: int) -> str:
    """Build clear fixed-text attempt counter without reflecting any untrusted input."""
    unit = "attempt" if remaining == 1 else "attempts"
    if remaining <= 0:
        return (
            f"0 attempts left of {total_allowed} "
            "(too many failed attempts — account temporarily locked)."
        )
    return f"{remaining} {unit} left before security lockout."


def _render_login_html(
    *,
    title: str,
    heading: str,
    action: str,
    failed: bool = False,
    attempts_remaining: int = 3,
    total_allowed: int = 3,
) -> str:
    attempt_msg = _format_attempts_remaining(
        attempts_remaining, total_allowed=total_allowed
    )
    error_block = (
        f'<p class="error-banner"><strong>Invalid username or password.</strong> {attempt_msg}</p>'
        if failed
        else ""
    )
    attempts_block = (
        "" if failed else f'<p class="attempts-banner">{attempt_msg}</p>'
    )
    return _FAKE_LOGIN_HTML_TEMPLATE.format(
        title=title,
        heading=heading,
        action=action,
        error_block=error_block,
        attempts_block=attempts_block,
    )


def _parse_untrusted_credentials(
    body_bytes: bytes, content_type: str
) -> tuple[str, str, str]:
    """Safely extract (username, password, safe_body_text) without crashing."""
    text, _, _ = sanitize_and_truncate_text(body_bytes, max_bytes=16384)
    ct = content_type.lower()
    username = ""
    password = ""

    if "application/json" in ct or text.lstrip().startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                username = str(parsed.get("username") or parsed.get("user") or parsed.get("log") or "")
                password = str(parsed.get("password") or parsed.get("pass") or parsed.get("pwd") or "")
                return username, password, json.dumps(redact_mapping(parsed))
        except Exception:
            pass

    if "application/x-www-form-urlencoded" in ct or ("=" in text and "{" not in text):
        try:
            qs = parse_qs(text, keep_blank_values=True)
            username = (qs.get("username") or qs.get("user") or qs.get("log") or [""])[0]
            password = (qs.get("password") or qs.get("pass") or qs.get("pwd") or [""])[0]
        except Exception:
            pass

    return username, password, text


def create_http_login_app(
    settings: SentinelSettings | None = None,
    event_logger: HoneypotEventLogger | None = None,
) -> FastAPI:
    """Create the fake HTTP login portal FastAPI app."""
    cfg = settings or get_settings()
    logger = event_logger or HoneypotEventLogger.from_settings(cfg)

    app = FastAPI(
        title="BaitScribe Fake HTTP Portal",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    max_login_attempts = cfg.detection_thresholds.brute_force_min_attempts
    attempt_window_seconds = float(cfg.detection_thresholds.analysis_window_minutes * 60)
    failed_attempts_by_key: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def _prune_attempts(key: tuple[str, str], now: float) -> deque[float]:
        if key not in failed_attempts_by_key and len(failed_attempts_by_key) >= 256:
            oldest_key = next(iter(failed_attempts_by_key))
            del failed_attempts_by_key[oldest_key]
        bucket = failed_attempts_by_key[key]
        cutoff = now - attempt_window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return bucket

    def _get_attempts_remaining(client_ip: str, action: str) -> int:
        bucket = _prune_attempts((client_ip, action), time.monotonic())
        return max(0, max_login_attempts - len(bucket))

    def _record_failed_attempt(client_ip: str, action: str) -> int:
        now = time.monotonic()
        bucket = _prune_attempts((client_ip, action), now)
        bucket.append(now)
        return max(0, max_login_attempts - len(bucket))

    register_safe_exception_handlers(app, service=ServiceName.HTTP_LOGIN, logger=logger)
    app.add_middleware(
        ConnectionAndSizeGuardMiddleware,
        service=ServiceName.HTTP_LOGIN,
        logger=logger,
        max_connections=cfg.max_http_connections,
        default_max_body_bytes=cfg.max_http_request_bytes,
        request_timeout_seconds=float(cfg.http_keepalive_timeout_seconds),
    )

    async def _log_http_event(
        request: Request,
        *,
        event_type: str,
        body_text: str = "",
        extra_meta: dict[str, MetadataScalar] | None = None,
    ) -> None:
        client_ip = request.client.host if request.client else "127.0.0.1"
        user_agent = sanitize_metadata_str(
            redact_secrets_in_text(request.headers.get("user-agent", ""))
        )
        meta: dict[str, MetadataScalar] = {
            "method": request.method,
            "path": sanitize_metadata_str(redact_url_path(request.url.path), max_bytes=256),
            "user_agent": user_agent,
            **extract_auth_metadata(request),
            **(extra_meta or {}),
        }
        raw_summary = build_http_raw_summary(request, safe_body=body_text)
        logger.emit(
            source_ip=client_ip,
            service=ServiceName.HTTP_LOGIN,
            event_type=event_type,
            session_id=f"http-{uuid4().hex[:14]}",
            raw_input=raw_summary,
            metadata=meta,
        )

    async def _handle_login_post(
        request: Request, *, title: str, heading: str, action: str, event_type: str
    ) -> Response:
        body_bytes = await request.body()
        content_type = request.headers.get("content-type", "")
        username, password, safe_body = _parse_untrusted_credentials(
            body_bytes, content_type
        )
        pw_len, pw_sha256 = hash_secret(password)
        extra_meta: dict[str, MetadataScalar] = {
            "username": sanitize_metadata_str(username, max_bytes=128),
            "password_length": pw_len,
            "password_sha256": pw_sha256,
            "login_result": "failed",
            "status_code": 401,
        }
        await _log_http_event(
            request,
            event_type=event_type,
            body_text=safe_body,
            extra_meta=extra_meta,
        )
        client_ip = request.client.host if request.client else "127.0.0.1"
        remaining = _record_failed_attempt(client_ip, action)
        if "application/json" in content_type.lower():
            return JSONResponse(
                {
                    "status": "error",
                    "detail": "Invalid username or password",
                    "attempts_remaining": remaining,
                },
                status_code=401,
            )
        return HTMLResponse(
            _render_login_html(
                title=title,
                heading=heading,
                action=action,
                failed=True,
                attempts_remaining=remaining,
                total_allowed=max_login_attempts,
            ),
            status_code=401,
        )

    @app.get("/", response_class=HTMLResponse)
    async def root_portal(request: Request) -> HTMLResponse:
        await _log_http_event(request, event_type="http_portal_visit")
        client_ip = request.client.host if request.client else "127.0.0.1"
        return HTMLResponse(
            _render_login_html(
                title="BaitScribe Console",
                heading="BaitScribe Admin Sign In",
                action="/login",
                attempts_remaining=_get_attempts_remaining(client_ip, "/login"),
                total_allowed=max_login_attempts,
            )
        )

    @app.get("/login", response_class=HTMLResponse)
    async def get_login(request: Request) -> HTMLResponse:
        await _log_http_event(request, event_type="http_login_view")
        client_ip = request.client.host if request.client else "127.0.0.1"
        return HTMLResponse(
            _render_login_html(
                title="BaitScribe Login",
                heading="Cloud Control Panel Login",
                action="/login",
                attempts_remaining=_get_attempts_remaining(client_ip, "/login"),
                total_allowed=max_login_attempts,
            )
        )

    @app.post("/login")
    async def post_login(request: Request) -> Response:
        return await _handle_login_post(
            request,
            title="SentinelCloud Login",
            heading="Cloud Control Panel Login",
            action="/login",
            event_type="http_login_attempt",
        )

    @app.get("/admin", response_class=HTMLResponse)
    async def get_admin(request: Request) -> HTMLResponse:
        await _log_http_event(request, event_type="http_admin_probe")
        client_ip = request.client.host if request.client else "127.0.0.1"
        return HTMLResponse(
            _render_login_html(
                title="Admin Portal",
                heading="Administrator Login",
                action="/admin",
                attempts_remaining=_get_attempts_remaining(client_ip, "/admin"),
                total_allowed=max_login_attempts,
            )
        )

    @app.post("/admin")
    async def post_admin(request: Request) -> Response:
        return await _handle_login_post(
            request,
            title="Admin Portal",
            heading="Administrator Login",
            action="/admin",
            event_type="http_admin_login_attempt",
        )

    @app.get("/wp-login.php", response_class=HTMLResponse)
    async def get_wp_login(request: Request) -> HTMLResponse:
        await _log_http_event(request, event_type="http_wp_login_probe")
        client_ip = request.client.host if request.client else "127.0.0.1"
        return HTMLResponse(
            _render_login_html(
                title="Log In - WordPress",
                heading="WordPress Admin",
                action="/wp-login.php",
                attempts_remaining=_get_attempts_remaining(client_ip, "/wp-login.php"),
                total_allowed=max_login_attempts,
            )
        )

    @app.post("/wp-login.php")
    async def post_wp_login(request: Request) -> Response:
        return await _handle_login_post(
            request,
            title="Log In - WordPress",
            heading="WordPress Admin",
            action="/wp-login.php",
            event_type="http_wp_login_attempt",
        )

    @app.api_route("/.env", methods=["GET", "POST", "HEAD"])
    async def get_fake_env(request: Request) -> PlainTextResponse:
        await _log_http_event(
            request,
            event_type="http_env_probe",
            extra_meta={"status_code": 200},
        )
        return PlainTextResponse(_FAKE_DOTENV_BODY, status_code=200)

    @app.api_route(
        "/{full_path:path}",
        methods=["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"],
    )
    async def catch_all_scanner(request: Request, full_path: str) -> JSONResponse:
        body_bytes = await request.body()
        body_text, _, _ = sanitize_and_truncate_text(
            body_bytes, max_bytes=cfg.max_http_request_bytes
        )
        await _log_http_event(
            request,
            event_type="http_scan_probe",
            body_text=body_text,
            extra_meta={
                "scanned_target": sanitize_metadata_str(
                    redact_url_path(f"/{full_path}"), max_bytes=256
                ),
                "status_code": 404,
            },
        )
        return JSONResponse({"error": "not_found"}, status_code=404)

    return app
