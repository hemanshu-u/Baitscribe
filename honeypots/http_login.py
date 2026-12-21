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
    --bg: #0f0e0c;
    --card: rgba(23, 21, 18, 0.94);
    --field: #11100e;
    --border: #2a2621;
    --border-strong: #3b362e;
    --ink: #faf6ea;
    --muted: #aea79b;
    --accent: #e06b50;
    --accent-hover: #ed8168;
    --mint: #b3fce9;
    --gold: #e5cf93;
    --ok: #5fd19b;
    --danger-bg: rgba(220, 56, 56, 0.16);
    --danger-bd: rgba(252, 165, 165, 0.42);
    --danger-fg: #fca5a5;
  }}
  * {{ box-sizing: border-box; }}
  *::-webkit-scrollbar {{ width: 6px; height: 6px; }}
  *::-webkit-scrollbar-track {{ background: #171512; }}
  *::-webkit-scrollbar-thumb {{ background: #3b362e; border-radius: 999px; }}
  *::-webkit-scrollbar-thumb:hover {{ background: var(--accent); }}
  body {{
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 20px;
    position: relative;
    overflow-x: hidden;
    background-color: var(--bg);
    background-image:
      radial-gradient(ellipse 68% 48% at 18% 22%, rgba(224, 107, 80, 0.13), transparent 56%),
      radial-gradient(ellipse 62% 52% at 84% 78%, rgba(179, 252, 233, 0.08), transparent 54%),
      linear-gradient(rgba(229, 207, 147, 0.045) 1px, transparent 1px),
      linear-gradient(90deg, rgba(229, 207, 147, 0.045) 1px, transparent 1px),
      linear-gradient(rgba(179, 252, 233, 0.04) 1px, transparent 1px),
      linear-gradient(90deg, rgba(179, 252, 233, 0.04) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 140px 140px, 140px 140px, 28px 28px, 28px 28px;
    color: var(--ink);
    font-family: "Geist", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  }}
  body::before {{
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    background: linear-gradient(
      180deg,
      transparent 0%,
      rgba(179, 252, 233, 0.03) 50%,
      transparent 100%
    );
    height: 160px;
    animation: gridScan 9s linear infinite;
  }}
  @keyframes gridScan {{
    0% {{ transform: translateY(-180px); }}
    100% {{ transform: translateY(105vh); }}
  }}
  @keyframes pulseDot {{
    0%, 100% {{ opacity: 1; box-shadow: 0 0 0 3px rgba(95, 209, 155, 0.18); }}
    50% {{ opacity: 0.55; box-shadow: 0 0 0 5px rgba(95, 209, 155, 0.06); }}
  }}
  .portal-card {{
    position: relative;
    width: min(452px, 100%);
    background: var(--card);
    backdrop-filter: blur(18px);
    -webkit-backdrop-filter: blur(18px);
    border: 1px solid var(--border);
    border-top: 2px solid var(--accent);
    border-radius: 18px;
    padding: 28px 28px 24px;
    box-shadow:
      0 26px 64px rgba(0, 0, 0, 0.72),
      0 0 0 1px rgba(250, 246, 234, 0.03),
      inset 0 1px 0 rgba(250, 246, 234, 0.06);
  }}
  .portal-card::before,
  .portal-card::after {{
    content: "";
    position: absolute;
    width: 14px;
    height: 14px;
    pointer-events: none;
  }}
  .portal-card::before {{
    top: 9px;
    left: 9px;
    border-top: 1.5px solid rgba(179, 252, 233, 0.36);
    border-left: 1.5px solid rgba(179, 252, 233, 0.36);
    border-radius: 4px 0 0 0;
  }}
  .portal-card::after {{
    bottom: 9px;
    right: 9px;
    border-bottom: 1.5px solid rgba(229, 207, 147, 0.36);
    border-right: 1.5px solid rgba(229, 207, 147, 0.36);
    border-radius: 0 0 4px 0;
  }}
  .gateway-top {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 14px;
  }}
  .badge {{
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 0.69rem;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--mint);
    border: 1px solid rgba(179, 252, 233, 0.28);
    background: rgba(179, 252, 233, 0.08);
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  .badge-dot {{
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--ok);
    animation: pulseDot 2.4s ease-in-out infinite;
  }}
  .sec-tag {{
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.68rem;
    color: var(--gold);
    letter-spacing: 0.06em;
    text-transform: uppercase;
  }}
  h1 {{
    margin: 0 0 6px;
    font-family: "Instrument Serif", Georgia, "Times New Roman", serif;
    font-size: 2.05rem;
    font-weight: 400;
    letter-spacing: -0.025em;
    line-height: 1.08;
    color: var(--ink);
  }}
  .subtitle {{
    margin: 0 0 18px;
    font-size: 0.86rem;
    line-height: 1.48;
    color: var(--muted);
  }}
  .error-banner {{
    margin: 0 0 16px;
    padding: 10px 12px;
    border-radius: 10px;
    background: var(--danger-bg);
    border: 1px solid var(--danger-bd);
    color: var(--danger-fg);
    font-size: 0.86rem;
  }}
  .attempts-banner {{
    margin: 0 0 16px;
    padding: 9px 12px;
    border-radius: 10px;
    background: rgba(229, 207, 147, 0.08);
    border: 1px solid rgba(229, 207, 147, 0.3);
    color: #f3dc99;
    font-size: 0.81rem;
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
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.72rem;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--muted);
  }}
  input {{
    width: 100%;
    padding: 10px 12px;
    border-radius: 10px;
    border: 1px solid var(--border-strong);
    background: var(--field);
    color: var(--ink);
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.92rem;
    outline: none;
    transition: border-color 0.2s ease, box-shadow 0.2s ease;
  }}
  input:focus {{
    border-color: var(--accent);
    box-shadow: 0 0 0 3px rgba(224, 107, 80, 0.22);
  }}
  button {{
    margin-top: 6px;
    padding: 11px 16px;
    border-radius: 10px;
    border: 1px solid var(--ink);
    background: var(--ink);
    color: #141311;
    font-family: "Geist", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    font-size: 0.92rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    cursor: pointer;
    transition: background-color 0.2s ease, border-color 0.2s ease, color 0.2s ease, transform 0.2s ease, box-shadow 0.2s ease;
  }}
  button:hover {{
    background: var(--accent);
    border-color: var(--accent);
    color: #ffffff;
    transform: translateY(-1.5px);
    box-shadow: 0 10px 24px -10px rgba(224, 107, 80, 0.55);
  }}
  .foot {{
    margin-top: 18px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 0.7rem;
    color: var(--muted);
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  .foot-lock {{
    color: var(--mint);
  }}
  @media (prefers-reduced-motion: reduce) {{
    body::before, .badge-dot {{ animation: none; }}
    button {{ transition: none; }}
  }}
</style>
</head>
<body>
  <main class="portal-card">
    <div class="gateway-top">
      <div class="badge"><span class="badge-dot" aria-hidden="true"></span>BAITSCRIBE // IDENTITY GATEWAY</div>
      <span class="sec-tag">AUTH &middot; GUARDED</span>
    </div>
    <h1>{heading}</h1>
    <p class="subtitle">Authorized infrastructure operators only. Access events are monitored.</p>
    {error_block}
    {attempts_block}
    <form method="post" action="{action}">
      <label>Username <input type="text" name="username" autocomplete="off" /></label>
      <label>Password <input type="password" name="password" autocomplete="off" /></label>
      <button type="submit">Sign In</button>
    </form>
    <div class="foot">
      <span>NODE: 127.0.0.1</span>
      <span class="foot-lock">TLS-SIMULATED // MONITORED</span>
    </div>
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
            title="BaitScribe Login",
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
