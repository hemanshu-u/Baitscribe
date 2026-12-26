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
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{title}</title>
<style>
  :root,
  [data-theme="dark"] {{
    color-scheme: dark;
    --bg: #0f0e0c;
    --aura-1: rgba(224, 107, 80, 0.13);
    --aura-2: rgba(179, 252, 233, 0.08);
    --grid-major: rgba(229, 207, 147, 0.045);
    --grid-minor: rgba(179, 252, 233, 0.04);
    --scan-line: rgba(179, 252, 233, 0.032);
    --card: rgba(23, 21, 18, 0.94);
    --card-shadow: 0 26px 64px rgba(0, 0, 0, 0.72), 0 0 0 1px rgba(250, 246, 234, 0.03), inset 0 1px 0 rgba(250, 246, 234, 0.06);
    --card-top: #e06b50;
    --bracket-tl: rgba(179, 252, 233, 0.38);
    --bracket-br: rgba(229, 207, 147, 0.38);
    --field: #11100e;
    --border: #2a2621;
    --border-strong: #3b362e;
    --ink: #faf6ea;
    --muted: #aea79b;
    --accent: #e06b50;
    --accent-ring: rgba(224, 107, 80, 0.22);
    --badge-bg: rgba(179, 252, 233, 0.08);
    --badge-bd: rgba(179, 252, 233, 0.28);
    --badge-fg: #b3fce9;
    --ok: #5fd19b;
    --gold: #e5cf93;
    --attempts-bg: rgba(229, 207, 147, 0.08);
    --attempts-bd: rgba(229, 207, 147, 0.3);
    --attempts-fg: #f3dc99;
    --danger-bg: rgba(220, 56, 56, 0.16);
    --danger-bd: rgba(252, 165, 165, 0.42);
    --danger-fg: #fca5a5;
    --btn-bg: #faf6ea;
    --btn-fg: #141311;
    --btn-bd: #faf6ea;
    --btn-hover-bg: #e06b50;
    --btn-hover-fg: #ffffff;
    --btn-hover-bd: #e06b50;
    --btn-hover-shadow: 0 10px 24px -10px rgba(224, 107, 80, 0.55);
    --foot-lock: #b3fce9;
    --beacon-bg: rgba(12, 11, 10, 0.92);
    --beacon-track: rgba(250, 246, 234, 0.06);
    --beacon-bd: rgba(224, 107, 80, 0.36);
    --scroll-track: #171512;
    --scroll-thumb: #3b362e;
  }}

  [data-theme="light"] {{
    color-scheme: light;
    --bg: #f8f6ef;
    --aura-1: rgba(177, 52, 25, 0.07);
    --aura-2: rgba(33, 31, 26, 0.045);
    --grid-major: rgba(33, 31, 26, 0.075);
    --grid-minor: rgba(177, 52, 25, 0.055);
    --scan-line: rgba(177, 52, 25, 0.04);
    --card: rgba(255, 255, 255, 0.94);
    --card-shadow: 0 22px 54px -18px rgba(33, 31, 26, 0.2), 0 0 0 1px rgba(33, 31, 26, 0.03);
    --card-top: #b13419;
    --bracket-tl: rgba(177, 52, 25, 0.42);
    --bracket-br: rgba(33, 31, 26, 0.28);
    --field: #f8f6ef;
    --border: #e8e4da;
    --border-strong: #d5cfc1;
    --ink: #211f1a;
    --muted: #605c54;
    --accent: #b13419;
    --accent-ring: rgba(177, 52, 25, 0.16);
    --badge-bg: #eaf5ef;
    --badge-bd: #b7dec9;
    --badge-fg: #1f6845;
    --ok: #1f6845;
    --gold: #8c5400;
    --attempts-bg: #fdf4e1;
    --attempts-bd: #e7cf98;
    --attempts-fg: #8c5400;
    --danger-bg: #fdecec;
    --danger-bd: #efc1c1;
    --danger-fg: #9f2020;
    --btn-bg: #211f1a;
    --btn-fg: #faf6ea;
    --btn-bd: #211f1a;
    --btn-hover-bg: #b13419;
    --btn-hover-fg: #ffffff;
    --btn-hover-bd: #b13419;
    --btn-hover-shadow: 0 10px 22px -10px rgba(177, 52, 25, 0.42);
    --foot-lock: #1f6845;
    --beacon-bg: #eeebe1;
    --beacon-track: rgba(33, 31, 26, 0.07);
    --beacon-bd: rgba(177, 52, 25, 0.34);
    --scroll-track: #eeebe1;
    --scroll-thumb: #d5cfc1;
  }}

  [data-theme="cyber"] {{
    color-scheme: dark;
    --bg: #04090c;
    --aura-1: rgba(20, 184, 166, 0.2);
    --aura-2: rgba(99, 102, 241, 0.14);
    --grid-major: rgba(229, 207, 147, 0.045);
    --grid-minor: rgba(45, 212, 191, 0.055);
    --scan-line: rgba(45, 212, 191, 0.04);
    --card: rgba(11, 24, 29, 0.88);
    --card-shadow: 0 24px 60px rgba(0, 0, 0, 0.65), 0 0 40px rgba(45, 212, 191, 0.08);
    --card-top: #e5cf93;
    --bracket-tl: rgba(45, 212, 191, 0.48);
    --bracket-br: rgba(229, 207, 147, 0.48);
    --field: rgba(4, 10, 14, 0.85);
    --border: rgba(45, 212, 191, 0.25);
    --border-strong: rgba(143, 179, 190, 0.28);
    --ink: #ecfeff;
    --muted: #8fb3be;
    --accent: #2dd4bf;
    --accent-ring: rgba(45, 212, 191, 0.22);
    --badge-bg: rgba(45, 212, 191, 0.09);
    --badge-bd: rgba(45, 212, 191, 0.35);
    --badge-fg: #2dd4bf;
    --ok: #34d399;
    --gold: #e5cf93;
    --attempts-bg: rgba(45, 212, 191, 0.08);
    --attempts-bd: rgba(45, 212, 191, 0.35);
    --attempts-fg: #ccfbf1;
    --danger-bg: rgba(244, 63, 94, 0.14);
    --danger-bd: rgba(251, 113, 133, 0.55);
    --danger-fg: #fecdd3;
    --btn-bg: linear-gradient(135deg, #0d9488 0%, #0f766e 100%);
    --btn-fg: #ffffff;
    --btn-bd: rgba(45, 212, 191, 0.55);
    --btn-hover-bg: linear-gradient(135deg, #14b8a6 0%, #0d9488 100%);
    --btn-hover-fg: #ffffff;
    --btn-hover-bd: #e5cf93;
    --btn-hover-shadow: 0 10px 26px -10px rgba(45, 212, 191, 0.45);
    --foot-lock: #2dd4bf;
    --beacon-bg: rgba(4, 11, 15, 0.92);
    --beacon-track: rgba(45, 212, 191, 0.09);
    --beacon-bd: rgba(45, 212, 191, 0.42);
    --scroll-track: #04090c;
    --scroll-thumb: rgba(45, 212, 191, 0.32);
  }}

  * {{ box-sizing: border-box; }}
  *::-webkit-scrollbar {{ width: 6px; height: 6px; }}
  *::-webkit-scrollbar-track {{ background: var(--scroll-track); }}
  *::-webkit-scrollbar-thumb {{ background: var(--scroll-thumb); border-radius: 999px; }}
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
      radial-gradient(ellipse 68% 48% at 18% 22%, var(--aura-1), transparent 56%),
      radial-gradient(ellipse 62% 52% at 84% 78%, var(--aura-2), transparent 54%),
      linear-gradient(var(--grid-major) 1px, transparent 1px),
      linear-gradient(90deg, var(--grid-major) 1px, transparent 1px),
      linear-gradient(var(--grid-minor) 1px, transparent 1px),
      linear-gradient(90deg, var(--grid-minor) 1px, transparent 1px);
    background-size: 100% 100%, 100% 100%, 140px 140px, 140px 140px, 28px 28px, 28px 28px;
    color: var(--ink);
    font-family: "Geist", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    transition: background-color 0.28s ease, color 0.22s ease;
  }}
  body::before {{
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    background: linear-gradient(
      180deg,
      transparent 0%,
      var(--scan-line) 50%,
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
    width: min(456px, 100%);
    background: var(--card);
    backdrop-filter: blur(18px);
    -webkit-backdrop-filter: blur(18px);
    border: 1px solid var(--border);
    border-top: 2px solid var(--card-top);
    border-radius: 18px;
    padding: 26px 28px 22px;
    box-shadow: var(--card-shadow);
    transition: background-color 0.28s ease, border-color 0.28s ease, box-shadow 0.28s ease;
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
    border-top: 1.5px solid var(--bracket-tl);
    border-left: 1.5px solid var(--bracket-tl);
    border-radius: 4px 0 0 0;
  }}
  .portal-card::after {{
    bottom: 9px;
    right: 9px;
    border-bottom: 1.5px solid var(--bracket-br);
    border-right: 1.5px solid var(--bracket-br);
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
    font-size: 0.67rem;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--badge-fg);
    border: 1px solid var(--badge-bd);
    background: var(--badge-bg);
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  .badge-dot {{
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--ok);
    animation: pulseDot 2.4s ease-in-out infinite;
  }}
  /* Unique Compact 3-Light Tri-Prism Signal Switch */
  .tri-beacon {{
    appearance: none;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    height: 27px;
    padding: 3px 9px 3px 5px;
    border-radius: 999px;
    border: 1px solid var(--beacon-bd);
    background: var(--beacon-bg);
    color: var(--ink);
    cursor: pointer;
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.06);
    transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.22s ease, background-color 0.25s ease, box-shadow 0.25s ease;
  }}
  .tri-beacon:hover {{
    transform: translateY(-1px);
    border-color: var(--accent);
    box-shadow: 0 6px 16px -8px var(--accent-ring);
  }}
  .tri-beacon:focus-visible {{
    outline: 2px solid var(--accent);
    outline-offset: 2px;
  }}
  .tri-rotor-wrap {{
    width: 19px;
    height: 19px;
    border-radius: 50%;
    display: grid;
    place-items: center;
    background: var(--beacon-track);
    color: var(--accent);
    flex-shrink: 0;
  }}
  .tri-rotor-svg {{
    width: 15px;
    height: 15px;
    display: block;
    transition: transform 0.56s cubic-bezier(0.22, 1, 0.36, 1), color 0.25s ease;
  }}
  .tri-leds {{
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 5px;
    border-radius: 999px;
    background: var(--beacon-track);
  }}
  .tri-led {{
    display: block;
    width: 5px;
    height: 5px;
    border-radius: 999px;
    opacity: 0.4;
    transition: width 0.34s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.25s ease, box-shadow 0.28s ease;
  }}
  .tri-led-dark {{
    background: #e06b50;
  }}
  .tri-led-light {{
    background: #d9cfc0;
    border: 1px solid #b13419;
  }}
  .tri-led-cyber {{
    background: #2dd4bf;
  }}
  [data-theme="dark"] .tri-led-dark,
  [data-theme="light"] .tri-led-light,
  [data-theme="cyber"] .tri-led-cyber {{
    width: 13px;
    opacity: 1;
  }}
  [data-theme="dark"] .tri-led-dark {{
    box-shadow: 0 0 8px rgba(224, 107, 80, 0.85);
  }}
  [data-theme="light"] .tri-led-light {{
    background: #b13419;
    box-shadow: 0 0 7px rgba(177, 52, 25, 0.6);
  }}
  [data-theme="cyber"] .tri-led-cyber {{
    box-shadow: 0 0 9px rgba(45, 212, 191, 0.9);
  }}
  .tri-code {{
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.63rem;
    font-weight: 600;
    letter-spacing: 0.08em;
    color: var(--muted);
    min-width: 24px;
    text-align: center;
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
    background: var(--attempts-bg);
    border: 1px solid var(--attempts-bd);
    color: var(--attempts-fg);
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
    transition: border-color 0.2s ease, background-color 0.25s ease, box-shadow 0.2s ease;
  }}
  input:focus {{
    border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-ring);
  }}
  .submit-btn {{
    margin-top: 6px;
    padding: 11px 16px;
    border-radius: 10px;
    border: 1px solid var(--btn-bd);
    background: var(--btn-bg);
    color: var(--btn-fg);
    font-family: "Geist", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    font-size: 0.92rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    cursor: pointer;
    transition: background 0.2s ease, border-color 0.2s ease, color 0.2s ease, transform 0.2s ease, box-shadow 0.2s ease;
  }}
  .submit-btn:hover {{
    background: var(--btn-hover-bg);
    border-color: var(--btn-hover-bd);
    color: var(--btn-hover-fg);
    transform: translateY(-1.5px);
    box-shadow: var(--btn-hover-shadow);
  }}
  .foot {{
    margin-top: 18px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 0.69rem;
    color: var(--muted);
    font-family: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }}
  .sec-tag {{
    color: var(--gold);
    letter-spacing: 0.06em;
  }}
  .foot-lock {{
    color: var(--foot-lock);
  }}
  @media (prefers-reduced-motion: reduce) {{
    body::before, .badge-dot {{ animation: none; }}
    .submit-btn, .tri-beacon, .tri-rotor-svg, .tri-led {{ transition: none; }}
  }}
</style>
</head>
<body>
  <main class="portal-card">
    <div class="gateway-top">
      <div class="badge"><span class="badge-dot" aria-hidden="true"></span>BAITSCRIBE // IDENTITY GATEWAY</div>
      <button
        id="triLightToggle"
        type="button"
        class="tri-beacon"
        aria-label="Theme Obsidian Black active, click to switch lighting"
        title="Switch lighting: Black -> White -> Cyber Grid"
      >
        <span class="tri-rotor-wrap" aria-hidden="true">
          <svg id="triRotorSvg" class="tri-rotor-svg" viewBox="0 0 24 24" fill="none">
            <circle cx="12" cy="12" r="9.4" stroke="currentColor" stroke-width="1.35" stroke-dasharray="10 4.5" stroke-opacity="0.7" />
            <path d="M12 3.8 L13.4 9.2 L12 10.6 L10.6 9.2 Z" fill="currentColor" />
            <path d="M19.1 16.1 L13.7 14.6 L13.2 12.7 L15.1 12.2 Z" fill="currentColor" />
            <path d="M4.9 16.1 L8.9 12.2 L10.8 12.7 L10.3 14.6 Z" fill="currentColor" />
            <circle cx="12" cy="12" r="2.1" fill="currentColor" />
          </svg>
        </span>
        <span class="tri-leds" aria-hidden="true">
          <span class="tri-led tri-led-dark"></span>
          <span class="tri-led tri-led-light"></span>
          <span class="tri-led tri-led-cyber"></span>
        </span>
        <span id="triLightCode" class="tri-code">OBS</span>
      </button>
    </div>
    <h1>{heading}</h1>
    <p class="subtitle">Authorized infrastructure operators only. Access events are monitored.</p>
    {error_block}
    {attempts_block}
    <form method="post" action="{action}">
      <label>Username <input type="text" name="username" autocomplete="off" /></label>
      <label>Password <input type="password" name="password" autocomplete="off" /></label>
      <button type="submit" class="submit-btn">Sign In</button>
    </form>
    <div class="foot">
      <span>NODE: 127.0.0.1</span>
      <span class="sec-tag">AUTH &middot; GUARDED</span>
      <span class="foot-lock">TLS-SIMULATED // MONITORED</span>
    </div>
  </main>
  <script>
    (function () {{
      var modes = [
        {{ key: "dark", code: "OBS", label: "Obsidian Black" }},
        {{ key: "light", code: "WHT", label: "Archival White" }},
        {{ key: "cyber", code: "CYB", label: "Cyber Teal Grid" }}
      ];
      var idx = 0;
      var step = 0;
      var btn = document.getElementById("triLightToggle");
      var svg = document.getElementById("triRotorSvg");
      var codeEl = document.getElementById("triLightCode");
      if (!btn || !svg || !codeEl) return;
      btn.addEventListener("click", function () {{
        idx = (idx + 1) % modes.length;
        step += 1;
        var mode = modes[idx];
        document.documentElement.setAttribute("data-theme", mode.key);
        codeEl.textContent = mode.code;
        svg.style.transform = "rotate(" + (step * 120) + "deg)";
        btn.setAttribute("aria-label", "Theme " + mode.label + " active, click to switch lighting");
      }});
    }})();
  </script>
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
