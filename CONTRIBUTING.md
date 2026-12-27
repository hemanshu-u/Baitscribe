# Contributing to BaitScribe

Thanks for contributing! Keep changes minimal, safe, and tested against `127.0.0.1` only.

## Core Safety Rules

1. **No real data, secrets, or live IPs:** Use only dummy decoy credentials and RFC 5737 documentation IPv4 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Never commit API keys (build synthetic test keys at runtime by joining substrings), `.env` files, databases, logs, or `*.gguf` model files.
2. **No shell, filesystem, or network inside `game/`:** Both **SOC Detective** and **Kali Linux Lab** must remain pure in-memory Python simulations (`subprocess`, `os`, `sys`, `shlex`, `shutil`, `pathlib`, `socket`, `httpx`, `requests`, `open`, `eval`, `exec`, `compile`, and terminal `re` are banned and AST-checked by `tests/test_phase15_security_review.py`).
3. **Loopback only:** Never weaken `bind_host == "127.0.0.1"`, `Host`/`Origin`/`X-Sentinel-Request: 1` middleware checks, CSP headers, or `no-store` caching on `/game/*` routes.
4. **Inert plain-text rendering:** Never add `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or external scripts/fonts to `dashboard/src/`. Never store session tokens or API keys in `localStorage` or `sessionStorage`.
5. **Internal names vs. public name:** User-facing text uses **BaitScribe**. Legacy internal identifiers (`SentinelEvent`, `SentinelSettings`, `X-Sentinel-Request`, `start_sentinelcloud.py`, `storage/sentinelcloud.db`) may remain as-is to avoid breaking existing configs and clients.

## Running Tests & Builds

```powershell
# Backend test suite (Python)
.\.venv\Scripts\python.exe -m pytest -q

# Frontend tests and production build (React + Vite)
Push-Location dashboard
npm test -- --run
npm run build
Pop-Location

# Dependency vulnerability checks
.\.venv\Scripts\python.exe -m pip_audit -r requirements.txt
Push-Location dashboard; npm audit; Pop-Location
```

Before opening a pull request, confirm all tests pass, `dashboard/dist/` builds cleanly, and `git status` shows no logs, `.db` files, or key-shaped strings.
