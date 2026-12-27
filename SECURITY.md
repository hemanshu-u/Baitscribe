# Security Policy — BaitScribe

## Supported Scope & Localhost-Only Rule

BaitScribe is a **single-host, loopback-only (`127.0.0.1`) educational honeypot lab, MITRE-mapped SOC console, and simulated training workbench**.

- **Supported scope:** Local execution on `127.0.0.1` against the latest commit on `main`.
- **Unsupported scope:** Internet-facing deployment, shared LAN hosting, tunnels (for example ngrok, Cloudflare Tunnel, localtunnel), or reverse proxies.

> **Do NOT expose BaitScribe through a tunnel or reverse proxy.**  
> **AI Settings** and **Reset Demo** intentionally have **no separate owner login or user accounts**. Although `LoopbackSecurityMiddleware` rejects non-loopback `Host` headers (HTTP `403`), a proxy that rewrites `Host` to `127.0.0.1` would bypass that safeguard and give anyone on the link full access to owner controls.

## Security Boundaries to Preserve

- Strictly `bind_host == "127.0.0.1"` in `config.py`.
- Zero real OS shell, `subprocess`, `eval`, `exec`, disk, or network calls inside `game/` (both **SOC Detective** and **Kali Linux Lab**).
- Zero plaintext secrets, passwords, API keys, raw guest answers, or raw terminal commands in SQLite, logs, reports, URLs, browser storage, or Git.
- Optional BYOK API keys reside **only in backend process RAM** and are never sent to guests or stored on disk.
- Public repository notice: SOC Detective answers and Kali Linux Lab dummy passwords/flags are public in source code and represent an anti-spoiler UX boundary, **not** cryptographic secrets.

## How to Report a Security Problem

If you find a real vulnerability (for example: loopback bypass, XSS, secret leak, sandbox escape, SSRF, or dependency CVE):

1. **Do NOT post real API keys, tokens, or exploit payloads publicly** in an issue or pull request.
2. Open a **GitHub Security Advisory** (private vulnerability report) on the repository's **Security** tab — or, if advisories are unavailable, open a minimal issue asking the maintainer for a private contact channel without disclosing sensitive details.
3. Include: affected file/endpoint, minimal reproduction steps against `127.0.0.1`, expected vs. actual behavior, and whether any real data or secrets were involved.
4. Keep in mind this is a student/open-source educational project maintained on a best-effort basis; fixes are prioritized by severity within the supported `127.0.0.1` scope.

See [docs/security_review.md](docs/security_review.md), [docs/security_ethics.md](docs/security_ethics.md), and [docs/known_limits.md](docs/known_limits.md) for the full threat model and documented limitations.
