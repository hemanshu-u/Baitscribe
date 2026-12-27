# BaitScribe — Security Review & Threat Model (Phase 15)

**Scope:** Local-first BaitScribe SOC console, guest-only **SOC Detective** (50 levels), **Kali Linux Lab** (50 levels), optional **BYOK AI Coach**, progress export/import, and **See It Live** bridge. *(Phase 16 update: `pip-audit` run, tunnel `Host` rejection verified across all 28 `/game` + `/ai` routes, fake test keys built at runtime.)*  
**Environment audited:** Windows | Python `3.14.6` | Node.js `v26.3.0` | SQLite `WAL` (`ON DELETE CASCADE`)

> **Owner-Control Warning:** **AI Settings** and **Reset Demo** have **no separate owner login**. Never expose BaitScribe through a tunnel or reverse proxy (such as ngrok, Cloudflare Tunnel, or localtunnel). All 28 `/game` and `/ai` routes reject non-loopback tunnel `Host` headers (`demo.ngrok-free.app`, `baitscribe.trycloudflare.com`, `my-lab.loca.lt`) with HTTP `403`.

---

## 1. One-Page Threat Model

### Assets Protected
| Asset | Location | Sensitivity / Goal |
|---|---|---|
| **Guest Sessions & Progress** | `HttpOnly; SameSite=Strict` cookie + `SHA-256` hash in SQLite (`game_*` tables) | Must stay isolated per guest, expire automatically, and wipe completely on `DELETE /game/session`. |
| **Answer Keys** | Backend-only `game/answer_key.py` (`_ANSWER_KEY`) & `game/kali_lab.py` / `game/kali_levels_ext.py` | Anti-spoiler boundary: never sent in API responses, errors, hints, logs, or compiled frontend assets. *(Note: repo is public, so answers are not cryptographic secrets.)* |
| **Owner BYOK API Key** | `ByokRuntimeManager` backend process RAM only | High-value credential: never stored in SQLite/disk/logs/reports/exports/URLs/browser storage or returned by any route. |
| **Local Honeypot Data** | `logs/events.jsonl` & `events`/`detections` tables | May contain untrusted attacker payloads or scrubbed lab inputs; must never leak raw log lines, external IPs, or secrets into guest game routes. |

### Threat Actors & Non-Negotiable Boundaries
| Actor | Must NOT Be Able To Do |
|---|---|
| **Curious Guest** | Read locked missions, peek at `/live-examples` spoilers for unsolved verdicts, extract answers via AI hints, view another guest's progress, or access owner API keys. |
| **Malicious Guest** | Forge/swap/reuse guest cookies, flood sessions/answers/AI calls to exhaust RAM or owner API spend, inflate verified XP via tampered/chunked/nested JSON imports, escape either simulated terminal to the host OS/filesystem/network, or inject XSS. |
| **Same-Machine Network Attacker** | Reach services from LAN (`bind_host` locked to `127.0.0.1`), hijack requests via DNS rebinding (`Host` / duplicate `Host` checks), or read SQLite raw secrets/commands/answers. |
| **Malicious Web Page in Owner's Browser** | Call state-changing `/game/*` or `/ai/*` routes cross-origin (blocked by `SameSite=Strict`, `Origin`/`Referer`, duplicate `Origin` rejection, and `X-Sentinel-Request: 1`), read responses via CORS, or clickjack the UI (`X-Frame-Options: DENY`, `frame-ancestors 'none'`). |

---

## 2. Sandbox Isolation Proof (`game/`, `terminal/`, `kali_lab`)

An AST static audit (`test_a2_ast_isolation_proof_for_game_terminal_and_kali`) verified all 14 Python modules in `game/`:
- **Forbidden imports absent across all of `game/`:** `subprocess`, `os`, `sys`, `shlex`, `shutil`, `pathlib`, `socket`, `urllib`, `http`, `httpx`, `requests`, `ssl`, `asyncio`, `asyncssh`, `tempfile`, `glob`, `ctypes`, `importlib`, `pickle`, `sqlite3`.
- **Forbidden calls absent across all of `game/`:** `eval`, `exec`, `compile`, `open`, `__import__`, `system`, `popen`.
- **`re` excluded entirely from:** `game/terminal/parser.py`, `game/terminal/engine.py`, `game/terminal/__init__.py`, `game/kali_lab.py`, and `game/kali_levels_ext.py` (preventing ReDoS inside both terminals).
- *(Minor `re` usage exists only in `sessions.py` for `_TOKEN_FORMAT_RE`, `generator.py` for RFC 5737 test IP validation, `schemas.py`, `ai_hint_guard.py`, and `learning_links.py`.)*

---

## 3. Findings & Fixes Log

| ID | Finding | How Found | Root-Cause Fix | Regression Test |
|---|---|---|---|---|
| **F1** | **Unbounded chunked body read on `POST /game/import`:** Endpoint checked `Content-Length` only before calling `await request.body()`. Chunked requests (no `Content-Length`) buffered unbounded bytes before `16 KB` validation. | Line-by-line audit of `ai_service/app.py` | Replaced `await request.body()` with bounded `async for chunk in request.stream()` aborting immediately with HTTP `413` above `16 KB`. | `test_b8_import_chunked_oversize_deep_nesting_huge_numbers_and_verified_safety` |
| **F2** | **Unhandled `RecursionError` (HTTP `500`) on deeply nested JSON imports:** `json.loads` raised `RecursionError`, bypassing `except (json.JSONDecodeError, ValueError)`. | Code audit + adversarial nesting test (`'{' * 2000`) | Added explicit pre-parse nesting-depth guard (`max depth = 16`) and caught `RecursionError` returning generic HTTP `400` without echoing input. | `test_b8_import_chunked_oversize_deep_nesting_huge_numbers_and_verified_safety` |
| **F3** | **Duplicate `Host` / `Origin` header ambiguity in `LoopbackSecurityMiddleware`:** Dict comprehension kept only the last header value if duplicates arrived. | Middleware review | Explicitly checked raw header list lengths: reject `len(host_headers) != 1` and `len(origin_headers) > 1` with HTTP `403`. | `test_b11_browser_attacks_dns_rebinding_duplicate_host_and_headers` |
| **F4** | **Raw log lines exposed inside `GET /game/missions/{id}/live-examples`:** `sanitized_evidence_preview` returned redacted `first_event.raw_input`, and `summary` reused `det.summary`. **Decision: tightened to metadata-only** (not removed) so learners still see matching rule cards and jump into the Detections tab safely. | Part A #3 review | Rebuilt both `summary` and `sanitized_evidence_preview` strictly from safe detection metadata (`service`, `event_type`, `detection_type`, `mitre_id`, `severity`, `heuristic_score`, `event_count`, `tactic`). Zero raw log lines, external IPs, usernames, or answer text can leave this route. | `test_a3_live_examples_no_raw_logs_secrets_ips_answers_or_verdict_spoilers` |
| **F5** | **AI hint leak filter missed disguised answers:** Newline/space-split IPs (`"198.\n51.\n100.\n84"`), Base64/hex/ROT13/reversed strings, translated/Roman number words (`siete`, `sept`, `VII`, `सात`), and reversed ordered-list wording (`"B came after A"`). | Adversarial mock testing | Added compact punctuation-collapsed matching, digits-only IP check, Base64/hex/ROT13/reversed checks (`len >= 4`), multilingual/Roman number words (`0..20`), and reversed-order (`after`/`follows`) checks in `game/ai_hint_guard.py`. | `test_b9_ai_hint_disguised_answers_injection_key_leak_and_global_rpm` |
| **F6** | **Kali Lab terminal lacked time budget, line-read cap, `cut` field bound, finite numeric sort, and safe error token scrubbing.** | Code audit of `game/kali_lab.py` | Added `0.25s` deadline, `_MAX_LINES_READ = 500`, `cut` field cap (`1..64`, max `20`), `math.isfinite` sort guard, and `_safe_tok` error scrubbing. | `test_b7_fuzz_20000_commands_soc_and_kali_plus_escape_battery` |
| **F7** | **SOC terminal echoed raw non-ASCII flag chars in `grep`/`wc`/`sort` errors.** | Code audit of `game/terminal/engine.py` | Wrapped `flag_ch` in `_safe_error_label(flag_ch, 1)`. | `test_b7_fuzz_20000_commands_soc_and_kali_plus_escape_battery` |
| **F8** | **Working-tree large file & duplicate image (info only, untouched):** `Phi-3-mini-4k-instruct-q4.gguf` (`2,282.36 MB`) exists locally in the working tree (gitignored via `*.gguf`, **not** in Git index/history). `dashboard/src/assets/baitscribe-logo.png` duplicates `assets/baitscribe-logo.png` (`1,043.3 KB` each). | Repo binary scan | Documented transparently here without deleting user files. | Repo audit script |

---

## 4. Access-Control Matrix (Observed Status Codes)

Verified in `test_b5_full_endpoint_access_control_matrix`:

| Method & Endpoint | No Cookie | Wrong Host | Wrong Origin | No CSRF Header | Wrong Method |
|---|---:|---:|---:|---:|---:|
| `POST /game/session` | `200` | `403` | `403` | `403` | `PUT -> 405` |
| `GET /game/session` | `401` | `403` | `200` | `200` | `PATCH -> 405` |
| `DELETE /game/session` | `401` | `403` | `403` | `403` | `PATCH -> 405` |
| `GET /game/missions` | `401` | `403` | `200` | `200` | `POST -> 405` |
| `GET /game/missions/{id}` | `401` | `403` | `200` | `200` | `POST -> 405` |
| `GET /game/missions/{id}/live-examples` | `401` | `403` | `200` | `200` | `POST -> 405` |
| `GET /game/progress` | `401` | `403` | `200` | `200` | `POST -> 405` |
| `POST /game/hint` | `401` | `403` | `403` | `403` | `GET -> 405` |
| `POST /game/answer` | `401` | `403` | `403` | `403` | `GET -> 405` |
| `POST /game/terminal` | `401` | `403` | `403` | `403` | `GET -> 405` |
| `GET /game/export` | `401` | `403` | `200` | `200` | `POST -> 405` |
| `POST /game/import` | `401` | `403` | `403` | `403` | `GET -> 405` |
| `GET /game/demo-saves` | `401` | `403` | `200` | `200` | `POST -> 405` |
| `GET /game/ai-hint/status` | `401` | `403` | `200` | `200` | `POST -> 405` |
| `POST /game/ai-hint/consent` | `401` | `403` | `403` | `403` | `GET -> 405` |
| `POST /game/ai-hint` | `401` | `403` | `403` | `403` | `GET -> 405` |
| `GET /game/kali/levels` | `401` | `403` | `200` | `200` | `POST -> 405` |
| `GET /game/kali/levels/{id}` | `401` | `403` | `200` | `200` | `POST -> 405` |
| `POST /game/kali/terminal` | `401` | `403` | `403` | `403` | `GET -> 405` |
| `POST /game/kali/hint` | `401` | `403` | `403` | `403` | `GET -> 405` |
| `POST /game/kali/submit` | `401` | `403` | `403` | `403` | `GET -> 405` |
| `GET /ai/config` | `200` | `403` | `200` | `200` | `PUT -> 405` |
| `POST /ai/detect-provider` | `200` | `403` | `403` | `403` | `GET -> 405` |
| `POST /ai/models` | `400` *(consent)* | `403` | `403` | `403` | `GET -> 405` |
| `POST /ai/test` | `400` *(consent)* | `403` | `403` | `403` | `GET -> 405` |
| `POST /ai/config` | `400` *(consent)* | `403` | `403` | `403` | `PATCH -> 405` |
| `POST /ai/config/remove-key` | `200` | `403` | `403` | `403` | `GET -> 405` |
| `DELETE /ai/config/key` | `200` | `403` | `403` | `403` | `PATCH -> 405` |

---

## 5. Fuzzing, Timing Spread, Privacy, Frontend & Dependency Audit Results

- **Terminal Fuzzing (`test_b7`):** `10,000` SOC terminal + `10,000` Kali Lab commands (`20,000` total) completed in `1.24s` + `2.08s` (`3.32s` total) with `0.20 MB` peak traced memory, `0` crashes, `0` hangs, `0` host/answer leaks.
- **Answer Timing Spread (`test_b6`, 40 correct vs 40 incorrect, `min_duration_ms=15.0`):**
  - Correct: median `102.79 ms` (min `87.02 ms`, max `206.61 ms`)
  - Incorrect: median `101.16 ms` (min `86.53 ms`, max `158.59 ms`)
  - Median delta: **`1.62 ms`**
- **Guest SQLite Tables (16 `game_*` tables, all children `ON DELETE CASCADE` on `session_hash`):**
  - `game_guest_sessions`, `game_guest_progress`, `game_mission_progress`, `game_guest_unverified_progress`, `game_mission_unverified_progress`, `game_answer_attempts`, `game_answer_rate_events`, `game_terminal_usage`, `game_terminal_mission_usage`, `game_terminal_rate_events`, `game_transfer_rate_events`, `game_kali_progress`, `game_kali_level_progress`, `game_ai_hint_consent`, `game_ai_hint_usage`, `game_ai_hint_rate_events`.
  - Every column holds only `session_hash`, mission/level IDs, integer flags/counts/XP/stars, or UTC timestamps — zero raw answers, commands, AI questions, AI replies, IPs, emails, or PII (`test_b12`).
- **Frontend `src/` & `dist/` Static Scan:**
  - `src/`: `0` `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `eval(`, `new Function`, or `javascript:`. `localStorage`/`sessionStorage` appear **once each** as plain prose inside `DetectiveStartScreen.jsx` (`"...are never used"`). `15` `external_url` hits are read-only endpoint display strings in `AiSettingsPanel.jsx`.
  - `dist/assets/index-*.js`: `dangerouslySetInnerHTML`, `.innerHTML`, `javascript:`, and `4` `w3.org` URIs originate strictly inside React 19 library internals; zero answer keys, hints, Kali passwords, or key prefixes present (`soc_ans=[]`, `hints=[]`, `kali=[]`, `KEY_PREFIX=[]`).
- **Dependencies (Phase 16):**
  - **`pip-audit -r requirements.txt` (`pip-audit 2.10.1`):** **`No known vulnerabilities found`**.
  - **`npm audit`:** **`found 0 vulnerabilities`** across `118` packages (`4` prod, `115` dev, `29` optional, `11` peer).
- **Git Secret & History Scan (Phase 16):** All synthetic key-shaped strings in `tests/` and `dashboard/src/App.test.jsx` were refactored to runtime concatenation. Re-running `scratch/phase15_audit.py` returned **`FILES_SCANNED=145`**, **`REAL_SECRET_HITS_WT=0 []`**, **`REAL_SECRET_HITS_HIST=0 []`**. Tracked blobs `>500 KB`: `assets/baitscribe-logo.png` (prior `1216.5 KB`, current `1043.3 KB`), `assets/baitscribe-games-demo.gif` (`1067.9 KB`), `assets/baitscribe-soc-demo.gif` (`1051.1 KB`); `dashboard/src/assets/baitscribe-logo.png` duplicates `assets/baitscribe-logo.png` (`1043.3 KB`).

---

## 6. Remaining Known Limits
See [known_limits.md](known_limits.md) for the plain-language summary:
1. The GitHub repository is **public**, so mission answers and Kali lab passwords are not cryptographic secrets.
2. Exported progress files are plain JSON and can be edited by anyone (always labeled **`UNVERIFIED`**, never verified XP).
3. Local answer-leak filtering cannot prevent an external AI model from sharing general cybersecurity knowledge related to a choice question.
4. BaitScribe is built for `127.0.0.1` localhost or a single trusted owner — **never** expose it through a tunnel or reverse proxy because **AI Settings** and **Reset Demo** have no owner login. Public multi-user hosting would require HTTPS, accounts, a shared-key budget/abuse firewall, and stronger OS/container sandboxing.
5. Human playtesting with 3–5 external testers is **not done yet** (`docs/playtest_guide.md` is ready).
