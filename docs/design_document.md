# BaitScribe Design Document

## 1. System Overview & Goals
BaitScribe provides a self-contained local SOC lab combining decoy services (SSH, HTTP login portal, Fake Cloud API), secret-scrubbed JSONL logging, SQLite FTS5 indexing, deterministic MITRE-mapped detection rules, guarded AI learning briefs, alerting/reporting, and a React SOC console.

Design priorities:
1. **Safety first:** Never execute attacker payloads, never store plaintext secrets, never expose listeners outside `127.0.0.1`.
2. **Low footprint:** Runs directly on Windows (Python + SQLite + Vite static assets served from FastAPI) in ~8 GB RAM without Docker, OpenSearch, or MinIO.
3. **Auditability:** Append-only analyst feedback, deterministic rule triggers with explicit evidence IDs, visible rate-limited detections, and documented regex/score boundaries.

## 2. Core Data Pipeline
1. **Honeypots (`honeypots/`):**
   - `ssh_honeypot.py`: `asyncssh` server using an ephemeral Ed25519 key in memory (`OpenSSH_8.9p1 Ubuntu-3ubuntu0.6`). Only dummy credentials in `config.py` succeed; commands match hardcoded stubs (`whoami`, `id`, `pwd`, `ls`, `uname -a`, `cat /etc/passwd`, offline `wget`/`curl`).
   - `http_login.py` & `fake_api.py`: FastAPI apps enforcing connection/body size limits via `ConnectionAndSizeGuardMiddleware`. The fake login portals display a live failed-attempt countdown (`3 attempts left before security lockout` → `0 attempts left`) while still logging further attempts. Uploads stream to SHA-256 and discard payload bytes without touching disk.
   - `common.py`: Redacts secrets and validates every event against immutable `SentinelEvent` (`collector/schema.py`) before appending to rotating `logs/events.jsonl`.
2. **Collector & Storage (`collector/`, `storage/`):**
   - `sanitizer.py`: Shared two-pass redactor masking `Authorization`, Bearer/Basic tokens, CLI password flags (`sshpass -p`, `-u`), URL `user:pass@`, sensitive query keys, and nested JSON secret keys with `[REDACTED len=<n> sha256=<hex>]`.
   - `log_collector.py`: Reads `events.jsonl` incrementally using byte offset + 512-byte head-prefix checkpoints in SQLite (`collector_checkpoints`), handling log rotation and restarts without duplicate or dropped events.
   - `sqlite_store.py`: Creates indexed tables (`events`, `detections` including optional `summary_brief_json`, `alerts`, `rate_limited_alerts`, `analyst_feedback`, `suppression_rules`), FTS5 virtual table `events_fts`, SQL aggregation queries (`/dashboard/*`), and `reset_demo_data()`.
3. **Analysis Engine (`ai_service/`):**
   - `features.py`: Extracts per-session & per-IP metrics plus normalized inspection text (`normalize_for_inspection`: up to 2-pass URL `unquote` + `$IFS` collapse; `normalize_sql_for_inspection`: inline `/*...*/` SQL comment collapse).
   - `detector.py`: Clusters events per IP using `cluster_by_quiet_gap` (`analysis_window_minutes = 15`, `brute_force_min_attempts = 3`) so continuous attacks update one `DetectionRecord` in place (`dedupe_key = type|ip|mitre|episode_start`), inspecting both raw payloads and parsed login form fields.
   - `mitre.py`: Verified ATT&CK / ATLAS table covering all 10 detection types.
   - `summarizer.py` & `byok.py`: Deterministic template summary default (`ollama_enabled = false`, `byok_enabled_by_default = false`). Optional Ollama and memory-only BYOK providers wrap scrubbed, `[MASKED_IP]`-anonymized evidence in `<UNTRUSTED_EVIDENCE_DATA>`, parse structured 5-part beginner-friendly learning briefs (`StructuredSummaryBrief`), reject script/dismissive/override outputs across every section, enforce strict timeouts (`12.0s`), output token caps (`512`), per-minute rate limits (`10/min`), and zero automatic retries. For Phase 14 SOC Detective (`game/ai_hint_guard.py`), `ByokRuntimeManager.request_game_hint()` is reused cleanly over a consent-gated guest flow without exposing keys or logs, discarding spoiler replies locally (noting honestly that conceptual hints cannot be fully blocked for choice questions), while `game/learning_links.py` connects missions to sanitized live SOC detections.
   - `alerting.py`: Prioritizes `critical` alerts and `prompt_injection` (`AML.T0051.001`) ahead of generic `high` rules, enforces deduplication, cooldown (`60s`), escalation delta (`10` events), and normal per-IP budget (`5` alerts / `15m`), recording any held-back detection in `rate_limited_alerts` so nothing disappears silently.
   - `reporter.py` & `feedback.py`: Escaped JSON/Markdown/HTML incident reports, immutable original detections, append-only verdict log, and narrow revocable `(source_ip, detection_type[, service])` suppressions.
4. **Dashboard & Launcher (`dashboard/`, `start_sentinelcloud.py`):**
   - `LoopbackSecurityMiddleware` validates `Host`, enforces `Origin`/`Referer` + custom header `X-Sentinel-Request: 1` on `POST`/`PUT`/`PATCH`/`DELETE`, rejects wildcard CORS, and sets strict CSP + sandboxed HTML download headers.
   - `start_sentinelcloud.py` supervises honeypots, a continuous background `LogCollector` loop, and FastAPI serving `dashboard/dist/`.

## 3. Heuristic Confidence Score Formulas (Not Probabilities)
All confidence scores are hand-picked heuristic numbers in `[0.05, 0.99]`:
- `brute_force` (`T1110`): `0.75 + (0.10 if fast_burst else 0) + min(0.10, 0.02 * extra)`
- `credential_stuffing` (`T1110.004`): `min(0.95, 0.72 + 0.04 * unique_users)`
- `scanning` (`T1595`): `min(0.92, 0.68 + 0.04 * distinct_paths)`
- `sql_injection` (`T1190`): `min(0.95, 0.80 + 0.03 * matching_events)`
- `command_injection` (`T1059`): `min(0.96, 0.82 + 0.03 * matching_events)`
- `path_traversal` (`T1083`): `min(0.94, 0.78 + (0.08 if targets_secret_file else 0))`
- `metadata_probing` (`T1552.005`): `0.92` (IAM path) or `0.84`
- `download_attempt` (`T1105`): `0.94` (`| sh`/`bash`) or `0.86`
- `suspicious_upload` (`T1105`): `0.88` (dangerous ext / oversized reject) or `0.74`
- `prompt_injection` (`AML.T0051.001`): `0.90`

## 4. Interactive Training Platform (Phases 10–15)
1. **Guest Sessions & Privacy (`game/sessions.py`, `storage/sqlite_store.py`):**
   - Zero accounts, emails, passwords, PII, or browser storage. Each guest receives a random `256`-bit token inside an `HttpOnly; SameSite=Strict` cookie; SQLite stores only the `SHA-256` hash, timestamps, and integer counters/flags/stars/XP across 16 `game_*` tables (`ON DELETE CASCADE` on `session_hash`):
     - `game_guest_sessions`, `game_guest_progress`, `game_mission_progress`, `game_guest_unverified_progress`, `game_mission_unverified_progress`
     - `game_answer_attempts`, `game_answer_rate_events`, `game_terminal_usage`, `game_terminal_mission_usage`, `game_terminal_rate_events`, `game_transfer_rate_events`
     - `game_kali_progress`, `game_kali_level_progress`, `game_ai_hint_consent`, `game_ai_hint_usage`, `game_ai_hint_rate_events`
   - Raw answers, terminal commands, AI questions, AI replies, IPs, and personal data are never persisted.
2. **SOC Detective (50 Kill-Chain Cases, 5 Acts) & Answer Key (`game/missions.py`, `game/answer_key.py`, `game/generator.py`):**
   - Deterministic seeded virtual logs (`auth.log`, `web.log`, `api.log`) using documentation-only IPv4 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
   - Backend-only `_ANSWER_KEY` keeps answers out of API responses, hints, logs, errors, and the compiled frontend bundle (anti-spoiler UX, not cryptographic secrecy because the repo is public).
   - Pure in-memory terminal (`game/terminal/`) with strict parser, quoted literals, max `3` pipes, output/line/step caps, and zero shell/disk/network/`re` usage.
3. **Kali Linux Lab (50 CLI Wargame Levels, 5 Tiers) (`game/kali_lab.py`, `game/kali_levels_ext.py`):**
   - Pure-Python in-memory Kali simulation (`ls`, `cd`, `pwd`, `find`, `cat`, `nl`, `head`, `tail`, `grep`, `wc`, `sort`, `uniq`, `cut`, `rev`, `tr`, `base64`, `rot13`, `xxd`, `sha256sum`, `md5sum`, `strings`, simulated `sudo su -`, `ps`, `ss`) with server-enforced `/root` isolation, `0.25s` time deadline, `_MAX_LINES_READ = 500`, `cut` field bound (`1..64`, max `20`), and finite numeric sort.
4. **Progress Export/Import & `UNVERIFIED` Separation (`game/progress_file.py`, `ai_service/app.py`):**
   - `GET /game/export` excludes cookies, hashes, timestamps, answers, and commands.
   - `POST /game/import` streams at most `16 KB` (`413` above limit), enforces JSON depth `<=16`, rejects duplicate keys / `NaN` / gaps / extra fields / inflated XP without echoing input, and stores imported & Act demo saves strictly in `*_unverified_*` tables (`UNVERIFIED`, casual play only, never verified XP).
5. **Optional AI Coach & Metadata-Only `See It Live` (`game/ai_hint_guard.py`, `game/learning_links.py`):**
   - Reuses `ByokRuntimeManager` (6 official HTTPS providers: **Anthropic**, **OpenAI**, **DeepSeek**, **NVIDIA (NIM)**, **KIMI (Moonshot AI)** with `global`/`china`/`coding` fixed endpoint tiers, and **Google Gemini**). Off by default, RAM-only keys, guest consent stored in SQLite, `<=300`-char question fenced in `<UNTRUSTED_PLAYER_QUESTION>`, and server-side leak checks across exact, defanged, split, Base64/hex/ROT13/reversed, numeric/multilingual/Roman, choice, and ordered-list forms.
   - `GET /game/missions/{id}/live-examples` returns metadata-only detection fields (`source=[REDACTED_HOST]`, zero raw log lines) and locks verdict levels until solved.

## 5. Threat Model Summary
- **Protected assets:** guest sessions/progress, backend-only answer keys, RAM-only owner BYOK API key, local honeypot logs/detections.
- **Threat actors:** curious guest, malicious guest, same-machine network attacker, malicious web page in owner's browser.
- **Key rule:** Localhost-only (`127.0.0.1`) with no owner login on **AI Settings** or **Reset Demo** — never expose via a tunnel or reverse proxy. See [security_review.md](security_review.md) for the full matrix and findings `F1`–`F8`.

## 6. Packaging, Naming & Architectural Choices
- **Internal legacy names:** User-facing text, UI titles, and docs use **BaitScribe**. Legacy internal identifiers (`SentinelEvent`, `SentinelSettings`, `X-Sentinel-Request`, `start_sentinelcloud.py`, `storage/sentinelcloud.db`) stay unchanged for compatibility.
- **Why no Isolation Forest:** Excluded intentionally to keep every detection 100% deterministic, fast on CPU, and explainable by exact regex/threshold evidence.
- **Why no Docker:** Container bridge networking would require relaxing `bind_host == "127.0.0.1"` enforcement to `0.0.0.0`. Loopback isolation is preserved via native Python venv + built static SPA assets.
