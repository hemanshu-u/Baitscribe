<p align="center">
  <img src="assets/baitscribe-logo.png" alt="BaitScribe Logo" height="104" />
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/baitscribe-wordmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/baitscribe-wordmark-light.svg" />
    <img src="assets/baitscribe-wordmark-light.svg" alt="BaitScribe" height="104" />
  </picture>
</p>

<p align="center">
  <strong>Local-First Honeypot Trap, MITRE-Mapped Threat Analyzer &amp; Educational AI SOC Console</strong>
</p>

<p align="center">
  <code>Python 3.14</code> &bull;
  <code>FastAPI</code> &bull;
  <code>SQLite FTS5</code> &bull;
  <code>React 19 + Vite 8</code> &bull;
  <code>127.0.0.1 Loopback Only</code> &bull;
  <code>MIT License</code>
</p>

<p align="center">
  <a href="docs/user_guide.md">New User Guide</a> &bull;
  <a href="docs/design_document.md">Architecture</a> &bull;
  <a href="docs/evaluation_summary.md">Evaluation</a> &bull;
  <a href="docs/security_ethics.md">Security &amp; Ethics</a> &bull;
  <a href="docs/security_review.md">Security Review</a> &bull;
  <a href="docs/known_limits.md">Known Limits</a> &bull;
  <a href="docs/playtest_guide.md">Playtest Guide</a> &bull;
  <a href="docs/demo_script.md">Demo Script</a> &bull;
  <a href="docs/pitch_kit.md">Pitch Kit</a> &bull;
  <a href="docs/judge_questions.md">FAQ</a> &bull;
  <a href="SECURITY.md">SECURITY.md</a>
</p>

> **Safety & Ethics Notice:** BaitScribe binds strictly to `127.0.0.1`, uses dummy decoy credentials only, never executes or fetches attacker input, redacts secrets before writing disk logs, enforces strict Content Security Policy + loopback origin/CSRF headers, and commits zero secrets or databases.

> **Startup Warning — Do NOT Expose Through a Tunnel or Reverse Proxy:** **AI Settings** and **Reset Demo** have **no separate owner login or user accounts**. Never run BaitScribe behind ngrok, Cloudflare Tunnel, localtunnel, or a reverse proxy. Non-loopback `Host` headers (including tunnel domains) are blocked with HTTP `403`, and a proxy rewriting `Host` to `127.0.0.1` would bypass that safeguard.

> **New to BaitScribe?** Start with the step-by-step **[New User Guide](docs/user_guide.md)** to launch the lab, trigger safe probes, and explore the dashboard in minutes.

---

## Why BaitScribe?

Cloud and self-hosted infrastructure faces constant automated SSH password sprays, `.env`/admin path scans, SQL/command injection payloads, cloud metadata (`169.254.169.254`) SSRF probes, and prompt-injection payloads targeting AI analyzers. Enterprise honeypot stacks often require Docker clusters, OpenSearch, and MinIO — making them heavy for everyday laptops, student labs, or live demos.

**BaitScribe** delivers a complete, safe detection-to-explanation pipeline inside a single lightweight Python + SQLite + React stack (~8 GB RAM friendly, zero external infrastructure required).

---

## Live Demo Previews

> Recorded live against an isolated `127.0.0.1` BaitScribe instance using dummy credentials and synthetic RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

### SOC Console &amp; Fake Login Portal

<p align="center">
  <img src="assets/baitscribe-soc-demo.gif" alt="BaitScribe fake login lockout, 3-theme SOC overview, detections table, prompt-injection inspector, 5-part AI Security Brief, and alerts queue" width="900" />
</p>

*Shows the simulated HTTP login trap (`0 attempts left of 3` lockout), Black / White / Cyber Grid themes, Detections table, `prompt_injection` (`AML.T0051.001`) detail inspector with the 5-part **AI Security Brief &amp; Learning Breakdown**, and Alerts with visible rate-limited detections.*

### SOC Detective &amp; Kali Linux Lab (100 Cases)

<p align="center">
  <img src="assets/baitscribe-games-demo.gif" alt="BaitScribe Two Labs launch screen, My Stats dashboard, SOC Detective 50-level map and grep command, Kali Linux Lab Level 1 dotfile unlock, Save Your Progress pop-up, and updated XP" width="900" />
</p>

*Shows the guest launch screen, **`My Stats`** dashboard, **SOC Detective** 50-level map + simulated `grep "Failed password" auth.log`, **Kali Linux Lab** 50-level map + `ls -la` / `cat .welcome` / password gate unlock (`+100 XP`, `3/3` stars), floating **Save Your Progress** reminder pop-up, and updated live stats.*

---

## Platform Features

| Layer | Module | Capabilities | Security & Safety Controls |
|---|---|---|---|
| **Trap Layer** | `honeypots/` | Simulated SSH server, HTTP login portal (`3 attempts left` lockout countdown), and Fake Cloud API capturing credentials, headers, scans, uploads, and injection payloads. | Strictly `127.0.0.1` high ports; hardcoded replies only; zero OS shell execution or outbound fetches; uploads hashed &amp; discarded immediately. |
| **Scrubbing & Ingestion** | `collector/` | Incremental log tailer surviving restarts and log rotations with two-pass redaction across CLI commands, URLs, headers, query strings, and JSON bodies. | Passwords &amp; tokens stored only as `len` + `SHA-256`; malformed JSON lines skipped cleanly without crashing. |
| **Storage & Search** | `storage/` | Parameterized SQLite database (`storage/sentinelcloud.db`) with `WAL` mode, indexed tables, and **FTS5** full-text search across redacted inputs. | Zero SQL string interpolation; queries sanitized against FTS5/SQL injection; runtime `.db*` and `logs/` files gitignored. |
| **Rule Engine & MITRE** | `ai_service/` | Continuous episode clustering &amp; 10 deterministic rules (`T1110`, `T1110.004`, `T1595`, `T1190`, `T1059`, `T1083`, `T1552.005`, `T1105`, `AML.T0051.001`) plus HTML-form &amp; Windows traversal normalization. | Explains exact triggers via auditable evidence IDs and labeled **`heuristic_score`** (`0.05`–`0.99`, explicitly not a probability). |
| **AI Learning Brief (BYOK / Offline)** | `ai_service/` | Deterministic templates by default, optional local Ollama, or optional **BYOK Cloud AI** generating a **5-part AI Security Brief &amp; Learning Breakdown** (*What Happened*, *Why It Triggered*, *Root Cause &amp; Risk*, *Prevention*, *Key Takeaway*). | Off by default; keys stay in **backend RAM only**; per-provider consent required; `[MASKED_IP]` + `<UNTRUSTED_EVIDENCE_DATA>` fences (`12s` timeout, `512` token cap, `10/min` limit, fallback on unsafe output). |
| **Prioritized Alerts & Reports** | `ai_service/` | Deduplicates alerts with `critical` + standout `prompt_injection` prioritization, visible `rate_limited_detections` tracking, append-only analyst feedback, narrow suppressions, and JSON/Markdown/HTML reports. | `5` alerts/`15m` per-IP budget; throttled detections remain visible in UI; HTML reports download strictly as `sandbox`-CSP attachments. |
| **SOC Command Console** | `dashboard/` | React 19 + Vite 8 UI with **3-theme switcher** (*Black*, *White*, *Cyber Grid* persisted via `SameSite=Strict` cookie), **Overview** metrics &amp; topology graph, filtered **Detections**, **AI Security Brief**, **Alerts** drawer, **Feedback/Suppressions**, **AI Settings**, and **Reset Demo**. | Renders all attacker fields as inert text (`0` `dangerouslySetInnerHTML`); zero `localStorage`/`sessionStorage`; validates `Host`, `Origin`, `X-Sentinel-Request: 1`, and strict CSP (`script-src 'self'`). |
| **Evaluation Harness** | `tests/attack_simulation/` | Per-scenario isolated `127.0.0.1` simulator measuring precision, recall, benign false alarms, and event-to-alert latency, plus an under-2-minute live demo wave. | Refuses any non-loopback target host; runs in temporary isolated DBs without touching demo state. |
| **SOC Detective &amp; Kali Linux Lab** *(100 Cases)* | `game/` &amp; `dashboard/` | Guest-only **Detective** hub with **`My Stats`** personal dashboard + **Game 1: SOC Detective** (`50` Kill-Chain log cases, 5 Acts, collapsible `Quick Demo Jump`, adaptive inputs, JSON progress save/load) + **Game 2: Kali Linux Lab** (`50` CLI wargame levels, 5 tiers *Beginner &rarr; Master*, password gates, output matches, pipe puzzles, `base64`/`rot13`/`xxd`/`rev`/`tr`/`nl`/`sha256sum`/`md5sum`/`strings`, simulated `sudo su -` root vaults), inline theme-adaptive terminal, and save-progress reminder pop-up. | Zero accounts, emails, passwords, PII, or browser storage; `256`-bit hashed tokens (`HttpOnly; SameSite=Strict`); zero OS shell/process/filesystem/network access; strict `16 KB` import validation; imported &amp; demo saves strictly labeled **`UNVERIFIED`** (casual play only, never verified XP); inert plain-text rendering. |

---

## Interactive Training Center: SOC Detective &amp; Kali Linux Lab *(100 Cases)*

> **Guest Privacy, Unverified Progress &amp; Public-Repo Notice:** Guests store **no personal data** — no accounts, emails, passwords, client IP persistence, or browser `localStorage`/`sessionStorage`. Each guest gets a random `256`-bit token returned only in an `HttpOnly; SameSite=Strict` cookie while SQLite saves only the `SHA-256` session hash, timestamps, and integer counters/flags/stars/XP (`ON DELETE CASCADE`). Submitted answers and terminal commands are never stored or echoed, and seeded logs use documentation-only IPv4 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Imported progress files and built-in Act demo saves are **always labeled `UNVERIFIED`** (unlocks for casual play only; never grants verified XP or overwrites verified completions) because anyone can edit a JSON file. **Because this repository is public, SOC Detective answers and Kali Linux Lab dummy passwords/flags are not secret** — keeping them out of API responses and the compiled frontend bundle is purely an educational anti-spoiler boundary, not cryptographic secrecy. Optional **AI Coach** hints are off by default, never accept guest API keys, and filter replies locally against the answer key; however, **server-side answer checking cannot prevent an external AI model from sharing general cybersecurity knowledge related to a choice question.**

| Method &amp; Endpoint | Guards | Purpose |
|---|---|---|
| `POST /game/session` | `Host` / `Origin` / `X-Sentinel-Request: 1` | Creates a random guest session cookie (`HttpOnly; SameSite=Strict`), cleans expired guests, enforces active guest cap &amp; creation rate limit. |
| `GET /game/session` | Guest cookie + `Host` check | Returns safe session timestamps (`created_at_utc`, `last_seen_at_utc`, `expires_at_utc`), omitting token and hash. |
| `DELETE /game/session` | Guest cookie + `Host` / `Origin` / `X-Sentinel-Request: 1` | Erases the guest's session and cascaded game attempts, progress, XP, hints, and terminal counters from SQLite and clears the cookie. |
| `GET /game/missions` | Guest cookie + `Host` check | Lists all 50 progressive Kill-Chain levels (`unlocked`, `completed`, `best_stars`, `xp_reward`, `hints_revealed`), redacting stories/tasks/files/commands on locked levels and hiding answers. |
| `GET /game/missions/{mission_id}` | Guest cookie + unlocked check | Returns one sanitized open mission descriptor (`403` generic locked error on locked levels, `404` if unknown). |
| `GET /game/progress` | Guest cookie + `Host` check | Returns total XP, completed levels, best stars (`1–3`), current unlocked level, revealed hints only, and solved `"what you learned"` notes. |
| `POST /game/hint` | Guest cookie + unlocked + CSRF | Atomically reveals the next unrevealed static hint tier (`1 -> 2 -> 3`); hints reduce stars (`3 -> 2 -> 1`) without reducing XP. |
| `POST /game/answer` | Guest cookie + unlocked + CSRF | Checks unlock, validates answer type/length, rate-limits (`10/min`), grants atomic one-time XP, computes stars, unlocks the next level, and returns `"what you learned"` without revealing expected answers. |
| `POST /game/terminal` | Guest cookie + unlocked + CSRF | Runs safe simulated in-memory log &amp; lab commands (mission recommendations shown without locking out other sandbox commands; quoted special chars literal, max `3` pipes; zero OS shell/disk/network access) within `30`/min, `150`/mission, and `8,000`/session limits. |
| `GET /game/export` | Guest cookie + `Host` + `10/min` | Exports a JSON progress backup (`format_version`, `game_id`, `total_xp`, sequential completed SOC Detective levels with `best_stars` and `hints_used`). Excludes session ID, cookie, hashes, timestamps, answers, and commands. |
| `POST /game/import` | Guest cookie + CSRF + `16 KB` + `10/min` | Strictly validates UTF-8 JSON (no extra fields, duplicates, gaps, invalid stars/hints, `NaN`, or inflated XP; zero echo on errors) and stores entries strictly as **`UNVERIFIED`** without affecting verified XP or completions. |
| `GET /game/demo-saves` | Guest cookie + `Host` check | Lists 5 built-in Act starter saves (`Levels 1, 11, 21, 31, 41`), all clearly marked `unverified: true` (exposed via collapsible **`Quick Demo Jump`**). Loading one routes through the exact same `POST /game/import` validator. |
| `GET /game/ai-hint/status` | Guest cookie + `Host` check + `no-store` | Returns whether owner BYOK AI hints are enabled (never exposing keys or endpoints), plus guest-session consent state and per-mission/session limits. |
| `POST /game/ai-hint/consent` | Guest cookie + CSRF + `no-store` | Records the guest's explicit privacy/cost notice acceptance in SQLite for that guest session only (never in browser storage). |
| `POST /game/ai-hint` | Guest cookie + unlocked + consent + CSRF + `422` scrub | Sends only mission story, task, allowed command names, revealed static hints, and sanitized `<=300`-char question to the owner's configured BYOK provider (`3/min`, `10/mission`, `40/session`). Discards any reply leaking answers, MITRE verdicts, choice options, scripts, links, or long code blocks, returning **`AI hint (may be wrong)`** or safe fallback without altering XP/stars. |
| `GET /game/missions/{mission_id}/live-examples` | Guest cookie + unlocked + `no-store` | Links the mission to sanitized local honeypot detections (`See It Live`), redacting non-local IPs/secrets and locking mystery/verdict levels until solved so links never spoil answers. |
| `GET /game/kali/levels` | Guest cookie + `Host` check | Lists all **50 Kali Linux Lab** levels across 5 tiers (*Beginner, Intermediate, Advanced, Expert, Master*) plus per-guest XP, stars, hints, wrong attempts, and command counts. Locked levels redact story/task/hints. |
| `GET /game/kali/levels/{level_id}` | Guest cookie + unlocked check | Returns one sanitized unlocked Kali level descriptor (`403` generic error if locked). |
| `POST /game/kali/terminal` | Guest cookie + unlocked + CSRF | Runs pure-Python in-memory Kali commands (`ls`, `cd`, `pwd`, `find`, `cat`, `nl`, `head`, `tail`, `grep`, `wc`, `sort`, `uniq`, `cut`, `rev`, `tr`, `base64`, `rot13`, `xxd`, `sha256sum`, `md5sum`, `strings`, simulated `sudo su -`, `ps`, `ss`) with server-enforced `/root` isolation and zero host access. |
| `POST /game/kali/hint` | Guest cookie + unlocked + CSRF | Atomically reveals the next static hint tier (`1 -> 2 -> 3`) for an unlocked Kali level. |
| `POST /game/kali/submit` | Guest cookie + unlocked + CSRF | Verifies password gates, output matches, or pipe puzzle solutions using constant-time comparison, awards atomic one-time XP (`8,690` max), computes stars, and unlocks the next level. |

---

## Trapped Honeypot Services (`127.0.0.1` Only)

| Service | Default Endpoint | Simulated Endpoints &amp; Commands | Decoy &amp; Logging Behavior |
|---|---|---|---|
| **SSH Honeypot** | `127.0.0.1:2222` | Fake `OpenSSH_8.9p1` banner; decoy logins; hardcoded `whoami`, `id`, `pwd`, `ls`, `uname -a`, `cat /etc/passwd`, offline `wget`/`curl`. | Ephemeral memory-only host key; Cowrie-style metadata; refuses real shells &amp; outbound downloads. |
| **HTTP Login Portal** | `127.0.0.1:8080` | `/`, `/login`, `/admin`, `/wp-login.php`, decoy `/.env`, catch-all path scanner capture. | Always rejects sign-in (`401`); displays live failed-attempt countdown (`3 attempts left` &rarr; `0 attempts left`); hashes passwords immediately. |
| **Fake Cloud API** | `127.0.0.1:8081` | `/api/v1/auth`, `/api/v1/users`, `/api/v1/upload`, `/latest/meta-data/` IMDS trap. | Records SQLi, CMDi, traversal, metadata SSRF probes; enforces `256 KB` upload cap, computes SHA-256 + filename, discards body bytes. |

---

## Supported AI Providers (`AI Settings` — Optional BYOK)

Keys are optional and kept **strictly in backend process memory** — never persisted to SQLite, logs, reports, URLs, Git, or browser storage. Users cannot edit endpoints (`https://` URLs are locked in code).

| Provider | Accepted Key Prefix(es) | Code-Locked Endpoint(s) | Auth Header / Notes | Verification Status |
|---|---|---|---|---|
| **Google Gemini** | `AIza`, `AQ.` | `generativelanguage.googleapis.com/v1beta/models` | `x-goog-api-key` header (never `?key=` URL); non-text TTS/image/embedding models filtered cleanly | **Verified live** (`Fetch Models` + guarded `byok_gemini` brief) &amp; mocked |
| **NVIDIA (NIM)** | `nvapi-` | `integrate.api.nvidia.com/v1/...` | `Bearer` token; works with free `build.nvidia.com` developer keys | **Live model discovery verified** &amp; mocked *(heavy cold-start models adhere to `12s` timeout)* |
| **Anthropic** | `sk-ant-` | `api.anthropic.com/v1/...` | `x-api-key` + `anthropic-version: 2023-06-01` | **Tested with HTTP mocks** *(pending live key)* |
| **OpenAI** | `sk-proj-`, `sk-svcacct-`, `sk-admin-`, `sk-None-` | `api.openai.com/v1/...` | `Bearer` token; reasoning models use `max_completion_tokens`; bare `sk-` prompts manual choice | **Tested with HTTP mocks** *(pending live key)* |
| **DeepSeek** | Shares `sk-` | `api.deepseek.com/models`, `.../chat/completions` | Ambiguous `sk-` selector requires explicit manual selection (never probes across providers) | **Tested with HTTP mocks** *(pending live key)* |
| **KIMI (Moonshot AI)** | `sk-kimi-`, `sk-` | 3 fixed endpoint tiers: `global` (`api.moonshot.ai`), `china` (`api.moonshot.cn`), `coding` (`api.kimi.com/coding`) | `Bearer` token; pick tier matching your key (`sk-kimi-` defaults to `coding`) | **Tested with HTTP mocks** *(pending live key)* |

---

## Architecture

```mermaid
flowchart LR
    T["Local Lab Traffic (127.0.0.1 Only)"] --> SSH["SSH Honeypot (:2222)"]
    T --> HTTP["HTTP Fake Login (:8080)"]
    T --> API["Fake Cloud API (:8081)"]

    SSH --> RED["Secret Redaction & Size Cap"]
    HTTP --> RED
    API --> RED
    RED --> LOG["logs/events.jsonl (Gitignored)"]

    LOG --> COL["LogCollector (Checkpoints)"]
    COL --> DB["SQLite + FTS5 (storage/sentinelcloud.db)"]

    DB --> DET["RuleDetector (10 MITRE Rules)"]
    DET --> SUM["Deterministic Brief / Guarded AI"]
    SUM --> ALT["AlertManager (Priority + Rate-Limit Queue)"]
    DET --> REP["Reports (JSON / MD / Sandboxed HTML)"]

    DB --> FAST["FastAPI SOC API & Static UI (:8000)"]
    ALT --> FAST
    REP --> FAST

    FAST -->|"Optional BYOK (RAM Key + Consent + IP Masked)"| BYOK["6 Official HTTPS Providers"]
    FAST --> SOCGAME["SOC Detective (50 Cases, In-Memory Terminal)"]
    FAST --> KALI["Kali Linux Lab (50 Levels, In-Memory Shell)"]
    SOCGAME -.->|"Metadata-Only See It Live"| DET
    SOCGAME --> DB
    KALI --> DB
    FAST --> UI["React 19 + Vite 8 Console (CSP + Loopback CSRF)"]
```

*(Note: All user-facing titles and docs use **BaitScribe**. Legacy internal identifiers such as `SentinelEvent`, `SentinelSettings`, `X-Sentinel-Request`, `start_sentinelcloud.py`, and `storage/sentinelcloud.db` remain for compatibility.)*

---

## Quick Setup (Windows PowerShell)

**Verified environment:** Python `3.14.6`, Node.js `v26.3.0`, Windows PowerShell.

**Option A — One-command setup & launch:**
```powershell
.\setup_windows.ps1
.\start_windows.ps1
```

**Option B — Manual setup & test verification:**
```powershell
# 1. Create virtual environment and install pinned Python dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Install pinned dashboard packages, run frontend tests, and build static UI
Push-Location dashboard
npm ci
npm test -- --run
npm run build
Pop-Location

# 3. Run full backend test suite (215 tests) & dependency audits
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m pip_audit -r requirements.txt
Push-Location dashboard; npm audit; Pop-Location

# 4. Launch honeypots, continuous collector, and SOC Console on 127.0.0.1:8000
.\.venv\Scripts\python.exe start_sentinelcloud.py
```

*(For frontend hot-reload during development, run `.\start_windows.ps1 -Dev` and open `http://127.0.0.1:5173/`.)*

---

## Usage & Verification Commands

| Task | Command / URL | Notes |
|---|---|---|
| **Open SOC Console** | `http://127.0.0.1:8000/` | Loopback UI served with strict CSP &amp; CSRF guards |
| **Test Fake Login Portal** | `http://127.0.0.1:8080/login` | Shows live `3 attempts left` countdown; 3 failed logins trigger `brute_force` |
| **Run `<2-Min>` Live Demo Wave** | `.\.venv\Scripts\python.exe -m tests.attack_simulation.demo_live` | Fires 7 harmless attack types cleanly *(add `--self-contained` for isolated ports)* |
| **Run Precision / Recall Eval** | `.\.venv\Scripts\python.exe -m tests.attack_simulation.run_evaluation` | Writes Markdown &amp; JSON results in `sample_reports/`; leaves demo DB untouched |
| **Run Unseen Holdout Suite** | `.\.venv\Scripts\python.exe -m tests.attack_simulation.my_unseen_10` | Tests 5 unseen attacks + 5 tricky benign inputs |

---

## Demo Reset & Pre-Demo Checklist

**Simple Demo Reset:**
- **SOC data:** Click **Reset Demo** in the dashboard header → type `RESET_DEMO_DATA`, *or* run `.\.venv\Scripts\python.exe -m ai_service.demo_reset --clear-logs`.
- **Guest game progress:** Open **Detective** → **My Stats** → **PROGRESS FILE** → **Erase my data** → confirm.

**Pre-Demo Checklist:**
- [ ] Ports `8000`, `2222`, `8080`, `8081` free on `127.0.0.1`
- [ ] Fresh database & logs (reset above)
- [ ] Production UI built (`dashboard/dist/index.html` exists)
- [ ] **AI Settings** left OFF (optional — never paste keys on camera)
- [ ] Browser open at `http://127.0.0.1:8000/` (`100–125%` zoom)
- [ ] Backup demo GIFs & sample reports ready (`assets/`, `sample_reports/`) — full script in [docs/demo_script.md](docs/demo_script.md)

---

## Documentation & Sample Artifacts

| File | Description |
|---|---|
| **[docs/user_guide.md](docs/user_guide.md)** | Step-by-step new user guide: install, triggering probes, reading alerts, BYOK setup, and troubleshooting. |
| **[docs/design_document.md](docs/design_document.md)** | Full architecture (Phases 1–15), 16 guest SQLite privacy tables, heuristic score formulas, and tradeoffs. |
| **[docs/evaluation_summary.md](docs/evaluation_summary.md)** | Exact measured baseline BEFORE, AFTER, and UNSEEN evaluation results with small-dataset caveat. |
| **[docs/security_ethics.md](docs/security_ethics.md)** | Authorized lab boundaries, tunnel warning, CSP/CSRF rules, redaction, and BYOK invariants. |
| **[docs/security_review.md](docs/security_review.md)** | Phase 15/16 threat model, AST zero-shell proof, findings `F1`–`F8`, 28-route matrix, fuzzing & timing stats. |
| **[docs/known_limits.md](docs/known_limits.md)** | Plain-language summary of what BaitScribe can and cannot guarantee today. |
| **[docs/playtest_guide.md](docs/playtest_guide.md)** | Playtest kit for 3–5 testers (**status: not done yet** — no results recorded). |
| **[docs/demo_script.md](docs/demo_script.md)** | 3–5 min second-by-second script, 90s version, Plan B, demo reset, and screenshot/recording plan. |
| **[docs/pitch_kit.md](docs/pitch_kit.md)** | One-page pitch outline, 8-slide deck outline, and poster text block (no invented stats). |
| **[docs/judge_questions.md](docs/judge_questions.md)** | Honest short Q&amp;A covering heuristics vs ML, regex gaps, prompt injection, simulated shells, AI tools, and roadmap. |
| **[SECURITY.md](SECURITY.md)** | Supported localhost-only scope, no-tunnel rule, and vulnerability reporting instructions. |
| **[CONTRIBUTING.md](CONTRIBUTING.md)** | How to run tests, no-real-data rule, no-shell-in-games rule, and naming conventions. |
| **[LICENSE](LICENSE)** | MIT License. |
| **[sample_logs/demo_events_sample.jsonl](sample_logs/demo_events_sample.jsonl)** | Sample secret-redacted JSONL events (dummy data only). |
| **[sample_reports/sample_incident_report.md](sample_reports/sample_incident_report.md)** | Sample escaped incident report in Markdown (also available in JSON). |
| **[sample_reports/evaluation_report.md](sample_reports/evaluation_report.md)** | Raw Phase 7 before/after/unseen benchmark artifact. |

---

## Known Limitations & Transparency

- **Localhost only (`127.0.0.1`):** Strictly an isolated single-host educational &amp; demo lab with **no owner login** — never expose via a tunnel or reverse proxy.
- **Self-made synthetic dataset:** Evaluation results (`19/28` → `28/28`, `12/12` unseen, `0` benign FP) reflect controlled loopback scenarios and do **not** predict real-world internet detection accuracy. See [docs/evaluation_summary.md](docs/evaluation_summary.md).
- **Hand-picked heuristic confidence scores:** Scores (`0.05`–`0.99`) are deterministic weights labeled `heuristic_score`, **not** statistical probabilities.
- **Regex detection boundaries:** Multi-layer encodings beyond 2-pass URL decoding or novel prompt-injection phrasing without directive/suppression cues can bypass regex rules.
- **Public repo &amp; `UNVERIFIED` saves:** Answers and dummy Kali flags are public in Git (anti-spoiler UX, not cryptographic secrets). Edited/imported JSON saves are strictly **`UNVERIFIED`**.
- **No Isolation Forest / ML anomaly engine:** Intentionally excluded in favor of transparent, deterministic rules.
- **Untested / pending items:** Docker (omitted to preserve strict `127.0.0.1` binding), live local Ollama daemon, live human playtesting with 3–5 testers (**not done yet**), live Phase 14 AI Hints, and live keys for Anthropic, OpenAI, DeepSeek, and KIMI (all 6 providers pass mocked HTTP tests; Gemini &amp; NVIDIA model discovery and a live Gemini brief were verified locally). Full automated suites stand at **`215` backend Pytest** and **`19` frontend Vitest** tests passing; `pip-audit` and `npm audit` report **0 known vulnerabilities**. Interactive browser click-through of all 100 levels was not manually executed end to end (verified programmatically).
- **AI coding tools disclosure:** AI coding assistants were used during planning, implementation, testing, and documentation drafting, with final code, builds, security scans, and tests executed and verified locally.
