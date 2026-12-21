<p align="center">
  <img src="assets/baitscribe-logo.png" alt="BaitScribe Logo" width="148" />
</p>

<h1 align="center">BaitScribe</h1>

<p align="center">
  <strong>A lightweight, local-first honeypot trap, telemetry collector, explainable incident analyzer, and educational AI SOC console built for authorized labs on <code>127.0.0.1</code>.</strong>
</p>

<p align="center">
  <a href="docs/user_guide.md">New User Guide</a> &bull;
  <a href="docs/design_document.md">Architecture</a> &bull;
  <a href="docs/security_ethics.md">Security &amp; Ethics</a> &bull;
  <a href="docs/demo_script.md">Demo Script</a> &bull;
  <a href="docs/judge_questions.md">FAQ &amp; Limits</a>
</p>

> **Safety & Ethics Notice:** BaitScribe binds strictly to `127.0.0.1`, uses dummy decoy credentials only, never executes or fetches attacker input, redacts secrets before writing disk logs, enforces strict Content Security Policy + loopback origin/CSRF headers, and commits zero secrets or databases.

> **New to BaitScribe?** Read the step-by-step **[New User Guide](docs/user_guide.md)** to set up, send safe test probes, and explore the dashboard in minutes.

---

## The Problem

Cloud and self-hosted infrastructure is constantly probed by automated SSH credential stuffing, HTTP `.env`/admin scanners, SQL/command injection payloads, cloud metadata SSRF requests, and even adversarial text trying to fool AI log analyzers ("prompt injection"). Heavyweight honeypot stacks often require Docker clusters, Elasticsearch/OpenSearch, MinIO, and multiple GBs of extra RAM, making them impractical for lightweight laptops or rapid security demos.

**BaitScribe** solves this with a single Python + SQLite + React/Vite stack running comfortably in ~8 GB RAM with zero external cloud dependencies.

---

## Features

- **Three Loopback Honeypots (`honeypots/`):**
  - **SSH Honeypot (`asyncssh` on `127.0.0.1:2222`)**: Decoy `OpenSSH_8.9p1` banner, dummy-account-only login, Cowrie-style event metadata, hardcoded Linux shell replies (`whoami`, `id`, `pwd`, `ls`, `uname -a`, `cat /etc/passwd`), and offline `wget`/`curl` capture without touching the OS shell or network.
  - **HTTP Fake Login Portal (`127.0.0.1:8080`)**: Always-failing traps on `/`, `/login`, `/admin`, `/wp-login.php` with a live failed-attempt countdown (`3 attempts left before security lockout` → `0 attempts left`), decoy `/.env`, and catch-all scanner capture.
  - **Fake Cloud API (`127.0.0.1:8081`)**: `/api/v1/auth`, `/api/v1/users`, size-limited `/api/v1/upload` (hashes & discards bytes immediately), and decoy `/latest/meta-data/` trap.
- **Secret Redaction & FTS5 Collector (`collector/`, `storage/`):**
  - Two-pass scrubbing across SSH commands, URLs (`user:pass@`, path tokens), query strings, HTTP headers, and nested JSON payloads. Passwords/tokens are stored only as length + SHA-256 hashes.
  - Restart- and log-rotation-safe collector persisting validated `SentinelEvent` rows into SQLite + FTS5 (`storage/sentinelcloud.db`).
- **Explainable Rule Detection, MITRE ATT&CK / ATLAS & Guarded AI Summaries (`ai_service/`):**
  - Detects `brute_force` (`T1110`, configurable default `3` failed attempts within `15m`), `credential_stuffing` (`T1110.004`), `scanning` (`T1595`), `sql_injection` (`T1190`, including form-encoded login fields), `command_injection` (`T1059`), `path_traversal` (`T1083`), `metadata_probing` (`T1552.005`), `download_attempt` (`T1105`), `suspicious_upload` (`T1105`), and indirect `prompt_injection` (`AML.T0051.001`).
  - Uses deterministic templates by default; optional localhost-only Ollama or **optional BYOK (Bring Your Own Key) cloud summaries** in **AI Settings** support strictly 6 official providers (**Anthropic**, **OpenAI**, **DeepSeek**, **NVIDIA**, **KIMI**, **Gemini**). Endpoints are locked in code, keys stay in backend RAM only (never disk/DB/logs/errors/browser storage), per-provider consent is required before any contact, IPs are masked (`[MASKED_IP]`), and no provider can alter severity, type, confidence, or MITRE IDs.
   - Clicking **Generate AI Summary** inside a detection reveals a structured 5-part **AI Security Brief & Learning Breakdown** (*What Happened*, *Why It Triggered*, *Root Cause & Real-World Risk*, *How To Prevent It*, and *Key Security Learning Note*) validated against injection/XSS before persisting in SQLite.
- **Reporting, Prioritized Alerts & Visible Rate Limiting:**
  - Escaped incident reports in **JSON**, **Markdown**, and sandboxed **HTML** downloads (no PDF).
  - Deduplicated high/critical alerts prioritizing `critical` & standout `prompt_injection` (`AML.T0051.001`) while preserving normal per-IP rate limiting (`5` alerts / `15m`) — explicitly recording held-back detections in `rate_limited_detections` rather than dropping them silently.
  - Append-only analyst feedback (`true_positive`, `false_positive`, `reclassified`) and narrow, reversible suppressions.
- **SOC Command Dashboard (`dashboard/`):**
  - Dark-theme React 19 + Vite 8 console served directly from FastAPI (`http://127.0.0.1:8000/`) with Overview metrics, timeline, filtered/paginated Detections (+ optional **Generate AI Summary**), Report downloads, Alerts drawer + visible Rate-Limited section, Feedback/Suppressions, guided **AI Settings** BYOK setup, Safe Demo Reset (`RESET_DEMO_DATA`), and strict CSP + inert text XSS rendering.
- **Safe Attack Simulation & Before/After Evaluator (`tests/attack_simulation/`):**
  - Per-scenario isolated `127.0.0.1` test runner measuring TP/FN/FP, precision, recall, and event-to-alert latency across baseline, unseen holdout, and tricky benign scenarios, plus a `<2-minute` live demo wave (`demo_live.py`).

---

## Architecture

```mermaid
flowchart LR
    T["Simulated / Local Traffic (127.0.0.1 Only)"] --> SSH["SSH Honeypot (127.0.0.1:2222)"]
    T --> HTTP["HTTP Fake Login (127.0.0.1:8080)"]
    T --> API["Fake Cloud API (127.0.0.1:8081)"]

    SSH --> RED1["Secret Redaction & Size Cap"]
    HTTP --> RED1
    API --> RED1
    RED1 --> LOG["logs/events.jsonl (Gitignored, Rotating)"]

    LOG --> COL["LogCollector (Offset & Rotation Checkpoints)"]
    COL --> DB["SQLite + FTS5 (storage/sentinelcloud.db)"]

    DB --> DET["RuleDetector + Feature Extractor"]
    DET --> SUM["Deterministic Template / Optional Guarded Ollama"]
    SUM --> ALT["AlertManager (Priority Sort + Visible Rate-Limit Queue)"]
    DB --> FAST["FastAPI SOC API & Static Dashboard (127.0.0.1:8000)"]
    ALT --> FAST
    FAST -->|"Optional BYOK (RAM Key + Consent + IP Masked)"| BYOK["6 Official HTTPS Providers (Anthropic / OpenAI / DeepSeek / NVIDIA / KIMI / Gemini)"]
    FAST --> UI["React + Vite Dark SOC Console (CSP & Loopback CSRF)"]
```

---

## Packaging & Environment Status

- **Windows Setup & Start Scripts (Primary Supported Path):** Uses Python `3.14.6` (`.venv` pinned `requirements.txt`) and Node.js `v26.3.0` (`dashboard/package-lock.json` via `npm ci`). Verified with **94 backend tests (`pytest`)**, **9 frontend tests (`vitest`)**, and a clean Vite production build.
- **Docker Status:** Not included (`bind_host == "127.0.0.1"` enforcement intentionally stays loopback-only rather than relaxing to `0.0.0.0` for bridge networking). Containerized deployment is **untested**.
- **Ollama Status:** Disabled by default (`ollama_enabled = false`); guarded LLM parsing was verified via mocked callers, while live local Ollama daemon execution is **untested**.

---

## Clean Setup (Windows PowerShell)

**Option A — One-command setup & start:**
```powershell
.\setup_windows.ps1
.\start_windows.ps1
```

**Option B — Manual step-by-step setup (verified in a fresh clean folder):**
```powershell
# 1. Create and populate Python virtual environment
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

# 2. Install pinned frontend packages cleanly and build dashboard/dist/
Push-Location dashboard
npm ci
npm test
npm run build
Pop-Location

# 3. Run all automated backend tests
.\.venv\Scripts\python.exe -m pytest -v

# 4. Start honeypots, continuous collector, and SOC Dashboard (127.0.0.1 only)
.\.venv\Scripts\python.exe start_sentinelcloud.py
```

*(Optional Vite hot-reload dev mode during UI development: `.\start_windows.ps1 -Dev`, served at `http://127.0.0.1:5173/`.)*

---

## Usage

1. **Open SOC Dashboard:** `http://127.0.0.1:8000/`
2. **Run `<2-Minute` Live Demo Wave** (in a second PowerShell window while `start_sentinelcloud.py` is running):
   ```powershell
   .\.venv\Scripts\python.exe -m tests.attack_simulation.demo_live
   ```
   *(Or run self-contained on ephemeral ports: `.\.venv\Scripts\python.exe -m tests.attack_simulation.demo_live --self-contained --ssh-port 22230 --http-port 18280 --api-port 18281 --soc-api-port 18200`)*
3. **Run Full Attack Simulation & Precision/Recall Evaluation** (isolated temp DBs/logs; demo DB untouched):
   ```powershell
   .\.venv\Scripts\python.exe -m tests.attack_simulation.run_evaluation
   ```
   Outputs Markdown & JSON reports into `sample_reports/evaluation_report.md` and `sample_reports/evaluation_report.json` while keeping the original `evaluation_before_baseline.*` unchanged.
4. **Run the 10-Case Unseen Holdout Check:**
   ```powershell
   .\.venv\Scripts\python.exe -m tests.attack_simulation.my_unseen_10
   ```
5. **Optional BYOK Cloud Summaries (`AI Settings` tab in Dashboard):**
   - Open **AI Settings**, paste an API key (masked input — keys stay in backend RAM only and must be pasted again after restart), confirm or correct the detected provider, check the explicit per-provider cost/data consent box, click **Fetch Models** (or type a model ID manually), click **Test Connection** (sends no incident data), and **Save AI Settings**. Then inspect any detection in **Detections** and click **Generate AI Summary** to open the structured **AI Security Brief & Learning Breakdown**, or click **Remove Key** at any time to return to template-only mode.
6. **Documentation & Sample Artifacts (Dummy Data Only):**
   - **[New User Guide](docs/user_guide.md)** *(Start here for step-by-step usage)*
   - [sample_logs/demo_events_sample.jsonl](sample_logs/demo_events_sample.jsonl)
   - [sample_reports/sample_incident_report.md](sample_reports/sample_incident_report.md) & [sample_reports/sample_incident_report.json](sample_reports/sample_incident_report.json)
   - [docs/design_document.md](docs/design_document.md)
   - [docs/security_ethics.md](docs/security_ethics.md)
   - [docs/demo_script.md](docs/demo_script.md)
   - [docs/judge_questions.md](docs/judge_questions.md)

---

## Known Limitations & Disclosure

- **Localhost only (`127.0.0.1`):** Designed strictly as a single-host sandboxed lab, not an internet-facing sensor.
- **Self-made synthetic evaluation dataset:** Evaluation metrics reflect controlled loopback scenarios authored within this repo and do **not** predict real-world internet detection rates.
- **Hand-picked heuristic confidence scores:** Confidence numbers (`0.05`–`0.99`) are heuristic weights labeled `heuristic_score`, **not** calibrated statistical probabilities.
- **Regex detection limits:** Multi-stage/novel encodings beyond 2-pass URL decoding or semantic prompt-injection paraphrases without directive/suppression phrasing can bypass rules.
- **No Isolation Forest / ML anomaly detector:** Intentionally excluded in favor of deterministic, explainable rules and evidence-backed triggers.
- **External runtime verification status:** Docker and a live local Ollama daemon remain **untested**. For the 6 BYOK providers, all 6 are verified with automated HTTP transport mocks; live model discovery was verified against **Google Gemini** and **NVIDIA NIM** (slow cold-starting NIM models adhere to the strict `12.0s` non-retrying timeout), live structured brief generation was verified with **Google Gemini**, and **Anthropic**, **OpenAI**, **DeepSeek**, and **KIMI** remain tested with mocks only unless supplied a runtime key.
- **AI coding tools disclosure:** AI coding assistants were used during planning, implementation, test authoring, and documentation drafting, with behaviors verified locally by automated tests (`94` pytest, `9` vitest) and Vite production builds.
