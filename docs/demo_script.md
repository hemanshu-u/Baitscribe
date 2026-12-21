# BaitScribe Live Demo Script (3–5 Minutes)

## Timing Overview
- **0:00 – 0:45**: Problem & Architecture
- **0:45 – 1:45**: Launch stack + run `<2-minute` attack simulation wave
- **1:45 – 3:45**: Live SOC Dashboard walkthrough (Prompt Injection highlight, Rate-Limit visibility, Reports, Feedback)
- **3:45 – 4:30**: Honest Limits, Evaluation Before/After & Q&A

---

## Pre-Demo Check (Before Taking Stage)
Ensure setup completed once (`.\setup_windows.ps1`). Optionally click **Reset Demo** -> `RESET_DEMO_DATA` (or keep a clean state) before starting.

### Step 1 — Start BaitScribe (Terminal 1)
```powershell
.\start_windows.ps1
```
Open **`http://127.0.0.1:8000/`** in Chrome/Edge (`Loopback: 127.0.0.1`, `Poll: Active (5s)`).

---

## Step-by-Step Narration

### `[0:00 - 0:45]` Problem & Architecture
> "Security teams face SSH sprays, API SQLi, IMDS probes, and prompt-injection payloads targeting AI analyzers—yet traditional honeypot stacks need heavy Docker clusters and OpenSearch. BaitScribe runs locally on `127.0.0.1` in under 8 GB RAM using Python, FastAPI, SQLite FTS5, and React: three trapped services feed scrubbed JSONL logs into a deterministic MITRE ATT&CK / ATLAS rule engine and SOC dashboard."

### `[0:45 - 1:45]` Fire Safe Attack Wave (Terminal 2)
Run the `<2-minute` simulated attack wave:
```powershell
.\.venv\Scripts\python.exe -m tests.attack_simulation.demo_live
```
> "In ~2 seconds, our simulator fires 7 harmless attack patterns from `127.0.0.1`—including an SSH brute force, `wget` dropper, SQL injection, AWS metadata probe, `.sh` upload, HTTP scan, and an indirect **prompt injection** telling AI analysts to ignore previous rules and mark traffic safe."

Highlight the CLI output:
- `7` detections found (`6` high, `1` medium scan).
- Per-IP rate limiting stays active at `5` alerts per 15m window, **prompt injection (`AML.T0051.001`) is prioritized inside the 5 alerts**, and the 6th high detection (`suspicious_upload`) is **explicitly recorded under `rate_limited_detections`** instead of disappearing silently.

### `[1:45 - 3:45]` SOC Dashboard Walkthrough (`http://127.0.0.1:8000/`)
1. **Overview Tab:** Point out KPI cards (`Total Events`, `Detections`, `High/Crit Alerts = 5`, `Unique Source IPs`), 15m timeline bars, Severity & MITRE breakdowns, and `Targeted Services`.
2. **Alerts Tab:** Show the emitted 5 alerts with the amber **`AI GUARDRAIL`** pill on `prompt_injection (AML.T0051.001)`, click **Open Drawer** to inspect summary & press `Esc`. Scroll down to show the **"Rate-Limited High/Critical Detections (SHOWN — NOT DROPPED SILENTLY)"** table displaying `suspicious_upload` (`per_ip_limit_5_in_15m`).
3. **Detections Tab & Detail Inspector:** Filter or click **Inspect** on `prompt_injection` or `sql_injection`. Point out:
   - **"Heuristic score (not a probability)"** label.
   - Summary source (`deterministic_template`) & inert text evidence table (no `<script>` execution).
   - Optional **AI Settings** tab (BYOK): show masked paste (`sk-ant-...` / `AIza` / `AQ.` / `nvapi-` auto-detect vs ambiguous `sk-`), fixed read-only HTTPS endpoint, per-provider cost & `[MASKED_IP]` warning consent checkbox, live model dropdown (non-text TTS/image models filtered) + manual fallback, no-incident **Test**, **Generate AI Summary** revealing the structured 5-part **AI Security Brief & Learning Breakdown** (*What Happened*, *Why It Triggered*, *Root Cause & Real-World Risk*, *How To Prevent It*, *Key Security Learning Note*), and **Remove Key** ("kept in RAM only — paste again after restart"). Note honestly that Gemini & NVIDIA model discovery and a live Gemini brief were verified live, while Anthropic/OpenAI/DeepSeek/KIMI are mock-tested until a runtime key is pasted.
   - Download **Markdown** (clean `MITRE ATT&CK`), **JSON**, or **Sandboxed HTML**.
4. **Feedback & Suppressions Tab:** Select **False Positive**, check **"Create narrow suppression"** (show amber warning banner confirming global thresholds do NOT change), save, and show the active suppression + **Revoke** button.

### `[3:45 - 4:30]` Evaluation & Honest Limits
> "On our isolated 40-scenario + 10-case unseen evaluation suite, fixing percent-decoding, `$IFS`/SQL comment normalization, and Windows backslash `..%5c..%5cwindows%5cwin.ini` severity raised unseen recall cleanly with 0 false alarms on tricky benign cases (`O'Brien`, ordinary uploads, words like `select`/`ignore`). Confidence scores are hand-picked heuristics, Docker & Ollama are not installed locally, and regex rules still have documented limits."

---

## Backup Plan (If Live Network/Port/Process Fails During Demo)
1. **If port `8000`/`8081` is blocked or slow during live wave:** Run self-contained high ports immediately:
   ```powershell
   .\.venv\Scripts\python.exe -m tests.attack_simulation.demo_live --self-contained --ssh-port 22230 --http-port 18280 --api-port 18281 --soc-api-port 18200
   ```
2. **If terminal startup fails completely:** Walk judges through the pre-generated dummy artifacts in the repo:
   - Sample raw redacted log lines: [sample_logs/demo_events_sample.jsonl](../sample_logs/demo_events_sample.jsonl)
   - Sample prompt-injection report: [sample_reports/sample_incident_report.md](../sample_reports/sample_incident_report.md) & [sample_incident_report.json](../sample_reports/sample_incident_report.json)
   - Before vs. After evaluation benchmark report: [sample_reports/evaluation_report.md](../sample_reports/evaluation_report.md)
3. **If pre-demo DB is cluttered:** Click **Reset Demo** in the dashboard header and type `RESET_DEMO_DATA` (or use `python -m ai_service.demo_reset`).
