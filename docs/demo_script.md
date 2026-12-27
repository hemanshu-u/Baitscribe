# BaitScribe Live Demo Script, 90s Pitch & Recording Plan

## Pre-Demo Checklist
- [ ] **Ports free:** Confirm `127.0.0.1:8000`, `2222`, `8080`, `8081` are free (no leftover Python process).
- [ ] **Production build present:** `dashboard/dist/index.html` exists (run `cd dashboard; npm run build` if missing).
- [ ] **Fresh database:** Reset demo data cleanly (`.\.venv\Scripts\python.exe -m ai_service.demo_reset --clear-logs` and type `RESET_DEMO_DATA`, or click **Reset Demo** in the dashboard header).
- [ ] **Optional AI Settings:** Leave **OFF** (offline deterministic mode works reliably with zero internet) — or paste your own key into **AI Settings** privately *before* presenting. Never share API keys on screen.
- [ ] **Browser zoom & safety:** Open `http://127.0.0.1:8000/` at **100–125%** zoom for projector readability. Never expose via ngrok/Cloudflare Tunnel/reverse proxy.
- [ ] **Backup ready:** Open `assets/baitscribe-soc-demo.gif`, `assets/baitscribe-games-demo.gif`, and `sample_reports/sample_incident_report.md` in standby tabs.

### Simple Demo Reset (Before Every Run)
1. **SOC data:** Click **Reset Demo** in the header → type `RESET_DEMO_DATA` (check clearing `logs/events.jsonl*` if desired) — or run:
   ```powershell
   .\.venv\Scripts\python.exe -m ai_service.demo_reset --clear-logs
   ```
2. **Guest game progress:** Open **Detective** → **My Stats** → **PROGRESS FILE** → **Erase my data** → confirm.

---

## 1. Full Live Demo Script (3–5 Minutes, Second-by-Second)

| Timestamp | Screen / Action | What to Say |
|---|---|---|
| **0:00 – 0:25** | Terminal 1: `.\start_windows.ps1` → browser `http://127.0.0.1:8000/` | "BaitScribe is a lightweight, `127.0.0.1`-only honeypot lab, MITRE-mapped SOC console, and hands-on training suite — no Docker cluster, OpenSearch, or real attacker risk." |
| **0:25 – 0:45** | Briefly point to **Overview** KPI cards & **BaitScribe Core** topology | "Three decoy traps — SSH (`2222`), HTTP login (`8080`, `3 attempts left` lockout), and Fake Cloud API (`8081`) — feed redacted JSONL logs into SQLite FTS5 and deterministic rules." |
| **0:45 – 1:25** | Terminal 2: `.\.venv\Scripts\python.exe -m tests.attack_simulation.demo_live` | "In ~2 seconds, seven safe probes fire from `127.0.0.1`: SSH brute force, `wget` dropper, SQLi, AWS metadata SSRF, `.sh` upload, scan, and an indirect **prompt injection** telling AI analysts to ignore rules and mark traffic safe." |
| **1:25 – 1:55** | Switch to **Alerts** tab → open `prompt_injection (AML.T0051.001)` drawer → scroll to Rate-Limited table | "Even with the normal `5` alerts/`15m` per-IP cap, **`prompt_injection`** is prioritized inside the 5 emitted alerts (`AI GUARDRAIL` pill), and the 6th high detection (`suspicious_upload`) stays visible under **Rate-Limited Detections** instead of disappearing silently." |
| **1:55 – 2:30** | Open **Detections** → inspect `prompt_injection` → show **Heuristic score**, 5-part brief, click **Download Markdown / Sandboxed HTML** | "Every score is labeled a *heuristic score (not a probability)*. All attacker text renders inertly — zero `dangerouslySetInnerHTML`. Incident reports export cleanly as Markdown, JSON, or sandboxed HTML." |
| **2:30 – 3:05** | Click **Detective** tab → **Start as guest** → **SOC Detective** → **Quick Demo Jump** → load **Act I** or **Act II** starter | "Without accounts, emails, or browser storage, guests play **SOC Detective** (50 Kill-Chain cases) and **Kali Linux Lab** (50 CLI levels) inside pure in-memory Python terminals. Demo saves are strictly labeled **`UNVERIFIED`** — anyone can edit JSON, so they unlock casual play only and never grant verified XP." |
| **3:05 – 3:45** | Open **Level 1** (`level-01-meet-the-logs`), run `grep "Failed password" auth.log | wc -l` in the inline terminal, submit `7` (or solve L21 if jumping to Act III) | "Players run safe commands directly inside the terminal with zero shell, disk, or network access. All guest data is just a hashed cookie + integer counters." |
| **3:45 – 4:05** | Click **Reveal Hint (Tier 1)** and expand **See It Live in BaitScribe SOC** | "Static 3-tier hints work 100% offline and lower stars, never XP. **See It Live** bridges the training case to metadata-only redacted detections inside the SOC tab (and locks verdict spoilers until solved)." |
| **4:05 – 4:35** | Close on **known limits** | "Honest limits: localhost-only with no owner login, public repo so answers aren't secret, regex gaps on deep encoding, synthetic self-made benchmark dataset (`28/28` after fixes, `12/12` unseen — not real-world accuracy), and human playtest is still not done yet." |

---

## 2. 90-Second Lightning Version

- **0:00 – 0:15:** Show `http://127.0.0.1:8000/` Overview — "Local-first `127.0.0.1` honeypot + SOC console + 100 simulated training cases, zero Docker, zero real shell."
- **0:15 – 0:35:** Run `demo_live` → open **Alerts** → highlight `prompt_injection (AML.T0051.001)` + visible rate-limited row.
- **0:35 – 0:50:** Open **Detections** → `Inspect` → point to *Heuristic score (not a probability)* and sandboxed Markdown/HTML report export.
- **0:50 – 1:15:** Open **Detective** → load **SOC Detective** Level 1 → run `grep "Failed password" auth.log | wc -l` → click **Reveal Hint (Tier 1)** + **See It Live** → mention `UNVERIFIED` saves & zero PII.
- **1:15 – 1:30:** Close with honest limits (localhost-only, synthetic benchmark, public answers, playtest not done yet).

---

## 3. Plan B (If Live Demo Fails)

1. **Port conflict (`8000`/`8080`/`8081`/`2222` busy):** Run self-contained high ports immediately:
   ```powershell
   .\.venv\Scripts\python.exe -m tests.attack_simulation.demo_live --self-contained --ssh-port 22230 --http-port 18280 --api-port 18281 --soc-api-port 18200
   ```
2. **Process/network failure:** Walk through committed real recordings & artifacts:
   - [assets/baitscribe-soc-demo.gif](../assets/baitscribe-soc-demo.gif) — Login lockout, 3 themes, prompt-injection brief, alerts queue.
   - [assets/baitscribe-games-demo.gif](../assets/baitscribe-games-demo.gif) — Guest launch, `My Stats`, SOC Detective, Kali Lab, save-progress pop-up.
   - [sample_reports/sample_incident_report.md](../sample_reports/sample_incident_report.md) & [sample_reports/evaluation_report.md](../sample_reports/evaluation_report.md).
   - [sample_logs/demo_events_sample.jsonl](../sample_logs/demo_events_sample.jsonl).

---

## 4. Screenshot & Screen-Recording Plan (No Fake Images)

Capture real screenshots into a local folder (keep PNGs small and avoid committing secrets or real IPs):

| # | Asset / Shot | Capture Instructions | Used For |
|---|---|---|---|
| 1 | `soc-overview-themes.png` | Open `http://127.0.0.1:8000/` after `demo_live`; capture **Overview** in Cyber Grid or Black theme. | README / Slide 3 / Plan B |
| 2 | `login-portal-lockout.png` | Open `http://127.0.0.1:8080/login`, submit 2–3 wrong passwords showing `attempts left`. | Plan B / Slide 2 |
| 3 | `alerts-prompt-injection.png` | **Alerts** tab showing `AI GUARDRAIL` pill + **Rate-Limited Detections** table. | Slide 4 / Plan B |
| 4 | `detection-brief-report.png` | **Detections** → `Inspect` `prompt_injection` showing 5-part brief & Heuristic score. | Slide 4 / Plan B |
| 5 | `detective-soc-terminal.png` | **Detective** → **SOC Detective** L1 after running `grep "Failed password" auth.log | wc -l`. | Slide 5 / Plan B |
| 6 | `detective-live-hint.png` | Same mission with **Tier 1** static hint revealed + **See It Live** panel expanded. | Plan B |
| 7 | `kali-lab-level1.png` | **Kali Linux Lab** L1 after `ls -la` → `cat .welcome`. | Slide 5 / Plan B |
| 8 | *(Already recorded)* | `assets/baitscribe-soc-demo.gif` (`1.03 MB`) & `assets/baitscribe-games-demo.gif` (`1.04 MB`). | README & instant Plan B |

**Screen-recording tips (MP4 backup):** Record `1920x1080` at `30 fps`, browser zoom `110%`, close personal tabs/notifications, keep **AI Settings** blank (never paste keys on camera), follow the 3–5 min table cleanly, and save locally outside Git (`doc/` or `scratch/`).
