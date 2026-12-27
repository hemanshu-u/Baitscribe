# BaitScribe — Known Limits (Plain Language)

This page explains clearly what BaitScribe **can** and **cannot** guarantee today, so judges, educators, and playtesters can evaluate it accurately.

---

### 1. Answers Are Not Secret (Public Repository)
BaitScribe's source code is public on GitHub. Anyone can open `game/answer_key.py`, `game/kali_lab.py`, or `game/kali_levels_ext.py` and read the answers or dummy lab passwords. Keeping answers out of API responses, hints, logs, and the compiled web bundle is purely an **anti-spoiler feature** for honest learners — not cryptographic secrecy.

### 2. Exported Progress Files Can Be Edited (`UNVERIFIED`)
Guest progress backups are plain JSON files so students can download and restore them without creating accounts. Anyone can edit a JSON file in Notepad before uploading it. BaitScribe defends against this by validating structure strictly and marking **all** imported progress and demo saves as **`UNVERIFIED`** (casual play only — never counted as verified XP or overwriting verified solves).

### 3. AI Hints Cannot Block Every Conceptual Clue
When the lab owner turns on an optional BYOK AI provider, BaitScribe strips logs/answers/options from the prompt and checks model replies against known answer strings, defanged/encoded forms, numbers, translated number words, and choice phrases. However, **no filter can stop a general-purpose AI model from sharing general cybersecurity knowledge that helps narrow down a choice question.**

### 4. Designed for Localhost / Single Trusted Owner — Never Expose Through a Tunnel
BaitScribe binds strictly to `127.0.0.1` and has **no owner login or user accounts** on **AI Settings** or **Reset Demo**. Never expose it via ngrok, Cloudflare Tunnel, localtunnel, or a reverse proxy. Exposing it publicly on the internet would require:
- HTTPS / reverse proxy termination,
- real authentication & per-user abuse quotas,
- a shared-key budget and rate-limiting gateway for any hosted AI hints, and
- stronger OS/container/VM isolation for any multi-user deployment.

### 5. Local Simulated Terminals Are Not Real Linux Shells
Both **SOC Detective** and **Kali Linux Lab** run pure in-memory Python simulations with fixed virtual files and zero real OS shell, disk, or network access. That makes them completely safe on any laptop, though subtle flags or full GNU coreutils behaviors may differ from a real Kali Linux machine.

### 6. Automated Heuristic Scores & Synthetic Labs
SOC detection confidence values (`0.05–0.99`) are hand-picked **heuristic scores**, not statistical probabilities. Detection benchmarks come from synthetic local scenarios created for this repo and do not claim production enterprise IDS accuracy.

### 7. Dependency & Live Testing Gaps
- **`pip-audit -r requirements.txt` (`pip-audit 2.10.1`):** **`No known vulnerabilities found`**.
- **`npm audit`:** **`found 0 vulnerabilities`** across `118` packages.
- **Commercial AI APIs:** All 6 providers (**Anthropic**, **OpenAI**, **DeepSeek**, **NVIDIA (NIM)**, **KIMI (Moonshot AI)** with `global`/`china`/`coding` tiers, and **Google Gemini**) pass mocked HTTP tests. Gemini and NVIDIA model discovery and a live Gemini SOC brief were verified locally earlier; **Anthropic, OpenAI, DeepSeek, KIMI**, and **live Phase 14 AI Hints** remain mock-tested only.
- **Playtest Feedback:** **Not done yet** — `docs/playtest_guide.md` is ready for 3–5 human testers; zero human playtest results have been collected or invented.
- **Docker & Live Ollama:** Untested locally (Docker intentionally omitted to preserve strict `127.0.0.1` binding).

### 8. Local Files & Internal Naming Note
- A local quantized model file (`Phi-3-mini-4k-instruct-q4.gguf`, `2282.36 MB`) exists in the developer working directory only; it is **gitignored (`*.gguf`)** and never committed to GitHub.
- `dashboard/src/assets/baitscribe-logo.png` duplicates `assets/baitscribe-logo.png` (`1043.27 KB` each) so Vite bundles the logo directly into the offline app; demo GIFs are `1051.1 KB` and `1067.9 KB` (`assets/`).
- User-facing text uses **BaitScribe**. Legacy internal identifiers (`SentinelEvent`, `SentinelSettings`, `X-Sentinel-Request`, `start_sentinelcloud.py`, `storage/sentinelcloud.db`) stay unchanged for compatibility.
