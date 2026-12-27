# BaitScribe — Judge Questions & Honest Short Answers

**1. Why no machine learning (Isolation Forest / deep classifiers)?**  
Deterministic MITRE ATT&CK / ATLAS rules run on CPU in ~8 GB RAM, start instantly, need no training dataset, and cite exact auditable evidence IDs. Isolation Forest was intentionally skipped so defenders always see *why* an alert fired.

**2. How are confidence scores chosen? Are they probabilities?**  
No. They are **hand-picked heuristic scores** (`0.05`–`0.99`, labeled `"Heuristic score (not a probability)"` in JSON and UI) combining rule specificity with corroborating cues such as fast bursts or sensitive file targets (`/etc/passwd`, IAM paths).

**3. What are your regex limits?**  
Two-pass URL decoding, SQL `/*...*/` collapse, and `$IFS` normalization catch common evasions, **but** deeply nested encodings (3+ layers), semantic paraphrases of prompt injection without override/suppression terms, and slow distributed multi-IP scans outside the 15-minute window remain documented gaps.

**4. How does prompt-injection defense work — and what are its limits?**  
Traffic payloads are redacted, stripped of delimiters/scripts, truncated, and fenced inside `<UNTRUSTED_EVIDENCE_DATA>`. Guard checks reject override/script/dismissive LLM replies and revert to deterministic templates, and the LLM can never alter detection type, severity, confidence, or MITRE ID. **Limit:** If an LLM subtly paraphrases safe-sounding prose without forbidden cues, humans still treat AI text as advisory only.

**5. Why are the SOC Detective and Kali Linux Lab terminals simulated?**  
So anyone can safely run commands (`grep`, `cut`, `base64`, `sudo su -`, etc.) inside a browser with zero risk to the laptop. AST tests prove `game/` contains zero `subprocess`, `os`, `shlex`, `pathlib`, `socket`, `open`, `eval`, `exec`, or terminal `re`. **Limit:** Subtle flags may differ from GNU coreutils on real Kali Linux.

**6. What is "unverified progress"?**  
Guests save backups as plain JSON (no accounts or emails). Because anyone can edit JSON in Notepad, imported progress files and built-in Act demo saves are stored in separate SQLite tables, labeled **`UNVERIFIED`** everywhere, unlock levels for casual play only, and **never** grant verified XP or overwrite verified solves.

**7. Why are answers in a public GitHub repo acceptable?**  
BaitScribe is an educational tool, not a proctored exam platform. Keeping answers in backend-only modules (`game/answer_key.py`, `game/kali_lab.py`, `game/kali_levels_ext.py`) prevents accidental spoilers in API responses, logs, and the compiled frontend bundle — it is explicitly documented as **anti-spoiler UX, not cryptographic secrecy**.

**8. What does the optional AI see — and never see?**  
- **SOC Incident Summaries (`AI Settings`):** Sees redacted, `[MASKED_IP]`-anonymized evidence inside `<UNTRUSTED_EVIDENCE_DATA>`. Never sees plaintext passwords, API keys, raw IPs, or tool access.
- **SOC Detective AI Hints:** Sees only mission story, task, allowed command names, already-revealed static hint tiers, and the sanitized `<=300`-char question. **Never sees** virtual logs, terminal outputs, choice options, ordered-list choices, `_ANSWER_KEY`, XP/stars, session IDs, or non-story IPs.
- **Provider list (all 6 official HTTPS providers, RAM-only keys, off by default):** **Anthropic**, **OpenAI**, **DeepSeek**, **NVIDIA (NIM)**, **KIMI (Moonshot AI)** *(3 fixed endpoint tiers: `global` `api.moonshot.ai`, `china` `api.moonshot.cn`, `coding` `api.kimi.com/coding`)*, and **Google Gemini**.

**9. What stops XSS, CSRF, or tunnel exposure?**  
React renders all attacker/game text as inert plain text (`0` `dangerouslySetInnerHTML`), strict CSP blocks external scripts/frames (`script-src 'self'`, `frame-ancestors 'none'`), and `LoopbackSecurityMiddleware` enforces loopback `Host` (rejecting duplicate `Host` and tunnel domains with `403`), `Origin`, and `X-Sentinel-Request: 1`. Because **AI Settings** and **Reset Demo** have no owner login, **never expose BaitScribe through a tunnel or reverse proxy**.

**10. What is untested right now?**  
- **Live paid LLM calls** for Phase 14 AI Hints and live calls for Anthropic, OpenAI, DeepSeek, and KIMI (mock-tested cleanly; Gemini & NVIDIA model discovery and a live Gemini SOC brief were tested earlier).
- **Human playtest** with 3–5 external testers (**not done yet**; `docs/playtest_guide.md` is ready).
- **Live Ollama daemon & Docker** (Docker intentionally omitted to preserve strict `127.0.0.1` binding).
- **Manual click-through of all 100 levels** in a live browser (verified via automated walkthrough/unit tests).

**11. What would you build next?**  
Run the 3–5 tester playtest and tighten confusing missions; add real auth/HTTPS/container sandboxing if ever targeting classroom multi-user hosting; add optional multi-layer decoder rules and benchmark on a larger anonymized public dataset (e.g., Cowrie/CIC samples); and re-check live key flows for all 6 BYOK providers.

**12. How did you use AI tools?**  
AI coding assistants helped draft architecture, implementation, tests, and documentation, while every command, test suite, security scan, evaluation benchmark, demo GIF capture, and build check was executed and verified locally in this repository.

**13. Why do some internal files still say `SentinelCloud` or `X-Sentinel-Request`?**  
The project was originally named SentinelCloud before rebranding to **BaitScribe**. All user-facing titles, UI text, and docs use **BaitScribe**, while internal identifiers (`SentinelEvent`, `SentinelSettings`, `X-Sentinel-Request`, `start_sentinelcloud.py`, `storage/sentinelcloud.db`) stay unchanged to keep configs and tests clean.
