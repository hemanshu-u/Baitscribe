# BaitScribe — Pitch Outline, Slide Deck (8 Slides) & Poster Block

> **Data Integrity Notice:** Every number below comes strictly from committed repository artifacts (`sample_reports/`, `tests/`, `docs/`). Zero user counts, accuracy claims on real internet traffic, or invented statistics are included.

---

## 1. One-Page Pitch Outline

- **Problem:** Learning SOC triage, honeypot analysis, and CLI investigation usually requires heavy Docker clusters, OpenSearch, or risky real shells — making hands-on defense hard on ordinary laptops. Meanwhile, naive AI log analyzers are vulnerable to indirect prompt injection inside untrusted traffic.
- **Solution:** **BaitScribe** is a single-laptop, `127.0.0.1`-only Python + SQLite FTS5 + React stack combining: (1) 3 decoy traps (SSH, HTTP login with `3 attempts left` lockout, Fake Cloud API), (2) secret-redacted deterministic MITRE ATT&CK / ATLAS rules + visible rate-limit queue + sandboxed reports, (3) optional RAM-only BYOK AI learning briefs (6 official providers, off by default), and (4) 100 safe in-memory training cases (**SOC Detective** 50 + **Kali Linux Lab** 50).
- **What Is Novel:** Combines a **working local honeypot + prompt-injection-aware SOC console** directly with **zero-shell simulated training labs** bridged by metadata-only **`See It Live`** links, keeping zero accounts, zero browser storage, and honest **`UNVERIFIED`** import rules.
- **Safety:** Strictly `127.0.0.1`, AST-verified zero shell/disk/network calls inside `game/`, two-pass secret redaction, inert plain-text React rendering (`0` `dangerouslySetInnerHTML`), strict CSP + `Host`/`Origin`/`X-Sentinel-Request: 1` (rejecting tunnel domains & duplicate headers with `403`), `20,000`-command fuzz tested, `pip-audit` & `npm audit` clean.
- **Results (Honest Limits Included):** On BaitScribe's own small synthetic localhost dataset (`28` baseline + `12` unseen scenarios), rule fixes raised recall from `14/23` (`0.6087`) to `23/23` (`1.0000`) and caught `10/10` unseen attacks with `0` benign false alarms. *Warning: small self-made dataset — not a real-world IDS accuracy claim.*
- **Next Steps:** Run human playtest with 3–5 testers (`docs/playtest_guide.md`), test live keys across the remaining 4 mock-tested BYOK providers, benchmark against anonymized external datasets, and design auth/HTTPS/container sandboxing before any multi-user deployment.

---

## 2. Slide Deck Outline (8 Slides Max)

1. **Title:** *BaitScribe — Local-First Honeypot, AI-Guarded SOC Console & Safe Training Labs* (`127.0.0.1`, MIT License, Python + FastAPI + SQLite FTS5 + React).
2. **The Problem:** Heavy SIEM stacks (`Docker`/`OpenSearch`), unsafe live shells for beginners, and prompt injection hidden inside untrusted logs.
3. **Architecture (1 Diagram):** Reuse the README Mermaid flow: 3 decoy traps → secret redactor → SQLite FTS5 → MITRE rules → alerts/reports/optional BYOK → React console + **SOC Detective** & **Kali Linux Lab**.
4. **Defensive SOC & Prompt-Injection Guardrails:** Show `prompt_injection (AML.T0051.001)` prioritized under `5/15m` cap + visible rate-limited row + `<UNTRUSTED_EVIDENCE_DATA>` + `[MASKED_IP]` + heuristic score label.
5. **100 Safe In-Memory Training Cases:** **SOC Detective** (`50` Kill-Chain cases) + **Kali Linux Lab** (`50` CLI levels), `See It Live` metadata-only links, static 3-tier hints, `UNVERIFIED` JSON progress backups, optional guarded AI hints.
6. **Security Verification:** AST zero-shell proof, `20,000`-command fuzzing (`0.20 MB` peak), `1.62 ms` answer timing median delta, 28-route access-control matrix (incl. tunnel `Host` → `403`), `pip-audit` & `npm audit` = `0` vulns, `0` secrets in Git history.
7. **Evaluation Results (With Honest Caveats):** Table showing `19/28` (`0.6087` recall) → `28/28` (`1.0000`) → `12/12` unseen (`1.0000`), `0` benign FP — *small self-made localhost dataset only*.
8. **Honest Limits & Next Steps:** Localhost only (never tunnel/proxy), public repo answers aren't secret, regex gaps, live tests/playtest still pending, and roadmap.

---

## 3. Poster Text Block

> **BaitScribe: Safe, Local-First Cyber Defense & Training on One Laptop**
>
> **Problem:** Real honeypots and SOC stacks are heavy to run safely on student laptops, while LLM log analyzers are vulnerable to indirect prompt injection.
>
> **What We Built:** BaitScribe runs entirely on `127.0.0.1` (Python, FastAPI, SQLite FTS5, React 19). Three decoy traps (SSH, HTTP login with 3-attempt lockout, Fake Cloud API) scrub secrets before writing JSONL logs, map attacks to 10 MITRE ATT&CK / ATLAS rules, prioritize `prompt_injection` (`AML.T0051.001`) while keeping rate-limited detections visible, export sandboxed Markdown/JSON/HTML reports, and offer optional RAM-only BYOK AI briefs (6 providers, off by default). Two pure in-memory labs — **SOC Detective** (`50` log cases) and **Kali Linux Lab** (`50` CLI levels) — let learners investigate safely with zero OS shell, zero accounts, and zero browser storage.
>
> **Verification & Honest Limits:** Automated tests cover the full stack, AST sandbox isolation, `20,000`-command fuzzing, 28-route `Host`/`Origin`/CSRF checks, and clean `pip-audit` / `npm audit` scans. On our small self-made localhost benchmark, recall improved from `14/23` (`60.9%`) to `23/23` (`100%`) plus `10/10` unseen attacks with `0` benign false alarms. *Limitations:* synthetic localhost dataset only (not real-world IDS accuracy), heuristic scores (not probabilities), public-repo answers are not secret, localhost-only (never expose via tunnels), and 3–5 tester human playtest is not yet complete.
>
> **License:** MIT | **Stack:** Python `3.14` • FastAPI • SQLite FTS5 • React `19` • Vite `8`
