# BaitScribe — Likely Judge Questions & Honest Short Answers

**1. Why use regex/deterministic rules instead of Machine Learning (Isolation Forest / deep classifiers)?**  
Deterministic rules with MITRE ATT&CK / ATLAS mappings are lightweight (~8 GB RAM, CPU-only, instant startup), reproducible across runs, and produce exact auditable evidence IDs without needing training datasets or risking opaque black-box false positives in a small lab. Isolation Forest was intentionally skipped.

**2. Are your confidence numbers real calibrated probabilities?**  
No. They are **hand-picked heuristic scores** (labeled `"Heuristic score (not a probability)"` in both JSON models and the React UI) reflecting rule specificity and corroborating signals (such as burst speed or targeting sensitive OS files).

**3. Can attackers bypass your regex detection rules?**  
Yes. Regex + 2-pass URL normalization catch many common obfuscations (`/**/`, `$IFS`, double percent-encoding, `..%5cwindows%5cwin.ini`), but deeply nested encodings, semantic paraphrasing of prompt injections without override/suppression terms, or slow distributed probes across multiple IPs outside the 15-minute window remain documented gaps.

**4. How do you stop prompt injection inside logs from hijacking your AI summary?**  
Attacker payloads are redacted, stripped of delimiters/scripts, truncated (`max_llm_evidence_chars`), and wrapped inside `<UNTRUSTED_EVIDENCE_DATA>`. Even if a hijacked LLM returns `"severity: low"` or `"safe"`, `DetectionSummarizer` rejects override/script outputs back to deterministic templates, and the LLM can **never** alter detection type, severity, confidence, or MITRE ID.

**5. Have you tested Ollama and Docker in live environments?**  
No. Neither Ollama nor Docker is part of the tested local runtime. Deterministic template summaries run natively; guarded LLM parsing and safety rejection were verified via mocked callers; Docker was left out so we never weaken `bind_host == "127.0.0.1"` enforcement for container bridge networking. Containerized and live-Ollama runs are **untested**.

**6. How did you evaluate precision and recall when every attack comes from `127.0.0.1`?**  
In `tests/attack_simulation/evaluator.py`, each scenario runs in its own isolated temp folder (`logs/events.jsonl` + `storage/sentinel.db`) with dedicated ephemeral `127.0.0.1` ports so scenarios never merge. Note: this self-made localhost dataset checks regression and tricky benign cases (`O'Brien`, small uploads, `"select"`/`"ignore"` words) and does **not** predict real-world internet accuracy.

**7. Why did 7 detections only emit 5 alerts, and how did you fix that without removing rate limiting?**  
The normal default per-IP rate limit (`5` alerts / `15m`) prevents alert fatigue. Previously, `AlertManager` evaluated `prompt_injection` last and silently dropped #6. Now `AlertManager` prioritizes `critical` severity and standout `prompt_injection` (`AML.T0051.001`) first while keeping the `5`-alert cap active, and persists any held-back detection in `rate_limited_alerts` so it appears explicitly in `GET /alerts`, CLI output, and the Dashboard UI.

**8. What stops attacker payloads like `<script>alert(1)</script>` or `<img onerror=...>` from executing in the SOC dashboard?**  
React renders all attacker fields strictly as text nodes (zero `dangerouslySetInnerHTML`, zero `eval`), HTML reports download as sandboxed attachments (`sandbox` CSP), and FastAPI enforces strict CSP (`script-src 'self'; object-src 'none'; frame-ancestors 'none'`) plus `Host`, `Origin`, and `X-Sentinel-Request: 1` CSRF checks.

**9. Did you use AI coding tools to build this?**  
Yes. AI coding tools were used to assist with architecture structuring, code implementation, test authoring, and documentation drafting, while all execution, tests, builds, and evaluation metrics were run and verified locally.

**10. How does your optional BYOK AI feature protect API keys and attacker logs?**  
BYOK starts **off by default**. Keys are never stored on disk, SQLite, logs, reports, URLs, HTTP errors, or browser storage — only in backend RAM (you must re-paste after a restart, or click **Remove Key** anytime). Only 6 official HTTPS endpoints are fixed in code (users cannot enter URLs). Ambiguous prefixes like `sk-` prompt the user instead of probing multiple providers. Per-provider consent is required before listing models (filtered to exclude audio/image/embedding-only models), testing (no incident data sent), or clicking **Generate AI Summary** — which masks all IPs to `[MASKED_IP]`, scrubs secrets, grants zero tools, enforces `12.0s` timeouts / `512` token caps / `10/min` rate limits / zero retries, validates all 5 structured learning sections, and falls back to the deterministic brief on any error or unsafe reply. All 6 providers pass mocked transport tests (`94` pytest + `9` vitest passing); live model discovery (`Google Gemini`, `NVIDIA NIM`) and a live structured brief (`Google Gemini`) were verified locally, while Anthropic, OpenAI, DeepSeek, and KIMI remain mock-tested only.
