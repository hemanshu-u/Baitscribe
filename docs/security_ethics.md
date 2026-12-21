# BaitScribe Security & Ethics Statement

## 1. Authorized Educational Scope
BaitScribe is strictly an **isolated, single-host local security lab** intended for defenders, students, and controlled demonstrations on `127.0.0.1`. It must never be deployed exposed to the public internet, corporate production LANs, or targeted against third-party systems without explicit authorization.

## 2. Hard Isolation & Defensive Guarantees
1. **Strict Loopback Binding (`config.py`):**
   - `SentinelSettings.bind_host` rejects every value other than `"127.0.0.1"` (`0.0.0.0`, `::`, `localhost`, LAN IPs raise `ValidationError`).
   - All sockets bind unprivileged ports (`1024`–`65535`).
   - `tests/attack_simulation/simulator.py` explicitly rejects any target host other than `"127.0.0.1"`.
2. **Untrusted Attacker Input Handling:**
   - Zero `subprocess`, `os.system`, `eval`, `exec`, or outbound network fetches driven by attacker input.
   - SSH commands execute against a fixed dictionary of hardcoded fake responses (`evaluate_fake_command`).
   - File uploads stream to SHA-256 and discard bytes immediately (`stored_on_disk = False`).
   - Payload lengths, HTTP concurrency, SSH command counts, and session durations are bounded.
3. **Zero Plaintext Secrets in Logs, Database, or Git:**
   - Passwords, Bearer tokens, cookies, API keys, and query secrets are masked or converted to length + SHA-256 digests before writing `logs/events.jsonl` and scrubbed a second time at collector ingestion.
   - Dummy honeypot credentials reject patterns matching real secret prefixes (`sk-`, `ghp_`, `github_pat_`, `AKIA`, `xoxb-`, `xoxp-`).
   - `.gitignore` excludes `.env`, `logs/`, `storage/*.db`, `.venv/`, `dashboard/node_modules/`, and `dashboard/dist/`.
4. **Web & Dashboard Hardening (`ai_service/app.py`, `dashboard/`):**
   - `LoopbackSecurityMiddleware` enforces loopback `Host` headers, validates `Origin`/`Referer` on state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`), requires the custom `X-Sentinel-Request: 1` header, and denies wildcard CORS (`*`).
   - Strict CSP forbids external scripts, fonts, images, frames, or inline script execution.
   - HTML incident reports download as sandboxed attachments (`Content-Disposition: attachment` + `sandbox` CSP) and are never injected into the React DOM (`dangerouslySetInnerHTML` is unused everywhere; `<script>` and `<img onerror>` inputs render strictly as inert text nodes).
5. **Adversarial AI & Optional BYOK Guardrails (`ai_service/summarizer.py`, `ai_service/byok.py`):**
   - **Off by default & RAM-only keys:** Optional BYOK summaries start disabled (`byok_enabled_by_default = False`). Keys exist only inside `ByokRuntimeManager` backend process memory — never persisted to SQLite, `logs/`, `.env`, incident reports, HTTP error details (including `422` validation scrubbing), URLs (`x-goog-api-key` header used instead of Gemini `?key=`), Git, or browser `localStorage`/`sessionStorage`, and are never returned from any API route. Restarting BaitScribe or clicking **Remove Key** clears the key completely.
   - **Fixed HTTPS endpoints & no provider probing:** Only the 6 official providers (**Anthropic**, **OpenAI**, **DeepSeek**, **NVIDIA**, **KIMI**, **Gemini**) with code-locked HTTPS URLs are permitted (no user URL entry, redirects disabled). Local prefix classification treats shared prefixes (`sk-`) as ambiguous and never tests a key across multiple providers.
   - **Consent, IP masking & toolless sandbox:** Explicit per-provider consent is required before listing models, running a non-incident **Test**, or clicking **Generate AI Summary**. External prompts strip secrets, mask all IPv4/IPv6 addresses (`[MASKED_IP]`), keep evidence truncated and wrapped inside `<UNTRUSTED_EVIDENCE_DATA>`, grant zero tools/actions, enforce timeouts + output caps + per-minute rate limits + zero automatic retries, reject unsafe/hijacked replies, and never alter detection type, severity, confidence, MITRE ID, or alerts.
   - Prompt injection attempts inside traffic are still independently detected as `prompt_injection` (`AML.T0051.001`).

## 3. Responsible Evaluation Limits
Evaluation precision and recall are measured exclusively on synthetic decoy scenarios created locally in this repository. They serve solely to verify rule hygiene, regression stability, and zero false alarms on common benign patterns — never as claims of real-world intrusion-detection accuracy.
