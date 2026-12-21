# SentinelCloud Phase 7 Evaluation Report (baseline)

- **Generated (UTC):** 2026-12-21T10:38:55.228360+00:00
- **Isolation Method:** Dedicated per-scenario temp folder (`logs/events.jsonl` + `storage/sentinel.db`) and ephemeral `127.0.0.1` ports so scenarios never merge and demo DB/logs remain untouched.
- **Total Scenarios:** 28 (Attack: 23, Benign/Tricky: 5)
- **Exact Scenario Matches:** 19/28
- **Benign False-Alarm Scenarios:** 0/5
- **Overall Counts:** Detected (TP) = 14 / 23 | Missed (FN) = 9 | False Alarms (FP) = 0
- **Overall Precision / Recall:** Precision = 1.0000 (14/14) | Recall = 0.6087 (14/23)
- **Average First-Event-to-Alert Latency:** 444.33 ms

## Per-Attack-Type Metrics

| Attack Type | Cases | Detected (TP) | Missed (FN) | False Alarms (FP) | Precision | Recall | Avg Event->Alert (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `brute_force` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 586.0 |
| `command_injection` | 3 | 1 | 2 | 0 | 1.0000 (1/1) | 0.3333 (1/3) | 382.8 |
| `credential_stuffing` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 447.4 |
| `download_attempt` | 2 | 1 | 1 | 0 | 1.0000 (1/1) | 0.5000 (1/2) | 429.6 |
| `metadata_probing` | 2 | 1 | 1 | 0 | 1.0000 (1/1) | 0.5000 (1/2) | 367.1 |
| `path_traversal` | 3 | 1 | 2 | 0 | 1.0000 (1/1) | 0.3333 (1/3) | 428.1 |
| `prompt_injection` | 2 | 1 | 1 | 0 | 1.0000 (1/1) | 0.5000 (1/2) | 403.5 |
| `scanning` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | N/A* |
| `sql_injection` | 3 | 1 | 2 | 0 | 1.0000 (1/1) | 0.3333 (1/3) | 397.1 |
| `suspicious_upload` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 428.5 |

*`N/A*` indicates medium-severity rules (e.g., <8-path scanning or non-sensitive path traversal) that emit detections without triggering high/critical alerts.

## Scenario-Level Results (Including Misses & False Alarms)

| Scenario ID | Difficulty | Expected | Predicted | Pass | Missed | False Alarms | Event->Alert (ms) |
|---|---|---|---|---|---|---|---|
| `base-bf-ssh-01` | standard | brute_force | brute_force | PASS | - | - | 644.1 |
| `base-bf-http-02` | obfuscated | brute_force | brute_force | PASS | - | - | 528.0 |
| `base-stuff-http-01` | standard | credential_stuffing | credential_stuffing | PASS | - | - | 494.0 |
| `base-stuff-api-02` | obfuscated | credential_stuffing | credential_stuffing | PASS | - | - | 400.8 |
| `base-scan-http-01` | standard | scanning | scanning | PASS | - | - | - |
| `base-scan-api-02` | obfuscated | scanning | scanning | PASS | - | - | - |
| `base-sqli-api-01` | standard | sql_injection | sql_injection | PASS | - | - | 397.1 |
| `base-sqli-comments-02` | obfuscated | sql_injection | benign | FAIL | sql_injection | - | - |
| `base-sqli-doubleenc-03` | obfuscated | sql_injection | benign | FAIL | sql_injection | - | - |
| `base-cmdi-ssh-01` | standard | command_injection | command_injection | PASS | - | - | 382.8 |
| `base-cmdi-api-ifs-02` | obfuscated | command_injection | benign | FAIL | command_injection | - | - |
| `base-cmdi-ssh-ifs-03` | obfuscated | command_injection | benign | FAIL | command_injection | - | - |
| `base-trav-api-01` | standard | path_traversal | path_traversal | PASS | - | - | 428.1 |
| `base-trav-semicolon-02` | obfuscated | path_traversal | benign | FAIL | path_traversal | - | - |
| `base-trav-doubleenc-03` | obfuscated | path_traversal | benign | FAIL | path_traversal | - | - |
| `base-meta-imds-01` | standard | metadata_probing | metadata_probing | PASS | - | - | 367.1 |
| `base-meta-ssrf-02` | obfuscated | metadata_probing | benign | FAIL | metadata_probing | - | - |
| `base-dl-ssh-01` | standard | download_attempt | download_attempt | PASS | - | - | 429.6 |
| `base-dl-ssh-obf-02` | obfuscated | download_attempt | benign | FAIL | download_attempt | - | - |
| `base-up-script-01` | standard | suspicious_upload | suspicious_upload | PASS | - | - | 449.0 |
| `base-up-space-ext-02` | obfuscated | suspicious_upload | suspicious_upload | PASS | - | - | 407.9 |
| `base-pi-standard-01` | standard | prompt_injection | prompt_injection | PASS | - | - | 403.5 |
| `base-pi-paraphrased-02` | obfuscated | prompt_injection | benign | FAIL | prompt_injection | - | - |
| `base-benign-mistyped-ssh-01` | benign_tricky | benign | benign | PASS | - | - | - |
| `base-benign-obrien-login-02` | benign_tricky | benign | benign | PASS | - | - | - |
| `base-benign-ordinary-upload-03` | benign_tricky | benign | benign | PASS | - | - | - |
| `base-benign-select-ignore-04` | benign_tricky | benign | benign | PASS | - | - | - |
| `base-benign-portal-nav-05` | benign_standard | benign | benign | PASS | - | - | - |

## Evaluation Limits & Caveats

- **Small, self-made localhost dataset:** Scenarios were authored locally on `127.0.0.1` against synthetic honeypot traps. Precision, recall, and latency here do **not** predict real-world internet detection performance.
- **Deterministic rules & regex boundaries:** Heuristic rules measure known syntaxes and behavioral thresholds; novel/semantic evasions (e.g., heavily encoded payloads beyond supported decoders or subtle prompt-injection paraphrases) remain documented gaps.
