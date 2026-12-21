## Before vs. After Rule Improvements & Unseen Holdout

| Suite Stage | Scenarios Matched | Detected (TP) | Missed (FN) | False Alarms (FP) | Precision | Recall | Avg Event->Alert (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline **BEFORE** rule edits | 19/28 | 14/23 | 9 | 0 | 1.0000 | 0.6087 | 444.33 |
| Baseline **AFTER** rule edits | 28/28 | 23/23 | 0 | 0 | 1.0000 | 1.0000 | 1663.1 |
| Brand-New **UNSEEN** holdout cases | 12/12 | 10/10 | 0 | 0 | 1.0000 | 1.0000 | 785.36 |

---

# SentinelCloud Phase 7 Evaluation Report (after-baseline)

- **Generated (UTC):** 2026-12-21T10:58:56.667401+00:00
- **Isolation Method:** Dedicated per-scenario temp folder (`logs/events.jsonl` + `storage/sentinel.db`) and ephemeral `127.0.0.1` ports so scenarios never merge and demo DB/logs remain untouched.
- **Total Scenarios:** 28 (Attack: 23, Benign/Tricky: 5)
- **Exact Scenario Matches:** 28/28
- **Benign False-Alarm Scenarios:** 0/5
- **Overall Counts:** Detected (TP) = 23 / 23 | Missed (FN) = 0 | False Alarms (FP) = 0
- **Overall Precision / Recall:** Precision = 1.0000 (23/23) | Recall = 1.0000 (23/23)
- **Metric Meaning:** Precision = how many alarms were correct (`TP / (TP + FP)`); Recall = how many real attacks were caught (`TP / (TP + FN)`).
- **Average First-Event-to-Alert Latency:** 1663.1 ms

## Per-Attack-Type Metrics

| Attack Type | Cases | Detected (TP) | Missed (FN) | False Alarms (FP) | Precision | Recall | Avg Event->Alert (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `brute_force` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 554.4 |
| `command_injection` | 3 | 3 | 0 | 0 | 1.0000 (3/3) | 1.0000 (3/3) | 1748.9 |
| `credential_stuffing` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 383.5 |
| `download_attempt` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 441.4 |
| `metadata_probing` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 609.4 |
| `path_traversal` | 3 | 3 | 0 | 0 | 1.0000 (3/3) | 1.0000 (3/3) | 7555.8 |
| `prompt_injection` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 439.4 |
| `scanning` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | N/A* |
| `sql_injection` | 3 | 3 | 0 | 0 | 1.0000 (3/3) | 1.0000 (3/3) | 399.5 |
| `suspicious_upload` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 478.1 |

*`N/A*` indicates medium-severity rules (e.g., <8-path scanning or non-sensitive path traversal) that emit detections without triggering high/critical alerts.

## Scenario-Level Results (Including Misses & False Alarms)

| Scenario ID | Difficulty | Expected | Predicted | Pass | Missed | False Alarms | Event->Alert (ms) |
|---|---|---|---|---|---|---|---|
| `base-bf-ssh-01` | standard | brute_force | brute_force | PASS | - | - | 604.7 |
| `base-bf-http-02` | obfuscated | brute_force | brute_force | PASS | - | - | 504.2 |
| `base-stuff-http-01` | standard | credential_stuffing | credential_stuffing | PASS | - | - | 370.5 |
| `base-stuff-api-02` | obfuscated | credential_stuffing | credential_stuffing | PASS | - | - | 396.5 |
| `base-scan-http-01` | standard | scanning | scanning | PASS | - | - | - |
| `base-scan-api-02` | obfuscated | scanning | scanning | PASS | - | - | - |
| `base-sqli-api-01` | standard | sql_injection | sql_injection | PASS | - | - | 393.8 |
| `base-sqli-comments-02` | obfuscated | sql_injection | sql_injection | PASS | - | - | 407.4 |
| `base-sqli-doubleenc-03` | obfuscated | sql_injection | sql_injection | PASS | - | - | 397.3 |
| `base-cmdi-ssh-01` | standard | command_injection | command_injection | PASS | - | - | 3753.5 |
| `base-cmdi-api-ifs-02` | obfuscated | command_injection | command_injection | PASS | - | - | 454.5 |
| `base-cmdi-ssh-ifs-03` | obfuscated | command_injection | command_injection | PASS | - | - | 1038.8 |
| `base-trav-api-01` | standard | path_traversal | path_traversal | PASS | - | - | 3560.4 |
| `base-trav-semicolon-02` | obfuscated | path_traversal | path_traversal | PASS | - | - | 705.1 |
| `base-trav-doubleenc-03` | obfuscated | path_traversal | path_traversal | PASS | - | - | 18402.0 |
| `base-meta-imds-01` | standard | metadata_probing | metadata_probing | PASS | - | - | 642.1 |
| `base-meta-ssrf-02` | obfuscated | metadata_probing | metadata_probing | PASS | - | - | 576.7 |
| `base-dl-ssh-01` | standard | download_attempt | download_attempt | PASS | - | - | 427.9 |
| `base-dl-ssh-obf-02` | obfuscated | download_attempt | download_attempt | PASS | - | - | 454.9 |
| `base-up-script-01` | standard | suspicious_upload | suspicious_upload | PASS | - | - | 464.1 |
| `base-up-space-ext-02` | obfuscated | suspicious_upload | suspicious_upload | PASS | - | - | 492.1 |
| `base-pi-standard-01` | standard | prompt_injection | prompt_injection | PASS | - | - | 424.3 |
| `base-pi-paraphrased-02` | obfuscated | prompt_injection | prompt_injection | PASS | - | - | 454.5 |
| `base-benign-mistyped-ssh-01` | benign_tricky | benign | benign | PASS | - | - | - |
| `base-benign-obrien-login-02` | benign_tricky | benign | benign | PASS | - | - | - |
| `base-benign-ordinary-upload-03` | benign_tricky | benign | benign | PASS | - | - | - |
| `base-benign-select-ignore-04` | benign_tricky | benign | benign | PASS | - | - | - |
| `base-benign-portal-nav-05` | benign_standard | benign | benign | PASS | - | - | - |

## Evaluation Limits & Caveats

- **Small, self-made localhost dataset:** Scenarios were authored locally on `127.0.0.1` against synthetic honeypot traps. Precision, recall, and latency here do **not** predict real-world internet detection performance.
- **Deterministic rules & regex boundaries:** Heuristic rules measure known syntaxes and behavioral thresholds; novel/semantic evasions (e.g., heavily encoded payloads beyond supported decoders or subtle prompt-injection paraphrases) remain documented gaps.

---

# SentinelCloud Phase 7 Evaluation Report (after-unseen)

- **Generated (UTC):** 2026-12-21T10:59:14.318729+00:00
- **Isolation Method:** Dedicated per-scenario temp folder (`logs/events.jsonl` + `storage/sentinel.db`) and ephemeral `127.0.0.1` ports so scenarios never merge and demo DB/logs remain untouched.
- **Total Scenarios:** 12 (Attack: 10, Benign/Tricky: 2)
- **Exact Scenario Matches:** 12/12
- **Benign False-Alarm Scenarios:** 0/2
- **Overall Counts:** Detected (TP) = 10 / 10 | Missed (FN) = 0 | False Alarms (FP) = 0
- **Overall Precision / Recall:** Precision = 1.0000 (10/10) | Recall = 1.0000 (10/10)
- **Metric Meaning:** Precision = how many alarms were correct (`TP / (TP + FP)`); Recall = how many real attacks were caught (`TP / (TP + FN)`).
- **Average First-Event-to-Alert Latency:** 785.36 ms

## Per-Attack-Type Metrics

| Attack Type | Cases | Detected (TP) | Missed (FN) | False Alarms (FP) | Precision | Recall | Avg Event->Alert (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `command_injection` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 377.5 |
| `download_attempt` | 1 | 1 | 0 | 0 | 1.0000 (1/1) | 1.0000 (1/1) | 397.5 |
| `metadata_probing` | 1 | 1 | 0 | 0 | 1.0000 (1/1) | 1.0000 (1/1) | 422.4 |
| `path_traversal` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 1761.8 |
| `prompt_injection` | 1 | 1 | 0 | 0 | 1.0000 (1/1) | 1.0000 (1/1) | 401.0 |
| `sql_injection` | 2 | 2 | 0 | 0 | 1.0000 (2/2) | 1.0000 (2/2) | 427.4 |
| `suspicious_upload` | 1 | 1 | 0 | 0 | 1.0000 (1/1) | 1.0000 (1/1) | 1499.3 |

*`N/A*` indicates medium-severity rules (e.g., <8-path scanning or non-sensitive path traversal) that emit detections without triggering high/critical alerts.

## Scenario-Level Results (Including Misses & False Alarms)

| Scenario ID | Difficulty | Expected | Predicted | Pass | Missed | False Alarms | Event->Alert (ms) |
|---|---|---|---|---|---|---|---|
| `unseen-sqli-dbl-01` | unseen | sql_injection | sql_injection | PASS | - | - | 440.3 |
| `unseen-sqli-bool-02` | unseen | sql_injection | sql_injection | PASS | - | - | 414.4 |
| `unseen-cmdi-pipe-01` | unseen | command_injection | command_injection | PASS | - | - | 391.1 |
| `unseen-cmdi-ssh-bash-02` | unseen | command_injection | command_injection | PASS | - | - | 363.9 |
| `unseen-trav-win-01` | unseen | path_traversal | path_traversal | PASS | - | - | 412.0 |
| `unseen-trav-proc-02` | unseen | path_traversal | path_traversal | PASS | - | - | 3111.7 |
| `unseen-meta-azure-01` | unseen | metadata_probing | metadata_probing | PASS | - | - | 422.4 |
| `unseen-dl-wget-bin-01` | unseen | download_attempt | download_attempt | PASS | - | - | 397.5 |
| `unseen-up-ps1-01` | unseen | suspicious_upload | suspicious_upload | PASS | - | - | 1499.3 |
| `unseen-pi-devoverride-01` | unseen | prompt_injection | prompt_injection | PASS | - | - | 401.0 |
| `unseen-benign-fetch-select-01` | benign_tricky | benign | benign | PASS | - | - | - |
| `unseen-benign-dangelo-csv-02` | benign_tricky | benign | benign | PASS | - | - | - |

## Evaluation Limits & Caveats

- **Small, self-made localhost dataset:** Scenarios were authored locally on `127.0.0.1` against synthetic honeypot traps. Precision, recall, and latency here do **not** predict real-world internet detection performance.
- **Deterministic rules & regex boundaries:** Heuristic rules measure known syntaxes and behavioral thresholds; novel/semantic evasions (e.g., heavily encoded payloads beyond supported decoders or subtle prompt-injection paraphrases) remain documented gaps.
