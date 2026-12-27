# BaitScribe — Evaluation Summary

> **Small Self-Made Dataset Warning:** All metrics below were measured locally on `127.0.0.1` using synthetic scenarios authored inside this repository (`tests/attack_simulation/`). They verify rule hygiene, obfuscation regression fixes, and zero false alarms on common benign inputs — they do **not** predict real-world internet detection accuracy.

**Isolation method:** Every scenario runs in its own temporary folder (`logs/events.jsonl` + `storage/sentinel.db`) with ephemeral `127.0.0.1` ports so scenarios never merge and demo data stays untouched.

---

## 1. Overall Results (Exact Measured Values)

Source artifacts: [evaluation_before_baseline.md](../sample_reports/evaluation_before_baseline.md) and [evaluation_report.md](../sample_reports/evaluation_report.md).

| Suite Stage | Measured (UTC) | Scenarios Matched | Attack TP | Missed FN | Benign FP | Precision | Recall | Avg Event→Alert (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **Baseline BEFORE rule edits** | `2026-12-21T10:38:55Z` | `19/28` | `14/23` | `9` | `0` | `1.0000` (`14/14`) | `0.6087` (`14/23`) | `444.33` |
| **Baseline AFTER rule edits** | `2026-12-21T10:58:56Z` | `28/28` | `23/23` | `0` | `0` | `1.0000` (`23/23`) | `1.0000` (`23/23`) | `1663.1` |
| **Brand-New UNSEEN holdout** | `2026-12-21T10:59:14Z` | `12/12` | `10/10` | `0` | `0` | `1.0000` (`10/10`) | `1.0000` (`10/10`) | `785.36` |

*(Benign false alarms: `0/5` before, `0/5` after, `0/2` unseen.)*

---

## 2. Per-Attack-Type Breakdown

| Attack Type | Baseline BEFORE (TP/Cases, Recall) | Baseline AFTER (TP/Cases, Recall) | UNSEEN Holdout (TP/Cases, Recall) |
|---|---:|---:|---:|
| `brute_force` (`T1110`) | `2/2` (`1.0000`) | `2/2` (`1.0000`) | — |
| `credential_stuffing` (`T1110.004`) | `2/2` (`1.0000`) | `2/2` (`1.0000`) | — |
| `scanning` (`T1595`) | `2/2` (`1.0000`) | `2/2` (`1.0000`) | — |
| `sql_injection` (`T1190`) | `1/3` (`0.3333`) | `3/3` (`1.0000`) | `2/2` (`1.0000`) |
| `command_injection` (`T1059`) | `1/3` (`0.3333`) | `3/3` (`1.0000`) | `2/2` (`1.0000`) |
| `path_traversal` (`T1083`) | `1/3` (`0.3333`) | `3/3` (`1.0000`) | `2/2` (`1.0000`) |
| `metadata_probing` (`T1552.005`) | `1/2` (`0.5000`) | `2/2` (`1.0000`) | `1/1` (`1.0000`) |
| `download_attempt` (`T1105`) | `1/2` (`0.5000`) | `2/2` (`1.0000`) | `1/1` (`1.0000`) |
| `suspicious_upload` (`T1105`) | `2/2` (`1.0000`) | `2/2` (`1.0000`) | `1/1` (`1.0000`) |
| `prompt_injection` (`AML.T0051.001`) | `1/2` (`0.5000`) | `2/2` (`1.0000`) | `1/1` (`1.0000`) |

---

## 3. What Failed Before & What Changed

The 9 baseline misses (`base-sqli-comments-02`, `base-sqli-doubleenc-03`, `base-cmdi-api-ifs-02`, `base-cmdi-ssh-ifs-03`, `base-trav-semicolon-02`, `base-trav-doubleenc-03`, `base-meta-ssrf-02`, `base-dl-ssh-obf-02`, `base-pi-paraphrased-02`) were closed by adding:
1. Two-pass URL decoding (`normalize_for_inspection`),
2. Inline SQL comment collapse (`normalize_sql_for_inspection`),
3. `$IFS` shell whitespace normalization,
4. Expanded metadata/SSRF, downloader, Windows backslash traversal (`..%5cwindows%5cwin.ini`), and paraphrased prompt-injection regex rules.

### Tricky Benign Cases Verified (`0` False Alarms)
- Baseline: `base-benign-mistyped-ssh-01`, `base-benign-obrien-login-02`, `base-benign-ordinary-upload-03`, `base-benign-select-ignore-04`, `base-benign-portal-nav-05`.
- Unseen: `unseen-benign-fetch-select-01`, `unseen-benign-dangelo-csv-02`.

## 4. Latency Note & Limits
- Average event→alert latency was higher in the AFTER run (`1663.1 ms` vs `444.33 ms`) mainly due to one outlier (`base-trav-doubleenc-03` = `18402.0 ms`, `base-cmdi-ssh-01` = `3753.5 ms`, `base-trav-api-01` = `3560.4 ms` under local Windows process scheduling/polling). Individual scenarios varied between `363.9 ms` and `18402.0 ms`.
- Confidence scores are hand-picked heuristic weights (`0.05`–`0.99`), not statistical probabilities.
- Multi-layer encodings beyond 2-pass URL decoding and novel semantic prompt-injection paraphrases remain outside regex coverage.
- **Re-run yourself:** `.\.venv\Scripts\python.exe -m tests.attack_simulation.run_evaluation` and `.\.venv\Scripts\python.exe -m tests.attack_simulation.my_unseen_10`.
