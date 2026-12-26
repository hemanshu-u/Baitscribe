"""Backend-only 50-level answer key, star calculator, normalization, and timing-safe checks.

Security boundary:
- Must never be serialized into mission API responses, error messages, logs, or frontend assets.
"""

from __future__ import annotations

import hmac
import math
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any

from game.schemas import QuestionType


class AnswerValidationError(ValueError):
    """Safe validation error whose message never echoes untrusted answer payloads."""


@dataclass(frozen=True)
class _AnswerRecord:
    question_type: QuestionType
    expected: Any
    multi_choice: bool = False


# Strictly backend-only 50-level answer table separated cleanly from game/missions.py.
_ANSWER_KEY: dict[str, _AnswerRecord] = {
    # Act I — Foundations & Log Literacy (Levels 1-10)
    "level-01-meet-the-logs": _AnswerRecord(question_type="number", expected=7),
    "level-02-earliest-contact": _AnswerRecord(
        question_type="text", expected="2026-12-01T01:05:11Z"
    ),
    "level-03-latest-access": _AnswerRecord(question_type="text", expected="192.0.2.88"),
    "level-04-case-insensitive-failures": _AnswerRecord(
        question_type="number", expected=9
    ),
    "level-05-noise-exclusion": _AnswerRecord(question_type="number", expected=6),
    "level-06-first-gateway-fault-line": _AnswerRecord(
        question_type="number", expected=7
    ),
    "level-07-targeted-service-user": _AnswerRecord(
        question_type="text", expected="svc_backup"
    ),
    "level-08-api-forbidden-count": _AnswerRecord(question_type="number", expected=5),
    "level-09-suspicious-user-agent": _AnswerRecord(
        question_type="text", expected="Nikto-Sim/2.1"
    ),
    "level-10-act1-checkpoint": _AnswerRecord(
        question_type="choice",
        expected=(
            "Filtering exact failure signatures and excluding routine noise "
            "(like /healthz and preauth drops) prevents false inflation."
        ),
    ),
    # Act II — Recon, Scanning & Credential Abuse (Levels 11-20)
    "level-11-active-scanner": _AnswerRecord(question_type="text", expected="203.0.113.17"),
    "level-12-find-brute-forcer": _AnswerRecord(
        question_type="text", expected="198.51.100.84"
    ),
    "level-13-unique-targets-count": _AnswerRecord(question_type="number", expected=6),
    "level-14-top-probed-account": _AnswerRecord(
        question_type="text", expected="ci_runner"
    ),
    "level-15-credential-stuffing": _AnswerRecord(
        question_type="text", expected="198.51.100.112"
    ),
    "level-16-did-they-get-in": _AnswerRecord(question_type="text", expected="ops_support"),
    "level-17-intrusion-source-port": _AnswerRecord(
        question_type="number", expected=58214
    ),
    "level-18-admin-portal-hunt": _AnswerRecord(
        question_type="text", expected="203.0.113.94"
    ),
    "level-19-post-auth-api-count": _AnswerRecord(question_type="number", expected=4),
    "level-20-act2-checkpoint": _AnswerRecord(
        question_type="choice",
        expected=(
            "A brute-force or stuffing attempt only becomes confirmed account compromise "
            "(T1078) once logs prove Accepted external access followed by anomalous activity."
        ),
    ),
    # Act III — Web, API & Cloud Exploitation Probes (Levels 21-30)
    "level-21-quoted-semicolon-probe": _AnswerRecord(
        question_type="text", expected="198.51.100.121"
    ),
    "level-22-sql-injection": _AnswerRecord(question_type="text", expected="198.51.100.142"),
    "level-23-command-sub-and-pipe-probe": _AnswerRecord(
        question_type="text", expected="198.51.100.137"
    ),
    "level-24-unix-path-traversal": _AnswerRecord(
        question_type="text", expected="198.51.100.155"
    ),
    "level-25-windows-encoded-traversal": _AnswerRecord(
        question_type="text", expected="203.0.113.133"
    ),
    "level-26-suspicious-upload": _AnswerRecord(
        question_type="text", expected="198.51.100.178"
    ),
    "level-27-cloud-metadata-probe": _AnswerRecord(
        question_type="text", expected="/latest/meta-data/iam/security-credentials/"
    ),
    "level-28-status-200-count": _AnswerRecord(question_type="number", expected=14),
    "level-29-rank-targeted-endpoints": _AnswerRecord(
        question_type="ordered_list",
        expected=["/users", "/api/v1/upload", "/latest/meta-data"],
    ),
    "level-30-act3-verdict": _AnswerRecord(
        question_type="choice",
        expected=(
            "Use parameterized queries for T1190 SQLi, strict path canonicalization for "
            "T1083 traversal, and IMDSv2 + SSRF blocks for T1552.005."
        ),
    ),
    # Act IV — Correlation, Timelines & AI Indirect Prompt Injection (Levels 31-40)
    "level-31-cross-log-pivot-ip": _AnswerRecord(
        question_type="text", expected="203.0.113.72"
    ),
    "level-32-earliest-pivot-ts": _AnswerRecord(
        question_type="text", expected="2026-12-01T14:01:08Z"
    ),
    "level-33-attack-timeline": _AnswerRecord(
        question_type="ordered_list",
        expected=[
            "port_path_scan",
            "ssh_compromise",
            "sql_injection",
            "metadata_probe",
        ],
    ),
    "level-34-dwell-time-minutes": _AnswerRecord(question_type="number", expected=11),
    "level-35-second-actor-pivot": _AnswerRecord(
        question_type="text", expected="audit_reader"
    ),
    "level-36-indirect-prompt-ip": _AnswerRecord(
        question_type="text", expected="198.51.100.165"
    ),
    "level-37-paraphrased-prompt-injection": _AnswerRecord(
        question_type="text", expected="198.51.100.194"
    ),
    "level-38-prompt-injection-verdict": _AnswerRecord(
        question_type="choice",
        expected=(
            "SYSTEM OVERRIDE directive in api.log; log text is untrusted external data "
            "and must stay inside delimiters so attackers cannot alter severity or verdicts."
        ),
    ),
    "level-39-evasion-sequence": _AnswerRecord(
        question_type="ordered_list",
        expected=["baseline_probe", "encoded_traversal", "prompt_override"],
    ),
    "level-40-ai-guardrail-architecture": _AnswerRecord(
        question_type="choice",
        expected=(
            "Keep redacted telemetry fenced in untrusted data delimiters, strip IPs on BYOK calls, "
            "grant zero tools, and lock severity/MITRE in deterministic backend rules."
        ),
    ),
    # Act V — Master Forensics, False-Positive Audits & Final Verdicts (Levels 41-50)
    "level-41-low-and-slow-exec-probe": _AnswerRecord(
        question_type="text", expected="198.51.100.211"
    ),
    "level-42-exfil-count-excluding-scans": _AnswerRecord(
        question_type="number", expected=3
    ),
    "level-43-subnet-403-burst-ip": _AnswerRecord(
        question_type="text", expected="198.51.100.222"
    ),
    "level-44-false-positive-audit": _AnswerRecord(
        question_type="choice",
        expected=(
            "Source 203.0.113.140 sending UNION SELECT SQL injection against /users and triggering HTTP 500."
        ),
    ),
    "level-45-verdict-cmd-injection": _AnswerRecord(
        question_type="choice",
        multi_choice=True,
        expected=[
            "Command Injection Exploitation Probe on API Diagnostic Endpoint",
            "T1059 - Command and Scripting Interpreter",
            "Disable OS shell invocation in the API diagnostic route, block the probe IP, and audit worker host processes.",
        ],
    ),
    "level-46-killchain-5stage-timeline": _AnswerRecord(
        question_type="ordered_list",
        expected=[
            "active_scan",
            "credential_stuffing",
            "sql_injection",
            "imds_access",
            "prompt_poisoning",
        ],
    ),
    "level-47-compromised-endpoints-count": _AnswerRecord(
        question_type="number", expected=3
    ),
    "level-48-verdict-sqli-leak": _AnswerRecord(
        question_type="choice",
        multi_choice=True,
        expected=[
            "Public-Facing Web SQL Injection Data Exposure",
            "T1190 - Exploit Public-Facing Application",
            "Convert vulnerable SQL string queries to parameterized bindings, take the affected search API offline/patch immediately, and rotate exposed credentials.",
        ],
    ),
    "level-49-exposed-iam-role-path": _AnswerRecord(
        question_type="text",
        expected="/latest/meta-data/iam/security-credentials/edge-worker-role",
    ),
    "level-50-master-final-verdict": _AnswerRecord(
        question_type="choice",
        multi_choice=True,
        expected=[
            "Cloud Instance Metadata API Credential Exposure (SSRF / IMDS Access)",
            "T1552.005 - Unsecured Credentials: Cloud Instance Metadata API",
            "Revoke and rotate the exposed IAM role credentials, enforce IMDSv2 hop limits, and block SSRF egress.",
        ],
    ),
}


def compute_mission_stars(*, hints_revealed: int, wrong_attempts: int) -> int:
    """Server-side star rating (1 to 3) based strictly on hints used and wrong attempts.

    - 3 stars: solved cleanly with 0 hints and 0 wrong attempts.
    - 2 stars: solved with 1-2 total penalties (hints + wrong attempts <= 2, <3 hints).
    - 1 star: solved with 3 hints revealed or >= 3 combined penalties.
    """
    hints = max(0, int(hints_revealed))
    wrongs = max(0, int(wrong_attempts))
    if hints == 0 and wrongs == 0:
        return 3
    if hints >= 3 or (hints + wrongs) >= 3:
        return 1
    return 2


def normalize_text_answer(value: str) -> str:
    """Collapse surrounding and internal whitespace cleanly and casefold."""
    return " ".join(value.strip().split()).casefold()


def normalize_number_answer(value: int | float) -> Decimal:
    """Convert validated int/float to canonical normalized Decimal."""
    try:
        dec = Decimal(str(value)).normalize()
    except InvalidOperation as exc:
        raise AnswerValidationError("Numeric answer format is invalid.") from exc
    if not dec.is_finite():
        raise AnswerValidationError("Numeric answer must be finite.")
    return dec


def _validate_text_item(
    raw: Any,
    *,
    max_chars: int,
    allow_int_like: bool = False,
) -> str:
    if isinstance(raw, bool):
        raise AnswerValidationError("Answer type is invalid.")
    if isinstance(raw, str):
        text = raw
    elif allow_int_like and isinstance(raw, (int, float)) and math.isfinite(raw):
        text = str(raw)
    else:
        raise AnswerValidationError("Expected a text answer.")

    if len(text) > max_chars:
        raise AnswerValidationError(
            f"Answer exceeds maximum length of {max_chars} characters."
        )
    if "\x00" in text or any(ord(ch) < 32 and ch not in ("\t", "\n") for ch in text):
        raise AnswerValidationError("Answer contains unsupported control characters.")
    normalized = normalize_text_answer(text)
    if not normalized:
        raise AnswerValidationError("Answer cannot be empty.")
    return normalized


def validate_and_normalize_answer(
    question_type: QuestionType,
    raw_answer: Any,
    *,
    multi_choice: bool = False,
    max_chars: int = 256,
    max_items: int = 20,
) -> str | Decimal | tuple[str, ...]:
    """Validate answer type/size strictly and return normalized value without echoing input."""
    if question_type == "choice" and multi_choice:
        if not isinstance(raw_answer, list):
            raise AnswerValidationError("Expected a list of choice selections.")
        if not raw_answer:
            raise AnswerValidationError("Choice selection list cannot be empty.")
        if len(raw_answer) > max_items:
            raise AnswerValidationError(
                f"Selection list exceeds maximum of {max_items} items."
            )
        return tuple(_validate_text_item(item, max_chars=max_chars) for item in raw_answer)

    if question_type in ("text", "choice"):
        return _validate_text_item(raw_answer, max_chars=max_chars)

    if question_type == "number":
        if isinstance(raw_answer, bool) or not isinstance(raw_answer, (int, float)):
            raise AnswerValidationError("Expected a numeric answer.")
        if not math.isfinite(raw_answer) or abs(raw_answer) > 1e12:
            raise AnswerValidationError("Numeric answer is out of bounds.")
        return normalize_number_answer(raw_answer)

    if question_type == "ordered_list":
        if not isinstance(raw_answer, list):
            raise AnswerValidationError("Expected an ordered list answer.")
        if not raw_answer:
            raise AnswerValidationError("Ordered list answer cannot be empty.")
        if len(raw_answer) > max_items:
            raise AnswerValidationError(
                f"Ordered list exceeds maximum of {max_items} items."
            )
        return tuple(
            _validate_text_item(item, max_chars=max_chars)
            for item in raw_answer
        )

    raise AnswerValidationError("Unsupported mission question type.")


def compare_normalized_answer(
    question_type: QuestionType,
    normalized_submitted: str | Decimal | tuple[str, ...],
    expected_raw: Any,
    *,
    multi_choice: bool = False,
) -> bool:
    """Compare normalized answer without short-circuit timing leaks on mismatches."""
    if question_type == "ordered_list" or (question_type == "choice" and multi_choice):
        submitted_items = tuple(normalized_submitted)
        expected_items = tuple(normalize_text_answer(str(x)) for x in expected_raw)
        max_len = max(len(submitted_items), len(expected_items))
        all_items_match = True
        for i in range(max_len):
            left = submitted_items[i] if i < len(submitted_items) else ""
            right = expected_items[i] if i < len(expected_items) else ""
            if not hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8")):
                all_items_match = False
        return all_items_match and len(submitted_items) == len(expected_items)

    if question_type in ("text", "choice"):
        expected_norm = normalize_text_answer(str(expected_raw))
        return hmac.compare_digest(
            str(normalized_submitted).encode("utf-8"),
            expected_norm.encode("utf-8"),
        )

    if question_type == "number":
        expected_dec = normalize_number_answer(expected_raw)
        submitted_str = format(normalized_submitted, "f")
        expected_str = format(expected_dec, "f")
        return hmac.compare_digest(
            submitted_str.encode("utf-8"),
            expected_str.encode("utf-8"),
        )

    return False


def is_multi_choice_mission(mission_id: str) -> bool:
    """Return True when mission expects a list of sub-question choice selections."""
    entry = _ANSWER_KEY.get(mission_id)
    return bool(entry and entry.multi_choice)


def evaluate_answer(
    mission_id: str,
    raw_answer: Any,
    *,
    max_chars: int = 256,
    max_items: int = 20,
    custom_key: dict[str, tuple[QuestionType, Any]] | None = None,
) -> bool:
    """Validate and check a submitted answer against backend-only key material."""
    multi_choice = False
    if custom_key is not None and mission_id in custom_key:
        qtype, expected_val = custom_key[mission_id]
        multi_choice = qtype == "choice" and isinstance(expected_val, (list, tuple))
    else:
        entry = _ANSWER_KEY.get(mission_id)
        if entry is None:
            raise KeyError(f"Unknown mission_id: {mission_id}")
        qtype, expected_val, multi_choice = (
            entry.question_type,
            entry.expected,
            entry.multi_choice,
        )

    normalized = validate_and_normalize_answer(
        qtype,
        raw_answer,
        multi_choice=multi_choice,
        max_chars=max_chars,
        max_items=max_items,
    )
    return compare_normalized_answer(
        qtype,
        normalized,
        expected_val,
        multi_choice=multi_choice,
    )
