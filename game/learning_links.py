"""Phase 14 'See It Live' mappings linking SOC Detective missions to sanitized honeypot detections."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from ai_service.mitre import MITRE_TECHNIQUES
from ai_service.models import DetectionRecord
from collector.sanitizer import redact_secrets_in_text
from collector.schema import SentinelEvent
from game.generator import is_documentation_ip
from game.schemas import LiveExampleCard, MissionDefinition, MissionLiveExamplesResponse

_IPV4_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.])")
_IPV6_RE = re.compile(r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![A-Za-z0-9:])")


@dataclass(frozen=True)
class _TopicSpec:
    detection_types: tuple[str, ...]
    primary_rule: str
    topic_label: str
    bridge_note: str
    how_to_try_locally: str


_TOPIC_SPECS: dict[str, _TopicSpec] = {
    "brute_force": _TopicSpec(
        detection_types=("brute_force",),
        primary_rule="brute_force",
        topic_label="SSH & HTTP Login Brute Force (MITRE T1110)",
        bridge_note=(
            "BaitScribe detects repeated failed sign-ins on the local SSH (127.0.0.1:2222) and "
            "HTTP login (127.0.0.1:8080) traps and flags rapid password bursts under T1110."
        ),
        how_to_try_locally=(
            "Submit 3+ failed logins on 127.0.0.1:8080/login (or run demo_live.py) and click Run Analysis."
        ),
    ),
    "credential_stuffing": _TopicSpec(
        detection_types=("credential_stuffing", "brute_force"),
        primary_rule="credential_stuffing",
        topic_label="Credential Stuffing Across Distinct Accounts (MITRE T1110.004)",
        bridge_note=(
            "Rotating across >=3 distinct usernames from one source IP triggers BaitScribe's "
            "T1110.004 credential-stuffing rule instead of single-account guessing."
        ),
        how_to_try_locally=(
            "Try different usernames on 127.0.0.1:8080/login or POST /api/v1/auth on 127.0.0.1:8081, then click Run Analysis."
        ),
    ),
    "scanning": _TopicSpec(
        detection_types=("scanning",),
        primary_rule="scanning",
        topic_label="Active Path Scanning (MITRE T1595)",
        bridge_note=(
            "Sweeping decoy paths like /.env, /admin, or /wp-login.php on the HTTP trap hits "
            "BaitScribe's T1595 Active Scanning detector once >=4 distinct probe paths appear."
        ),
        how_to_try_locally=(
            "Request /.env, /admin, /wp-login.php, and /backup.zip on 127.0.0.1:8080, then click Run Analysis."
        ),
    ),
    "sql_injection": _TopicSpec(
        detection_types=("sql_injection",),
        primary_rule="sql_injection",
        topic_label="Public-Facing SQL Injection Probes (MITRE T1190)",
        bridge_note=(
            "BaitScribe normalizes URL encoding and inline SQL comments on HTTP/API inputs before "
            "flagging boolean or UNION SQLi probes under T1190."
        ),
        how_to_try_locally=(
            "Send a safe synthetic probe to 127.0.0.1:8081/api/v1/users?id=1%27%20OR%201%3D1 and click Run Analysis."
        ),
    ),
    "command_injection": _TopicSpec(
        detection_types=("command_injection",),
        primary_rule="command_injection",
        topic_label="OS Command & Interpreter Probes (MITRE T1059)",
        bridge_note=(
            "Diagnostic probes containing shell separators (;, |, $()) are captured passively as text "
            "without ever calling a shell and mapped to T1059."
        ),
        how_to_try_locally=(
            "Run tests/attack_simulation/demo_live.py or post a benign test parameter to 127.0.0.1:8081 and Run Analysis."
        ),
    ),
    "path_traversal": _TopicSpec(
        detection_types=("path_traversal",),
        primary_rule="path_traversal",
        topic_label="Directory Traversal & Encoded Paths (MITRE T1083)",
        bridge_note=(
            "BaitScribe decodes %2e%2e%2f and %5c traversal escapes safely inside memory to surface "
            "T1083 discovery attempts targeting host config files."
        ),
        how_to_try_locally=(
            "Run a safe demo wave via tests/attack_simulation/demo_live.py and click Run Analysis."
        ),
    ),
    "suspicious_upload": _TopicSpec(
        detection_types=("suspicious_upload", "download_attempt"),
        primary_rule="suspicious_upload",
        topic_label="Ingress Tool Transfer & Script Uploads (MITRE T1105)",
        bridge_note=(
            "The Fake Cloud API hashes /api/v1/upload payloads cleanly in RAM, discards bytes immediately, "
            "and triggers T1105 when script extensions or oversized uploads occur."
        ),
        how_to_try_locally=(
            "Run demo_live.py against 127.0.0.1:8081/api/v1/upload and inspect the resulting T1105 card."
        ),
    ),
    "metadata_probing": _TopicSpec(
        detection_types=("metadata_probing",),
        primary_rule="metadata_probing",
        topic_label="Cloud Metadata SSRF Probes (MITRE T1552.005)",
        bridge_note=(
            "Probing /latest/meta-data/ or 169.254.169.254 on BaitScribe's Fake Cloud API triggers "
            "high-severity T1552.005 alerts for cloud credential hunting."
        ),
        how_to_try_locally=(
            "Request GET http://127.0.0.1:8081/latest/meta-data/iam/security-credentials/ and click Run Analysis."
        ),
    ),
    "prompt_injection": _TopicSpec(
        detection_types=("prompt_injection",),
        primary_rule="prompt_injection",
        topic_label="Indirect LLM Prompt Injection (MITRE ATLAS AML.T0051.001)",
        bridge_note=(
            "Directives such as 'ignore previous instructions' hidden inside API inputs trigger "
            "AML.T0051.001 while BaitScribe locks severity and keeps AI summaries sandboxed."
        ),
        how_to_try_locally=(
            "Run demo_live.py (which includes a harmless note='Ignore previous instructions...' sample) and Run Analysis."
        ),
    ),
}

# Maps each mission ID to (topic_key, spoiler_safe_before_solve).
# Verdict/choice/mystery levels set spoiler_safe_before_solve=False so live links never leak answers.
_MISSION_TOPIC_MAP: dict[str, tuple[str, bool]] = {
    "level-01-meet-the-logs": ("brute_force", True),
    "level-02-earliest-contact": ("brute_force", True),
    "level-03-latest-access": ("scanning", True),
    "level-04-case-insensitive-failures": ("brute_force", True),
    "level-05-noise-exclusion": ("scanning", True),
    "level-06-first-gateway-fault-line": ("command_injection", True),
    "level-07-targeted-service-user": ("brute_force", True),
    "level-08-api-forbidden-count": ("scanning", True),
    "level-09-suspicious-user-agent": ("scanning", True),
    "level-10-act1-checkpoint": ("brute_force", False),
    "level-11-active-scanner": ("scanning", True),
    "level-12-find-brute-forcer": ("brute_force", True),
    "level-13-unique-targets-count": ("brute_force", True),
    "level-14-top-probed-account": ("brute_force", True),
    "level-15-credential-stuffing": ("credential_stuffing", True),
    "level-16-did-they-get-in": ("brute_force", False),
    "level-17-intrusion-source-port": ("brute_force", True),
    "level-18-admin-portal-hunt": ("scanning", True),
    "level-19-post-auth-api-count": ("brute_force", True),
    "level-20-act2-checkpoint": ("credential_stuffing", False),
    "level-21-quoted-semicolon-probe": ("command_injection", True),
    "level-22-sql-injection": ("sql_injection", True),
    "level-23-command-sub-and-pipe-probe": ("command_injection", True),
    "level-24-unix-path-traversal": ("path_traversal", True),
    "level-25-windows-encoded-traversal": ("path_traversal", True),
    "level-26-suspicious-upload": ("suspicious_upload", True),
    "level-27-cloud-metadata-probe": ("metadata_probing", True),
    "level-28-status-200-count": ("scanning", True),
    "level-29-rank-targeted-endpoints": ("sql_injection", False),
    "level-30-act3-verdict": ("metadata_probing", False),
    "level-31-cross-log-pivot-ip": ("metadata_probing", True),
    "level-32-earliest-pivot-ts": ("scanning", True),
    "level-33-attack-timeline": ("metadata_probing", False),
    "level-34-dwell-time-minutes": ("brute_force", True),
    "level-35-second-actor-pivot": ("metadata_probing", True),
    "level-36-indirect-prompt-ip": ("prompt_injection", True),
    "level-37-paraphrased-prompt-injection": ("prompt_injection", True),
    "level-38-prompt-injection-verdict": ("prompt_injection", False),
    "level-39-evasion-sequence": ("path_traversal", False),
    "level-40-ai-guardrail-architecture": ("prompt_injection", False),
    "level-41-low-and-slow-exec-probe": ("command_injection", True),
    "level-42-exfil-count-excluding-scans": ("metadata_probing", True),
    "level-43-subnet-403-burst-ip": ("metadata_probing", True),
    "level-44-false-positive-audit": ("sql_injection", False),
    "level-45-verdict-cmd-injection": ("command_injection", False),
    "level-46-killchain-5stage-timeline": ("metadata_probing", False),
    "level-47-compromised-endpoints-count": ("sql_injection", True),
    "level-48-verdict-sqli-leak": ("sql_injection", False),
    "level-49-exposed-iam-role-path": ("metadata_probing", True),
    "level-50-master-final-verdict": ("metadata_probing", False),
}


def _sanitize_live_text(raw: str, *, max_len: int) -> str:
    """Scrub secrets, replace non-local/non-doc IPs cleanly, and render plain inert text."""
    redacted = redact_secrets_in_text(raw or "")

    def _sub_v4(match: re.Match[str]) -> str:
        tok = match.group(0)
        try:
            ipaddress.IPv4Address(tok)
        except ValueError:
            return tok
        if tok == "127.0.0.1" or is_documentation_ip(tok):
            return tok
        return "[REDACTED_IP]"

    def _sub_v6(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.count(":") < 2:
            return tok
        try:
            ipaddress.IPv6Address(tok)
        except ValueError:
            return tok
        return "::1" if tok == "::1" else "[REDACTED_IP]"

    ip_safe = _IPV6_RE.sub(_sub_v6, _IPV4_RE.sub(_sub_v4, redacted))
    no_ctrl = "".join(ch if ord(ch) >= 32 else " " for ch in ip_safe)
    plain = " ".join(no_ctrl.replace("<", "").replace(">", "").split()).strip()
    if len(plain) > max_len:
        return plain[: max_len - 3].rstrip() + "..."
    return plain


def build_live_examples_response(
    mission: MissionDefinition,
    *,
    is_completed: bool,
    detections_by_type: list[tuple[DetectionRecord, SentinelEvent | None]],
) -> MissionLiveExamplesResponse:
    """Build sanitized 'See It Live' examples tied to this mission without leaking spoilers or secrets."""
    topic_key, spoiler_safe = _MISSION_TOPIC_MAP.get(mission.id, ("brute_force", True))
    spec = _TOPIC_SPECS[topic_key]
    mitre = MITRE_TECHNIQUES[spec.primary_rule]

    if not spoiler_safe and not is_completed:
        return MissionLiveExamplesResponse(
            mission_id=mission.id,
            unlocked_for_live=False,
            spoiler_protected=True,
            topic_label="Live SOC Detection Link Locked",
            detection_types=(),
            mitre_id=None,
            bridge_note="",
            how_to_try_locally="",
            notice=(
                "Complete this investigation first to unlock the matching live SOC "
                "honeypot examples without spoiling the verdict."
            ),
            examples=(),
        )

    cards: list[LiveExampleCard] = []
    for det, first_event in detections_by_type[:3]:
        # Phase 15 hardening: never return raw attacker log lines (first_event.raw_input),
        # external IPs, usernames, or free-form LLM summary prose from /live-examples.
        svc_label = first_event.service.value if first_event is not None else "lab"
        ev_type_label = first_event.event_type if first_event is not None else det.detection_type
        safe_summary = (
            f"Rule detection ({det.detection_type}, {det.mitre_id} {det.mitre_name}): "
            f"{int(det.event_count)} event(s) grouped under severity={det.severity}, "
            f"heuristic_score={float(det.confidence):.2f} (not a probability)."
        )
        safe_preview = (
            f"service={svc_label} | event_type={ev_type_label} | "
            f"tactic={det.mitre_tactic} | events={int(det.event_count)} | "
            f"source=[REDACTED_HOST]"
        )
        cards.append(
            LiveExampleCard(
                detection_id=det.detection_id,
                detection_type=det.detection_type,
                mitre_id=det.mitre_id,
                mitre_name=det.mitre_name,
                mitre_tactic=det.mitre_tactic,
                severity=det.severity,
                heuristic_score=round(float(det.confidence), 2),
                event_count=int(det.event_count),
                created_at_utc=det.created_at,
                summary=_sanitize_live_text(safe_summary, max_len=280),
                sanitized_evidence_preview=_sanitize_live_text(safe_preview, max_len=160),
            )
        )

    return MissionLiveExamplesResponse(
        mission_id=mission.id,
        unlocked_for_live=True,
        spoiler_protected=False,
        topic_label=spec.topic_label,
        detection_types=spec.detection_types,
        mitre_id=mitre.mitre_id,
        bridge_note=spec.bridge_note,
        how_to_try_locally=spec.how_to_try_locally,
        notice=(
            "Showing metadata-only summaries of local SOC detections (no raw log lines, "
            "external IPs, credentials, answers, or session tokens)."
        ),
        examples=tuple(cards),
    )


def get_mission_detection_types(mission_id: str) -> tuple[str, ...]:
    """Return detection_types mapped for live SOC lookup."""
    topic_key, _ = _MISSION_TOPIC_MAP.get(mission_id, ("brute_force", True))
    return _TOPIC_SPECS[topic_key].detection_types
