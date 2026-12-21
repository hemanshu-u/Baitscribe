"""Deterministic rule-based detection engine with MITRE ATT&CK / ATLAS mapping.

Confidence Score Methodology (Hand-Picked Heuristics, NOT Probabilities):
- All confidence scores are hand-picked heuristic numbers in [0.05, 0.99] reflecting
  rule specificity and corroborating indicators:
  - brute_force (T1110): base 0.75 + 0.10 if avg_gap <= fast_gap + up to 0.10 for extra attempts (max 0.95)
  - credential_stuffing (T1110.004): base 0.72 + 0.04 per unique username (max 0.95)
  - scanning (T1595): base 0.68 + 0.04 per distinct scanned path (max 0.92)
  - sql_injection (T1190): base 0.80 + 0.03 per matching event (max 0.95)
  - command_injection (T1059): base 0.82 + 0.03 per matching event (max 0.96)
  - path_traversal (T1083): base 0.78 + 0.08 if targeting sensitive OS files (max 0.94)
  - metadata_probing (T1552.005): 0.92 for IAM credential path probes, 0.84 otherwise
  - download_attempt (T1105): 0.94 if piped to sh/bash, 0.86 otherwise
  - suspicious_upload (T1105): 0.88 if executable/script or rejected oversized, 0.74 otherwise
  - prompt_injection (AML.T0051.001): fixed 0.90 heuristic score on regex match

Episode Clustering:
- Matching events per IP are grouped into continuous attack episodes split only when
  a quiet gap exceeds `analysis_window_minutes`.
- Growing attacks inside an episode keep the same `dedupe_key` (anchored to `episode_start`)
  so SQLite updates the existing detection row's `event_count` and evidence rather than
  creating near-duplicate rows.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timezone, timedelta
from typing import Iterable

from ai_service.features import (
    DOWNLOAD_CMD_RE,
    FAILED_LOGIN_EVENT_TYPES,
    HTTP_CMDI_RE,
    METADATA_RE,
    PROMPT_INJECTION_RE,
    SCAN_EVENT_TYPES,
    SENSITIVE_FILE_RE,
    SQLI_RE,
    SSH_CMDI_RE,
    TRAVERSAL_SEQ_RE,
    _extract_cred_info,
    _extract_url_path,
    normalize_for_inspection,
    normalize_sql_for_inspection,
)
from ai_service.mitre import get_mitre_technique
from ai_service.models import (
    DetectionRecord,
    SeverityLevel,
    make_deterministic_detection_id,
)
from collector.schema import SentinelEvent, ServiceName
from config import DetectionThresholds, SentinelSettings, get_settings

_DANGEROUS_EXTS = (
    ".sh",
    ".exe",
    ".bat",
    ".cmd",
    ".ps1",
    ".py",
    ".pl",
    ".php",
    ".jsp",
    ".elf",
    ".dll",
    ".so",
    ".bin",
    ".vbs",
    ".jar",
)


def cluster_by_quiet_gap(
    events: list[SentinelEvent], quiet_gap_minutes: int
) -> list[list[SentinelEvent]]:
    """Group chronologically ordered events into continuous episodes.

    A new episode begins only when consecutive events are separated by more than
    `quiet_gap_minutes`. Continuous attacks longer than `quiet_gap_minutes` remain
    a single episode.
    """
    if not events:
        return []
    ordered = sorted(events, key=lambda e: e.timestamp)
    gap_limit = timedelta(minutes=quiet_gap_minutes)
    episodes: list[list[SentinelEvent]] = [[ordered[0]]]
    for ev in ordered[1:]:
        if ev.timestamp - episodes[-1][-1].timestamp > gap_limit:
            episodes.append([ev])
        else:
            episodes[-1].append(ev)
    return episodes


def _build_detection(
    *,
    source_ip: str,
    detection_type: str,
    severity: SeverityLevel,
    confidence: float,
    evidence_events: list[SentinelEvent],
    reason: str,
    max_evidence: int,
) -> DetectionRecord:
    mitre = get_mitre_technique(detection_type)
    ordered = sorted(evidence_events, key=lambda e: e.timestamp)
    first_seen = ordered[0].timestamp
    last_seen = ordered[-1].timestamp
    episode_start_iso = first_seen.astimezone(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%fZ"
    )
    capped_events = ordered[-max_evidence:]
    evidence_ids = [e.event_id for e in capped_events]
    total_count = len(ordered)

    # Anchor dedupe_key to episode_start so growing episodes update in place.
    dedupe_key = f"{detection_type}|{source_ip}|{mitre.mitre_id}|{episode_start_iso}"
    bounded_conf = round(max(0.05, min(confidence, 0.99)), 2)
    summary = (
        f"Heuristic detection ({detection_type}, {mitre.mitre_id} {mitre.mitre_name}): "
        f"{reason} (source={source_ip}, severity={severity}, "
        f"heuristic_score={bounded_conf:.2f}, event_count={total_count})."
    )
    return DetectionRecord(
        detection_id=make_deterministic_detection_id(dedupe_key),
        dedupe_key=dedupe_key,
        created_at=last_seen,
        first_seen=first_seen,
        last_seen=last_seen,
        source_ip=source_ip,
        detection_type=detection_type,
        severity=severity,
        confidence=bounded_conf,
        event_count=total_count,
        evidence_event_ids=evidence_ids,
        reason=reason,
        mitre_id=mitre.mitre_id,
        mitre_name=mitre.mitre_name,
        mitre_tactic=mitre.tactic,
        mitre_framework=mitre.framework,
        summary=summary,
        summary_source="deterministic_template",
    )


class RuleDetector:
    """Applies configurable heuristic detection rules to normalized events."""

    def __init__(self, settings: SentinelSettings | None = None) -> None:
        self.settings = settings or get_settings()
        self.thresholds: DetectionThresholds = self.settings.detection_thresholds

    def analyze(self, events: Iterable[SentinelEvent]) -> list[DetectionRecord]:
        """Evaluate all rules per source IP and continuous episode."""
        by_ip: dict[str, list[SentinelEvent]] = defaultdict(list)
        for ev in sorted(events, key=lambda e: e.timestamp):
            by_ip[str(ev.source_ip)].append(ev)

        detections: list[DetectionRecord] = []
        t = self.thresholds

        for source_ip, ip_events in by_ip.items():
            # 1 & 2. Episode-clustered Brute Force and Credential Stuffing
            failed_logins = [
                e for e in ip_events if e.event_type in FAILED_LOGIN_EVENT_TYPES
            ]
            for episode in cluster_by_quiet_gap(failed_logins, t.analysis_window_minutes):
                usernames: list[str] = []
                pw_hashes: set[str] = set()
                for e in episode:
                    u, h = _extract_cred_info(e)
                    if u:
                        usernames.append(u)
                    if h:
                        pw_hashes.add(h)
                unique_users = set(usernames)
                span_minutes = max(
                    0.0,
                    (episode[-1].timestamp - episode[0].timestamp).total_seconds() / 60.0,
                )

                if (
                    len(unique_users) >= t.credential_stuffing_min_unique_users
                    and len(pw_hashes) >= t.credential_stuffing_min_unique_users
                ):
                    conf = min(0.95, 0.72 + 0.04 * len(unique_users))
                    detections.append(
                        _build_detection(
                            source_ip=source_ip,
                            detection_type="credential_stuffing",
                            severity="high",
                            confidence=conf,
                            evidence_events=episode,
                            reason=(
                                f"{len(episode)} failed logins across "
                                f"{len(unique_users)} distinct usernames and "
                                f"{len(pw_hashes)} distinct password hashes "
                                f"(episode span {span_minutes:.1f}m)"
                            ),
                            max_evidence=t.max_evidence_events,
                        )
                    )

                max_per_user = max(
                    (usernames.count(u) for u in unique_users), default=len(episode)
                )
                is_pure_stuffing = (
                    len(unique_users) >= t.credential_stuffing_min_unique_users
                    and len(pw_hashes) >= t.credential_stuffing_min_unique_users
                    and max_per_user == 1
                )
                if len(episode) >= t.brute_force_min_attempts and not is_pure_stuffing:
                    gaps = [
                        (episode[i].timestamp - episode[i - 1].timestamp).total_seconds()
                        for i in range(1, len(episode))
                    ]
                    avg_gap = sum(gaps) / len(gaps) if gaps else 0.0
                    fast_burst = bool(gaps) and avg_gap <= t.brute_force_fast_gap_seconds
                    conf = (
                        0.75
                        + (0.10 if fast_burst else 0.0)
                        + min(0.10, 0.02 * (len(episode) - t.brute_force_min_attempts))
                    )
                    detections.append(
                        _build_detection(
                            source_ip=source_ip,
                            detection_type="brute_force",
                            severity=(
                                "high"
                                if fast_burst or len(episode) >= 8
                                else "medium"
                            ),
                            confidence=conf,
                            evidence_events=episode,
                            reason=(
                                f"{len(episode)} failed login attempts "
                                f"(episode span {span_minutes:.1f}m, avg gap {avg_gap:.2f}s)"
                            ),
                            max_evidence=t.max_evidence_events,
                        )
                    )

            # 3. Episode-clustered Active Scanning
            scan_events = [e for e in ip_events if e.event_type in SCAN_EVENT_TYPES]
            for episode in cluster_by_quiet_gap(scan_events, t.analysis_window_minutes):
                distinct_scan_paths = {
                    path for e in episode if (path := _extract_url_path(e))
                }
                if len(distinct_scan_paths) >= t.scanning_min_unique_paths:
                    has_env_probe = any(e.event_type == "http_env_probe" for e in episode)
                    detections.append(
                        _build_detection(
                            source_ip=source_ip,
                            detection_type="scanning",
                            severity=(
                                "high"
                                if has_env_probe and len(distinct_scan_paths) >= 8
                                else "medium"
                            ),
                            confidence=min(
                                0.92, 0.68 + 0.04 * len(distinct_scan_paths)
                            ),
                            evidence_events=episode,
                            reason=(
                                f"Probed {len(distinct_scan_paths)} distinct paths across "
                                f"{len(episode)} scan event(s)"
                            ),
                            max_evidence=t.max_evidence_events,
                        )
                    )

            # 4. SQL Injection
            sqli_events = []
            for e in ip_events:
                meta_user = str(e.metadata.get("username") or "")
                combined = f"{e.raw_input} {_extract_url_path(e) or ''} {meta_user}"
                if SQLI_RE.search(combined) or SQLI_RE.search(
                    normalize_sql_for_inspection(combined)
                ):
                    sqli_events.append(e)
            for episode in cluster_by_quiet_gap(sqli_events, t.analysis_window_minutes):
                detections.append(
                    _build_detection(
                        source_ip=source_ip,
                        detection_type="sql_injection",
                        severity="high",
                        confidence=min(0.95, 0.80 + 0.03 * len(episode)),
                        evidence_events=episode,
                        reason=(
                            f"Matched SQL injection syntax across {len(episode)} event(s)"
                        ),
                        max_evidence=t.max_evidence_events,
                    )
                )

            # 5. Command Injection / Interpreter Abuse
            cmdi_events = []
            for e in ip_events:
                meta_user = str(e.metadata.get("username") or "")
                text = normalize_for_inspection(
                    f"{e.raw_input} {_extract_url_path(e) or ''} {meta_user}"
                )
                if e.service is ServiceName.SSH and e.event_type == "ssh_command_input":
                    if SSH_CMDI_RE.search(e.raw_input) or SSH_CMDI_RE.search(text):
                        cmdi_events.append(e)
                elif e.service in {ServiceName.HTTP_LOGIN, ServiceName.API}:
                    if HTTP_CMDI_RE.search(text):
                        cmdi_events.append(e)
            for episode in cluster_by_quiet_gap(cmdi_events, t.analysis_window_minutes):
                critical_cmd = any(
                    re.search(
                        r"(?i)(?:/dev/tcp/|nc\s+-e|bash\s+-i|chmod\s+\+x)",
                        e.raw_input,
                    )
                    for e in episode
                )
                detections.append(
                    _build_detection(
                        source_ip=source_ip,
                        detection_type="command_injection",
                        severity="critical" if critical_cmd else "high",
                        confidence=min(0.96, 0.82 + 0.03 * len(episode)),
                        evidence_events=episode,
                        reason=(
                            f"Matched shell/command injection indicators across "
                            f"{len(episode)} event(s)"
                        ),
                        max_evidence=t.max_evidence_events,
                    )
                )

            # 6. Path Traversal
            trav_events = []
            for e in ip_events:
                raw_text = f"{e.raw_input} {_extract_url_path(e) or ''}"
                norm_text = normalize_for_inspection(raw_text)
                if (
                    TRAVERSAL_SEQ_RE.search(raw_text)
                    or TRAVERSAL_SEQ_RE.search(norm_text)
                    or (
                        e.service in {ServiceName.HTTP_LOGIN, ServiceName.API}
                        and (
                            SENSITIVE_FILE_RE.search(raw_text)
                            or SENSITIVE_FILE_RE.search(norm_text)
                        )
                    )
                ):
                    trav_events.append(e)
            for episode in cluster_by_quiet_gap(trav_events, t.analysis_window_minutes):
                targets_secret_file = any(
                    SENSITIVE_FILE_RE.search(
                        normalize_for_inspection(
                            f"{e.raw_input} {_extract_url_path(e) or ''}"
                        )
                    )
                    for e in episode
                )
                detections.append(
                    _build_detection(
                        source_ip=source_ip,
                        detection_type="path_traversal",
                        severity="high" if targets_secret_file else "medium",
                        confidence=min(
                            0.94, 0.78 + (0.08 if targets_secret_file else 0.0)
                        ),
                        evidence_events=episode,
                        reason=(
                            f"Matched directory traversal / sensitive file probe across "
                            f"{len(episode)} event(s)"
                        ),
                        max_evidence=t.max_evidence_events,
                    )
                )

            # 7. Cloud Metadata Probing
            meta_events = [
                e
                for e in ip_events
                if e.event_type == "api_metadata_probe"
                or METADATA_RE.search(f"{e.raw_input} {_extract_url_path(e) or ''}")
                or METADATA_RE.search(
                    normalize_for_inspection(
                        f"{e.raw_input} {_extract_url_path(e) or ''}"
                    )
                )
            ]
            for episode in cluster_by_quiet_gap(meta_events, t.analysis_window_minutes):
                iam_probe = any(
                    "security-credentials"
                    in normalize_for_inspection(
                        f"{e.raw_input} {_extract_url_path(e) or ''}"
                    ).lower()
                    for e in episode
                )
                detections.append(
                    _build_detection(
                        source_ip=source_ip,
                        detection_type="metadata_probing",
                        severity="high",
                        confidence=0.92 if iam_probe else 0.84,
                        evidence_events=episode,
                        reason=(
                            f"Cloud instance metadata API probed in {len(episode)} event(s)"
                        ),
                        max_evidence=t.max_evidence_events,
                    )
                )

            # 8. Download Attempts
            dl_events = [
                e
                for e in ip_events
                if e.metadata.get("cowrie_download_attempt") is True
                or DOWNLOAD_CMD_RE.search(normalize_for_inspection(e.raw_input))
            ]
            for episode in cluster_by_quiet_gap(dl_events, t.analysis_window_minutes):
                piped_shell = any(
                    re.search(r"\|\s*(?:sh|bash)\b", e.raw_input, re.IGNORECASE)
                    for e in episode
                )
                detections.append(
                    _build_detection(
                        source_ip=source_ip,
                        detection_type="download_attempt",
                        severity="critical" if piped_shell else "high",
                        confidence=0.94 if piped_shell else 0.86,
                        evidence_events=episode,
                        reason=(
                            f"Remote tool download attempt recorded in {len(episode)} event(s)"
                        ),
                        max_evidence=t.max_evidence_events,
                    )
                )

            # 9. Suspicious Uploads
            suspicious_uploads: list[SentinelEvent] = []
            for e in ip_events:
                if e.event_type not in {"api_file_upload", "api_upload_rejected"}:
                    continue
                fname = str(e.metadata.get("filename") or "").lower()
                size_bytes = e.metadata.get("size_bytes")
                size_int = size_bytes if isinstance(size_bytes, int) else 0
                rejected = e.metadata.get("rejected_too_large") is True
                bad_ext = any(fname.endswith(ext) for ext in _DANGEROUS_EXTS)
                if rejected or bad_ext or size_int >= t.suspicious_upload_min_bytes:
                    suspicious_uploads.append(e)
            for episode in cluster_by_quiet_gap(
                suspicious_uploads, t.analysis_window_minutes
            ):
                has_exec_or_rejected = any(
                    e.metadata.get("rejected_too_large") is True
                    or any(
                        str(e.metadata.get("filename") or "").lower().endswith(ext)
                        for ext in _DANGEROUS_EXTS
                    )
                    for e in episode
                )
                detections.append(
                    _build_detection(
                        source_ip=source_ip,
                        detection_type="suspicious_upload",
                        severity="high" if has_exec_or_rejected else "medium",
                        confidence=0.88 if has_exec_or_rejected else 0.74,
                        evidence_events=episode,
                        reason=(
                            f"{len(episode)} suspicious upload(s) matching "
                            f"size >= {t.suspicious_upload_min_bytes} bytes, rejection, or script/binary extension"
                        ),
                        max_evidence=t.max_evidence_events,
                    )
                )

            # 10. Prompt Injection Attempts
            pi_events = []
            for e in ip_events:
                meta_text = " ".join(
                    str(v) for v in e.metadata.values() if isinstance(v, str)
                )
                combined_pi = f"{e.raw_input} {meta_text}"
                if PROMPT_INJECTION_RE.search(combined_pi) or PROMPT_INJECTION_RE.search(
                    normalize_for_inspection(combined_pi)
                ):
                    pi_events.append(e)
            for episode in cluster_by_quiet_gap(pi_events, t.analysis_window_minutes):
                detections.append(
                    _build_detection(
                        source_ip=source_ip,
                        detection_type="prompt_injection",
                        severity="high",
                        confidence=0.90,
                        evidence_events=episode,
                        reason=(
                            f"Detected prompt-injection / guardrail-bypass phrasing in "
                            f"{len(episode)} untrusted event(s)"
                        ),
                        max_evidence=t.max_evidence_events,
                    )
                )

        return detections
