"""Phase 5 automated incident report generator (JSON, Markdown, HTML — no PDF).

Security & escaping guarantees:
- All attacker-supplied text is re-redacted (zero secrets) and strictly escaped
  for both HTML (html.escape) and Markdown (character escaping + < / > escaping).
- Output filenames use strict whitelisted characters and are confined within
  the configured reports directory.
"""

from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from ai_service.models import (
    DetectionRecord,
    IncidentReport,
    ReportEvidenceItem,
)
from collector.sanitizer import redact_secrets_in_text
from config import SentinelSettings, get_settings
from storage.sqlite_store import SQLiteEventStore

_SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9_-]+")
_MD_ESCAPE_RE = re.compile(r"([\\`*_{}\[\]()#+\-!|])")

_PLAYBOOK_NEXT_STEPS: dict[str, list[str]] = {
    "brute_force": [
        "Block or rate-limit the source IP on perimeter and SSH/auth gateways.",
        "Enforce SSH key-based authentication and disable password login on real hosts.",
        "Verify decoy trap accounts are completely isolated from production credentials.",
    ],
    "credential_stuffing": [
        "Rate-limit login endpoints and add MFA / bot protection on real authentication flows.",
        "Check whether any targeted real usernames appear in known breach lists and force resets.",
        "Review source IP history across HTTP login and API auth logs.",
    ],
    "scanning": [
        "Inspect web server access logs on real infrastructure for the same probe paths.",
        "Confirm sensitive paths (/.env, /admin, /.git) are blocked or absent on production.",
        "Add the scanning IP to temporary watchlist or WAF throttle rules.",
    ],
    "sql_injection": [
        "Verify production API endpoints use parameterized SQL queries only.",
        "Add WAF inspection for boolean/UNION SQL injection signatures on query/body inputs.",
        "Audit whether the attacker targeted real database endpoints from the same IP.",
    ],
    "command_injection": [
        "Verify no user input reaches shell interpreters or subprocess calls in production.",
        "Check adjacent hosts for outbound shell or reverse-connection attempts.",
        "Isolate and rotate credentials on any non-honeypot host showing matching commands.",
    ],
    "path_traversal": [
        "Confirm file-serving handlers normalize paths and enforce root-directory confinement.",
        "Verify sensitive OS files (/etc/passwd, SSH keys) are inaccessible from web workers.",
        "Correlate traversal probes with follow-on exploitation attempts.",
    ],
    "metadata_probing": [
        "Enforce IMDSv2 (session-token required, hop limit = 1) on cloud compute instances.",
        "Audit outbound SSRF paths and block 169.254.169.254 access from untrusted workloads.",
        "Verify IAM instance roles follow least privilege.",
    ],
    "download_attempt": [
        "Inspect captured URLs passively (do NOT fetch unknown payloads outside a sandbox).",
        "Block malicious staging domains/IPs in egress DNS/firewall policies.",
        "Check real hosts for unexpected outbound wget/curl activity.",
    ],
    "suspicious_upload": [
        "Keep upload payloads discarded/quarantined and never execute uploaded files.",
        "Enforce strict MIME, extension allowlists, and body-size caps on real upload APIs.",
        "Check threat feeds for the captured SHA-256 payload digest.",
    ],
    "prompt_injection": [
        "Verify LLM summary outputs stayed constrained to untrusted data fences.",
        "Review whether any prompt-override phrasing co-occurred with SQLi/CMDi probes.",
        "Preserve raw evidence and confirm detection severity/MITRE fields remained unchanged.",
    ],
}


def escape_markdown_untrusted(text: str) -> str:
    """Redact secrets and escape Markdown/HTML syntax inside untrusted attacker text."""
    redacted = redact_secrets_in_text(text)
    single_line = " ".join(
        "".join(ch if ch >= " " else " " for ch in redacted).split()
    )
    escaped_html = single_line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_ESCAPE_RE.sub(r"\\\1", escaped_html)


def escape_html_untrusted(text: str) -> str:
    """Redact secrets and HTML-escape untrusted text safely."""
    redacted = redact_secrets_in_text(text)
    return html.escape(redacted, quote=True)


def safe_report_basename(detection: DetectionRecord) -> str:
    """Generate a traversal-free, deterministic basename for saved reports."""
    safe_type = _SAFE_SLUG_RE.sub("_", detection.detection_type)[:32].strip("_") or "event"
    short_id = _SAFE_SLUG_RE.sub("", detection.detection_id)[:12] or uuid4().hex[:12]
    return f"incident_{safe_type}_{short_id}"


class IncidentReportGenerator:
    """Builds and renders escaped incident reports in JSON, Markdown, and HTML."""

    def __init__(
        self,
        settings: SentinelSettings | None = None,
        store: SQLiteEventStore | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.store = store or SQLiteEventStore(self.settings.sqlite_db_path)

    def build_report(self, detection_id: str) -> IncidentReport | None:
        """Assemble a structured IncidentReport for detection_id, or None if missing."""
        det = self.store.get_detection_by_id(detection_id)
        if det is None:
            return None

        evidence_items: list[ReportEvidenceItem] = []
        services: list[str] = []
        for eid in det.evidence_event_ids:
            ev = self.store.get_event_by_id(eid)
            if ev is None:
                continue
            if ev.service.value not in services:
                services.append(ev.service.value)
            evidence_items.append(
                ReportEvidenceItem(
                    event_id=ev.event_id,
                    timestamp=ev.timestamp,
                    service=ev.service.value,
                    event_type=ev.event_type,
                    raw_input_redacted=redact_secrets_in_text(ev.raw_input)[:400],
                )
            )

        supp = self.store.find_active_suppression(
            source_ip=det.source_ip,
            detection_type=det.detection_type,
            services=services,
        )
        latest_fb = self.store.get_latest_feedback_for_detection(det.detection_id)
        next_steps = _PLAYBOOK_NEXT_STEPS.get(
            det.detection_type,
            [
                "Review captured evidence IDs and verify source IP activity in SQLite logs.",
                "Apply rate-limiting or containment if behavior targets non-honeypot assets.",
            ],
        )

        return IncidentReport(
            report_id=f"rep-{det.detection_id[:12]}",
            detection_id=det.detection_id,
            generated_at=datetime.now(timezone.utc),
            what_happened=redact_secrets_in_text(det.summary),
            source_ip=det.source_ip,
            services_involved=services or ["unknown"],
            what_was_tried=evidence_items,
            evidence_event_ids=det.evidence_event_ids,
            event_count=det.event_count,
            severity=det.severity,
            heuristic_confidence=det.confidence,
            mitre_id=det.mitre_id,
            mitre_name=det.mitre_name,
            mitre_tactic=det.mitre_tactic,
            mitre_framework=det.mitre_framework,
            reason=redact_secrets_in_text(det.reason),
            recommended_next_steps=next_steps,
            suppressed=supp is not None,
            latest_feedback_verdict=latest_fb.verdict if latest_fb else None,
        )

    @staticmethod
    def render_json(report: IncidentReport) -> str:
        """Render the incident report as formatted JSON."""
        return report.model_dump_json(indent=2)

    @staticmethod
    def render_markdown(report: IncidentReport) -> str:
        """Render the incident report as Markdown with escaped untrusted text."""
        def _code_safe(val: str) -> str:
            return redact_secrets_in_text(val).replace("`", "'").replace("\r", " ").replace("\n", " ")

        evidence_lines = [
            (
                f"- `{item.timestamp.isoformat()}` | `{_code_safe(item.service)}` | "
                f"`{_code_safe(item.event_type)}` | ID: `{_code_safe(item.event_id)}` | "
                f"Input: {escape_markdown_untrusted(item.raw_input_redacted)}"
            )
            for item in report.what_was_tried
        ] or ["- No detailed event payloads found in store."]
        steps_lines = [f"{idx}. {step}" for idx, step in enumerate(report.recommended_next_steps, 1)]
        evidence_id_list = ", ".join(f"`{_code_safe(eid)}`" for eid in report.evidence_event_ids)

        trusted_framework = (
            report.mitre_framework
            if report.mitre_framework in {"MITRE ATT&CK", "MITRE ATLAS"}
            else escape_markdown_untrusted(report.mitre_framework)
        )
        return (
            f"# BaitScribe Incident Report (`{_code_safe(report.report_id)}`)\n\n"
            f"- **Detection ID:** `{_code_safe(report.detection_id)}`\n"
            f"- **Generated At (UTC):** `{report.generated_at.isoformat()}`\n"
            f"- **Source IP:** `{_code_safe(report.source_ip)}`\n"
            f"- **Services:** `{', '.join(_code_safe(s) for s in report.services_involved)}`\n"
            f"- **Severity:** `{report.severity}`\n"
            f"- **Heuristic Confidence:** `{report.heuristic_confidence:.2f}` "
            f"*(heuristic score, not a statistical probability)*\n"
            f"- **MITRE Mapping:** `{_code_safe(report.mitre_id)}` — "
            f"{escape_markdown_untrusted(report.mitre_name)} "
            f"({escape_markdown_untrusted(report.mitre_tactic)}, {trusted_framework})\n"
            f"- **Suppressed:** `{report.suppressed}`\n"
            f"- **Analyst Verdict:** `{report.latest_feedback_verdict or 'unreviewed'}`\n\n"
            f"## What Happened\n"
            f"{escape_markdown_untrusted(report.what_happened)}\n\n"
            f"**Rule Reason:** {escape_markdown_untrusted(report.reason)}\n\n"
            f"## What Was Tried ({report.event_count} event(s))\n"
            + "\n".join(evidence_lines)
            + "\n\n## Evidence Event IDs\n"
            + evidence_id_list
            + "\n\n## Recommended Next Steps\n"
            + "\n".join(steps_lines)
            + "\n"
        )

    @staticmethod
    def render_html(report: IncidentReport) -> str:
        """Render a self-contained HTML5 report with strict HTML escaping."""
        evidence_rows = "".join(
            "<tr>"
            f"<td><code>{escape_html_untrusted(item.timestamp.isoformat())}</code></td>"
            f"<td>{escape_html_untrusted(item.service)}</td>"
            f"<td>{escape_html_untrusted(item.event_type)}</td>"
            f"<td><code>{escape_html_untrusted(item.event_id)}</code></td>"
            f"<td><code>{escape_html_untrusted(item.raw_input_redacted)}</code></td>"
            "</tr>"
            for item in report.what_was_tried
        )
        steps_html = "".join(
            f"<li>{escape_html_untrusted(step)}</li>"
            for step in report.recommended_next_steps
        )
        ids_html = ", ".join(
            f"<code>{escape_html_untrusted(eid)}</code>"
            for eid in report.evidence_event_ids
        )
        return (
            "<!DOCTYPE html>\n"
            '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            f"<title>BaitScribe Report - {escape_html_untrusted(report.report_id)}</title>\n"
            "<style>"
            "body{font-family:system-ui,sans-serif;max-width:960px;margin:24px auto;padding:0 16px;color:#111;}"
            "table{border-collapse:collapse;width:100%;margin:12px 0;font-size:14px;}"
            "th,td{border:1px solid #ccc;padding:8px;text-align:left;vertical-align:top;}"
            "th{background:#f4f4f4;}code{background:#f6f6f6;padding:1px 4px;border-radius:3px;}"
            "</style>\n</head>\n<body>\n"
            f"<h1>BaitScribe Incident Report ({escape_html_untrusted(report.report_id)})</h1>\n"
            "<ul>\n"
            f"<li><strong>Detection ID:</strong> <code>{escape_html_untrusted(report.detection_id)}</code></li>\n"
            f"<li><strong>Generated At (UTC):</strong> {escape_html_untrusted(report.generated_at.isoformat())}</li>\n"
            f"<li><strong>Source IP:</strong> <code>{escape_html_untrusted(report.source_ip)}</code></li>\n"
            f"<li><strong>Severity:</strong> {escape_html_untrusted(report.severity)}</li>\n"
            f"<li><strong>Heuristic Confidence:</strong> {report.heuristic_confidence:.2f} (heuristic score, not a probability)</li>\n"
            f"<li><strong>MITRE Mapping:</strong> {escape_html_untrusted(report.mitre_id)} — "
            f"{escape_html_untrusted(report.mitre_name)} "
            f"({escape_html_untrusted(report.mitre_tactic)}, {escape_html_untrusted(report.mitre_framework)})</li>\n"
            f"<li><strong>Suppressed:</strong> {escape_html_untrusted(str(report.suppressed))}</li>\n"
            f"<li><strong>Analyst Verdict:</strong> {escape_html_untrusted(report.latest_feedback_verdict or 'unreviewed')}</li>\n"
            "</ul>\n"
            "<h2>What Happened</h2>\n"
            f"<p>{escape_html_untrusted(report.what_happened)}</p>\n"
            f"<p><strong>Rule Reason:</strong> {escape_html_untrusted(report.reason)}</p>\n"
            f"<h2>What Was Tried ({report.event_count} event(s))</h2>\n"
            "<table><thead><tr><th>Timestamp</th><th>Service</th><th>Type</th><th>Event ID</th><th>Redacted Input</th></tr></thead>"
            f"<tbody>{evidence_rows}</tbody></table>\n"
            "<h2>Evidence Event IDs</h2>\n"
            f"<p>{ids_html}</p>\n"
            "<h2>Recommended Next Steps</h2>\n"
            f"<ol>{steps_html}</ol>\n"
            "</body>\n</html>\n"
        )

    def save_reports(
        self, report: IncidentReport, *, output_dir: Path | None = None
    ) -> dict[str, Path]:
        """Write JSON, Markdown, and HTML files safely inside output_dir."""
        target_dir = (output_dir or self.settings.sample_reports_dir).resolve()
        target_dir.mkdir(parents=True, exist_ok=True)
        det = self.store.get_detection_by_id(report.detection_id)
        if det is None:
            raise ValueError(f"Detection not found: {report.detection_id}")

        base = safe_report_basename(det)
        outputs = {
            "json": (target_dir / f"{base}.json").resolve(),
            "markdown": (target_dir / f"{base}.md").resolve(),
            "html": (target_dir / f"{base}.html").resolve(),
        }
        renderers = {
            "json": self.render_json(report),
            "markdown": self.render_markdown(report),
            "html": self.render_html(report),
        }
        for fmt, out_path in outputs.items():
            if not out_path.is_relative_to(target_dir):
                raise ValueError(f"Unsafe report output path: {out_path}")
            out_path.write_text(renderers[fmt], encoding="utf-8")
        return outputs
