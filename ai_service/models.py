"""Pydantic models for Phase 4 feature extraction, detections, and analysis API."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from uuid import NAMESPACE_URL, uuid5

from pydantic import BaseModel, ConfigDict, Field

SeverityLevel = Literal["low", "medium", "high", "critical"]
SummarySource = Literal[
    "deterministic_template",
    "ollama_guarded",
    "byok_anthropic",
    "byok_openai",
    "byok_deepseek",
    "byok_nvidia",
    "byok_kimi",
    "byok_gemini",
    "deterministic_fallback",
]
FeedbackVerdict = Literal["true_positive", "false_positive", "reclassified"]
AlertStatus = Literal["open", "suppressed", "rate_limited"]
WebhookStatus = Literal["disabled", "sent", "failed"]


class SessionFeatures(BaseModel):
    """Behavioral features computed for a single honeypot session_id."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str
    source_ip: str
    service: str
    event_count: int
    event_ids: list[str]
    first_seen: datetime
    last_seen: datetime
    duration_seconds: float
    login_attempt_count: int
    failed_login_count: int
    distinct_usernames: int
    distinct_password_hashes: int
    inter_attempt_seconds: list[float]
    min_gap_seconds: float | None
    avg_gap_seconds: float | None
    commands: list[str]
    url_paths: list[str]
    suspicious_keywords: list[str]
    max_payload_bytes: int
    total_payload_bytes: int


class IPFeatures(BaseModel):
    """Aggregated behavioral features for one source IP across sessions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    source_ip: str
    event_count: int
    session_ids: list[str]
    event_ids: list[str]
    services_touched: list[str]
    first_seen: datetime
    last_seen: datetime
    inter_attempt_seconds: list[float]
    min_gap_seconds: float | None
    avg_gap_seconds: float | None
    login_attempt_count: int
    failed_login_count: int
    distinct_usernames: int
    distinct_password_hashes: int
    distinct_scan_paths: int
    scan_probe_count: int
    commands: list[str]
    url_paths: list[str]
    suspicious_keywords: list[str]
    max_payload_bytes: int
    total_payload_bytes: int
    upload_count: int
    max_upload_bytes: int


def make_deterministic_detection_id(dedupe_key: str) -> str:
    """Derive a stable UUID5 detection_id from a deduplication key."""
    return str(uuid5(NAMESPACE_URL, f"sentinelcloud:detection:{dedupe_key}"))


class StructuredSummaryBrief(BaseModel):
    """Structured beginner-friendly SOC incident brief & learning breakdown."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    what_happened: str = Field(..., max_length=700)
    why_triggered: str = Field(..., max_length=700)
    root_cause_and_risk: str = Field(..., max_length=700)
    how_to_prevent: list[str] = Field(default_factory=list, max_length=6)
    learning_takeaway: str = Field(..., max_length=600)


class DetectionRecord(BaseModel):
    """Validated security detection produced by deterministic rules and guarded summary."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    detection_id: str
    dedupe_key: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    source_ip: str
    detection_type: str
    severity: SeverityLevel
    confidence: float = Field(..., ge=0.0, le=1.0)
    confidence_type: Literal["heuristic_score"] = "heuristic_score"
    event_count: int = Field(default=1, ge=1)
    evidence_event_ids: list[str] = Field(..., min_length=1)
    reason: str
    mitre_id: str
    mitre_name: str
    mitre_tactic: str
    mitre_framework: str = "MITRE ATT&CK"
    summary: str
    summary_source: SummarySource = "deterministic_template"
    summary_brief: StructuredSummaryBrief | None = None
    suppressed: bool = False


class AnalysisRunResponse(BaseModel):
    """Summary returned by POST /analyze."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    events_analyzed: int
    sessions_evaluated: int
    ips_evaluated: int
    detections_found: int
    detections_inserted: int
    detections_updated: int = 0
    duplicates_skipped: int
    alerts_created: int = 0
    alerts_suppressed: int = 0
    alerts_rate_limited: int = 0
    detections: list[DetectionRecord]
    rate_limited_detections: list["RateLimitedDetectionRecord"] = Field(
        default_factory=list
    )


class ReportEvidenceItem(BaseModel):
    """Sanitized single event timeline entry included in incident reports."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str
    timestamp: datetime
    service: str
    event_type: str
    raw_input_redacted: str


class IncidentReport(BaseModel):
    """Structured Phase 5 incident report derived from a detection and its evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    report_id: str
    detection_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    what_happened: str
    source_ip: str
    services_involved: list[str]
    what_was_tried: list[ReportEvidenceItem]
    evidence_event_ids: list[str]
    event_count: int
    severity: SeverityLevel
    heuristic_confidence: float
    confidence_type: Literal["heuristic_score"] = "heuristic_score"
    mitre_id: str
    mitre_name: str
    mitre_tactic: str
    mitre_framework: str
    reason: str
    recommended_next_steps: list[str]
    suppressed: bool = False
    latest_feedback_verdict: FeedbackVerdict | None = None


class RateLimitedDetectionRecord(BaseModel):
    """Explicit record of a high/critical detection held back by alert rate limiting."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    detection_id: str
    recorded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_ip: str
    detection_type: str
    severity: SeverityLevel
    mitre_id: str
    event_count: int
    rate_limit_reason: str


class AlertRecord(BaseModel):
    """Local high-severity alert record with deduplication & webhook status."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_id: str
    detection_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_ip: str
    detection_type: str
    severity: SeverityLevel
    mitre_id: str
    event_count: int
    alert_reason: str
    summary: str
    status: AlertStatus = "open"
    webhook_status: WebhookStatus = "disabled"


class FeedbackRequest(BaseModel):
    """Validated analyst feedback submission payload."""

    model_config = ConfigDict(extra="forbid")

    verdict: FeedbackVerdict
    reclassified_type: str | None = Field(default=None, max_length=64)
    note: str = Field(default="", max_length=500)
    analyst: str = Field(
        default="local_analyst",
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9._-]+$",
    )
    create_suppression: bool = False
    suppression_service: str | None = Field(default=None, max_length=32)


class AnalystFeedbackRecord(BaseModel):
    """Append-only analyst feedback history entry."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    feedback_id: str
    detection_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    verdict: FeedbackVerdict
    reclassified_type: str | None = None
    note: str
    analyst: str
    suppression_id: str | None = None


class SuppressionRule(BaseModel):
    """Narrow, visible, and reversible false-positive suppression rule."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    suppression_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_ip: str
    detection_type: str
    service: str | None = None
    reason: str
    feedback_id: str | None = None
    active: bool = True
    revoked_at: datetime | None = None
