"""Phase 5 analyst feedback service with narrow, visible, reversible suppressions.

Invariants:
- Original detections are NEVER modified or overwritten by analyst feedback.
- Feedback is strictly append-only (full history preserved).
- Suppressions are scoped strictly to an exact (source_ip, detection_type[, service])
  and never auto-tune global rule thresholds.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from uuid import uuid4

from ai_service.models import (
    AnalystFeedbackRecord,
    FeedbackRequest,
    SuppressionRule,
)
from collector.sanitizer import redact_secrets_in_text, sanitize_metadata_str
from config import SentinelSettings, get_settings
from storage.sqlite_store import SQLiteEventStore

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,63}$")


class FeedbackService:
    """Manages append-only analyst verdicts and narrow reversible suppressions."""

    def __init__(
        self,
        settings: SentinelSettings | None = None,
        store: SQLiteEventStore | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.store = store or SQLiteEventStore(self.settings.sqlite_db_path)

    def submit_feedback(
        self, detection_id: str, payload: FeedbackRequest
    ) -> tuple[AnalystFeedbackRecord, SuppressionRule | None]:
        """Record an analyst verdict and optionally create a narrow suppression rule."""
        det = self.store.get_detection_by_id(detection_id)
        if det is None:
            raise KeyError(f"Detection not found: {detection_id}")

        reclassified: str | None = None
        if payload.verdict == "reclassified":
            raw_rc = (payload.reclassified_type or "").strip().lower()
            if not raw_rc or not _SLUG_RE.match(raw_rc):
                raise ValueError(
                    "reclassified_type must be a lowercase slug when verdict is 'reclassified'."
                )
            reclassified = raw_rc
        elif payload.reclassified_type is not None:
            raise ValueError(
                "reclassified_type is only valid when verdict is 'reclassified'."
            )

        if payload.create_suppression and payload.verdict != "false_positive":
            raise ValueError(
                "Suppressions may only be created for 'false_positive' verdicts."
            )

        clean_note = sanitize_metadata_str(
            redact_secrets_in_text(payload.note), max_bytes=500
        )
        now = datetime.now(timezone.utc)
        feedback_id = f"fb-{uuid4().hex[:16]}"
        suppression: SuppressionRule | None = None

        if payload.create_suppression:
            service_scope: str | None = None
            if payload.suppression_service is not None:
                svc = payload.suppression_service.strip().lower()
                if svc and not _SLUG_RE.match(svc):
                    raise ValueError("Invalid suppression_service slug.")
                service_scope = svc or None

            suppression = SuppressionRule(
                suppression_id=f"sup-{uuid4().hex[:16]}",
                created_at=now,
                updated_at=now,
                source_ip=det.source_ip,
                detection_type=det.detection_type,
                service=service_scope,
                reason=clean_note or f"Marked false_positive on {det.detection_id}",
                feedback_id=feedback_id,
                active=True,
                revoked_at=None,
            )
            self.store.insert_suppression(suppression)

        record = AnalystFeedbackRecord(
            feedback_id=feedback_id,
            detection_id=det.detection_id,
            created_at=now,
            verdict=payload.verdict,
            reclassified_type=reclassified,
            note=clean_note,
            analyst=payload.analyst,
            suppression_id=suppression.suppression_id if suppression else None,
        )
        self.store.insert_feedback(record)
        return record, suppression

    def get_feedback_history(
        self, detection_id: str
    ) -> list[AnalystFeedbackRecord]:
        """Return full chronological feedback history for detection_id."""
        det = self.store.get_detection_by_id(detection_id)
        if det is None:
            raise KeyError(f"Detection not found: {detection_id}")
        return self.store.list_feedback_for_detection(detection_id)

    def revoke_suppression(self, suppression_id: str) -> SuppressionRule:
        """Reverse/deactivate a suppression rule while retaining its record."""
        revoked = self.store.revoke_suppression(suppression_id)
        if revoked is None:
            raise KeyError(f"Suppression rule not found: {suppression_id}")
        return revoked
