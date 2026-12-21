"""Phase 5 alerting engine: deduplication, meaningful-change escalation, rate limiting, and fail-safe webhook."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable, Iterable
from uuid import uuid4

import httpx

from ai_service.models import (
    AlertRecord,
    DetectionRecord,
    RateLimitedDetectionRecord,
    WebhookStatus,
)
from collector.sanitizer import redact_secrets_in_text
from config import SentinelSettings, get_settings
from storage.sqlite_store import SQLiteEventStore

_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class AlertBatchResult:
    """Counts and records produced by processing detections through AlertManager."""

    alerts_created: int
    alerts_deduplicated: int
    alerts_suppressed: int
    alerts_rate_limited: int
    created_alerts: list[AlertRecord]
    rate_limited_detections: list[RateLimitedDetectionRecord]


class AlertManager:
    """Generates deduplicated, rate-limited local alerts and optional webhooks."""

    def __init__(
        self,
        settings: SentinelSettings | None = None,
        store: SQLiteEventStore | None = None,
        *,
        webhook_sender: Callable[[str, dict[str, object], float], None] | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.store = store or SQLiteEventStore(self.settings.sqlite_db_path)
        self._webhook_sender = webhook_sender

    def _send_optional_webhook(self, alert: AlertRecord) -> WebhookStatus:
        cfg = self.settings.alerting
        if not cfg.webhook_enabled or not cfg.webhook_url:
            return "disabled"

        payload: dict[str, object] = {
            "alert_id": alert.alert_id,
            "detection_id": alert.detection_id,
            "created_at": alert.created_at.isoformat(),
            "source_ip": alert.source_ip,
            "detection_type": alert.detection_type,
            "severity": alert.severity,
            "mitre_id": alert.mitre_id,
            "event_count": alert.event_count,
            "alert_reason": alert.alert_reason,
            "summary": alert.summary,
        }
        try:
            if self._webhook_sender is not None:
                self._webhook_sender(cfg.webhook_url, payload, cfg.webhook_timeout_seconds)
            else:
                resp = httpx.post(
                    cfg.webhook_url,
                    json=payload,
                    timeout=cfg.webhook_timeout_seconds,
                )
                resp.raise_for_status()
            return "sent"
        except Exception:
            # Webhook failure must never break local alerting or analysis.
            return "failed"

    def process_detections(
        self,
        detections: Iterable[DetectionRecord],
        *,
        now: datetime | None = None,
    ) -> AlertBatchResult:
        """Evaluate detections and emit high-severity alerts when appropriate."""
        cfg = self.settings.alerting
        current_time = now or datetime.now(timezone.utc)

        created = 0
        deduplicated = 0
        suppressed = 0
        rate_limited = 0
        emitted: list[AlertRecord] = []
        rate_limited_items: list[RateLimitedDetectionRecord] = []

        # Prioritize critical severity first, then standout MITRE ATLAS prompt_injection,
        # so IP rate limits for normal traffic never crowd out prompt-injection alerts.
        ordered_detections = sorted(
            detections,
            key=lambda d: (
                -_SEVERITY_RANK.get(d.severity, 0),
                0 if d.detection_type == "prompt_injection" else 1,
            ),
        )

        for det in ordered_detections:
            if det.severity not in cfg.alert_severities:
                continue

            if self.store.find_active_suppression(
                source_ip=det.source_ip,
                detection_type=det.detection_type,
            ):
                suppressed += 1
                continue

            latest = self.store.get_latest_alert_for_detection(det.detection_id)
            if latest is None:
                alert_reason = f"new_{det.severity}_severity_detection"
            else:
                sev_escalated = (
                    _SEVERITY_RANK[det.severity] > _SEVERITY_RANK[latest.severity]
                )
                count_jumped = (
                    det.event_count
                    >= latest.event_count + cfg.alert_escalation_min_delta
                )
                if not (sev_escalated or count_jumped):
                    deduplicated += 1
                    continue

                elapsed_sec = (current_time - latest.created_at).total_seconds()
                if elapsed_sec < cfg.alert_cooldown_seconds:
                    rate_limited += 1
                    rl_rec = RateLimitedDetectionRecord(
                        detection_id=det.detection_id,
                        recorded_at=current_time,
                        source_ip=det.source_ip,
                        detection_type=det.detection_type,
                        severity=det.severity,
                        mitre_id=det.mitre_id,
                        event_count=det.event_count,
                        rate_limit_reason=f"cooldown_{cfg.alert_cooldown_seconds}s_active",
                    )
                    self.store.record_rate_limited_detection(rl_rec)
                    rate_limited_items.append(rl_rec)
                    continue
                alert_reason = (
                    f"severity_escalated_{latest.severity}_to_{det.severity}"
                    if sev_escalated
                    else f"event_count_escalated_{latest.event_count}_to_{det.event_count}"
                )

            window_start = current_time - timedelta(
                minutes=cfg.alert_rate_window_minutes
            )
            ip_recent = self.store.count_recent_alerts_for_ip(
                det.source_ip, since=window_start
            )
            if ip_recent >= cfg.max_alerts_per_ip_per_window:
                rate_limited += 1
                rl_rec = RateLimitedDetectionRecord(
                    detection_id=det.detection_id,
                    recorded_at=current_time,
                    source_ip=det.source_ip,
                    detection_type=det.detection_type,
                    severity=det.severity,
                    mitre_id=det.mitre_id,
                    event_count=det.event_count,
                    rate_limit_reason=(
                        f"per_ip_limit_{cfg.max_alerts_per_ip_per_window}_"
                        f"in_{cfg.alert_rate_window_minutes}m"
                    ),
                )
                self.store.record_rate_limited_detection(rl_rec)
                rate_limited_items.append(rl_rec)
                continue

            draft_alert = AlertRecord(
                alert_id=f"alt-{uuid4().hex[:16]}",
                detection_id=det.detection_id,
                created_at=current_time,
                source_ip=det.source_ip,
                detection_type=det.detection_type,
                severity=det.severity,
                mitre_id=det.mitre_id,
                event_count=det.event_count,
                alert_reason=alert_reason,
                summary=redact_secrets_in_text(det.summary),
                status="open",
                webhook_status="disabled",
            )
            webhook_status = self._send_optional_webhook(draft_alert)
            final_alert = draft_alert.model_copy(
                update={"webhook_status": webhook_status}
            )
            self.store.insert_alert(final_alert)
            self.store.clear_rate_limited_detection(det.detection_id)
            created += 1
            emitted.append(final_alert)

        return AlertBatchResult(
            alerts_created=created,
            alerts_deduplicated=deduplicated,
            alerts_suppressed=suppressed,
            alerts_rate_limited=rate_limited,
            created_alerts=emitted,
            rate_limited_detections=rate_limited_items,
        )
