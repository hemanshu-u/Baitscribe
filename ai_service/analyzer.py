"""End-to-end Phase 4/5 analysis coordinator: features -> rules -> summaries -> SQLite -> alerts."""

from __future__ import annotations

from datetime import datetime
from typing import Callable

from ai_service.alerting import AlertManager
from ai_service.detector import RuleDetector
from ai_service.features import extract_features
from ai_service.models import AnalysisRunResponse, DetectionRecord
from ai_service.summarizer import DetectionSummarizer
from collector.log_collector import LogCollector
from config import SentinelSettings, get_settings
from storage.sqlite_store import SQLiteEventStore


class AnalysisPipeline:
    """Runs feature extraction, heuristic rules, guarded summaries, persistence, and alerting."""

    def __init__(
        self,
        settings: SentinelSettings | None = None,
        store: SQLiteEventStore | None = None,
        *,
        llm_caller: Callable[[str], str] | None = None,
        webhook_sender: Callable[[str, dict[str, object], float], None] | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.store = store or SQLiteEventStore(self.settings.sqlite_db_path)
        self.detector = RuleDetector(self.settings)
        self.summarizer = DetectionSummarizer(self.settings, llm_caller=llm_caller)
        self.alert_manager = AlertManager(
            self.settings, self.store, webhook_sender=webhook_sender
        )

    def run(
        self,
        *,
        collect_logs: bool = False,
        event_limit: int = 1000,
        now: datetime | None = None,
    ) -> AnalysisRunResponse:
        """Analyze stored events, persist detections without duplicates, and dispatch alerts."""
        if collect_logs:
            collector = LogCollector(
                log_path=self.settings.logs_dir / self.settings.events_log_filename,
                store=self.store,
                max_backups=self.settings.max_log_backups,
            )
            collector.collect_once()

        events = self.store.list_events(limit=event_limit)
        sessions, ips = extract_features(events)
        raw_detections = self.detector.analyze(events)

        events_by_id = {e.event_id: e for e in events}
        summarized: list[DetectionRecord] = []
        for det in raw_detections:
            evidence = [
                events_by_id[eid]
                for eid in det.evidence_event_ids
                if eid in events_by_id
            ]
            item = self.summarizer.apply_summary(det, evidence)
            services = [ev.service.value for ev in evidence]
            is_suppressed = (
                self.store.find_active_suppression(
                    source_ip=item.source_ip,
                    detection_type=item.detection_type,
                    services=services,
                )
                is not None
            )
            if is_suppressed:
                item = item.model_copy(update={"suppressed": True})
            summarized.append(item)

        inserted, updated, duplicates = self.store.upsert_detections(summarized)
        alert_res = self.alert_manager.process_detections(summarized, now=now)

        return AnalysisRunResponse(
            events_analyzed=len(events),
            sessions_evaluated=len(sessions),
            ips_evaluated=len(ips),
            detections_found=len(summarized),
            detections_inserted=inserted,
            detections_updated=updated,
            duplicates_skipped=duplicates,
            alerts_created=alert_res.alerts_created,
            alerts_suppressed=alert_res.alerts_suppressed,
            alerts_rate_limited=alert_res.alerts_rate_limited,
            detections=summarized,
            rate_limited_detections=alert_res.rate_limited_detections,
        )
