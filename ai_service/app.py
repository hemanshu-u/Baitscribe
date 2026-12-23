"""BaitScribe FastAPI entry point (health, analysis, reports, alerts, feedback, dashboard)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Literal
from urllib.parse import urlparse

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ai_service.analyzer import AnalysisPipeline
from ai_service.byok import (
    ByokConsentError,
    ByokError,
    ByokProviderId,
    ByokRateLimitError,
    ByokRuntimeManager,
    KimiEndpointTier,
    detect_provider_from_key,
)
from ai_service.demo_reset import reset_demo_environment
from collector.sanitizer import redact_mapping, redact_secrets_in_text
from ai_service.feedback import FeedbackService
from ai_service.models import (
    AnalysisRunResponse,
    DetectionRecord,
    FeedbackRequest,
)
from ai_service.reporter import IncidentReportGenerator
from config import SentinelSettings, get_settings
from storage.sqlite_store import SQLiteEventStore

_DASHBOARD_CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "object-src 'none'"
)
_HTML_REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class DemoResetRequest(BaseModel):
    """Explicit confirmation payload required to clear demo data."""

    model_config = ConfigDict(extra="forbid")

    confirm: str = Field(..., min_length=1, max_length=64)
    clear_logs: bool = False


class ByokDetectRequest(BaseModel):
    """Key-only local prefix detection payload (no custom URL field)."""

    model_config = ConfigDict(extra="forbid")

    api_key: str = Field(..., min_length=1, max_length=512)


class ByokModelsRequest(BaseModel):
    """Consented model-listing payload for a single selected provider."""

    model_config = ConfigDict(extra="forbid")

    provider: ByokProviderId
    api_key: str | None = Field(default=None, max_length=512)
    consent_granted: bool = False
    kimi_tier: KimiEndpointTier = "global"


class ByokTestRequest(BaseModel):
    """Consented no-incident connection test payload."""

    model_config = ConfigDict(extra="forbid")

    provider: ByokProviderId
    model: str = Field(..., min_length=1, max_length=128)
    api_key: str | None = Field(default=None, max_length=512)
    consent_granted: bool = False
    kimi_tier: KimiEndpointTier = "global"


class ByokSaveRequest(BaseModel):
    """Consented memory-only BYOK configuration save payload."""

    model_config = ConfigDict(extra="forbid")

    provider: ByokProviderId
    model: str = Field(..., min_length=1, max_length=128)
    api_key: str | None = Field(default=None, max_length=512)
    consent_granted: bool = False
    kimi_tier: KimiEndpointTier = "global"
    tested_ok: bool | None = None


class LoopbackSecurityMiddleware:
    """Enforces Host allowlist, Origin check, custom CSRF header, strict CORS & CSP."""

    def __init__(self, app: ASGIApp, settings: SentinelSettings) -> None:
        self.app = app
        self.settings = settings
        self.allowed_origins = frozenset(
            {
                f"http://127.0.0.1:{settings.api_port}",
                f"http://localhost:{settings.api_port}",
                f"http://127.0.0.1:{settings.dashboard_port}",
                f"http://localhost:{settings.dashboard_port}",
            }
        )

    @staticmethod
    def _extract_hostname(raw_host: str) -> str:
        value = raw_host.strip().lower()
        if not value or "/" in value or "@" in value or any(c.isspace() for c in value):
            return ""
        if value.startswith("["):
            end = value.find("]")
            if end == -1:
                return ""
            return value[1:end]
        if ":" in value:
            host_part, port_part = value.rsplit(":", 1)
            if not port_part.isdigit():
                return ""
            return host_part
        return value

    def _is_host_allowed(self, scope: Scope, raw_host: str) -> bool:
        client = scope.get("client")
        is_testclient = bool(client and client[0] == "testclient")
        hostname = self._extract_hostname(raw_host)
        if hostname in {"127.0.0.1", "localhost"}:
            return True
        if is_testclient and raw_host.strip().lower() == "testserver":
            return True
        return False

    @staticmethod
    def _origin_from_url(url_value: str) -> str:
        parsed = urlparse(url_value.strip())
        if not parsed.scheme or not parsed.netloc:
            return ""
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        query_string = scope.get("query_string", b"").decode("latin-1")

        # 1. Validate Host header against loopback allowlist.
        if not self._is_host_allowed(scope, headers.get("host", "")):
            resp = JSONResponse({"detail": "Forbidden Host header"}, status_code=403)
            await resp(scope, receive, send)
            return

        origin = headers.get("origin", "").strip().lower()
        referer = headers.get("referer", "").strip()

        # Handle strict loopback-only CORS preflight (no wildcard '*').
        if method == "OPTIONS":
            if origin and origin in self.allowed_origins:
                resp = Response(
                    status_code=204,
                    headers={
                        "Access-Control-Allow-Origin": origin,
                        "Access-Control-Allow-Methods": "GET, POST, DELETE",
                        "Access-Control-Allow-Headers": f"Content-Type, {self.settings.required_csrf_header_name}",
                        "Vary": "Origin",
                    },
                )
                await resp(scope, receive, send)
                return
            resp = JSONResponse({"detail": "Forbidden CORS origin"}, status_code=403)
            await resp(scope, receive, send)
            return

        # 2. Validate Origin / Referer and custom request header on state-changing requests.
        if method in _STATE_CHANGING_METHODS:
            if origin:
                if origin not in self.allowed_origins:
                    resp = JSONResponse(
                        {"detail": "Forbidden Origin header"}, status_code=403
                    )
                    await resp(scope, receive, send)
                    return
            elif referer:
                ref_origin = self._origin_from_url(referer)
                if ref_origin not in self.allowed_origins:
                    resp = JSONResponse(
                        {"detail": "Forbidden Referer origin"}, status_code=403
                    )
                    await resp(scope, receive, send)
                    return

            csrf_val = headers.get(
                self.settings.required_csrf_header_name.lower(), ""
            )
            if csrf_val != self.settings.required_csrf_header_value:
                resp = JSONResponse(
                    {
                        "detail": (
                            f"Missing or invalid {self.settings.required_csrf_header_name} header"
                        )
                    },
                    status_code=403,
                )
                await resp(scope, receive, send)
                return

        is_html_report = path.startswith("/reports/") and "format=html" in query_string
        csp_value = _HTML_REPORT_CSP if is_html_report else _DASHBOARD_CSP

        async def send_with_security_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw_headers = list(message.get("headers", []))
                extra: list[tuple[bytes, bytes]] = [
                    (b"content-security-policy", csp_value.encode("latin-1")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (
                        b"permissions-policy",
                        b"geolocation=(), microphone=(), camera=()",
                    ),
                ]
                if origin and origin in self.allowed_origins:
                    extra.append(
                        (b"access-control-allow-origin", origin.encode("latin-1"))
                    )
                    extra.append((b"vary", b"Origin"))
                existing_names = {k.lower() for k, _ in raw_headers}
                for key_b, val_b in extra:
                    if key_b not in existing_names:
                        raw_headers.append((key_b, val_b))
                message = {**message, "headers": raw_headers}
            await send(message)

        await self.app(scope, receive, send_with_security_headers)


def _annotate_suppression(
    store: SQLiteEventStore, det: DetectionRecord
) -> DetectionRecord:
    services: list[str] = []
    for eid in det.evidence_event_ids:
        ev = store.get_event_by_id(eid)
        if ev is not None and ev.service.value not in services:
            services.append(ev.service.value)
    suppressed = (
        store.find_active_suppression(
            source_ip=det.source_ip,
            detection_type=det.detection_type,
            services=services,
        )
        is not None
    )
    if suppressed == det.suppressed:
        return det
    return det.model_copy(update={"suppressed": suppressed})


def create_app(
    settings: SentinelSettings | None = None,
    *,
    store: SQLiteEventStore | None = None,
    llm_caller: Callable[[str], str] | None = None,
    webhook_sender: Callable[[str, dict[str, object], float], None] | None = None,
    dashboard_dist_dir: Path | None = None,
    byok_manager: ByokRuntimeManager | None = None,
) -> FastAPI:
    """Create and configure the BaitScribe FastAPI application (127.0.0.1 only)."""
    cfg = settings or get_settings()
    event_store = store or SQLiteEventStore(cfg.sqlite_db_path)
    pipeline = AnalysisPipeline(
        cfg,
        event_store,
        llm_caller=llm_caller,
        webhook_sender=webhook_sender,
    )
    reporter = IncidentReportGenerator(cfg, event_store)
    feedback_svc = FeedbackService(cfg, event_store)
    byok = byok_manager or ByokRuntimeManager(cfg)

    application = FastAPI(
        title=cfg.app_name,
        version=cfg.version,
        description="Local-first AI honeypot analysis, alerting, and incident reporting API.",
    )
    application.add_middleware(LoopbackSecurityMiddleware, settings=cfg)

    @application.exception_handler(RequestValidationError)
    async def safe_validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """Scrub request error payloads so keys never echo back in 422 HTTP errors."""
        sanitized_errors = []
        for err in exc.errors():
            clean_err = {
                "loc": err.get("loc"),
                "msg": redact_secrets_in_text(str(err.get("msg") or "Validation error")),
                "type": err.get("type"),
            }
            if "input" in err and not isinstance(err["input"], (dict, str)):
                clean_err["input"] = err["input"]
            elif "input" in err:
                clean_err["input"] = redact_mapping(err["input"])
            sanitized_errors.append(clean_err)
        return JSONResponse(status_code=422, content={"detail": sanitized_errors})

    @application.get("/health", tags=["system"])
    def health_check() -> dict[str, object]:
        """Return service health and safe isolation status (no secrets exposed)."""
        return {
            "status": "ok",
            "app": cfg.app_name,
            "version": cfg.version,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            **cfg.public_summary(),
        }

    @application.post("/analyze", response_model=AnalysisRunResponse, tags=["analysis"])
    def run_analysis(
        collect_logs: bool = Query(
            default=False,
            description="Collect pending JSONL logs into SQLite before running detection.",
        ),
        event_limit: int = Query(default=1000, ge=1, le=1000),
    ) -> AnalysisRunResponse:
        """Run deterministic rule analysis, guarded summaries, and alerting."""
        return pipeline.run(collect_logs=collect_logs, event_limit=event_limit)

    @application.get("/detections", tags=["analysis"])
    def list_detections(
        source_ip: str | None = Query(default=None),
        detection_type: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        mitre_id: str | None = Query(default=None),
        service: str | None = Query(default=None),
        start_time: datetime | None = Query(default=None),
        end_time: datetime | None = Query(default=None),
        q: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, object]:
        """List stored detections with filtering, search, pagination, and suppression visibility."""
        raw_items, total = event_store.filter_detections_advanced(
            source_ip=source_ip,
            detection_type=detection_type,
            severity=severity,
            mitre_id=mitre_id,
            service=service,
            start_time=start_time,
            end_time=end_time,
            query=q,
            limit=limit,
            offset=offset,
        )
        items = [_annotate_suppression(event_store, item) for item in raw_items]
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "detections": [item.model_dump(mode="json") for item in items],
        }

    @application.get(
        "/detections/{detection_id}",
        response_model=DetectionRecord,
        tags=["analysis"],
    )
    def get_detection(detection_id: str) -> DetectionRecord:
        """Fetch one detection record by ID."""
        record = event_store.get_detection_by_id(detection_id)
        if record is None:
            raise HTTPException(status_code=404, detail="Detection not found")
        return _annotate_suppression(event_store, record)

    # --- Phase 6: Read-Only Dashboard SQL Aggregation Endpoints ---

    @application.get("/dashboard/summary", tags=["dashboard"])
    def dashboard_summary() -> dict[str, object]:
        """Return SQL-aggregated overview counts and severity breakdown."""
        return event_store.get_dashboard_summary()

    @application.get("/dashboard/timeline", tags=["dashboard"])
    def dashboard_timeline(
        bucket_minutes: int = Query(default=15, ge=1, le=1440),
        hours: int = Query(default=24, ge=1, le=168),
        limit: int = Query(default=96, ge=1, le=500),
    ) -> dict[str, object]:
        """Return SQL-bucketed event and detection counts over time."""
        buckets = event_store.get_timeline_buckets(
            bucket_minutes=bucket_minutes,
            hours=hours,
            limit=limit,
        )
        return {
            "bucket_minutes": bucket_minutes,
            "hours": hours,
            "limit": limit,
            "buckets": buckets,
        }

    @application.get("/dashboard/top-ips", tags=["dashboard"])
    def dashboard_top_ips(
        limit: int = Query(default=10, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, object]:
        """Return paginated top source IPs aggregated via SQL."""
        items, total = event_store.get_top_source_ips(limit=limit, offset=offset)
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    @application.get("/dashboard/services", tags=["dashboard"])
    def dashboard_services(
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, object]:
        """Return paginated honeypot service counts aggregated via SQL."""
        items, total = event_store.get_targeted_services(limit=limit, offset=offset)
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    @application.get("/dashboard/attack-types", tags=["dashboard"])
    def dashboard_attack_types(
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, object]:
        """Return paginated attack type and MITRE counts aggregated via SQL."""
        items, total = event_store.get_attack_type_breakdown(limit=limit, offset=offset)
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    # --- Phase 5: Incident Reports (JSON, Markdown, HTML — no PDF) ---

    @application.get("/reports/{detection_id}", tags=["reports"])
    def get_incident_report(
        detection_id: str,
        format: Literal["json", "markdown", "html"] = Query(default="json"),
    ) -> Response:
        """Render an escaped incident report in json, markdown, or html."""
        report = reporter.build_report(detection_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Detection not found")
        safe_id = detection_id[:12]
        if format == "markdown":
            return PlainTextResponse(
                reporter.render_markdown(report),
                media_type="text/markdown",
                headers={
                    "Content-Disposition": f'attachment; filename="incident_{safe_id}.md"'
                },
            )
        if format == "html":
            return HTMLResponse(
                reporter.render_html(report),
                headers={
                    "Content-Disposition": f'attachment; filename="incident_{safe_id}.html"'
                },
            )
        return Response(
            content=reporter.render_json(report),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="incident_{safe_id}.json"'
            },
        )

    @application.post("/reports/{detection_id}", tags=["reports"])
    def generate_and_save_reports(detection_id: str) -> dict[str, object]:
        """Generate and persist JSON, Markdown, and HTML reports safely inside sample_reports."""
        report = reporter.build_report(detection_id)
        if report is None:
            raise HTTPException(status_code=404, detail="Detection not found")
        saved = reporter.save_reports(report)
        return {
            "report": report.model_dump(mode="json"),
            "saved_files": {fmt: str(path) for fmt, path in saved.items()},
        }

    # --- Phase 5: Local Alerts ---

    @application.get("/alerts", tags=["alerts"])
    def list_alerts(
        source_ip: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        status: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, object]:
        """List deduplicated local alerts newest first."""
        items = event_store.list_alerts(
            source_ip=source_ip,
            severity=severity,
            status=status,
            limit=limit,
            offset=offset,
        )
        total = event_store.count_alerts(
            source_ip=source_ip,
            severity=severity,
            status=status,
        )
        rate_limited_items = event_store.list_rate_limited_detections(
            limit=limit, offset=offset
        )
        rate_limited_total = event_store.count_rate_limited_detections()
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "alerts": [item.model_dump(mode="json") for item in items],
            "rate_limited_total": rate_limited_total,
            "rate_limited_detections": [
                item.model_dump(mode="json") for item in rate_limited_items
            ],
        }

    # --- Phase 5: Analyst Feedback & Narrow Reversible Suppressions ---

    @application.post("/detections/{detection_id}/feedback", tags=["feedback"])
    def submit_detection_feedback(
        detection_id: str, payload: FeedbackRequest
    ) -> dict[str, object]:
        """Record append-only analyst feedback without overwriting the original detection."""
        try:
            record, suppression = feedback_svc.submit_feedback(detection_id, payload)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "feedback": record.model_dump(mode="json"),
            "suppression": suppression.model_dump(mode="json") if suppression else None,
        }

    @application.get("/detections/{detection_id}/feedback", tags=["feedback"])
    def list_detection_feedback(detection_id: str) -> dict[str, object]:
        """Return immutable detection record plus full chronological feedback history."""
        det = event_store.get_detection_by_id(detection_id)
        if det is None:
            raise HTTPException(status_code=404, detail="Detection not found")
        history = feedback_svc.get_feedback_history(detection_id)
        return {
            "detection": _annotate_suppression(event_store, det).model_dump(mode="json"),
            "feedback_history": [item.model_dump(mode="json") for item in history],
        }

    @application.get("/suppressions", tags=["feedback"])
    def list_suppressions(
        active_only: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, object]:
        """List narrow suppression rules with pagination."""
        rules, total = event_store.list_suppressions_paginated(
            active_only=active_only, limit=limit, offset=offset
        )
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "suppressions": [r.model_dump(mode="json") for r in rules],
        }

    @application.post("/suppressions/{suppression_id}/revoke", tags=["feedback"])
    @application.delete("/suppressions/{suppression_id}", tags=["feedback"])
    def revoke_suppression(suppression_id: str) -> dict[str, object]:
        """Reversibly deactivate a narrow suppression rule."""
        try:
            revoked = feedback_svc.revoke_suppression(suppression_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return {"suppression": revoked.model_dump(mode="json")}

    @application.get("/ai/config", tags=["ai"])
    def get_byok_config() -> dict[str, object]:
        """Return safe non-secret BYOK runtime status (never any key)."""
        return byok.get_public_status()

    @application.post("/ai/detect-provider", tags=["ai"])
    def detect_byok_provider(payload: ByokDetectRequest) -> dict[str, object]:
        """Detect provider locally from key prefix without any network call or key echo."""
        try:
            return detect_provider_from_key(payload.api_key)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/ai/models", tags=["ai"])
    def fetch_byok_models(payload: ByokModelsRequest) -> dict[str, object]:
        """Fetch live models from one confirmed provider after explicit consent."""
        try:
            return byok.list_provider_models(
                provider=payload.provider,
                api_key=payload.api_key,
                consent_granted=payload.consent_granted,
                kimi_tier=payload.kimi_tier,
            )
        except ByokConsentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ByokRateLimitError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except (ByokError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/ai/test", tags=["ai"])
    def test_byok_connection(payload: ByokTestRequest) -> dict[str, object]:
        """Run a harmless no-incident connectivity test after explicit consent."""
        try:
            return byok.test_connection(
                provider=payload.provider,
                model_id=payload.model,
                api_key=payload.api_key,
                consent_granted=payload.consent_granted,
                kimi_tier=payload.kimi_tier,
            )
        except ByokConsentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ByokRateLimitError as exc:
            raise HTTPException(status_code=429, detail=str(exc)) from exc
        except (ByokError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/ai/config", tags=["ai"])
    def save_byok_config(payload: ByokSaveRequest) -> dict[str, object]:
        """Store consented BYOK configuration in backend memory only."""
        try:
            return byok.save_config(
                provider=payload.provider,
                model_id=payload.model,
                api_key=payload.api_key,
                consent_granted=payload.consent_granted,
                kimi_tier=payload.kimi_tier,
                tested_ok=payload.tested_ok,
            )
        except (ByokConsentError, ByokError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @application.post("/ai/config/remove-key", tags=["ai"])
    @application.delete("/ai/config/key", tags=["ai"])
    def remove_byok_key() -> dict[str, object]:
        """Immediately erase the in-memory API key and revert to deterministic templates."""
        return byok.remove_key()

    @application.post("/detections/{detection_id}/summarize", tags=["ai"])
    def generate_detection_summary(detection_id: str) -> dict[str, object]:
        """Explicitly generate a BYOK summary for one detection (IP-masked, redacted, fallback-safe)."""
        det = event_store.get_detection_by_id(detection_id)
        if det is None:
            raise HTTPException(status_code=404, detail="Detection not found")
        evidence = [
            ev
            for eid in det.evidence_event_ids
            if (ev := event_store.get_event_by_id(eid)) is not None
        ]
        updated_det, fallback_used, message = byok.generate_detection_summary(
            det, evidence
        )
        saved_det = event_store.update_detection_summary(
            detection_id,
            summary=updated_det.summary,
            summary_source=updated_det.summary_source,
            summary_brief=updated_det.summary_brief,
        )
        final_det = _annotate_suppression(event_store, saved_det or updated_det)
        return {
            "detection": final_det.model_dump(mode="json"),
            "fallback_used": fallback_used,
            "summary_source": final_det.summary_source,
            "message": message,
        }

    @application.post("/demo/reset", tags=["demo"])
    def demo_reset(payload: DemoResetRequest) -> dict[str, object]:
        """Safely clear local demo database rows only when exact confirmation matches."""
        try:
            return reset_demo_environment(
                cfg,
                event_store,
                confirm_token=payload.confirm,
                clear_logs=payload.clear_logs,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    # --- Phase 6: Serve Built React Dashboard from FastAPI ---
    dist_root = dashboard_dist_dir or (
        Path(__file__).resolve().parent.parent / "dashboard" / "dist"
    )
    assets_dir = dist_root / "assets"
    index_file = dist_root / "index.html"
    if assets_dir.is_dir():
        application.mount(
            "/assets",
            StaticFiles(directory=str(assets_dir)),
            name="dashboard-assets",
        )

    @application.get("/", include_in_schema=False)
    def serve_dashboard_index() -> Response:
        if index_file.is_file():
            return FileResponse(
                str(index_file),
                media_type="text/html",
                headers={
                    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
                    "Pragma": "no-cache",
                    "Expires": "0",
                },
            )
        return JSONResponse(
            {
                "app": cfg.app_name,
                "status": "api_only",
                "detail": "Built dashboard not found. Run npm run build in dashboard/ or use Vite dev server.",
            }
        )

    return application


app = create_app()


def main() -> None:
    """Start the FastAPI analysis service strictly on 127.0.0.1."""
    cfg = get_settings()
    uvicorn.run(
        create_app(cfg),
        host=cfg.bind_host,
        port=cfg.api_port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
