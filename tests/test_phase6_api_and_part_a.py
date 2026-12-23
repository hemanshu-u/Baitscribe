"""Tests for Phase 6 Part A fixes, SQL dashboard aggregations, security headers, and demo reset."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from ai_service.alerting import AlertManager
from ai_service.app import create_app
from ai_service.demo_reset import RESET_CONFIRM_TOKEN, reset_demo_environment
from ai_service.models import DetectionRecord, FeedbackRequest, IncidentReport
from ai_service.reporter import IncidentReportGenerator
from collector.schema import SentinelEvent, ServiceName
from config import AlertingConfig, SentinelSettings
from honeypots.common import HoneypotEventLogger
from start_sentinelcloud import run_full_stack
from storage.sqlite_store import SQLiteEventStore

_HEADERS = {"X-Sentinel-Request": "1"}
_T0 = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)


def _seed_detection_events(store: SQLiteEventStore) -> None:
    """Insert SSH brute force, HTTP XSS/SQLi, and API metadata probe events."""
    events: list[SentinelEvent] = []
    for i in range(6):
        events.append(
            SentinelEvent(
                event_id=f"p6-ssh-{i}",
                timestamp=_T0 + timedelta(seconds=i * 3),
                source_ip="127.0.0.1",
                service=ServiceName.SSH,
                event_type="ssh_login_failed",
                session_id="ssh-sess-1",
                raw_input="auth_attempt user=admin auth_type=password",
                metadata={"username": "admin"},
            )
        )
    events.append(
        SentinelEvent(
            event_id="p6-api-meta-1",
            timestamp=_T0 + timedelta(minutes=1),
            source_ip="127.0.0.1",
            service=ServiceName.API,
            event_type="api_metadata_probe",
            session_id="api-sess-1",
            raw_input="GET /latest/meta-data/iam/security-credentials/",
            metadata={"path": "/latest/meta-data/iam/security-credentials/"},
        )
    )
    events.append(
        SentinelEvent(
            event_id="p6-api-sqli-1",
            timestamp=_T0 + timedelta(minutes=2),
            source_ip="127.0.0.1",
            service=ServiceName.API,
            event_type="api_users_request",
            session_id="api-sess-2",
            raw_input="GET /api/v1/users?id=1' UNION SELECT * FROM users--",
            metadata={"attack_hint": "sqli"},
        )
    )
    events.append(
        SentinelEvent(
            event_id="p6-http-1",
            timestamp=_T0 + timedelta(minutes=3),
            source_ip="10.0.0.55",
            service=ServiceName.HTTP_LOGIN,
            event_type="http_login_attempt",
            session_id="http-sess-1",
            raw_input="POST /login user=<script>alert(1)</script> [evil](https://evil.com)",
            metadata={"username": "<script>alert(1)</script>"},
        )
    )
    events.append(
        SentinelEvent(
            event_id="p6-http-cmd-1",
            timestamp=_T0 + timedelta(minutes=4),
            source_ip="10.0.0.55",
            service=ServiceName.API,
            event_type="api_upload",
            session_id="api-sess-3",
            raw_input="POST /api/v1/upload cmd=; cat /etc/passwd",
            metadata={"cmd": "; cat /etc/passwd"},
        )
    )
    store.insert_events(events)


# --- PART A TESTS ---


def test_part_a_narrow_suppression_does_not_hide_other_rules_and_revoke_restores(
    tmp_path: Path,
) -> None:
    """Suppressing one rule on 127.0.0.1 leaves other rules visible; revoking restores alerts."""
    db_path = tmp_path / "sentinel.db"
    settings = SentinelSettings(_env_file=None, sqlite_db_path=db_path)
    store = SQLiteEventStore(db_path)
    _seed_detection_events(store)

    client = TestClient(create_app(settings, store=store), headers=_HEADERS)
    client.post("/analyze")

    dets = client.get("/detections").json()["detections"]
    sqli_det = next(
        d for d in dets if d["source_ip"] == "127.0.0.1" and d["detection_type"] == "sql_injection"
    )

    # Create narrow suppression on (127.0.0.1, sql_injection)
    fb_resp = client.post(
        f"/detections/{sqli_det['detection_id']}/feedback",
        json={
            "verdict": "false_positive",
            "note": "Intentional SQLi test fixture",
            "create_suppression": True,
        },
    )
    assert fb_resp.status_code == 200
    supp_id = fb_resp.json()["suppression"]["suppression_id"]

    # Subsequent high-severity command_injection on 127.0.0.1 STILL alerts
    store.insert_events(
        [
            SentinelEvent(
                event_id="p6-cmd-127",
                timestamp=_T0 + timedelta(minutes=10),
                source_ip="127.0.0.1",
                service=ServiceName.API,
                event_type="api_upload",
                session_id="api-sess-cmd-127",
                raw_input="POST /api/v1/upload ; cat /etc/passwd",
            )
        ]
    )
    analyze2 = client.post("/analyze").json()
    assert analyze2["alerts_created"] >= 1
    alerts_127 = [
        a for a in client.get("/alerts").json()["alerts"] if a["source_ip"] == "127.0.0.1"
    ]
    assert any(a["detection_type"] == "command_injection" for a in alerts_127)

    # Suppressing sql_injection blocks a brand-new sql_injection episode until revoked
    after_rate_window = datetime.now(timezone.utc) + timedelta(minutes=20)
    new_sqli_det = DetectionRecord(
        detection_id="det-sqli-new-after-supp",
        dedupe_key="127.0.0.1|sql_injection|manual-1",
        created_at=after_rate_window,
        source_ip="127.0.0.1",
        detection_type="sql_injection",
        severity="high",
        confidence=0.85,
        event_count=1,
        evidence_event_ids=["ev-manual-sqli-1"],
        reason="Manual test SQLi",
        mitre_id="T1190",
        mitre_name="Exploit Public-Facing Application",
        mitre_tactic="Initial Access",
        mitre_framework="MITRE ATT&CK",
        summary="SQLi attempt.",
        summary_source="deterministic_template",
    )
    mgr = AlertManager(settings, store)
    res_suppressed = mgr.process_detections(
        [new_sqli_det], now=after_rate_window + timedelta(minutes=1)
    )
    assert res_suppressed.alerts_suppressed == 1
    assert res_suppressed.alerts_created == 0

    # Revoke suppression -> alerting is restored
    rev = client.post(f"/suppressions/{supp_id}/revoke")
    assert rev.status_code == 200
    assert rev.json()["suppression"]["active"] is False

    res_restored = mgr.process_detections(
        [new_sqli_det], now=after_rate_window + timedelta(minutes=5)
    )
    assert res_restored.alerts_created == 1
    assert res_restored.alerts_suppressed == 0


def test_part_a_escalation_delta_realerts_only_when_threshold_met(
    tmp_path: Path,
) -> None:
    """Verify alert_escalation_min_delta=10: +5 does NOT re-alert, +10 DOES re-alert."""
    db_path = tmp_path / "sentinel.db"
    settings = SentinelSettings(
        _env_file=None,
        sqlite_db_path=db_path,
        alerting=AlertingConfig(alert_cooldown_seconds=30),
    )
    assert settings.alerting.alert_escalation_min_delta == 10
    store = SQLiteEventStore(db_path)
    mgr = AlertManager(settings, store)

    det_10 = DetectionRecord(
        detection_id="det-esc-1",
        dedupe_key="127.0.0.1|brute_force|win1",
        created_at=_T0,
        source_ip="127.0.0.1",
        detection_type="brute_force",
        severity="high",
        confidence=0.80,
        event_count=10,
        evidence_event_ids=[f"e-{i}" for i in range(10)],
        reason="10 failed logins",
        mitre_id="T1110",
        mitre_name="Brute Force",
        mitre_tactic="Credential Access",
        mitre_framework="MITRE ATT&CK",
        summary="Brute force attempt.",
        summary_source="deterministic_template",
    )
    r1 = mgr.process_detections([det_10], now=_T0 + timedelta(seconds=5))
    assert r1.alerts_created == 1

    # Case 1: +5 events after cooldown -> delta 5 < 10 -> deduplicated (no re-alert)
    det_15 = det_10.model_copy(
        update={
            "event_count": 15,
            "evidence_event_ids": [f"e-{i}" for i in range(15)],
        }
    )
    r2 = mgr.process_detections([det_15], now=_T0 + timedelta(minutes=2))
    assert r2.alerts_created == 0
    assert r2.alerts_deduplicated == 1

    # Case 2: +10 events (10 -> 20) after cooldown -> delta 10 >= 10 -> re-alerts!
    det_20 = det_10.model_copy(
        update={
            "event_count": 20,
            "evidence_event_ids": [f"e-{i}" for i in range(20)],
        }
    )
    r3 = mgr.process_detections([det_20], now=_T0 + timedelta(minutes=4))
    assert r3.alerts_created == 1
    assert r3.created_alerts[0].alert_reason == "event_count_escalated_10_to_20"


def test_part_a_markdown_renders_mitre_ampersand_cleanly_and_escapes_attacker_text(
    tmp_path: Path,
) -> None:
    """Markdown shows 'MITRE ATT&CK' cleanly while still escaping attacker HTML/Markdown."""
    db_path = tmp_path / "sentinel.db"
    settings = SentinelSettings(_env_file=None, sqlite_db_path=db_path)
    store = SQLiteEventStore(db_path)
    _seed_detection_events(store)

    client = TestClient(create_app(settings, store=store), headers=_HEADERS)
    client.post("/analyze")

    # Test with explicit attacker-controlled XSS/Markdown input in evidence
    xss_det = DetectionRecord(
        detection_id="det-md-xss",
        dedupe_key="10.0.0.55|scan|md1",
        created_at=_T0 + timedelta(minutes=5),
        source_ip="10.0.0.55",
        detection_type="http_probing",
        severity="high",
        confidence=0.80,
        event_count=1,
        evidence_event_ids=["p6-http-1"],
        reason="Probe <script>alert(1)</script>",
        mitre_id="T1595",
        mitre_name="Active Scanning",
        mitre_tactic="Reconnaissance",
        mitre_framework="MITRE ATT&CK",
        summary="Attacker sent <img src=x onerror=alert(1)>",
        summary_source="deterministic_template",
    )
    store.insert_detections([xss_det])

    md_resp = client.get(f"/reports/{xss_det.detection_id}", params={"format": "markdown"})
    assert md_resp.status_code == 200
    md_text = md_resp.text
    assert "MITRE ATT&CK" in md_text
    assert "ATT&amp;CK" not in md_text
    assert "<script>" not in md_text
    assert "<img" not in md_text
    assert "&lt;script&gt;" in md_text


def test_part_a_safe_demo_reset_requires_confirmation_and_clears_data(
    tmp_path: Path,
) -> None:
    """Demo reset rejects bad tokens and wipes DB rows + optional logs when confirmed."""
    db_path = tmp_path / "sentinel.db"
    logs_dir = tmp_path / "logs"
    settings = SentinelSettings(
        _env_file=None,
        logs_dir=logs_dir,
        sqlite_db_path=db_path,
    )
    logger = HoneypotEventLogger.from_settings(settings)
    logger.emit(
        source_ip="127.0.0.1",
        service=ServiceName.API,
        event_type="api_metadata_probe",
        session_id="reset-s1",
        raw_input="GET /latest/meta-data/",
    )

    store = SQLiteEventStore(db_path)
    client = TestClient(create_app(settings, store=store), headers=_HEADERS)
    client.post("/analyze", params={"collect_logs": True})
    assert client.get("/dashboard/summary").json()["total_events"] == 1
    assert client.get("/dashboard/summary").json()["total_detections"] == 1

    # Wrong confirmation fails and preserves data
    bad = client.post("/demo/reset", json={"confirm": "yes", "clear_logs": True})
    assert bad.status_code == 400
    assert client.get("/dashboard/summary").json()["total_detections"] == 1
    assert (logs_dir / settings.events_log_filename).exists()

    # Exact confirmation clears DB rows and logs
    ok = client.post(
        "/demo/reset",
        json={"confirm": RESET_CONFIRM_TOKEN, "clear_logs": True},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["status"] == "reset_complete"
    assert body["deleted_rows"]["events"] == 1
    assert body["deleted_rows"]["detections"] == 1
    assert body["logs_cleared"] == 1
    assert not (logs_dir / settings.events_log_filename).exists()
    assert client.get("/dashboard/summary").json()["total_events"] == 0

    with pytest.raises(ValueError):
        reset_demo_environment(settings, store, confirm_token="NOPE")


# --- PART B TESTS: SQL AGGREGATIONS & PAGINATION ---


def test_part_b_dashboard_sql_aggregations_and_pagination_limits(
    tmp_path: Path,
) -> None:
    """Dashboard summary, timeline, top IPs, services, attack types, and filter bounds work."""
    db_path = tmp_path / "sentinel.db"
    settings = SentinelSettings(_env_file=None, sqlite_db_path=db_path)
    store = SQLiteEventStore(db_path)
    _seed_detection_events(store)

    client = TestClient(create_app(settings, store=store), headers=_HEADERS)
    assert client.post("/analyze").status_code == 200

    summary = client.get("/dashboard/summary").json()
    assert summary["total_events"] == 10
    assert summary["unique_source_ips"] == 2
    assert summary["total_detections"] >= 3
    assert sum(summary["severity_breakdown"].values()) == summary["total_detections"]

    tl = client.get(
        "/dashboard/timeline",
        params={"bucket_minutes": 15, "hours": 168, "limit": 50},
    ).json()
    assert "buckets" in tl
    assert isinstance(tl["buckets"], list)

    top_ips = client.get("/dashboard/top-ips", params={"limit": 1, "offset": 0}).json()
    assert top_ips["total"] == 2
    assert len(top_ips["items"]) == 1
    assert top_ips["items"][0]["source_ip"] == "127.0.0.1"

    services = client.get("/dashboard/services", params={"limit": 10}).json()
    assert services["total"] == 3
    svc_names = {row["service"] for row in services["items"]}
    assert svc_names == {"ssh", "api", "http_login"}

    attacks = client.get("/dashboard/attack-types", params={"limit": 10}).json()
    assert attacks["total"] >= 3
    assert any(row["mitre_id"].startswith("T") for row in attacks["items"])

    # Filter detections by service + keyword search
    ssh_dets = client.get("/detections", params={"service": "ssh"}).json()
    assert ssh_dets["total"] >= 1
    assert all(d["source_ip"] == "127.0.0.1" for d in ssh_dets["detections"])

    q_dets = client.get("/detections", params={"q": "T1552.005"}).json()
    assert q_dets["total"] == 1
    assert q_dets["detections"][0]["detection_type"] == "metadata_probing"

    # Reject out-of-bounds pagination limit (> 200 for detections, > 100 for top-ips)
    assert client.get("/detections", params={"limit": 201}).status_code == 422
    assert client.get("/dashboard/top-ips", params={"limit": 101}).status_code == 422
    assert client.get("/suppressions", params={"limit": 201}).status_code == 422


# --- PART D TESTS: SECURITY HEADERS, ORIGIN/HOST, CSP, SANDBOX REPORT ---


def test_part_d_security_host_origin_custom_header_and_csp(
    tmp_path: Path,
) -> None:
    """Enforce bad Host rejection, foreign Origin/Referer rejection, CSRF header, no wildcard CORS, and CSP."""
    db_path = tmp_path / "sentinel.db"
    settings = SentinelSettings(_env_file=None, sqlite_db_path=db_path)
    store = SQLiteEventStore(db_path)
    _seed_detection_events(store)

    # Create minimal fake built dashboard dir to test static + CSP serving
    dist_dir = tmp_path / "dist"
    assets_dir = dist_dir / "assets"
    assets_dir.mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html><body>SentinelUI</body></html>", encoding="utf-8")
    (assets_dir / "app.js").write_text("console.log('ok');", encoding="utf-8")

    app = create_app(settings, store=store, dashboard_dist_dir=dist_dir)
    client_no_hdr = TestClient(app)
    client_ok = TestClient(app, headers=_HEADERS)

    # Populate a detection first
    assert client_ok.post("/analyze").status_code == 200
    det = client_ok.get("/detections").json()["detections"][0]
    det_id = det["detection_id"]
    fb = client_ok.post(
        f"/detections/{det_id}/feedback",
        json={"verdict": "false_positive", "note": "test", "create_suppression": True},
    ).json()
    supp_id = fb["suppression"]["suppression_id"]

    # 1. Bad Host rejected
    bad_host = client_ok.get("/health", headers={"Host": "evil.com"})
    assert bad_host.status_code == 403

    # 2. Missing X-Sentinel-Request rejected on ALL POST & DELETE endpoints
    assert client_no_hdr.post("/analyze").status_code == 403
    assert client_no_hdr.post(f"/reports/{det_id}").status_code == 403
    assert (
        client_no_hdr.post(
            f"/detections/{det_id}/feedback",
            json={"verdict": "true_positive"},
        ).status_code
        == 403
    )
    assert client_no_hdr.post(f"/suppressions/{supp_id}/revoke").status_code == 403
    assert client_no_hdr.delete(f"/suppressions/{supp_id}").status_code == 403
    assert (
        client_no_hdr.post(
            "/demo/reset",
            json={"confirm": RESET_CONFIRM_TOKEN},
        ).status_code
        == 403
    )

    # 3. Foreign Origin and foreign Referer rejected on state-changing requests
    foreign_origin = client_ok.post(
        "/analyze",
        headers={"Origin": "https://evil.com", **_HEADERS},
    )
    assert foreign_origin.status_code == 403

    foreign_referer = client_ok.delete(
        f"/suppressions/{supp_id}",
        headers={"Referer": "https://evil.com/attack.html", **_HEADERS},
    )
    assert foreign_referer.status_code == 403

    # 4. Same-site loopback Origin works and never returns wildcard '*' CORS
    loopback_req = client_ok.post(
        "/analyze",
        headers={"Origin": "http://127.0.0.1:5173", **_HEADERS},
    )
    assert loopback_req.status_code == 200
    assert loopback_req.headers.get("access-control-allow-origin") != "*"
    assert (
        loopback_req.headers.get("access-control-allow-origin")
        == "http://127.0.0.1:5173"
    )

    # 5. Built dashboard root serves strict CSP with zero external origins and non-stale HTML caching
    root_resp = client_ok.get("/")
    assert root_resp.status_code == 200
    assert "SentinelUI" in root_resp.text
    assert "no-store" in root_resp.headers.get("cache-control", "")
    csp = root_resp.headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp
    assert "script-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "https://" not in csp

    # 6. HTML report returns attachment download + sandbox CSP
    html_rep = client_ok.get(f"/reports/{det_id}", params={"format": "html"})
    assert html_rep.status_code == 200
    assert "attachment;" in html_rep.headers.get("content-disposition", "")
    assert "sandbox" in html_rep.headers.get("content-security-policy", "")


def test_full_stack_launcher_starts_and_stops_cleanly(tmp_path: Path) -> None:
    """Smoke test for start_sentinelcloud.run_full_stack loop stopping cleanly."""

    async def _smoke() -> None:
        settings = SentinelSettings(
            _env_file=None,
            logs_dir=tmp_path / "logs",
            sqlite_db_path=tmp_path / "storage" / "sentinel.db",
            ssh_honeypot_port=12229,
            http_honeypot_port=18089,
            api_honeypot_port=18090,
            api_port=18091,
        )
        stop_event = asyncio.Event()

        async def _probe_and_stop() -> None:
            await asyncio.sleep(0.35)
            async with httpx.AsyncClient() as http_client:
                resp = await http_client.get(
                    f"http://{settings.bind_host}:{settings.api_port}/health",
                    timeout=3.0,
                )
                assert resp.status_code == 200
                assert resp.json()["status"] == "ok"
            stop_event.set()

        await asyncio.gather(
            run_full_stack(
                settings,
                collect_interval=0.2,
                stop_event=stop_event,
            ),
            _probe_and_stop(),
        )

    asyncio.run(_smoke())
