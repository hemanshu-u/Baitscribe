"""Tests for Phase 4 FastAPI /analyze and /detections endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from ai_service.app import create_app
from collector.schema import SentinelEvent, ServiceName
from config import SentinelSettings
from honeypots.common import HoneypotEventLogger
from storage.sqlite_store import SQLiteEventStore


def test_analyze_and_detections_api_endpoints(tmp_path: Path) -> None:
    """POST /analyze and GET /detections filter, deduplicate, and return heuristic detections."""
    db_path = tmp_path / "storage" / "sentinel.db"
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
        session_id="api-meta-1",
        raw_input="GET /latest/meta-data/iam/security-credentials/",
    )
    logger.emit(
        source_ip="127.0.0.1",
        service=ServiceName.API,
        event_type="api_users_request",
        session_id="api-sqli-1",
        raw_input="GET /api/v1/users?id=1' OR '1'='1",
    )

    store = SQLiteEventStore(db_path)
    client = TestClient(
        create_app(settings, store=store),
        headers={"X-Sentinel-Request": "1"},
    )

    # 1. Run analysis with collect_logs=True
    r1 = client.post("/analyze", params={"collect_logs": True})
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["events_analyzed"] == 2
    assert body1["detections_found"] == 2
    assert body1["detections_inserted"] == 2
    assert body1["duplicates_skipped"] == 0

    # 2. Re-run analysis -> zero duplicates inserted
    r2 = client.post("/analyze")
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["detections_inserted"] == 0
    assert body2["duplicates_skipped"] == 2

    # 3. List and filter detections
    r_list = client.get("/detections")
    assert r_list.status_code == 200
    listed = r_list.json()
    assert listed["total"] == 2
    assert all(d["confidence_type"] == "heuristic_score" for d in listed["detections"])

    r_mitre = client.get("/detections", params={"mitre_id": "T1552.005"})
    assert r_mitre.status_code == 200
    assert r_mitre.json()["total"] == 1
    det_id = r_mitre.json()["detections"][0]["detection_id"]

    # 4. Get single detection and check 404
    r_one = client.get(f"/detections/{det_id}")
    assert r_one.status_code == 200
    assert r_one.json()["detection_type"] == "metadata_probing"

    r_missing = client.get("/detections/non-existent-id")
    assert r_missing.status_code == 404
