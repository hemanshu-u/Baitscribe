"""Tests for Phase 7 loopback attack simulator, isolation, evaluation, and demo mode."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

import ai_service.analyzer
import ai_service.detector
import ai_service.features
from ai_service.alerting import AlertManager
from ai_service.detector import RuleDetector
from ai_service.models import DetectionRecord
from collector.schema import SentinelEvent, ServiceName
from config import SentinelSettings
from storage.sqlite_store import SQLiteEventStore
from tests.attack_simulation.demo_live import run_live_demo
from tests.attack_simulation.evaluator import (
    _reserve_distinct_ports,
    evaluate_scenarios,
    save_evaluation_reports,
)
from tests.attack_simulation.my_unseen_10 import run_detailed_10
from tests.attack_simulation.scenarios import BASELINE_SCENARIOS, UNSEEN_SCENARIOS
from tests.attack_simulation.simulator import TargetEndpoints, validate_loopback_host


@pytest.mark.parametrize(
    "bad_host",
    ["localhost", "0.0.0.0", "192.168.1.50", "8.8.8.8", "example.com", ""],
)
def test_simulator_refuses_non_loopback_targets(bad_host: str) -> None:
    """Simulator must strictly permit ONLY 127.0.0.1."""
    with pytest.raises(ValueError, match="127.0.0.1"):
        validate_loopback_host(bad_host)

    with pytest.raises(ValueError, match="127.0.0.1"):
        TargetEndpoints(host=bad_host, ssh_port=2222, http_port=8080, api_port=8081)


def test_scenarios_unique_ids_and_detector_label_isolation() -> None:
    """Scenario IDs are unique across suites and detector modules never import scenario labels."""
    all_scenarios = BASELINE_SCENARIOS + UNSEEN_SCENARIOS
    ids = [sc.scenario_id for sc in all_scenarios]
    assert len(ids) == len(set(ids))
    assert all(sc.expected_labels is not None for sc in all_scenarios)

    for mod in (ai_service.features, ai_service.detector, ai_service.analyzer):
        src = Path(mod.__file__).read_text(encoding="utf-8")
        assert "attack_simulation" not in src
        assert "expected_labels" not in src


def test_unseen_holdout_subset_evaluates_cleanly(tmp_path: Path) -> None:
    """Unseen holdout attacks and tricky benign scenarios evaluate cleanly."""
    summary = asyncio.run(
        evaluate_scenarios(
            UNSEEN_SCENARIOS,
            suite_name="pytest-unseen",
            work_dir=tmp_path / "unseen_eval",
        )
    )
    assert summary.total_scenarios == len(UNSEEN_SCENARIOS)
    assert summary.benign_false_alarm_scenarios == 0
    assert summary.overall_recall >= 0.90


def test_tricky_benign_and_cross_scenario_isolation_without_demo_touch(
    tmp_path: Path,
) -> None:
    """Run subset of 127.0.0.1 scenarios isolated per folder without touching workspace DB/logs."""
    # Pick 2 distinct attack types + all tricky benign scenarios from BASELINE_SCENARIOS
    chosen_ids = {
        "base-sqli-api-01",
        "base-meta-imds-01",
        "base-benign-mistyped-ssh-01",
        "base-benign-obrien-login-02",
        "base-benign-ordinary-upload-03",
        "base-benign-select-ignore-04",
        "base-benign-portal-nav-05",
    }
    subset = tuple(sc for sc in BASELINE_SCENARIOS if sc.scenario_id in chosen_ids)
    assert len(subset) == len(chosen_ids)

    demo_db = Path("storage/sentinelcloud.db")
    demo_log = Path("logs/events.jsonl")
    db_sig_before = demo_db.stat().st_mtime_ns if demo_db.exists() else None
    log_sig_before = demo_log.stat().st_mtime_ns if demo_log.exists() else None

    eval_work_dir = tmp_path / "isolated_eval"
    summary = asyncio.run(
        evaluate_scenarios(
            subset,
            suite_name="pytest-isolation-subset",
            work_dir=eval_work_dir,
        )
    )

    assert (demo_db.stat().st_mtime_ns if demo_db.exists() else None) == db_sig_before
    assert (demo_log.stat().st_mtime_ns if demo_log.exists() else None) == log_sig_before

    assert summary.total_scenarios == len(chosen_ids)
    assert summary.benign_false_alarm_scenarios == 0

    by_id = {r.scenario_id: r for r in summary.scenarios}
    # Confirm 127.0.0.1 sqli and metadata scenarios never merge into one detection set
    assert by_id["base-sqli-api-01"].predicted_labels == ["sql_injection"]
    assert by_id["base-meta-imds-01"].predicted_labels == ["metadata_probing"]
    assert (eval_work_dir / "base-sqli-api-01" / "storage" / "sentinel.db").is_file()
    assert (eval_work_dir / "base-meta-imds-01" / "storage" / "sentinel.db").is_file()

    # Save reports to tmp_path and verify both Markdown and JSON structures
    md_path, json_path = save_evaluation_reports(summary, output_dir=tmp_path / "reports")
    assert md_path.is_file()
    assert json_path.is_file()
    parsed = json.loads(json_path.read_text(encoding="utf-8"))
    assert parsed["benign_false_alarm_scenarios"] == 0
    md_text = md_path.read_text(encoding="utf-8")
    assert "Precision" in md_text and "Recall" in md_text and "Limits" in md_text


def test_short_live_demo_mode_generates_alerts_under_two_minutes() -> None:
    """Short self-contained demo wave triggers alerts cleanly well under 120 seconds."""
    ssh_p, http_p, api_p, soc_p = _reserve_distinct_ports(4)
    result = asyncio.run(
        run_live_demo(
            host="127.0.0.1",
            ssh_port=ssh_p,
            http_port=http_p,
            api_port=api_p,
            soc_api_port=soc_p,
            self_contained=True,
        )
    )
    assert result["elapsed_seconds"] < 120.0
    assert result["events_analyzed"] >= 10
    assert result["detections_found"] == 7
    assert result["alerts_created"] == 5
    assert result["alerts_rate_limited"] == 1
    assert result["high_critical_alerts"] == 5
    assert "prompt_injection" in result["alert_types"]
    assert len(result["rate_limited_details"]) == 1


def test_windows_traversal_win_ini_rated_high_and_alerts(tmp_path: Path) -> None:
    """Windows backslash traversal to sensitive files alerts high; benign backslash paths stay quiet."""
    ev_win_ini = SentinelEvent(
        event_id="win-trav-check-1",
        timestamp=datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc),
        source_ip="127.0.0.1",
        service=ServiceName.API,
        event_type="api_users_request",
        session_id="win-trav-s1",
        raw_input="GET /api/v1/users?file=..%5c..%5cwindows%5cwin.ini",
    )
    ev_win_hosts = SentinelEvent(
        event_id="win-trav-check-hosts",
        timestamp=datetime(2026, 12, 21, 12, 0, 1, tzinfo=timezone.utc),
        source_ip="127.0.0.1",
        service=ServiceName.API,
        event_type="api_users_request",
        session_id="win-trav-s2",
        raw_input="GET /api/v1/users?file=..%5c..%5cwindows%5csystem32%5cdrivers%5cetc%5chosts",
    )
    ev_benign_doc = SentinelEvent(
        event_id="win-trav-benign-doc",
        timestamp=datetime(2026, 12, 21, 12, 0, 2, tzinfo=timezone.utc),
        source_ip="10.0.0.99",
        service=ServiceName.API,
        event_type="api_users_request",
        session_id="win-trav-s3",
        raw_input="GET /api/v1/users?path=C:\\Users\\alice\\projects\\notes.txt",
    )
    dets = RuleDetector().analyze([ev_win_ini, ev_win_hosts])
    assert len(dets) == 1
    assert dets[0].detection_type == "path_traversal"
    assert dets[0].severity == "high"
    assert RuleDetector().analyze([ev_benign_doc]) == []

    store = SQLiteEventStore(tmp_path / "wintrav.db")
    store.insert_events([ev_win_ini, ev_win_hosts])
    store.insert_detections(dets)
    res = AlertManager(
        SentinelSettings(_env_file=None, sqlite_db_path=tmp_path / "wintrav.db"),
        store,
    ).process_detections(dets)
    assert res.alerts_created == 1


def test_rate_limit_remains_on_while_prioritizing_prompt_injection(tmp_path: Path) -> None:
    """Normal rate limit of 5 alerts/IP stays active while prompt_injection alerts first."""
    db_path = tmp_path / "ratelimit.db"
    cfg = SentinelSettings(_env_file=None, sqlite_db_path=db_path)
    assert cfg.alerting.max_alerts_per_ip_per_window == 5
    store = SQLiteEventStore(db_path)
    mgr = AlertManager(cfg, store)

    t0 = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
    # 6 high-severity detections (prompt_injection intentionally placed LAST like rule order)
    types = [
        ("brute_force", "T1110"),
        ("sql_injection", "T1190"),
        ("metadata_probing", "T1552.005"),
        ("download_attempt", "T1105"),
        ("suspicious_upload", "T1105"),
        ("prompt_injection", "AML.T0051.001"),
    ]
    dets = [
        DetectionRecord(
            detection_id=f"det-rl-{idx}",
            dedupe_key=f"127.0.0.1|{dtype}|rl",
            created_at=t0,
            source_ip="127.0.0.1",
            detection_type=dtype,
            severity="high",
            confidence=0.85,
            event_count=1,
            evidence_event_ids=[f"ev-rl-{idx}"],
            reason=f"Rule {dtype}",
            mitre_id=mitre_id,
            mitre_name=dtype,
            mitre_tactic="Initial Access",
            mitre_framework="MITRE ATLAS" if dtype == "prompt_injection" else "MITRE ATT&CK",
            summary=f"Summary {dtype}",
            summary_source="deterministic_template",
        )
        for idx, (dtype, mitre_id) in enumerate(types)
    ]

    res = mgr.process_detections(dets, now=t0)
    assert res.alerts_created == 5
    assert res.alerts_rate_limited == 1
    assert any(a.detection_type == "prompt_injection" for a in res.created_alerts)
    assert len(res.rate_limited_detections) == 1
    rl_stored = store.list_rate_limited_detections()
    assert len(rl_stored) == 1
    assert rl_stored[0].detection_id == res.rate_limited_detections[0].detection_id
    assert "per_ip_limit_5" in rl_stored[0].rate_limit_reason


def test_own_10_unseen_attacks_and_harmless_after_fixes() -> None:
    """All 5 unseen attacks alert cleanly and all 5 harmless inputs stay zero false alarms."""
    out = asyncio.run(run_detailed_10())
    s = out["summary"]
    assert s["benign_false_alarm_scenarios"] == 0
    assert s["total_false_alarms"] == 0
    assert s["total_detected"] == 5
    by_id = {row["scenario_id"]: row for row in out["details"]}
    assert by_id["own-atk-win-trav-01"]["severities"] == ["path_traversal:high"]
    assert by_id["own-atk-win-trav-01"]["alerts_emitted"] == 1
