"""Isolated end-to-end evaluation harness for Phase 7.

Isolation design for 127.0.0.1 traffic:
- Because every local simulation originates from source IP 127.0.0.1, scenarios MUST NOT
  share an active log file or database table, otherwise `RuleDetector` would cluster
  consecutive probes into the same 15-minute source IP episode.
- Each scenario runs inside its own isolated directory (`<run_root>/<scenario_id>/`)
  with dedicated ephemeral loopback ports, its own `logs/events.jsonl`, and its own
  `storage/sentinel.db`. Live `run_all_honeypots`, `LogCollector`, `AnalysisPipeline`,
  and `AlertManager` execute end-to-end with zero visibility into expected labels.
"""

from __future__ import annotations

import asyncio
import json
import socket
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from ai_service.analyzer import AnalysisPipeline
from collector.log_collector import LogCollector
from config import SentinelSettings
from honeypots.runner import run_all_honeypots
from storage.sqlite_store import SQLiteEventStore
from tests.attack_simulation.scenarios import BASELINE_SCENARIOS, ScenarioSpec
from tests.attack_simulation.simulator import TargetEndpoints, run_scenario_traffic


def _find_free_loopback_port() -> int:
    """Reserve an unused unprivileged port (>= 1024) on 127.0.0.1."""
    for _ in range(20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
            if 1024 <= port <= 65535:
                return port
    raise RuntimeError("Unable to find free unprivileged loopback port on 127.0.0.1.")


def _reserve_distinct_ports(count: int = 3) -> list[int]:
    ports: list[int] = []
    while len(ports) < count:
        p = _find_free_loopback_port()
        if p not in ports:
            ports.append(p)
    return ports


@dataclass(frozen=True)
class ScenarioEvalResult:
    """Evaluation outcome for one isolated simulation scenario."""

    scenario_id: str
    split: str
    difficulty: str
    category: str
    expected_labels: list[str]
    predicted_labels: list[str]
    events_logged: int
    alerts_emitted: int
    passed: bool
    missed_labels: list[str]
    false_alarm_labels: list[str]
    first_event_to_alert_ms: float | None
    collect_and_analyze_ms: float
    total_scenario_ms: float


@dataclass(frozen=True)
class ClassMetrics:
    """Per-attack-type counts, precision, recall, and alert timing."""

    attack_type: str
    cases: int
    detected: int
    missed: int
    false_alarms: int
    precision: float
    recall: float
    avg_event_to_alert_ms: float | None


@dataclass(frozen=True)
class SuiteEvalSummary:
    """Aggregated evaluation report for a suite of isolated scenarios."""

    generated_at_utc: str
    suite_name: str
    total_scenarios: int
    benign_scenarios: int
    benign_false_alarm_scenarios: int
    attack_scenarios: int
    exact_match_scenarios: int
    total_attack_labels: int
    total_detected: int
    total_missed: int
    total_false_alarms: int
    overall_precision: float
    overall_recall: float
    avg_event_to_alert_ms: float | None
    per_class: list[ClassMetrics]
    scenarios: list[ScenarioEvalResult]


async def _wait_until_http_ready(endpoints: TargetEndpoints) -> None:
    """Wait until HTTP and Fake Cloud API sockets accept connections without emitting trap events."""
    for _ in range(50):
        http_ok = False
        api_ok = False
        try:
            _, w1 = await asyncio.open_connection(endpoints.host, endpoints.http_port)
            w1.close()
            await w1.wait_closed()
            http_ok = True
        except OSError:
            pass
        try:
            _, w2 = await asyncio.open_connection(endpoints.host, endpoints.api_port)
            w2.close()
            await w2.wait_closed()
            api_ok = True
        except OSError:
            pass
        if http_ok and api_ok:
            return
        await asyncio.sleep(0.05)
    raise RuntimeError("Isolated simulation honeypots did not start in time.")


async def _run_single_isolated_scenario(
    scenario: ScenarioSpec,
    *,
    scenario_root: Path,
) -> ScenarioEvalResult:
    """Run one scenario against dedicated 127.0.0.1 honeypots, collector, analyzer & alerts."""
    ssh_port, http_port, api_port = _reserve_distinct_ports(3)
    logs_dir = scenario_root / "logs"
    db_path = scenario_root / "storage" / "sentinel.db"
    reports_dir = scenario_root / "reports"

    settings = SentinelSettings(
        _env_file=None,
        bind_host="127.0.0.1",
        logs_dir=logs_dir,
        sqlite_db_path=db_path,
        sample_reports_dir=reports_dir,
        ssh_honeypot_port=ssh_port,
        http_honeypot_port=http_port,
        api_honeypot_port=api_port,
        # Avoid triggering brute_force solely on a 1-second timeout; keep defaults otherwise.
        ssh_session_timeout_seconds=10,
    )
    endpoints = TargetEndpoints(
        host="127.0.0.1",
        ssh_port=ssh_port,
        http_port=http_port,
        api_port=api_port,
    )
    stop_event = asyncio.Event()
    runner_task = asyncio.create_task(run_all_honeypots(settings, stop_event=stop_event))
    t_scenario_start = time.perf_counter()

    try:
        await _wait_until_http_ready(endpoints)
        await run_scenario_traffic(scenario, endpoints=endpoints, settings=settings)
        # Allow any async SSH session cleanup event lines to flush cleanly.
        await asyncio.sleep(0.05)
    finally:
        stop_event.set()
        await asyncio.wait_for(runner_task, timeout=5.0)

    t_pipeline_start = time.perf_counter()
    store = SQLiteEventStore(db_path)
    collector = LogCollector.from_settings(settings)
    collector.collect_once()

    pipeline = AnalysisPipeline(settings, store)
    pipeline.run(collect_logs=False)
    collect_and_analyze_ms = (time.perf_counter() - t_pipeline_start) * 1000.0
    total_scenario_ms = (time.perf_counter() - t_scenario_start) * 1000.0

    events = store.list_events(limit=1000)
    detections = store.list_detections(limit=1000)
    alerts = store.list_alerts(limit=1000)

    # Compare against ground truth ONLY AFTER detection & alerting are done.
    predicted_set = sorted({d.detection_type for d in detections})
    expected_set = sorted(set(scenario.expected_labels))
    missed = [lbl for lbl in expected_set if lbl not in predicted_set]
    false_alarms = [lbl for lbl in predicted_set if lbl not in expected_set]

    # Calculate true first-event-to-alert time across emitted high/critical alerts.
    events_by_id = {ev.event_id: ev for ev in events}
    dets_by_id = {d.detection_id: d for d in detections}
    event_to_alert_samples: list[float] = []
    for alert in alerts:
        det = dets_by_id.get(alert.detection_id)
        if det and det.evidence_event_ids:
            ev_times = [
                events_by_id[eid].timestamp
                for eid in det.evidence_event_ids
                if eid in events_by_id
            ]
            if ev_times:
                earliest_ev = min(ev_times)
                delta_ms = max(0.0, (alert.created_at - earliest_ev).total_seconds() * 1000.0)
                event_to_alert_samples.append(delta_ms)

    first_ev_to_alert_ms = (
        round(min(event_to_alert_samples), 2) if event_to_alert_samples else None
    )

    return ScenarioEvalResult(
        scenario_id=scenario.scenario_id,
        split=scenario.split,
        difficulty=scenario.difficulty,
        category=scenario.category,
        expected_labels=expected_set,
        predicted_labels=predicted_set,
        events_logged=len(events),
        alerts_emitted=len(alerts),
        passed=(not missed and not false_alarms),
        missed_labels=missed,
        false_alarm_labels=false_alarms,
        first_event_to_alert_ms=first_ev_to_alert_ms,
        collect_and_analyze_ms=round(collect_and_analyze_ms, 2),
        total_scenario_ms=round(total_scenario_ms, 2),
    )


def summarize_results(
    suite_name: str,
    results: list[ScenarioEvalResult],
) -> SuiteEvalSummary:
    """Compute per-class TP/FN/FP, precision, recall, and latency summary."""
    all_attack_types = sorted(
        {
            lbl
            for res in results
            for lbl in (*res.expected_labels, *res.predicted_labels)
        }
    )

    cases_by_type: dict[str, int] = defaultdict(int)
    tp_by_type: dict[str, int] = defaultdict(int)
    fn_by_type: dict[str, int] = defaultdict(int)
    fp_by_type: dict[str, int] = defaultdict(int)
    latency_by_type: dict[str, list[float]] = defaultdict(list)

    for res in results:
        exp = set(res.expected_labels)
        pred = set(res.predicted_labels)
        for lbl in exp:
            cases_by_type[lbl] += 1
            if lbl in pred:
                tp_by_type[lbl] += 1
                if res.first_event_to_alert_ms is not None:
                    latency_by_type[lbl].append(res.first_event_to_alert_ms)
            else:
                fn_by_type[lbl] += 1
        for lbl in pred:
            if lbl not in exp:
                fp_by_type[lbl] += 1

    per_class: list[ClassMetrics] = []
    for atk in all_attack_types:
        cases = cases_by_type[atk]
        tp = tp_by_type[atk]
        fn = fn_by_type[atk]
        fp = fp_by_type[atk]
        prec = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
        rec = round(tp / cases, 4) if cases > 0 else 1.0
        lat_list = latency_by_type[atk]
        avg_lat = round(sum(lat_list) / len(lat_list), 2) if lat_list else None
        per_class.append(
            ClassMetrics(
                attack_type=atk,
                cases=cases,
                detected=tp,
                missed=fn,
                false_alarms=fp,
                precision=prec,
                recall=rec,
                avg_event_to_alert_ms=avg_lat,
            )
        )

    benign_scenarios = [r for r in results if not r.expected_labels]
    benign_fp_scenarios = [r for r in benign_scenarios if r.false_alarm_labels]
    attack_scenarios = [r for r in results if r.expected_labels]
    total_tp = sum(tp_by_type.values())
    total_fn = sum(fn_by_type.values())
    total_fp = sum(fp_by_type.values())
    all_latencies = [
        r.first_event_to_alert_ms
        for r in results
        if r.first_event_to_alert_ms is not None
    ]
    overall_prec = round(total_tp / (total_tp + total_fp), 4) if (total_tp + total_fp) > 0 else 1.0
    overall_rec = round(total_tp / (total_tp + total_fn), 4) if (total_tp + total_fn) > 0 else 1.0

    return SuiteEvalSummary(
        generated_at_utc=datetime.now(timezone.utc).isoformat(),
        suite_name=suite_name,
        total_scenarios=len(results),
        benign_scenarios=len(benign_scenarios),
        benign_false_alarm_scenarios=len(benign_fp_scenarios),
        attack_scenarios=len(attack_scenarios),
        exact_match_scenarios=sum(1 for r in results if r.passed),
        total_attack_labels=total_tp + total_fn,
        total_detected=total_tp,
        total_missed=total_fn,
        total_false_alarms=total_fp,
        overall_precision=overall_prec,
        overall_recall=overall_rec,
        avg_event_to_alert_ms=(
            round(sum(all_latencies) / len(all_latencies), 2) if all_latencies else None
        ),
        per_class=per_class,
        scenarios=results,
    )


async def evaluate_scenarios(
    scenarios: tuple[ScenarioSpec, ...] = BASELINE_SCENARIOS,
    *,
    suite_name: str = "baseline",
    work_dir: Path | None = None,
) -> SuiteEvalSummary:
    """Run all scenarios in separate per-scenario folders & summarize results."""
    if work_dir is not None:
        results: list[ScenarioEvalResult] = []
        for sc in scenarios:
            sc_dir = work_dir / sc.scenario_id
            sc_dir.mkdir(parents=True, exist_ok=True)
            results.append(await _run_single_isolated_scenario(sc, scenario_root=sc_dir))
        return summarize_results(suite_name, results)

    with TemporaryDirectory(prefix="sentinelcloud_eval_") as tmp:
        root = Path(tmp)
        results = []
        for sc in scenarios:
            sc_dir = root / sc.scenario_id
            sc_dir.mkdir(parents=True, exist_ok=True)
            results.append(await _run_single_isolated_scenario(sc, scenario_root=sc_dir))
        return summarize_results(suite_name, results)


def render_evaluation_markdown(summary: SuiteEvalSummary) -> str:
    """Format an evaluation summary (counts, precision, recall, latency, misses, limits) in Markdown."""
    lines = [
        f"# SentinelCloud Phase 7 Evaluation Report ({summary.suite_name})",
        "",
        f"- **Generated (UTC):** {summary.generated_at_utc}",
        f"- **Isolation Method:** Dedicated per-scenario temp folder (`logs/events.jsonl` + `storage/sentinel.db`) and ephemeral `127.0.0.1` ports so scenarios never merge and demo DB/logs remain untouched.",
        f"- **Total Scenarios:** {summary.total_scenarios} (Attack: {summary.attack_scenarios}, Benign/Tricky: {summary.benign_scenarios})",
        f"- **Exact Scenario Matches:** {summary.exact_match_scenarios}/{summary.total_scenarios}",
        f"- **Benign False-Alarm Scenarios:** {summary.benign_false_alarm_scenarios}/{summary.benign_scenarios}",
        f"- **Overall Counts:** Detected (TP) = {summary.total_detected} / {summary.total_attack_labels} | Missed (FN) = {summary.total_missed} | False Alarms (FP) = {summary.total_false_alarms}",
        f"- **Overall Precision / Recall:** Precision = {summary.overall_precision:.4f} ({summary.total_detected}/{summary.total_detected + summary.total_false_alarms}) | Recall = {summary.overall_recall:.4f} ({summary.total_detected}/{summary.total_attack_labels})",
        f"- **Metric Meaning:** Precision = how many alarms were correct (`TP / (TP + FP)`); Recall = how many real attacks were caught (`TP / (TP + FN)`).",
        f"- **Average First-Event-to-Alert Latency:** {summary.avg_event_to_alert_ms if summary.avg_event_to_alert_ms is not None else 'N/A (no high/critical alerts)'} ms",
        "",
        "## Per-Attack-Type Metrics",
        "",
        "| Attack Type | Cases | Detected (TP) | Missed (FN) | False Alarms (FP) | Precision | Recall | Avg Event->Alert (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for c in summary.per_class:
        lat_str = f"{c.avg_event_to_alert_ms:.1f}" if c.avg_event_to_alert_ms is not None else "N/A*"
        lines.append(
            f"| `{c.attack_type}` | {c.cases} | {c.detected} | {c.missed} | {c.false_alarms} | "
            f"{c.precision:.4f} ({c.detected}/{c.detected + c.false_alarms}) | "
            f"{c.recall:.4f} ({c.detected}/{c.cases}) | {lat_str} |"
        )
    lines.extend(
        [
            "",
            "*`N/A*` indicates medium-severity rules (e.g., <8-path scanning or non-sensitive path traversal) that emit detections without triggering high/critical alerts.",
            "",
            "## Scenario-Level Results (Including Misses & False Alarms)",
            "",
            "| Scenario ID | Difficulty | Expected | Predicted | Pass | Missed | False Alarms | Event->Alert (ms) |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    for r in summary.scenarios:
        exp_s = ", ".join(r.expected_labels) if r.expected_labels else "benign"
        pred_s = ", ".join(r.predicted_labels) if r.predicted_labels else "benign"
        miss_s = ", ".join(r.missed_labels) if r.missed_labels else "-"
        fp_s = ", ".join(r.false_alarm_labels) if r.false_alarm_labels else "-"
        lat_s = f"{r.first_event_to_alert_ms:.1f}" if r.first_event_to_alert_ms is not None else "-"
        lines.append(
            f"| `{r.scenario_id}` | {r.difficulty} | {exp_s} | {pred_s} | "
            f"{'PASS' if r.passed else 'FAIL'} | {miss_s} | {fp_s} | {lat_s} |"
        )
    lines.extend(
        [
            "",
            "## Evaluation Limits & Caveats",
            "",
            "- **Small, self-made localhost dataset:** Scenarios were authored locally on `127.0.0.1` against synthetic honeypot traps. Precision, recall, and latency here do **not** predict real-world internet detection performance.",
            "- **Deterministic rules & regex boundaries:** Heuristic rules measure known syntaxes and behavioral thresholds; novel/semantic evasions (e.g., heavily encoded payloads beyond supported decoders or subtle prompt-injection paraphrases) remain documented gaps.",
        ]
    )
    return "\n".join(lines) + "\n"


def save_evaluation_reports(
    summary: SuiteEvalSummary,
    *,
    output_dir: Path,
    stem: str = "evaluation_report",
) -> tuple[Path, Path]:
    """Write Markdown and JSON evaluation reports safely inside output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / f"{stem}.json"
    md_path = output_dir / f"{stem}.md"
    json_path.write_text(json.dumps(asdict(summary), indent=2), encoding="utf-8")
    md_path.write_text(render_evaluation_markdown(summary), encoding="utf-8")
    return md_path, json_path
