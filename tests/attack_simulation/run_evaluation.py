"""Single-command Phase 7 evaluation runner writing Markdown & JSON to sample_reports/."""

from __future__ import annotations

import argparse
import asyncio
import json
from dataclasses import asdict
from pathlib import Path

from config import get_settings
from tests.attack_simulation.evaluator import (
    SuiteEvalSummary,
    evaluate_scenarios,
    render_evaluation_markdown,
    save_evaluation_reports,
)
from tests.attack_simulation.scenarios import BASELINE_SCENARIOS, UNSEEN_SCENARIOS


def _format_before_after_section(
    before_json: dict[str, object] | None,
    after_baseline: SuiteEvalSummary,
    after_unseen: SuiteEvalSummary,
) -> str:
    lines = ["## Before vs. After Rule Improvements & Unseen Holdout", ""]
    if before_json is not None:
        b_det = before_json.get("total_detected")
        b_tot = before_json.get("total_attack_labels")
        b_fp = before_json.get("total_false_alarms")
        b_prec = before_json.get("overall_precision")
        b_rec = before_json.get("overall_recall")
        b_exact = before_json.get("exact_match_scenarios")
        b_sc = before_json.get("total_scenarios")
        lines.extend(
            [
                "| Suite Stage | Scenarios Matched | Detected (TP) | Missed (FN) | False Alarms (FP) | Precision | Recall | Avg Event->Alert (ms) |",
                "|---|---:|---:|---:|---:|---:|---:|---:|",
                f"| Baseline **BEFORE** rule edits | {b_exact}/{b_sc} | {b_det}/{b_tot} | {before_json.get('total_missed')} | {b_fp} | {float(b_prec):.4f} | {float(b_rec):.4f} | {before_json.get('avg_event_to_alert_ms')} |",
            ]
        )
    else:
        lines.extend(
            [
                "| Suite Stage | Scenarios Matched | Detected (TP) | Missed (FN) | False Alarms (FP) | Precision | Recall | Avg Event->Alert (ms) |",
                "|---|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
    lines.append(
        f"| Baseline **AFTER** rule edits | {after_baseline.exact_match_scenarios}/{after_baseline.total_scenarios} | "
        f"{after_baseline.total_detected}/{after_baseline.total_attack_labels} | {after_baseline.total_missed} | "
        f"{after_baseline.total_false_alarms} | {after_baseline.overall_precision:.4f} | {after_baseline.overall_recall:.4f} | {after_baseline.avg_event_to_alert_ms} |"
    )
    lines.append(
        f"| Brand-New **UNSEEN** holdout cases | {after_unseen.exact_match_scenarios}/{after_unseen.total_scenarios} | "
        f"{after_unseen.total_detected}/{after_unseen.total_attack_labels} | {after_unseen.total_missed} | "
        f"{after_unseen.total_false_alarms} | {after_unseen.overall_precision:.4f} | {after_unseen.overall_recall:.4f} | {after_unseen.avg_event_to_alert_ms} |"
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run SentinelCloud Phase 7 loopback attack simulation & evaluation."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directory for Markdown/JSON reports (defaults to sample_reports/).",
    )
    parser.add_argument(
        "--stem",
        type=str,
        default="evaluation_report",
        help="Base filename stem for combined reports (default: evaluation_report).",
    )
    parser.add_argument(
        "--suite",
        choices=("all", "baseline", "unseen"),
        default="all",
        help="Which scenario suite(s) to evaluate (default: all).",
    )
    args = parser.parse_args()

    cfg = get_settings()
    out_dir = args.output_dir or cfg.sample_reports_dir

    if args.suite == "baseline":
        summary = asyncio.run(
            evaluate_scenarios(BASELINE_SCENARIOS, suite_name="baseline")
        )
        md_path, json_path = save_evaluation_reports(
            summary, output_dir=out_dir, stem=args.stem
        )
        print(render_evaluation_markdown(summary))
        print(f"Saved Markdown report: {md_path}")
        print(f"Saved JSON report    : {json_path}")
        return

    if args.suite == "unseen":
        summary = asyncio.run(
            evaluate_scenarios(UNSEEN_SCENARIOS, suite_name="unseen-holdout")
        )
        md_path, json_path = save_evaluation_reports(
            summary, output_dir=out_dir, stem=args.stem
        )
        print(render_evaluation_markdown(summary))
        print(f"Saved Markdown report: {md_path}")
        print(f"Saved JSON report    : {json_path}")
        return

    async def _run_both() -> tuple[SuiteEvalSummary, SuiteEvalSummary]:
        b = await evaluate_scenarios(BASELINE_SCENARIOS, suite_name="after-baseline")
        u = await evaluate_scenarios(UNSEEN_SCENARIOS, suite_name="after-unseen")
        return b, u

    after_baseline, after_unseen = asyncio.run(_run_both())
    before_path = out_dir / "evaluation_before_baseline.json"
    before_json = (
        json.loads(before_path.read_text(encoding="utf-8"))
        if before_path.is_file()
        else None
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    combined_json_path = out_dir / f"{args.stem}.json"
    combined_md_path = out_dir / f"{args.stem}.md"

    combined_payload = {
        "before_baseline": before_json,
        "after_baseline": asdict(after_baseline),
        "after_unseen": asdict(after_unseen),
    }
    combined_json_path.write_text(
        json.dumps(combined_payload, indent=2), encoding="utf-8"
    )

    combined_md = "\n---\n\n".join(
        [
            _format_before_after_section(before_json, after_baseline, after_unseen),
            render_evaluation_markdown(after_baseline),
            render_evaluation_markdown(after_unseen),
        ]
    )
    combined_md_path.write_text(combined_md, encoding="utf-8")

    print(combined_md)
    print(f"Saved Markdown report: {combined_md_path}")
    print(f"Saved JSON report    : {combined_json_path}")


if __name__ == "__main__":
    main()
