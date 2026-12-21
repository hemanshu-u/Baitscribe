"""Safe demo reset helper requiring explicit confirmation before clearing demo data."""

from __future__ import annotations

import argparse
from pathlib import Path

from config import SentinelSettings, get_settings
from storage.sqlite_store import SQLiteEventStore

RESET_CONFIRM_TOKEN = "RESET_DEMO_DATA"


def reset_demo_environment(
    settings: SentinelSettings,
    store: SQLiteEventStore,
    *,
    confirm_token: str,
    clear_logs: bool = False,
) -> dict[str, object]:
    """Safely wipe demo SQLite records (and optional logs) only on exact confirmation."""
    if confirm_token != RESET_CONFIRM_TOKEN:
        raise ValueError(
            f"Confirmation mismatch. Exact confirmation '{RESET_CONFIRM_TOKEN}' is required."
        )

    deleted_counts = store.reset_demo_data()
    logs_cleared = 0
    if clear_logs:
        logs_dir = Path(settings.logs_dir).resolve()
        if logs_dir.exists():
            base_name = settings.events_log_filename
            for candidate in logs_dir.glob(f"{base_name}*"):
                if candidate.is_file() and candidate.resolve().is_relative_to(logs_dir):
                    candidate.unlink()
                    logs_cleared += 1

    return {
        "status": "reset_complete",
        "deleted_rows": deleted_counts,
        "logs_cleared": logs_cleared,
    }


def main() -> None:
    """Interactive CLI demo reset that explicitly asks for confirmation."""
    parser = argparse.ArgumentParser(
        description="Safely reset BaitScribe local demo database after confirmation."
    )
    parser.add_argument(
        "--clear-logs",
        action="store_true",
        help="Also delete local logs/events.jsonl* files after confirmation.",
    )
    args = parser.parse_args()

    cfg = get_settings()
    store = SQLiteEventStore(cfg.sqlite_db_path)
    print(
        f"WARNING: This will erase demo events, detections, alerts, feedback, and "
        f"suppressions in {cfg.sqlite_db_path}."
    )
    answer = input(f"Type {RESET_CONFIRM_TOKEN} to confirm reset: ").strip()
    if answer != RESET_CONFIRM_TOKEN:
        print("Reset cancelled: confirmation did not match.")
        return

    result = reset_demo_environment(
        cfg, store, confirm_token=answer, clear_logs=args.clear_logs
    )
    print("Demo reset complete:", result)


if __name__ == "__main__":
    main()
