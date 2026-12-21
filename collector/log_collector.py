"""Resilient JSONL log collector for SentinelCloud.

Reads logs/events.jsonl incrementally, tracks byte offsets & file-head fingerprints
across restarts and log rotations, re-validates every line as a SentinelEvent,
applies second-pass secret redaction, skips/counts malformed lines, and persists
events atomically into SQLiteEventStore.
"""

from __future__ import annotations

import argparse
import json
import time
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from collector.sanitizer import redact_event
from collector.schema import SentinelEvent
from config import SentinelSettings, get_settings
from storage.sqlite_store import CheckpointState, SQLiteEventStore

_HEAD_PREFIX_BYTES = 512


@dataclass(frozen=True)
class CollectionStats:
    """Summary counts produced by one collector pass."""

    files_scanned: int
    lines_read: int
    events_inserted: int
    duplicates_skipped: int
    bad_lines_skipped: int
    redactions_applied: int


def _read_head_prefix_hex(path: Path) -> tuple[int, str]:
    """Return (file_size_bytes, first_512_bytes_hex) for rotation detection."""
    if not path.exists():
        return 0, ""
    size = path.stat().st_size
    with path.open("rb") as handle:
        prefix = handle.read(_HEAD_PREFIX_BYTES)
    return size, prefix.hex()


def _parse_and_redact_line(
    raw_line: bytes,
) -> tuple[SentinelEvent | None, bool, bool]:
    """Parse one raw JSONL line into a redacted SentinelEvent.

    Returns (event_or_none, was_bad_line, was_redacted).
    """
    text = raw_line.decode("utf-8", errors="replace").strip()
    if not text:
        return None, False, False

    try:
        parsed = json.loads(text)
    except Exception:
        return None, True, False

    if not isinstance(parsed, dict):
        return None, True, False

    try:
        event = SentinelEvent.model_validate(parsed)
    except ValidationError:
        return None, True, False

    cleaned, was_redacted = redact_event(event)
    return cleaned, False, was_redacted


class LogCollector:
    """Incremental, rotation-aware JSONL collector backed by SQLiteEventStore."""

    def __init__(
        self,
        *,
        log_path: Path,
        store: SQLiteEventStore,
        max_backups: int = 3,
    ) -> None:
        self.log_path = Path(log_path)
        self.store = store
        self.max_backups = max(0, max_backups)
        self.log_key = str(self.log_path.resolve())

    @classmethod
    def from_settings(cls, settings: SentinelSettings) -> LogCollector:
        """Create a LogCollector and SQLiteEventStore from central config."""
        store = SQLiteEventStore(settings.sqlite_db_path)
        return cls(
            log_path=settings.logs_dir / settings.events_log_filename,
            store=store,
            max_backups=settings.max_log_backups,
        )

    def _backup_paths_oldest_first(self) -> list[Path]:
        paths: list[Path] = []
        for idx in range(self.max_backups, 0, -1):
            candidate = self.log_path.with_name(f"{self.log_path.name}.{idx}")
            if candidate.exists():
                paths.append(candidate)
        return paths

    def _plan_read_targets(
        self, checkpoint: CheckpointState | None
    ) -> tuple[list[tuple[Path, int]], CheckpointState | None]:
        """Decide which files and byte offsets to read this pass."""
        active_exists = self.log_path.exists()
        active_size, active_head_hex = _read_head_prefix_hex(self.log_path)
        active_head_bytes = bytes.fromhex(active_head_hex)

        if checkpoint is None:
            targets = [(p, 0) for p in self._backup_paths_oldest_first()]
            if active_exists:
                targets.append((self.log_path, 0))
            next_cp = (
                CheckpointState(
                    log_key=self.log_key,
                    byte_offset=active_size,
                    file_size=active_size,
                    head_prefix_hex=active_head_hex,
                )
                if active_exists
                else None
            )
            return targets, next_cp

        saved_head_bytes = bytes.fromhex(checkpoint.head_prefix_hex)
        same_active_file = (
            active_exists
            and active_size >= checkpoint.byte_offset
            and (
                len(saved_head_bytes) == 0
                or active_head_bytes.startswith(saved_head_bytes)
            )
        )

        if same_active_file:
            if active_size == checkpoint.byte_offset:
                return [], checkpoint
            next_cp = CheckpointState(
                log_key=self.log_key,
                byte_offset=active_size,
                file_size=active_size,
                head_prefix_hex=active_head_hex,
            )
            return [(self.log_path, checkpoint.byte_offset)], next_cp

        # Rotation or truncation detected: inspect rotated backups oldest -> newest.
        backups = self._backup_paths_oldest_first()
        targets: list[tuple[Path, int]] = []
        matched_idx: int | None = None

        if len(saved_head_bytes) > 0:
            for idx, b_path in enumerate(backups):
                b_size, b_head_hex = _read_head_prefix_hex(b_path)
                b_head_bytes = bytes.fromhex(b_head_hex)
                if (
                    b_size >= checkpoint.byte_offset
                    and b_head_bytes.startswith(saved_head_bytes)
                ):
                    matched_idx = idx
                    break

        if matched_idx is not None:
            targets.append((backups[matched_idx], checkpoint.byte_offset))
            for newer_backup in backups[matched_idx + 1 :]:
                targets.append((newer_backup, 0))
        else:
            # Either multiple rotations passed or file was replaced; deduplicate via event_id.
            for b_path in backups:
                targets.append((b_path, 0))

        if active_exists:
            targets.append((self.log_path, 0))
            next_cp = CheckpointState(
                log_key=self.log_key,
                byte_offset=active_size,
                file_size=active_size,
                head_prefix_hex=active_head_hex,
            )
        else:
            next_cp = CheckpointState(
                log_key=self.log_key,
                byte_offset=0,
                file_size=0,
                head_prefix_hex="",
            )

        return targets, next_cp

    def collect_once(self) -> CollectionStats:
        """Read new/rotated JSONL records, validate, redact, and store atomically."""
        checkpoint = self.store.get_checkpoint(self.log_key)
        targets, next_cp = self._plan_read_targets(checkpoint)

        if not targets:
            return CollectionStats(
                files_scanned=0,
                lines_read=0,
                events_inserted=0,
                duplicates_skipped=0,
                bad_lines_skipped=0,
                redactions_applied=0,
            )

        files_scanned = 0
        lines_read = 0
        bad_lines_skipped = 0
        redactions_applied = 0
        valid_events: list[SentinelEvent] = []
        active_final_offset: int | None = None

        for file_path, start_offset in targets:
            if not file_path.exists():
                continue
            files_scanned += 1
            with file_path.open("rb") as handle:
                handle.seek(start_offset)
                raw_lines = handle.readlines()
                end_offset = handle.tell()
            if file_path == self.log_path:
                active_final_offset = end_offset

            for raw_line in raw_lines:
                if not raw_line.strip():
                    continue
                lines_read += 1
                event, is_bad, was_redacted = _parse_and_redact_line(raw_line)
                if is_bad:
                    bad_lines_skipped += 1
                    continue
                if event is not None:
                    if was_redacted:
                        redactions_applied += 1
                    valid_events.append(event)

        if next_cp is not None and active_final_offset is not None:
            active_size, active_head_hex = _read_head_prefix_hex(self.log_path)
            next_cp = CheckpointState(
                log_key=self.log_key,
                byte_offset=active_final_offset,
                file_size=active_size,
                head_prefix_hex=active_head_hex,
            )

        if next_cp is not None:
            inserted, duplicates = self.store.insert_events_and_checkpoint(
                valid_events, next_cp
            )
        else:
            inserted, duplicates = self.store.insert_events(valid_events)

        return CollectionStats(
            files_scanned=files_scanned,
            lines_read=lines_read,
            events_inserted=inserted,
            duplicates_skipped=duplicates,
            bad_lines_skipped=bad_lines_skipped,
            redactions_applied=redactions_applied,
        )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Collect and store validated BaitScribe honeypot logs into SQLite."
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one collection pass and exit.",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds when running continuously.",
    )
    return parser.parse_args()


def main() -> None:
    """CLI entry point for the Phase 3 log collector."""
    args = _parse_args()
    settings = get_settings()
    collector = LogCollector.from_settings(settings)

    if args.once:
        stats = collector.collect_once()
        print(
            f"Collection complete: files={stats.files_scanned} "
            f"lines={stats.lines_read} inserted={stats.events_inserted} "
            f"duplicates={stats.duplicates_skipped} bad_lines={stats.bad_lines_skipped} "
            f"redacted={stats.redactions_applied} db={settings.sqlite_db_path}"
        )
        return

    print(
        f"BaitScribe Collector watching {collector.log_path} -> {settings.sqlite_db_path}",
        flush=True,
    )
    try:
        while True:
            stats = collector.collect_once()
            if stats.lines_read > 0:
                print(
                    f"[collector] inserted={stats.events_inserted} "
                    f"dup={stats.duplicates_skipped} bad={stats.bad_lines_skipped} "
                    f"redacted={stats.redactions_applied}",
                    flush=True,
                )
            time.sleep(max(0.2, args.interval))
    except KeyboardInterrupt:
        print("\nBaitScribe Collector stopped cleanly.")


if __name__ == "__main__":
    main()
