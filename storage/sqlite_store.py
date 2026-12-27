"""SQLite + FTS5 event storage for SentinelCloud.

Safety & integrity guarantees:
- Checks SQLite FTS5 availability on initialization.
- Uses strictly parameterized SQL queries everywhere (never string-interpolates input).
- Sanitizes FTS5 search text so operators, quotes, or SQLi payloads cannot fail or inject SQL.
- Enforces unique event_id deduplication and indexes timestamp, source_ip, service, event_type.
"""

from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Iterator

from ai_service.models import (
    AlertRecord,
    AnalystFeedbackRecord,
    DetectionRecord,
    RateLimitedDetectionRecord,
    StructuredSummaryBrief,
    SuppressionRule,
)
from collector.schema import SentinelEvent, ServiceName
from game.answer_key import compute_mission_stars
from game.schemas import GuestCapacityReachedError, GuestSession

_WORD_CHAR_RE = re.compile(r"\w", re.UNICODE)


@dataclass(frozen=True)
class CheckpointState:
    """Persisted byte offset and file-head fingerprint for a tailed JSONL file."""

    log_key: str
    byte_offset: int
    file_size: int
    head_prefix_hex: str


def _format_utc_ts(dt: datetime) -> str:
    """Format a datetime as fixed-width 27-char UTC ISO string for exact SQL sorting."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _escape_like(term: str) -> str:
    """Escape SQL LIKE wildcards using backslash as ESCAPE character."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def build_safe_fts5_query(query: str) -> str | None:
    """Convert arbitrary user search text into a safe FTS5 MATCH expression.

    Returns None when query contains no searchable word characters.
    """
    tokens = [tok for tok in query.strip().split() if tok]
    if not tokens or not _WORD_CHAR_RE.search(query):
        return None
    quoted = ['"' + tok.replace('"', '""') + '"' for tok in tokens]
    return " ".join(quoted)


class SQLiteEventStore:
    """Parameterized SQLite + FTS5 storage backend for SentinelEvent records."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=15000;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
        finally:
            conn.close()

    @staticmethod
    def ensure_fts5_available(conn: sqlite3.Connection) -> None:
        """Raise RuntimeError if this Python/SQLite build lacks FTS5."""
        options = {
            row[0].upper()
            for row in conn.execute("PRAGMA compile_options;").fetchall()
        }
        if "ENABLE_FTS5" in options:
            return
        try:
            conn.execute(
                "CREATE VIRTUAL TABLE temp._fts5_probe USING fts5(probe_col);"
            )
            conn.execute("DROP TABLE temp._fts5_probe;")
        except sqlite3.Error as exc:
            raise RuntimeError(
                "SQLite FTS5 extension is required but unavailable."
            ) from exc

    def init_db(self) -> None:
        """Create tables, indexes, FTS5 virtual table, triggers, and checkpoint store."""
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            self.ensure_fts5_available(conn)
            with conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS events (
                        event_id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        source_ip TEXT NOT NULL,
                        service TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        raw_input TEXT NOT NULL,
                        metadata_json TEXT NOT NULL,
                        ingested_at TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_events_service ON events(service);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);"
                )
                conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
                        raw_input,
                        metadata_json,
                        service,
                        event_type,
                        source_ip,
                        content='events',
                        content_rowid='rowid',
                        tokenize='unicode61'
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
                        INSERT INTO events_fts(
                            rowid, raw_input, metadata_json, service, event_type, source_ip
                        )
                        VALUES (
                            new.rowid, new.raw_input, new.metadata_json,
                            new.service, new.event_type, new.source_ip
                        );
                    END;
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
                        INSERT INTO events_fts(
                            events_fts, rowid, raw_input, metadata_json, service, event_type, source_ip
                        )
                        VALUES (
                            'delete', old.rowid, old.raw_input, old.metadata_json,
                            old.service, old.event_type, old.source_ip
                        );
                    END;
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS events_au AFTER UPDATE ON events BEGIN
                        INSERT INTO events_fts(
                            events_fts, rowid, raw_input, metadata_json, service, event_type, source_ip
                        )
                        VALUES (
                            'delete', old.rowid, old.raw_input, old.metadata_json,
                            old.service, old.event_type, old.source_ip
                        );
                        INSERT INTO events_fts(
                            rowid, raw_input, metadata_json, service, event_type, source_ip
                        )
                        VALUES (
                            new.rowid, new.raw_input, new.metadata_json,
                            new.service, new.event_type, new.source_ip
                        );
                    END;
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS collector_checkpoints (
                        log_key TEXT PRIMARY KEY,
                        byte_offset INTEGER NOT NULL,
                        file_size INTEGER NOT NULL,
                        head_prefix_hex TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS detections (
                        detection_id TEXT PRIMARY KEY,
                        dedupe_key TEXT UNIQUE NOT NULL,
                        created_at TEXT NOT NULL,
                        first_seen TEXT,
                        last_seen TEXT,
                        source_ip TEXT NOT NULL,
                        detection_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        confidence REAL NOT NULL,
                        confidence_type TEXT NOT NULL,
                        event_count INTEGER NOT NULL DEFAULT 1,
                        evidence_event_ids_json TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        mitre_id TEXT NOT NULL,
                        mitre_name TEXT NOT NULL,
                        mitre_tactic TEXT NOT NULL,
                        mitre_framework TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        summary_source TEXT NOT NULL,
                        summary_brief_json TEXT
                    );
                    """
                )
                existing_det_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(detections);").fetchall()
                }
                if "first_seen" not in existing_det_cols:
                    conn.execute("ALTER TABLE detections ADD COLUMN first_seen TEXT;")
                if "last_seen" not in existing_det_cols:
                    conn.execute("ALTER TABLE detections ADD COLUMN last_seen TEXT;")
                if "event_count" not in existing_det_cols:
                    conn.execute(
                        "ALTER TABLE detections ADD COLUMN event_count INTEGER NOT NULL DEFAULT 1;"
                    )
                if "summary_brief_json" not in existing_det_cols:
                    conn.execute(
                        "ALTER TABLE detections ADD COLUMN summary_brief_json TEXT;"
                    )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_detections_created_at ON detections(created_at);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_detections_source_ip ON detections(source_ip);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_detections_type ON detections(detection_type);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_detections_mitre_id ON detections(mitre_id);"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS alerts (
                        alert_id TEXT PRIMARY KEY,
                        detection_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        source_ip TEXT NOT NULL,
                        detection_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        mitre_id TEXT NOT NULL,
                        event_count INTEGER NOT NULL,
                        alert_reason TEXT NOT NULL,
                        summary TEXT NOT NULL,
                        status TEXT NOT NULL,
                        webhook_status TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_alerts_detection_id ON alerts(detection_id);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at);"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip);"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS analyst_feedback (
                        feedback_id TEXT PRIMARY KEY,
                        detection_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        verdict TEXT NOT NULL,
                        reclassified_type TEXT,
                        note TEXT NOT NULL,
                        analyst TEXT NOT NULL,
                        suppression_id TEXT
                    );
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_feedback_detection_id ON analyst_feedback(detection_id);"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS suppression_rules (
                        suppression_id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        source_ip TEXT NOT NULL,
                        detection_type TEXT NOT NULL,
                        service TEXT,
                        reason TEXT NOT NULL,
                        feedback_id TEXT,
                        active INTEGER NOT NULL DEFAULT 1,
                        revoked_at TEXT
                    );
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_suppression_lookup ON suppression_rules(source_ip, detection_type, active);"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS rate_limited_alerts (
                        detection_id TEXT PRIMARY KEY,
                        recorded_at TEXT NOT NULL,
                        source_ip TEXT NOT NULL,
                        detection_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        mitre_id TEXT NOT NULL,
                        event_count INTEGER NOT NULL,
                        rate_limit_reason TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_rl_recorded_at ON rate_limited_alerts(recorded_at);"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_guest_sessions (
                        session_hash TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        last_seen_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL
                    );
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_game_sessions_expires ON game_guest_sessions(expires_at);"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_answer_attempts (
                        session_hash TEXT NOT NULL,
                        mission_id TEXT NOT NULL,
                        total_attempts INTEGER NOT NULL DEFAULT 0,
                        last_attempt_at TEXT NOT NULL,
                        PRIMARY KEY (session_hash, mission_id),
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_answer_rate_events (
                        attempt_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_hash TEXT NOT NULL,
                        mission_id TEXT NOT NULL,
                        attempted_at TEXT NOT NULL,
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_game_rate_lookup
                    ON game_answer_rate_events(session_hash, mission_id, attempted_at);
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_terminal_usage (
                        session_hash TEXT PRIMARY KEY,
                        total_commands INTEGER NOT NULL DEFAULT 0,
                        last_command_at TEXT NOT NULL,
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_terminal_rate_events (
                        cmd_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_hash TEXT NOT NULL,
                        executed_at TEXT NOT NULL,
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_game_term_rate_lookup
                    ON game_terminal_rate_events(session_hash, executed_at);
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_terminal_mission_usage (
                        session_hash TEXT NOT NULL,
                        mission_id TEXT NOT NULL,
                        total_commands INTEGER NOT NULL DEFAULT 0,
                        last_command_at TEXT NOT NULL,
                        PRIMARY KEY (session_hash, mission_id),
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_guest_progress (
                        session_hash TEXT PRIMARY KEY,
                        current_unlocked_level INTEGER NOT NULL DEFAULT 1,
                        total_xp INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_mission_progress (
                        session_hash TEXT NOT NULL,
                        mission_id TEXT NOT NULL,
                        level_number INTEGER NOT NULL,
                        completed INTEGER NOT NULL DEFAULT 0,
                        xp_awarded INTEGER NOT NULL DEFAULT 0,
                        best_stars INTEGER NOT NULL DEFAULT 0,
                        wrong_attempts INTEGER NOT NULL DEFAULT 0,
                        hints_revealed INTEGER NOT NULL DEFAULT 0,
                        first_completed_at TEXT,
                        last_attempt_at TEXT,
                        PRIMARY KEY (session_hash, mission_id),
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_guest_unverified_progress (
                        session_hash TEXT PRIMARY KEY,
                        unverified_unlocked_level INTEGER NOT NULL DEFAULT 1,
                        unverified_total_xp INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_mission_unverified_progress (
                        session_hash TEXT NOT NULL,
                        mission_id TEXT NOT NULL,
                        level_number INTEGER NOT NULL,
                        completed INTEGER NOT NULL DEFAULT 0,
                        best_stars INTEGER NOT NULL DEFAULT 0,
                        hints_used INTEGER NOT NULL DEFAULT 0,
                        xp_value INTEGER NOT NULL DEFAULT 0,
                        PRIMARY KEY (session_hash, mission_id),
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_transfer_rate_events (
                        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_hash TEXT NOT NULL,
                        action TEXT NOT NULL,
                        occurred_at TEXT NOT NULL,
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_game_transfer_rate_lookup
                    ON game_transfer_rate_events(session_hash, action, occurred_at);
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_kali_progress (
                        session_hash TEXT PRIMARY KEY,
                        current_unlocked_level INTEGER NOT NULL DEFAULT 1,
                        total_xp INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL,
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_kali_level_progress (
                        session_hash TEXT NOT NULL,
                        level_id TEXT NOT NULL,
                        level_number INTEGER NOT NULL,
                        completed INTEGER NOT NULL DEFAULT 0,
                        xp_awarded INTEGER NOT NULL DEFAULT 0,
                        best_stars INTEGER NOT NULL DEFAULT 0,
                        wrong_attempts INTEGER NOT NULL DEFAULT 0,
                        hints_revealed INTEGER NOT NULL DEFAULT 0,
                        commands_used INTEGER NOT NULL DEFAULT 0,
                        first_completed_at TEXT,
                        last_attempt_at TEXT,
                        PRIMARY KEY (session_hash, level_id),
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_ai_hint_consent (
                        session_hash TEXT PRIMARY KEY,
                        consent_accepted INTEGER NOT NULL DEFAULT 0,
                        accepted_at TEXT,
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_ai_hint_usage (
                        session_hash TEXT NOT NULL,
                        mission_id TEXT NOT NULL,
                        hints_used INTEGER NOT NULL DEFAULT 0,
                        last_requested_at TEXT NOT NULL,
                        PRIMARY KEY (session_hash, mission_id),
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS game_ai_hint_rate_events (
                        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_hash TEXT NOT NULL,
                        mission_id TEXT NOT NULL,
                        requested_at TEXT NOT NULL,
                        FOREIGN KEY (session_hash)
                            REFERENCES game_guest_sessions(session_hash)
                            ON DELETE CASCADE
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_game_ai_hint_rate_lookup
                    ON game_ai_hint_rate_events(session_hash, mission_id, requested_at);
                    """
                )

    @staticmethod
    def _row_to_event(row: sqlite3.Row) -> SentinelEvent:
        return SentinelEvent(
            event_id=row["event_id"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            source_ip=row["source_ip"],
            service=row["service"],
            event_type=row["event_type"],
            session_id=row["session_id"],
            raw_input=row["raw_input"],
            metadata=json.loads(row["metadata_json"]),
        )

    @staticmethod
    def _insert_events_tx(
        conn: sqlite3.Connection, events: Iterable[SentinelEvent]
    ) -> tuple[int, int]:
        inserted = 0
        duplicates = 0
        now_str = _format_utc_ts(datetime.now(timezone.utc))
        for event in events:
            cursor = conn.execute(
                """
                INSERT OR IGNORE INTO events (
                    event_id, timestamp, source_ip, service, event_type,
                    session_id, raw_input, metadata_json, ingested_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    event.event_id,
                    _format_utc_ts(event.timestamp),
                    str(event.source_ip),
                    event.service.value,
                    event.event_type,
                    event.session_id,
                    event.raw_input,
                    json.dumps(event.metadata, separators=(",", ":")),
                    now_str,
                ),
            )
            if cursor.rowcount == 1:
                inserted += 1
            else:
                duplicates += 1
        return inserted, duplicates

    def insert_events(self, events: Iterable[SentinelEvent]) -> tuple[int, int]:
        """Insert events using unique event_id deduplication.

        Returns (inserted_count, duplicate_count).
        """
        event_list = list(events)
        if not event_list:
            return 0, 0
        with self._connect() as conn:
            with conn:
                return self._insert_events_tx(conn, event_list)

    def insert_events_and_checkpoint(
        self,
        events: Iterable[SentinelEvent],
        checkpoint: CheckpointState,
    ) -> tuple[int, int]:
        """Atomically persist collected events and the collector checkpoint."""
        event_list = list(events)
        now_str = _format_utc_ts(datetime.now(timezone.utc))
        with self._connect() as conn:
            with conn:
                inserted, duplicates = self._insert_events_tx(conn, event_list)
                conn.execute(
                    """
                    INSERT INTO collector_checkpoints (
                        log_key, byte_offset, file_size, head_prefix_hex, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(log_key) DO UPDATE SET
                        byte_offset = excluded.byte_offset,
                        file_size = excluded.file_size,
                        head_prefix_hex = excluded.head_prefix_hex,
                        updated_at = excluded.updated_at;
                    """,
                    (
                        checkpoint.log_key,
                        checkpoint.byte_offset,
                        checkpoint.file_size,
                        checkpoint.head_prefix_hex,
                        now_str,
                    ),
                )
        return inserted, duplicates

    def get_checkpoint(self, log_key: str) -> CheckpointState | None:
        """Load saved checkpoint state for log_key if present."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT log_key, byte_offset, file_size, head_prefix_hex
                FROM collector_checkpoints
                WHERE log_key = ?;
                """,
                (log_key,),
            ).fetchone()
        if row is None:
            return None
        return CheckpointState(
            log_key=row["log_key"],
            byte_offset=int(row["byte_offset"]),
            file_size=int(row["file_size"]),
            head_prefix_hex=row["head_prefix_hex"],
        )

    def get_event_by_id(self, event_id: str) -> SentinelEvent | None:
        """Fetch a single event by its unique event_id."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM events WHERE event_id = ?;",
                (event_id,),
            ).fetchone()
        return self._row_to_event(row) if row is not None else None

    @staticmethod
    def _build_filter_clauses(
        *,
        source_ip: str | None = None,
        service: ServiceName | str | None = None,
        event_type: str | None = None,
        session_id: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
    ) -> tuple[list[str], list[object]]:
        clauses: list[str] = []
        params: list[object] = []

        if source_ip is not None:
            clauses.append("e.source_ip = ?")
            params.append(str(source_ip))
        if service is not None:
            svc_val = service.value if isinstance(service, ServiceName) else str(service)
            clauses.append("e.service = ?")
            params.append(svc_val)
        if event_type is not None:
            clauses.append("e.event_type = ?")
            params.append(event_type)
        if session_id is not None:
            clauses.append("e.session_id = ?")
            params.append(session_id)
        if start_time is not None:
            clauses.append("e.timestamp >= ?")
            params.append(_format_utc_ts(start_time))
        if end_time is not None:
            clauses.append("e.timestamp <= ?")
            params.append(_format_utc_ts(end_time))

        return clauses, params

    @staticmethod
    def _clamp_pagination(limit: int, offset: int) -> tuple[int, int]:
        safe_limit = max(1, min(int(limit), 1000))
        safe_offset = max(0, int(offset))
        return safe_limit, safe_offset

    def list_events(self, *, limit: int = 100, offset: int = 0) -> list[SentinelEvent]:
        """List newest events first with bounded pagination."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM events
                ORDER BY timestamp DESC, rowid DESC
                LIMIT ? OFFSET ?;
                """,
                (safe_limit, safe_offset),
            ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def filter_events(
        self,
        *,
        source_ip: str | None = None,
        service: ServiceName | str | None = None,
        event_type: str | None = None,
        session_id: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[SentinelEvent]:
        """Filter events by indexed columns using parameterized SQL."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        clauses, params = self._build_filter_clauses(
            source_ip=source_ip,
            service=service,
            event_type=event_type,
            session_id=session_id,
            start_time=start_time,
            end_time=end_time,
        )
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT e.* FROM events e
            {where_sql}
            ORDER BY e.timestamp DESC, e.rowid DESC
            LIMIT ? OFFSET ?;
        """
        params.extend([safe_limit, safe_offset])
        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_event(r) for r in rows]

    def search_events(
        self,
        query: str,
        *,
        source_ip: str | None = None,
        service: ServiceName | str | None = None,
        event_type: str | None = None,
        session_id: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[SentinelEvent]:
        """Search events safely via FTS5 (with parameterized LIKE fallback for punctuation)."""
        stripped = (query or "").strip()
        if not stripped:
            return self.filter_events(
                source_ip=source_ip,
                service=service,
                event_type=event_type,
                session_id=session_id,
                start_time=start_time,
                end_time=end_time,
                limit=limit,
                offset=offset,
            )

        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        clauses, filter_params = self._build_filter_clauses(
            source_ip=source_ip,
            service=service,
            event_type=event_type,
            session_id=session_id,
            start_time=start_time,
            end_time=end_time,
        )

        fts_expr = build_safe_fts5_query(stripped)
        if fts_expr is not None:
            fts_clauses = ["events_fts MATCH ?", *clauses]
            sql = f"""
                SELECT e.*
                FROM events e
                JOIN events_fts f ON e.rowid = f.rowid
                WHERE {' AND '.join(fts_clauses)}
                ORDER BY e.timestamp DESC, e.rowid DESC
                LIMIT ? OFFSET ?;
            """
            params = [fts_expr, *filter_params, safe_limit, safe_offset]
            try:
                with self._connect() as conn:
                    rows = conn.execute(sql, tuple(params)).fetchall()
                return [self._row_to_event(r) for r in rows]
            except sqlite3.OperationalError:
                pass

        like_pattern = f"%{_escape_like(stripped)}%"
        like_clauses = [
            "(e.raw_input LIKE ? ESCAPE '\\' OR e.metadata_json LIKE ? ESCAPE '\\')",
            *clauses,
        ]
        sql = f"""
            SELECT e.*
            FROM events e
            WHERE {' AND '.join(like_clauses)}
            ORDER BY e.timestamp DESC, e.rowid DESC
            LIMIT ? OFFSET ?;
        """
        params = [like_pattern, like_pattern, *filter_params, safe_limit, safe_offset]
        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_event(r) for r in rows]

    def count_events(
        self,
        *,
        source_ip: str | None = None,
        service: ServiceName | str | None = None,
        event_type: str | None = None,
    ) -> int:
        """Count stored events matching optional indexed filters."""
        clauses, params = self._build_filter_clauses(
            source_ip=source_ip,
            service=service,
            event_type=event_type,
        )
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT COUNT(*) AS total FROM events e {where_sql};",
                tuple(params),
            ).fetchone()
        return int(row["total"]) if row is not None else 0

    @staticmethod
    def _row_to_detection(row: sqlite3.Row) -> DetectionRecord:
        first_seen_raw = row["first_seen"] if "first_seen" in row.keys() else None
        last_seen_raw = row["last_seen"] if "last_seen" in row.keys() else None
        ev_ids = json.loads(row["evidence_event_ids_json"])
        ev_count = (
            int(row["event_count"])
            if "event_count" in row.keys() and row["event_count"] is not None
            else len(ev_ids)
        )
        brief_obj: StructuredSummaryBrief | None = None
        if "summary_brief_json" in row.keys() and row["summary_brief_json"]:
            try:
                brief_obj = StructuredSummaryBrief.model_validate_json(
                    row["summary_brief_json"]
                )
            except Exception:
                brief_obj = None
        return DetectionRecord(
            detection_id=row["detection_id"],
            dedupe_key=row["dedupe_key"],
            created_at=datetime.fromisoformat(row["created_at"]),
            first_seen=datetime.fromisoformat(first_seen_raw) if first_seen_raw else None,
            last_seen=datetime.fromisoformat(last_seen_raw) if last_seen_raw else None,
            source_ip=row["source_ip"],
            detection_type=row["detection_type"],
            severity=row["severity"],
            confidence=float(row["confidence"]),
            confidence_type=row["confidence_type"],
            event_count=ev_count,
            evidence_event_ids=ev_ids,
            reason=row["reason"],
            mitre_id=row["mitre_id"],
            mitre_name=row["mitre_name"],
            mitre_tactic=row["mitre_tactic"],
            mitre_framework=row["mitre_framework"],
            summary=row["summary"],
            summary_source=row["summary_source"],
            summary_brief=brief_obj,
        )

    @staticmethod
    def _build_detection_filter_clauses(
        *,
        source_ip: str | None = None,
        detection_type: str | None = None,
        severity: str | None = None,
        mitre_id: str | None = None,
    ) -> tuple[list[str], list[object]]:
        clauses: list[str] = []
        params: list[object] = []
        if source_ip is not None:
            clauses.append("d.source_ip = ?")
            params.append(str(source_ip))
        if detection_type is not None:
            clauses.append("d.detection_type = ?")
            params.append(detection_type)
        if severity is not None:
            clauses.append("d.severity = ?")
            params.append(severity)
        if mitre_id is not None:
            clauses.append("d.mitre_id = ?")
            params.append(mitre_id)
        return clauses, params

    def upsert_detections(
        self, detections: Iterable[DetectionRecord]
    ) -> tuple[int, int, int]:
        """Insert new detections and update growing-episode detections in place.

        Returns (inserted_count, updated_count, unchanged_duplicates).
        """
        det_list = list(detections)
        if not det_list:
            return 0, 0, 0
        inserted = 0
        updated = 0
        duplicates = 0
        with self._connect() as conn:
            with conn:
                for det in det_list:
                    ev_json = json.dumps(det.evidence_event_ids)
                    created_str = _format_utc_ts(det.created_at)
                    first_str = (
                        _format_utc_ts(det.first_seen) if det.first_seen else None
                    )
                    last_str = _format_utc_ts(det.last_seen) if det.last_seen else None

                    existing = conn.execute(
                        """
                        SELECT event_count, evidence_event_ids_json, severity,
                               confidence, reason, summary, summary_source
                        FROM detections
                        WHERE dedupe_key = ?;
                        """,
                        (det.dedupe_key,),
                    ).fetchone()

                    brief_json = (
                        det.summary_brief.model_dump_json()
                        if det.summary_brief is not None
                        else None
                    )
                    if existing is None:
                        conn.execute(
                            """
                            INSERT INTO detections (
                                detection_id, dedupe_key, created_at, first_seen, last_seen,
                                source_ip, detection_type, severity, confidence, confidence_type,
                                event_count, evidence_event_ids_json, reason, mitre_id,
                                mitre_name, mitre_tactic, mitre_framework, summary, summary_source,
                                summary_brief_json
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                            """,
                            (
                                det.detection_id,
                                det.dedupe_key,
                                created_str,
                                first_str,
                                last_str,
                                det.source_ip,
                                det.detection_type,
                                det.severity,
                                det.confidence,
                                det.confidence_type,
                                det.event_count,
                                ev_json,
                                det.reason,
                                det.mitre_id,
                                det.mitre_name,
                                det.mitre_tactic,
                                det.mitre_framework,
                                det.summary,
                                det.summary_source,
                                brief_json,
                            ),
                        )
                        inserted += 1
                    elif (
                        int(existing["event_count"]) != det.event_count
                        or existing["evidence_event_ids_json"] != ev_json
                        or existing["severity"] != det.severity
                        or float(existing["confidence"]) != det.confidence
                        or existing["reason"] != det.reason
                        or (
                            not str(existing["summary_source"]).startswith("byok_")
                            and (
                                existing["summary"] != det.summary
                                or existing["summary_source"] != det.summary_source
                            )
                        )
                    ):
                        keep_byok = str(existing["summary_source"]).startswith("byok_")
                        conn.execute(
                            """
                            UPDATE detections
                            SET created_at = ?,
                                last_seen = ?,
                                severity = ?,
                                confidence = ?,
                                event_count = ?,
                                evidence_event_ids_json = ?,
                                reason = ?,
                                summary = ?,
                                summary_source = ?,
                                summary_brief_json = CASE WHEN ? THEN summary_brief_json ELSE ? END
                            WHERE dedupe_key = ?;
                            """,
                            (
                                created_str,
                                last_str,
                                det.severity,
                                det.confidence,
                                det.event_count,
                                ev_json,
                                det.reason,
                                existing["summary"] if keep_byok else det.summary,
                                existing["summary_source"] if keep_byok else det.summary_source,
                                1 if keep_byok else 0,
                                brief_json,
                                det.dedupe_key,
                            ),
                        )
                        updated += 1
                    else:
                        duplicates += 1
        return inserted, updated, duplicates

    def insert_detections(
        self, detections: Iterable[DetectionRecord]
    ) -> tuple[int, int]:
        """Backward-compatible wrapper returning (inserted_or_updated, duplicates)."""
        inserted, updated, duplicates = self.upsert_detections(detections)
        return inserted + updated, duplicates

    def list_detections(
        self,
        *,
        source_ip: str | None = None,
        detection_type: str | None = None,
        severity: str | None = None,
        mitre_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[DetectionRecord]:
        """List stored detections with optional filters, newest first."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        clauses, params = self._build_detection_filter_clauses(
            source_ip=source_ip,
            detection_type=detection_type,
            severity=severity,
            mitre_id=mitre_id,
        )
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT d.* FROM detections d
            {where_sql}
            ORDER BY d.created_at DESC, d.rowid DESC
            LIMIT ? OFFSET ?;
        """
        params.extend([safe_limit, safe_offset])
        with self._connect() as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_detection(r) for r in rows]

    def get_detection_by_id(self, detection_id: str) -> DetectionRecord | None:
        """Fetch one detection by detection_id."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM detections WHERE detection_id = ?;",
                (detection_id,),
            ).fetchone()
        return self._row_to_detection(row) if row is not None else None

    def update_detection_summary(
        self,
        detection_id: str,
        *,
        summary: str,
        summary_source: str,
        summary_brief: StructuredSummaryBrief | None = None,
    ) -> DetectionRecord | None:
        """Update ONLY summary prose, structured brief, and summary_source without mutating rule fields."""
        brief_json = summary_brief.model_dump_json() if summary_brief is not None else None
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    UPDATE detections
                    SET summary = ?, summary_source = ?, summary_brief_json = ?
                    WHERE detection_id = ?;
                    """,
                    (summary, summary_source, brief_json, detection_id),
                )
        return self.get_detection_by_id(detection_id)

    def count_detections(
        self,
        *,
        source_ip: str | None = None,
        detection_type: str | None = None,
        severity: str | None = None,
        mitre_id: str | None = None,
    ) -> int:
        """Count stored detections matching optional filters."""
        clauses, params = self._build_detection_filter_clauses(
            source_ip=source_ip,
            detection_type=detection_type,
            severity=severity,
            mitre_id=mitre_id,
        )
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT COUNT(*) AS total FROM detections d {where_sql};",
                tuple(params),
            ).fetchone()
        return int(row["total"]) if row is not None else 0

    # --- Phase 5: Alerts, Analyst Feedback, and Narrow Suppressions ---

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> AlertRecord:
        return AlertRecord(
            alert_id=row["alert_id"],
            detection_id=row["detection_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            source_ip=row["source_ip"],
            detection_type=row["detection_type"],
            severity=row["severity"],
            mitre_id=row["mitre_id"],
            event_count=int(row["event_count"]),
            alert_reason=row["alert_reason"],
            summary=row["summary"],
            status=row["status"],
            webhook_status=row["webhook_status"],
        )

    def insert_alert(self, alert: AlertRecord) -> None:
        """Persist one alert record in SQLite."""
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO alerts (
                        alert_id, detection_id, created_at, source_ip, detection_type,
                        severity, mitre_id, event_count, alert_reason, summary,
                        status, webhook_status
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        alert.alert_id,
                        alert.detection_id,
                        _format_utc_ts(alert.created_at),
                        alert.source_ip,
                        alert.detection_type,
                        alert.severity,
                        alert.mitre_id,
                        alert.event_count,
                        alert.alert_reason,
                        alert.summary,
                        alert.status,
                        alert.webhook_status,
                    ),
                )

    def get_latest_alert_for_detection(self, detection_id: str) -> AlertRecord | None:
        """Return the most recent alert created for detection_id."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM alerts
                WHERE detection_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT 1;
                """,
                (detection_id,),
            ).fetchone()
        return self._row_to_alert(row) if row is not None else None

    def count_recent_alerts_for_ip(
        self, source_ip: str, *, since: datetime
    ) -> int:
        """Count alerts emitted for source_ip at or after `since`."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS total FROM alerts
                WHERE source_ip = ? AND created_at >= ?;
                """,
                (str(source_ip), _format_utc_ts(since)),
            ).fetchone()
        return int(row["total"]) if row is not None else 0

    def list_alerts(
        self,
        *,
        source_ip: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AlertRecord]:
        """List local alerts newest first with optional filters."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        clauses: list[str] = []
        params: list[object] = []
        if source_ip is not None:
            clauses.append("source_ip = ?")
            params.append(str(source_ip))
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.extend([safe_limit, safe_offset])
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM alerts
                {where_sql}
                ORDER BY created_at DESC, rowid DESC
                LIMIT ? OFFSET ?;
                """,
                tuple(params),
            ).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def count_alerts(
        self,
        *,
        source_ip: str | None = None,
        severity: str | None = None,
        status: str | None = None,
    ) -> int:
        """Count stored alerts matching optional filters."""
        clauses: list[str] = []
        params: list[object] = []
        if source_ip is not None:
            clauses.append("source_ip = ?")
            params.append(str(source_ip))
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            row = conn.execute(
                f"SELECT COUNT(*) AS total FROM alerts {where_sql};",
                tuple(params),
            ).fetchone()
        return int(row["total"]) if row is not None else 0

    def record_rate_limited_detection(
        self, record: RateLimitedDetectionRecord
    ) -> None:
        """Persist or update a rate-limited high/critical detection instead of dropping it."""
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO rate_limited_alerts (
                        detection_id, recorded_at, source_ip, detection_type,
                        severity, mitre_id, event_count, rate_limit_reason
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(detection_id) DO UPDATE SET
                        recorded_at = excluded.recorded_at,
                        event_count = excluded.event_count,
                        rate_limit_reason = excluded.rate_limit_reason;
                    """,
                    (
                        record.detection_id,
                        _format_utc_ts(record.recorded_at),
                        record.source_ip,
                        record.detection_type,
                        record.severity,
                        record.mitre_id,
                        record.event_count,
                        record.rate_limit_reason,
                    ),
                )

    def clear_rate_limited_detection(self, detection_id: str) -> None:
        """Remove a detection from rate_limited_alerts once its alert is emitted."""
        with self._connect() as conn:
            with conn:
                conn.execute(
                    "DELETE FROM rate_limited_alerts WHERE detection_id = ?;",
                    (detection_id,),
                )

    def list_rate_limited_detections(
        self, *, limit: int = 100, offset: int = 0
    ) -> list[RateLimitedDetectionRecord]:
        """List rate-limited high/critical detections newest first."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM rate_limited_alerts
                ORDER BY recorded_at DESC, rowid DESC
                LIMIT ? OFFSET ?;
                """,
                (safe_limit, safe_offset),
            ).fetchall()
        return [
            RateLimitedDetectionRecord(
                detection_id=r["detection_id"],
                recorded_at=datetime.fromisoformat(r["recorded_at"]),
                source_ip=r["source_ip"],
                detection_type=r["detection_type"],
                severity=r["severity"],
                mitre_id=r["mitre_id"],
                event_count=int(r["event_count"]),
                rate_limit_reason=r["rate_limit_reason"],
            )
            for r in rows
        ]

    def count_rate_limited_detections(self) -> int:
        """Count held-back rate-limited detections."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS total FROM rate_limited_alerts;"
            ).fetchone()
        return int(row["total"]) if row is not None else 0

    def filter_detections_advanced(
        self,
        *,
        source_ip: str | None = None,
        detection_type: str | None = None,
        severity: str | None = None,
        mitre_id: str | None = None,
        service: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        query: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[DetectionRecord], int]:
        """Filter and search detections with pagination and total count."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        clauses, params = self._build_detection_filter_clauses(
            source_ip=source_ip,
            detection_type=detection_type,
            severity=severity,
            mitre_id=mitre_id,
        )
        if service is not None:
            svc_val = service.value if isinstance(service, ServiceName) else str(service)
            clauses.append(
                "EXISTS (SELECT 1 FROM json_each(d.evidence_event_ids_json) je "
                "JOIN events e ON e.event_id = je.value WHERE e.service = ?)"
            )
            params.append(svc_val)
        if start_time is not None:
            clauses.append("d.created_at >= ?")
            params.append(_format_utc_ts(start_time))
        if end_time is not None:
            clauses.append("d.created_at <= ?")
            params.append(_format_utc_ts(end_time))
        if query is not None and query.strip():
            like_q = f"%{_escape_like(query.strip())}%"
            clauses.append(
                "(d.detection_type LIKE ? ESCAPE '\\' OR d.mitre_id LIKE ? ESCAPE '\\' "
                "OR d.mitre_name LIKE ? ESCAPE '\\' OR d.source_ip LIKE ? ESCAPE '\\' "
                "OR d.reason LIKE ? ESCAPE '\\' OR d.summary LIKE ? ESCAPE '\\')"
            )
            params.extend([like_q] * 6)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._connect() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS total FROM detections d {where_sql};",
                tuple(params),
            ).fetchone()
            total = int(total_row["total"]) if total_row is not None else 0

            rows = conn.execute(
                f"""
                SELECT d.* FROM detections d
                {where_sql}
                ORDER BY d.created_at DESC, d.rowid DESC
                LIMIT ? OFFSET ?;
                """,
                (*params, safe_limit, safe_offset),
            ).fetchall()
        return [self._row_to_detection(r) for r in rows], total

    def get_dashboard_summary(self) -> dict[str, object]:
        """Return SQL-aggregated overview counts and severity breakdown."""
        with self._connect() as conn:
            events_total = int(
                conn.execute("SELECT COUNT(*) FROM events;").fetchone()[0]
            )
            detections_total = int(
                conn.execute("SELECT COUNT(*) FROM detections;").fetchone()[0]
            )
            unique_ips = int(
                conn.execute("SELECT COUNT(DISTINCT source_ip) FROM events;").fetchone()[0]
            )
            alerts_total = int(
                conn.execute("SELECT COUNT(*) FROM alerts;").fetchone()[0]
            )
            high_crit_alerts = int(
                conn.execute(
                    "SELECT COUNT(*) FROM alerts "
                    "WHERE status = 'open' AND severity IN ('high', 'critical');"
                ).fetchone()[0]
            )
            active_suppressions = int(
                conn.execute(
                    "SELECT COUNT(*) FROM suppression_rules WHERE active = 1;"
                ).fetchone()[0]
            )
            rate_limited_total = int(
                conn.execute("SELECT COUNT(*) FROM rate_limited_alerts;").fetchone()[0]
            )
            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM detections GROUP BY severity;"
            ).fetchall()

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for row in sev_rows:
            sev = str(row["severity"])
            if sev in severity_counts:
                severity_counts[sev] = int(row["cnt"])

        return {
            "total_events": events_total,
            "total_detections": detections_total,
            "unique_source_ips": unique_ips,
            "total_alerts": alerts_total,
            "high_critical_alerts": high_crit_alerts,
            "rate_limited_alerts": rate_limited_total,
            "active_suppressions": active_suppressions,
            "severity_breakdown": severity_counts,
        }

    def get_timeline_buckets(
        self,
        *,
        bucket_minutes: int = 15,
        hours: int = 24,
        limit: int = 96,
        now: datetime | None = None,
    ) -> list[dict[str, object]]:
        """Aggregate event and detection counts into time buckets using SQL."""
        safe_bucket = max(1, min(int(bucket_minutes), 1440))
        safe_hours = max(1, min(int(hours), 168))
        safe_limit = max(1, min(int(limit), 500))
        bucket_seconds = safe_bucket * 60
        cutoff = _format_utc_ts((now or datetime.now(timezone.utc)) - timedelta(hours=safe_hours))

        with self._connect() as conn:
            ev_rows = conn.execute(
                """
                SELECT
                    (CAST(strftime('%s', timestamp) AS INTEGER) / ?) * ? AS bucket_epoch,
                    COUNT(*) AS cnt
                FROM events
                WHERE timestamp >= ?
                GROUP BY bucket_epoch
                ORDER BY bucket_epoch ASC
                LIMIT ?;
                """,
                (bucket_seconds, bucket_seconds, cutoff, safe_limit),
            ).fetchall()
            det_rows = conn.execute(
                """
                SELECT
                    (CAST(strftime('%s', created_at) AS INTEGER) / ?) * ? AS bucket_epoch,
                    COUNT(*) AS cnt
                FROM detections
                WHERE created_at >= ?
                GROUP BY bucket_epoch
                ORDER BY bucket_epoch ASC
                LIMIT ?;
                """,
                (bucket_seconds, bucket_seconds, cutoff, safe_limit),
            ).fetchall()

        buckets: dict[int, dict[str, int]] = {}
        for row in ev_rows:
            ep = int(row["bucket_epoch"])
            buckets.setdefault(ep, {"events": 0, "detections": 0})["events"] = int(row["cnt"])
        for row in det_rows:
            ep = int(row["bucket_epoch"])
            buckets.setdefault(ep, {"events": 0, "detections": 0})["detections"] = int(row["cnt"])

        ordered_epochs = sorted(buckets.keys())[-safe_limit:]
        return [
            {
                "bucket_start": datetime.fromtimestamp(ep, tz=timezone.utc).isoformat(),
                "events": buckets[ep]["events"],
                "detections": buckets[ep]["detections"],
            }
            for ep in ordered_epochs
        ]

    def get_top_source_ips(
        self, *, limit: int = 10, offset: int = 0
    ) -> tuple[list[dict[str, object]], int]:
        """Return SQL-aggregated top source IPs with event and detection counts."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        with self._connect() as conn:
            total = int(
                conn.execute("SELECT COUNT(DISTINCT source_ip) FROM events;").fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT
                    e.source_ip,
                    COUNT(*) AS event_count,
                    MAX(e.timestamp) AS last_seen,
                    COALESCE(d.detection_count, 0) AS detection_count
                FROM events e
                LEFT JOIN (
                    SELECT source_ip, COUNT(*) AS detection_count
                    FROM detections
                    GROUP BY source_ip
                ) d ON d.source_ip = e.source_ip
                GROUP BY e.source_ip
                ORDER BY event_count DESC, e.source_ip ASC
                LIMIT ? OFFSET ?;
                """,
                (safe_limit, safe_offset),
            ).fetchall()
        items = [
            {
                "source_ip": str(r["source_ip"]),
                "event_count": int(r["event_count"]),
                "detection_count": int(r["detection_count"]),
                "last_seen": str(r["last_seen"]),
            }
            for r in rows
        ]
        return items, total

    def get_targeted_services(
        self, *, limit: int = 20, offset: int = 0
    ) -> tuple[list[dict[str, object]], int]:
        """Return SQL-aggregated event counts grouped by honeypot service."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        with self._connect() as conn:
            total = int(
                conn.execute("SELECT COUNT(DISTINCT service) FROM events;").fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT
                    service,
                    COUNT(*) AS event_count,
                    COUNT(DISTINCT source_ip) AS unique_ips
                FROM events
                GROUP BY service
                ORDER BY event_count DESC, service ASC
                LIMIT ? OFFSET ?;
                """,
                (safe_limit, safe_offset),
            ).fetchall()
        items = [
            {
                "service": str(r["service"]),
                "event_count": int(r["event_count"]),
                "unique_ips": int(r["unique_ips"]),
            }
            for r in rows
        ]
        return items, total

    def get_attack_type_breakdown(
        self, *, limit: int = 20, offset: int = 0
    ) -> tuple[list[dict[str, object]], int]:
        """Return SQL-aggregated detection counts grouped by attack type and MITRE ID."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        with self._connect() as conn:
            total = int(
                conn.execute(
                    "SELECT COUNT(*) FROM (SELECT 1 FROM detections GROUP BY detection_type, mitre_id);"
                ).fetchone()[0]
            )
            rows = conn.execute(
                """
                SELECT
                    detection_type,
                    mitre_id,
                    mitre_name,
                    COUNT(*) AS detection_count,
                    COALESCE(SUM(event_count), 0) AS total_events
                FROM detections
                GROUP BY detection_type, mitre_id, mitre_name
                ORDER BY detection_count DESC, detection_type ASC
                LIMIT ? OFFSET ?;
                """,
                (safe_limit, safe_offset),
            ).fetchall()
        items = [
            {
                "detection_type": str(r["detection_type"]),
                "mitre_id": str(r["mitre_id"]),
                "mitre_name": str(r["mitre_name"]),
                "detection_count": int(r["detection_count"]),
                "total_events": int(r["total_events"]),
            }
            for r in rows
        ]
        return items, total

    def list_suppressions_paginated(
        self, *, active_only: bool = False, limit: int = 100, offset: int = 0
    ) -> tuple[list[SuppressionRule], int]:
        """List suppression rules with pagination and total count."""
        safe_limit, safe_offset = self._clamp_pagination(limit, offset)
        where_sql = "WHERE active = 1" if active_only else ""
        with self._connect() as conn:
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM suppression_rules {where_sql};"
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM suppression_rules
                {where_sql}
                ORDER BY created_at DESC, rowid DESC
                LIMIT ? OFFSET ?;
                """,
                (safe_limit, safe_offset),
            ).fetchall()
        return [self._row_to_suppression(r) for r in rows], total

    def reset_demo_data(self) -> dict[str, int]:
        """Clear runtime demo records inside SQLite while preserving schema."""
        tables = (
            "events",
            "collector_checkpoints",
            "detections",
            "alerts",
            "rate_limited_alerts",
            "analyst_feedback",
            "suppression_rules",
        )
        deleted: dict[str, int] = {}
        with self._connect() as conn:
            with conn:
                for tbl in tables:
                    count_row = conn.execute(f"SELECT COUNT(*) FROM {tbl};").fetchone()
                    deleted[tbl] = int(count_row[0]) if count_row is not None else 0
                    conn.execute(f"DELETE FROM {tbl};")
                conn.execute("INSERT INTO events_fts(events_fts) VALUES ('rebuild');")
        return deleted

    @staticmethod
    def _row_to_feedback(row: sqlite3.Row) -> AnalystFeedbackRecord:
        return AnalystFeedbackRecord(
            feedback_id=row["feedback_id"],
            detection_id=row["detection_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            verdict=row["verdict"],
            reclassified_type=row["reclassified_type"],
            note=row["note"],
            analyst=row["analyst"],
            suppression_id=row["suppression_id"],
        )

    def insert_feedback(self, feedback: AnalystFeedbackRecord) -> None:
        """Append an immutable feedback history record (never mutating detections)."""
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO analyst_feedback (
                        feedback_id, detection_id, created_at, verdict,
                        reclassified_type, note, analyst, suppression_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        feedback.feedback_id,
                        feedback.detection_id,
                        _format_utc_ts(feedback.created_at),
                        feedback.verdict,
                        feedback.reclassified_type,
                        feedback.note,
                        feedback.analyst,
                        feedback.suppression_id,
                    ),
                )

    def list_feedback_for_detection(
        self, detection_id: str
    ) -> list[AnalystFeedbackRecord]:
        """Return full chronological feedback history for a detection."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM analyst_feedback
                WHERE detection_id = ?
                ORDER BY created_at ASC, rowid ASC;
                """,
                (detection_id,),
            ).fetchall()
        return [self._row_to_feedback(r) for r in rows]

    def get_latest_feedback_for_detection(
        self, detection_id: str
    ) -> AnalystFeedbackRecord | None:
        """Return most recent feedback record for detection_id."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM analyst_feedback
                WHERE detection_id = ?
                ORDER BY created_at DESC, rowid DESC
                LIMIT 1;
                """,
                (detection_id,),
            ).fetchone()
        return self._row_to_feedback(row) if row is not None else None

    @staticmethod
    def _row_to_suppression(row: sqlite3.Row) -> SuppressionRule:
        return SuppressionRule(
            suppression_id=row["suppression_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            source_ip=row["source_ip"],
            detection_type=row["detection_type"],
            service=row["service"],
            reason=row["reason"],
            feedback_id=row["feedback_id"],
            active=bool(row["active"]),
            revoked_at=(
                datetime.fromisoformat(row["revoked_at"])
                if row["revoked_at"]
                else None
            ),
        )

    def insert_suppression(self, rule: SuppressionRule) -> None:
        """Store a narrow, visible suppression rule."""
        with self._connect() as conn:
            with conn:
                conn.execute(
                    """
                    INSERT INTO suppression_rules (
                        suppression_id, created_at, updated_at, source_ip,
                        detection_type, service, reason, feedback_id, active, revoked_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        rule.suppression_id,
                        _format_utc_ts(rule.created_at),
                        _format_utc_ts(rule.updated_at),
                        rule.source_ip,
                        rule.detection_type,
                        rule.service,
                        rule.reason,
                        rule.feedback_id,
                        1 if rule.active else 0,
                        _format_utc_ts(rule.revoked_at) if rule.revoked_at else None,
                    ),
                )

    def get_suppression_by_id(self, suppression_id: str) -> SuppressionRule | None:
        """Fetch one suppression rule by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM suppression_rules WHERE suppression_id = ?;",
                (suppression_id,),
            ).fetchone()
        return self._row_to_suppression(row) if row is not None else None

    def list_suppressions(
        self, *, active_only: bool = False
    ) -> list[SuppressionRule]:
        """List suppression rules (all or active only)."""
        where_sql = "WHERE active = 1" if active_only else ""
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM suppression_rules
                {where_sql}
                ORDER BY created_at DESC, rowid DESC;
                """
            ).fetchall()
        return [self._row_to_suppression(r) for r in rows]

    def find_active_suppression(
        self,
        *,
        source_ip: str,
        detection_type: str,
        services: Iterable[str] | None = None,
    ) -> SuppressionRule | None:
        """Return matching active narrow suppression rule if present."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM suppression_rules
                WHERE active = 1 AND source_ip = ? AND detection_type = ?
                ORDER BY created_at DESC, rowid DESC;
                """,
                (str(source_ip), detection_type),
            ).fetchall()
        svc_set = set(services or ())
        for row in rows:
            rule = self._row_to_suppression(row)
            if rule.service is None or not svc_set or rule.service in svc_set:
                return rule
        return None

    def revoke_suppression(self, suppression_id: str) -> SuppressionRule | None:
        """Reversibly deactivate a suppression rule while retaining its audit record."""
        now_str = _format_utc_ts(datetime.now(timezone.utc))
        with self._connect() as conn:
            with conn:
                cur = conn.execute(
                    """
                    UPDATE suppression_rules
                    SET active = 0, updated_at = ?, revoked_at = ?
                    WHERE suppression_id = ?;
                    """,
                    (now_str, now_str, suppression_id),
                )
        if cur.rowcount == 0:
            return None
        return self.get_suppression_by_id(suppression_id)

    # --- Phase 10: Guest Sessions & Game Attempt Counts (Zero PII, Zero Raw Answers) ---

    @staticmethod
    def _row_to_guest_session(row: sqlite3.Row) -> GuestSession:
        return GuestSession(
            session_hash=row["session_hash"],
            created_at=datetime.fromisoformat(row["created_at"]),
            last_seen_at=datetime.fromisoformat(row["last_seen_at"]),
            expires_at=datetime.fromisoformat(row["expires_at"]),
        )

    def cleanup_expired_guest_sessions(
        self, *, now: datetime | None = None
    ) -> int:
        """Delete expired guest sessions and cascaded attempt records."""
        now_dt = now or datetime.now(timezone.utc)
        now_str = _format_utc_ts(now_dt)
        with self._connect() as conn:
            with conn:
                cur = conn.execute(
                    "DELETE FROM game_guest_sessions WHERE expires_at <= ?;",
                    (now_str,),
                )
                return int(cur.rowcount or 0)

    def count_active_guest_sessions(
        self, *, now: datetime | None = None
    ) -> int:
        """Count non-expired guest sessions cleanly."""
        now_dt = now or datetime.now(timezone.utc)
        now_str = _format_utc_ts(now_dt)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM game_guest_sessions WHERE expires_at > ?;",
                (now_str,),
            ).fetchone()
        return int(row[0]) if row is not None else 0

    def create_guest_session(
        self,
        *,
        session_hash: str,
        ttl_hours: float,
        max_active_guests: int,
        replace_session_hash: str | None = None,
        now: datetime | None = None,
    ) -> GuestSession:
        """Clean expired guests, enforce capacity cap atomically, and store hashed session."""
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        expires_dt = now_dt + timedelta(hours=ttl_hours)

        now_str = _format_utc_ts(now_dt)
        expires_str = _format_utc_ts(expires_dt)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    "DELETE FROM game_guest_sessions WHERE expires_at <= ?;",
                    (now_str,),
                )
                if replace_session_hash:
                    conn.execute(
                        "DELETE FROM game_guest_sessions WHERE session_hash = ?;",
                        (replace_session_hash,),
                    )
                count_row = conn.execute(
                    "SELECT COUNT(*) FROM game_guest_sessions WHERE expires_at > ?;",
                    (now_str,),
                ).fetchone()
                active_count = int(count_row[0]) if count_row is not None else 0
                if active_count >= max_active_guests:
                    raise GuestCapacityReachedError(
                        "Active guest session limit reached. Please try again later."
                    )
                conn.execute(
                    """
                    INSERT INTO game_guest_sessions (
                        session_hash, created_at, last_seen_at, expires_at
                    )
                    VALUES (?, ?, ?, ?);
                    """,
                    (session_hash, now_str, now_str, expires_str),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

        return GuestSession(
            session_hash=session_hash,
            created_at=now_dt,
            last_seen_at=now_dt,
            expires_at=expires_dt,
        )

    def get_and_touch_guest_session(
        self, session_hash: str, *, now: datetime | None = None
    ) -> GuestSession | None:
        """Fetch non-expired session by hash, purge if expired, and update last_seen_at."""
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_str = _format_utc_ts(now_dt)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                row = conn.execute(
                    "SELECT * FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if row is None:
                    conn.commit()
                    return None
                if row["expires_at"] <= now_str:
                    conn.execute(
                        "DELETE FROM game_guest_sessions WHERE expires_at <= ?;",
                        (now_str,),
                    )
                    conn.commit()
                    return None
                conn.execute(
                    "UPDATE game_guest_sessions SET last_seen_at = ? WHERE session_hash = ?;",
                    (now_str, session_hash),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

        return GuestSession(
            session_hash=row["session_hash"],
            created_at=datetime.fromisoformat(row["created_at"]),
            last_seen_at=now_dt,
            expires_at=datetime.fromisoformat(row["expires_at"]),
        )

    def delete_guest_session(self, session_hash: str) -> bool:
        """Delete guest session and cascaded game attempts."""
        with self._connect() as conn:
            with conn:
                cur = conn.execute(
                    "DELETE FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                )
                return bool(cur.rowcount and cur.rowcount > 0)

    def record_mission_attempt_if_allowed(
        self,
        *,
        session_hash: str,
        mission_id: str,
        max_attempts_per_minute: int,
        window_seconds: int = 60,
        now: datetime | None = None,
    ) -> tuple[bool, int, int]:
        """Check per-guest/per-mission rate window and increment count (stores no answers).

        Returns (allowed, retry_after_seconds, window_attempts).
        """
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_str = _format_utc_ts(now_dt)
        cutoff_dt = now_dt - timedelta(seconds=window_seconds)
        cutoff_str = _format_utc_ts(cutoff_dt)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess_row = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess_row is None or sess_row["expires_at"] <= now_str:
                    conn.rollback()
                    return False, window_seconds, 0

                conn.execute(
                    """
                    DELETE FROM game_answer_rate_events
                    WHERE session_hash = ? AND mission_id = ? AND attempted_at < ?;
                    """,
                    (session_hash, mission_id, cutoff_str),
                )
                window_rows = conn.execute(
                    """
                    SELECT attempted_at FROM game_answer_rate_events
                    WHERE session_hash = ? AND mission_id = ?
                    ORDER BY attempted_at ASC;
                    """,
                    (session_hash, mission_id),
                ).fetchall()
                current_count = len(window_rows)
                if current_count >= max_attempts_per_minute:
                    oldest_dt = datetime.fromisoformat(window_rows[0]["attempted_at"])
                    elapsed = max(0.0, (now_dt - oldest_dt).total_seconds())
                    retry_after = max(1, int(window_seconds - elapsed) + 1)
                    conn.commit()
                    return False, retry_after, current_count

                conn.execute(
                    """
                    INSERT INTO game_answer_rate_events (
                        session_hash, mission_id, attempted_at
                    )
                    VALUES (?, ?, ?);
                    """,
                    (session_hash, mission_id, now_str),
                )
                conn.execute(
                    """
                    INSERT INTO game_answer_attempts (
                        session_hash, mission_id, total_attempts, last_attempt_at
                    )
                    VALUES (?, ?, 1, ?)
                    ON CONFLICT(session_hash, mission_id) DO UPDATE SET
                        total_attempts = game_answer_attempts.total_attempts + 1,
                        last_attempt_at = excluded.last_attempt_at;
                    """,
                    (session_hash, mission_id, now_str),
                )
                conn.commit()
                return True, 0, current_count + 1
            except BaseException:
                conn.rollback()
                raise

    def get_mission_attempt_count(self, session_hash: str, mission_id: str) -> int:
        """Return cumulative integer attempt count for one guest and mission."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT total_attempts FROM game_answer_attempts
                WHERE session_hash = ? AND mission_id = ?;
                """,
                (session_hash, mission_id),
            ).fetchone()
        return int(row[0]) if row is not None else 0

    def record_terminal_command_if_allowed(
        self,
        *,
        session_hash: str,
        mission_id: str = "default",
        max_commands_per_minute: int,
        max_commands_per_mission: int = 150,
        max_total_commands: int,
        window_seconds: int = 60,
        now: datetime | None = None,
    ) -> tuple[bool, int, int, str]:
        """Enforce per-minute, per-mission, and session terminal caps (zero commands logged).

        Returns (allowed, retry_after_seconds, total_session_commands, reason).
        """
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_str = _format_utc_ts(now_dt)
        cutoff_dt = now_dt - timedelta(seconds=window_seconds)
        cutoff_str = _format_utc_ts(cutoff_dt)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess_row = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess_row is None or sess_row["expires_at"] <= now_str:
                    conn.rollback()
                    return False, window_seconds, 0, "invalid_session"

                usage_row = conn.execute(
                    "SELECT total_commands FROM game_terminal_usage WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                total_cmds = int(usage_row["total_commands"]) if usage_row is not None else 0
                if total_cmds >= max_total_commands:
                    exp_dt = datetime.fromisoformat(sess_row["expires_at"])
                    retry_after = max(1, int((exp_dt - now_dt).total_seconds()))
                    conn.commit()
                    return False, retry_after, total_cmds, "session_cap"

                m_usage_row = conn.execute(
                    """
                    SELECT total_commands FROM game_terminal_mission_usage
                    WHERE session_hash = ? AND mission_id = ?;
                    """,
                    (session_hash, mission_id),
                ).fetchone()
                mission_cmds = int(m_usage_row["total_commands"]) if m_usage_row is not None else 0
                if mission_cmds >= max_commands_per_mission:
                    exp_dt = datetime.fromisoformat(sess_row["expires_at"])
                    retry_after = max(1, int((exp_dt - now_dt).total_seconds()))
                    conn.commit()
                    return False, retry_after, total_cmds, "mission_cap"

                conn.execute(
                    """
                    DELETE FROM game_terminal_rate_events
                    WHERE session_hash = ? AND executed_at < ?;
                    """,
                    (session_hash, cutoff_str),
                )
                rate_rows = conn.execute(
                    """
                    SELECT executed_at FROM game_terminal_rate_events
                    WHERE session_hash = ?
                    ORDER BY executed_at ASC;
                    """,
                    (session_hash,),
                ).fetchall()
                if len(rate_rows) >= max_commands_per_minute:
                    oldest_dt = datetime.fromisoformat(rate_rows[0]["executed_at"])
                    elapsed = max(0.0, (now_dt - oldest_dt).total_seconds())
                    retry_after = max(1, int(window_seconds - elapsed) + 1)
                    conn.commit()
                    return False, retry_after, total_cmds, "rate_limit"

                conn.execute(
                    """
                    INSERT INTO game_terminal_rate_events (session_hash, executed_at)
                    VALUES (?, ?);
                    """,
                    (session_hash, now_str),
                )
                new_total = total_cmds + 1
                conn.execute(
                    """
                    INSERT INTO game_terminal_usage (
                        session_hash, total_commands, last_command_at
                    )
                    VALUES (?, 1, ?)
                    ON CONFLICT(session_hash) DO UPDATE SET
                        total_commands = game_terminal_usage.total_commands + 1,
                        last_command_at = excluded.last_command_at;
                    """,
                    (session_hash, now_str),
                )
                conn.execute(
                    """
                    INSERT INTO game_terminal_mission_usage (
                        session_hash, mission_id, total_commands, last_command_at
                    )
                    VALUES (?, ?, 1, ?)
                    ON CONFLICT(session_hash, mission_id) DO UPDATE SET
                        total_commands = game_terminal_mission_usage.total_commands + 1,
                        last_command_at = excluded.last_command_at;
                    """,
                    (session_hash, mission_id, now_str),
                )
                conn.commit()
                return True, 0, new_total, "ok"
            except BaseException:
                conn.rollback()
                raise

    def get_terminal_command_count(self, session_hash: str) -> int:
        """Return cumulative integer terminal command count for one guest session."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT total_commands FROM game_terminal_usage WHERE session_hash = ?;",
                (session_hash,),
            ).fetchone()
        return int(row[0]) if row is not None else 0

    def get_terminal_mission_command_count(
        self, session_hash: str, mission_id: str
    ) -> int:
        """Return cumulative integer terminal command count for one guest and mission."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT total_commands FROM game_terminal_mission_usage
                WHERE session_hash = ? AND mission_id = ?;
                """,
                (session_hash, mission_id),
            ).fetchone()
        return int(row[0]) if row is not None else 0

    def get_guest_unlocked_level(self, session_hash: str) -> int:
        """Return effective unlocked level = max(verified, unverified), default 1."""
        with self._connect() as conn:
            gp = conn.execute(
                "SELECT current_unlocked_level FROM game_guest_progress WHERE session_hash = ?;",
                (session_hash,),
            ).fetchone()
            up = conn.execute(
                "SELECT unverified_unlocked_level FROM game_guest_unverified_progress WHERE session_hash = ?;",
                (session_hash,),
            ).fetchone()
        verified_lvl = int(gp[0]) if gp is not None else 1
        unverified_lvl = int(up[0]) if up is not None else 1
        return max(verified_lvl, unverified_lvl)

    def get_guest_unverified_snapshot(
        self, session_hash: str
    ) -> tuple[int, int, dict[str, dict[str, Any]]]:
        """Return (unverified_unlocked_level, unverified_total_xp, per_mission_unverified)."""
        with self._connect() as conn:
            up = conn.execute(
                """
                SELECT unverified_unlocked_level, unverified_total_xp
                FROM game_guest_unverified_progress
                WHERE session_hash = ?;
                """,
                (session_hash,),
            ).fetchone()
            unv_unlocked = int(up["unverified_unlocked_level"]) if up is not None else 1
            unv_xp = int(up["unverified_total_xp"]) if up is not None else 0
            rows = conn.execute(
                """
                SELECT mission_id, level_number, completed, best_stars, hints_used, xp_value
                FROM game_mission_unverified_progress
                WHERE session_hash = ?;
                """,
                (session_hash,),
            ).fetchall()
        per_unv: dict[str, dict[str, Any]] = {}
        for row in rows:
            per_unv[row["mission_id"]] = {
                "level_number": int(row["level_number"]),
                "completed": bool(row["completed"]),
                "best_stars": int(row["best_stars"]),
                "hints_used": int(row["hints_used"]),
                "xp_value": int(row["xp_value"]),
            }
        return unv_unlocked, unv_xp, per_unv

    def record_transfer_if_allowed(
        self,
        *,
        session_hash: str,
        action: str,
        max_per_minute: int,
        window_seconds: int = 60,
        now: datetime | None = None,
    ) -> tuple[bool, int, str]:
        """Rate-limit progress export/import per guest without storing file contents."""
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_str = _format_utc_ts(now_dt)
        cutoff_str = _format_utc_ts(now_dt - timedelta(seconds=window_seconds))

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess_row = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess_row is None or sess_row["expires_at"] <= now_str:
                    conn.rollback()
                    return False, window_seconds, "invalid_session"

                conn.execute(
                    """
                    DELETE FROM game_transfer_rate_events
                    WHERE session_hash = ? AND action = ? AND occurred_at < ?;
                    """,
                    (session_hash, action, cutoff_str),
                )
                rows = conn.execute(
                    """
                    SELECT occurred_at FROM game_transfer_rate_events
                    WHERE session_hash = ? AND action = ?
                    ORDER BY occurred_at ASC;
                    """,
                    (session_hash, action),
                ).fetchall()
                if len(rows) >= max_per_minute:
                    oldest_dt = datetime.fromisoformat(rows[0]["occurred_at"])
                    elapsed = max(0.0, (now_dt - oldest_dt).total_seconds())
                    retry_after = max(1, int(window_seconds - elapsed) + 1)
                    conn.commit()
                    return False, retry_after, "rate_limit"

                conn.execute(
                    """
                    INSERT INTO game_transfer_rate_events (session_hash, action, occurred_at)
                    VALUES (?, ?, ?);
                    """,
                    (session_hash, action, now_str),
                )
                conn.commit()
                return True, 0, "ok"
            except BaseException:
                conn.rollback()
                raise

    def import_unverified_progress(
        self,
        *,
        session_hash: str,
        levels: tuple[dict[str, Any], ...],
        unverified_unlocked_level: int,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically persist validated unverified progress without touching verified progress/XP."""
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_str = _format_utc_ts(now_dt)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess_row = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess_row is None or sess_row["expires_at"] <= now_str:
                    conn.rollback()
                    return {"status": "invalid_session"}

                gp = conn.execute(
                    """
                    SELECT current_unlocked_level, total_xp
                    FROM game_guest_progress
                    WHERE session_hash = ?;
                    """,
                    (session_hash,),
                ).fetchone()
                ver_unlocked = int(gp["current_unlocked_level"]) if gp is not None else 1
                ver_total_xp = int(gp["total_xp"]) if gp is not None else 0

                ver_rows = conn.execute(
                    """
                    SELECT mission_id, completed
                    FROM game_mission_progress
                    WHERE session_hash = ?;
                    """,
                    (session_hash,),
                ).fetchall()
                verified_completed_ids = {
                    r["mission_id"] for r in ver_rows if int(r["completed"]) == 1
                }

                up = conn.execute(
                    """
                    SELECT unverified_unlocked_level
                    FROM game_guest_unverified_progress
                    WHERE session_hash = ?;
                    """,
                    (session_hash,),
                ).fetchone()
                prev_unv_unlocked = int(up["unverified_unlocked_level"]) if up is not None else 1
                new_unv_unlocked = max(prev_unv_unlocked, int(unverified_unlocked_level))

                imported_count = 0
                skipped_verified = 0
                for item in levels:
                    mid = item["mission_id"]
                    if not item["completed"]:
                        continue
                    if mid in verified_completed_ids:
                        skipped_verified += 1
                        continue
                    conn.execute(
                        """
                        INSERT INTO game_mission_unverified_progress (
                            session_hash, mission_id, level_number,
                            completed, best_stars, hints_used, xp_value
                        )
                        VALUES (?, ?, ?, 1, ?, ?, ?)
                        ON CONFLICT(session_hash, mission_id) DO UPDATE SET
                            completed = 1,
                            best_stars = MAX(game_mission_unverified_progress.best_stars, excluded.best_stars),
                            hints_used = game_mission_unverified_progress.hints_used,
                            xp_value = excluded.xp_value;
                        """,
                        (
                            session_hash,
                            mid,
                            int(item["level_number"]),
                            int(item["best_stars"]),
                            int(item["hints_used"]),
                            int(item["xp_value"]),
                        ),
                    )
                    imported_count += 1

                # Recompute unverified XP strictly from unverified-only completions.
                xp_row = conn.execute(
                    """
                    SELECT COALESCE(SUM(xp_value), 0)
                    FROM game_mission_unverified_progress
                    WHERE session_hash = ? AND completed = 1;
                    """,
                    (session_hash,),
                ).fetchone()
                new_unv_xp = int(xp_row[0]) if xp_row is not None else 0

                conn.execute(
                    """
                    INSERT INTO game_guest_unverified_progress (
                        session_hash, unverified_unlocked_level, unverified_total_xp, updated_at
                    )
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(session_hash) DO UPDATE SET
                        unverified_unlocked_level = MAX(
                            game_guest_unverified_progress.unverified_unlocked_level,
                            excluded.unverified_unlocked_level
                        ),
                        unverified_total_xp = excluded.unverified_total_xp,
                        updated_at = excluded.updated_at;
                    """,
                    (session_hash, new_unv_unlocked, new_unv_xp, now_str),
                )
                conn.commit()
                return {
                    "status": "ok",
                    "imported_levels_count": imported_count,
                    "skipped_verified_count": skipped_verified,
                    "unverified_unlocked_level": new_unv_unlocked,
                    "effective_unlocked_level": max(ver_unlocked, new_unv_unlocked),
                    "verified_total_xp": ver_total_xp,
                    "unverified_total_xp": new_unv_xp,
                }
            except BaseException:
                conn.rollback()
                raise

    def get_guest_progress_snapshot(
        self, session_hash: str
    ) -> tuple[int, int, dict[str, dict[str, Any]]]:
        """Return (current_unlocked_level, total_xp, per_mission_integer_state)."""
        with self._connect() as conn:
            gp = conn.execute(
                """
                SELECT current_unlocked_level, total_xp
                FROM game_guest_progress
                WHERE session_hash = ?;
                """,
                (session_hash,),
            ).fetchone()
            current_unlocked = int(gp["current_unlocked_level"]) if gp is not None else 1
            total_xp = int(gp["total_xp"]) if gp is not None else 0

            mission_rows = conn.execute(
                """
                SELECT mission_id, level_number, completed, xp_awarded, best_stars,
                       wrong_attempts, hints_revealed, first_completed_at
                FROM game_mission_progress
                WHERE session_hash = ?;
                """,
                (session_hash,),
            ).fetchall()
            term_rows = conn.execute(
                """
                SELECT mission_id, total_commands
                FROM game_terminal_mission_usage
                WHERE session_hash = ?;
                """,
                (session_hash,),
            ).fetchall()

        term_by_mission = {r["mission_id"]: int(r["total_commands"]) for r in term_rows}
        per_mission: dict[str, dict[str, Any]] = {}
        for row in mission_rows:
            mid = row["mission_id"]
            per_mission[mid] = {
                "completed": bool(row["completed"]),
                "xp_awarded": int(row["xp_awarded"]),
                "best_stars": int(row["best_stars"]),
                "wrong_attempts": int(row["wrong_attempts"]),
                "hints_revealed": int(row["hints_revealed"]),
                "terminal_commands_used": term_by_mission.get(mid, 0),
                "first_completed_at": (
                    datetime.fromisoformat(row["first_completed_at"])
                    if row["first_completed_at"]
                    else None
                ),
            }
        for mid, cnt in term_by_mission.items():
            if mid not in per_mission:
                per_mission[mid] = {
                    "completed": False,
                    "xp_awarded": 0,
                    "best_stars": 0,
                    "wrong_attempts": 0,
                    "hints_revealed": 0,
                    "terminal_commands_used": cnt,
                    "first_completed_at": None,
                }
        return current_unlocked, total_xp, per_mission

    def reveal_next_mission_hint(
        self,
        *,
        session_hash: str,
        mission_id: str,
        level_number: int,
        max_hints: int = 3,
        now: datetime | None = None,
    ) -> tuple[str, int, int]:
        """Atomically reveal the next unrevealed static hint tier for an unlocked mission.

        Returns (status, hints_revealed, remaining_hints) where status is
        'ok', 'all_revealed', 'locked', or 'invalid_session'.
        """
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_str = _format_utc_ts(now_dt)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess_row = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess_row is None or sess_row["expires_at"] <= now_str:
                    conn.rollback()
                    return "invalid_session", 0, 0

                gp = conn.execute(
                    "SELECT current_unlocked_level FROM game_guest_progress WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                up = conn.execute(
                    "SELECT unverified_unlocked_level FROM game_guest_unverified_progress WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                unlocked_level = max(
                    int(gp["current_unlocked_level"]) if gp is not None else 1,
                    int(up["unverified_unlocked_level"]) if up is not None else 1,
                )
                if level_number > unlocked_level:
                    conn.rollback()
                    return "locked", 0, 0

                mp = conn.execute(
                    """
                    SELECT hints_revealed FROM game_mission_progress
                    WHERE session_hash = ? AND mission_id = ?;
                    """,
                    (session_hash, mission_id),
                ).fetchone()
                current_hints = int(mp["hints_revealed"]) if mp is not None else 0
                if current_hints >= max_hints:
                    conn.commit()
                    return "all_revealed", current_hints, 0

                new_hints = current_hints + 1
                conn.execute(
                    """
                    INSERT INTO game_mission_progress (
                        session_hash, mission_id, level_number, hints_revealed, last_attempt_at
                    )
                    VALUES (?, ?, ?, 1, ?)
                    ON CONFLICT(session_hash, mission_id) DO UPDATE SET
                        hints_revealed = game_mission_progress.hints_revealed + 1,
                        last_attempt_at = excluded.last_attempt_at;
                    """,
                    (session_hash, mission_id, level_number, now_str),
                )
                conn.commit()
                return "ok", new_hints, max(0, max_hints - new_hints)
            except BaseException:
                conn.rollback()
                raise

    def record_mission_answer_outcome(
        self,
        *,
        session_hash: str,
        mission_id: str,
        level_number: int,
        mission_xp: int,
        total_levels: int,
        is_correct: bool,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically record answer result, enforce unlock/single-XP reward, calculate stars, and unlock next level."""
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_str = _format_utc_ts(now_dt)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess_row = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess_row is None or sess_row["expires_at"] <= now_str:
                    conn.rollback()
                    return {"status": "invalid_session"}

                gp = conn.execute(
                    """
                    SELECT current_unlocked_level, total_xp
                    FROM game_guest_progress
                    WHERE session_hash = ?;
                    """,
                    (session_hash,),
                ).fetchone()
                up = conn.execute(
                    "SELECT unverified_unlocked_level FROM game_guest_unverified_progress WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                ver_unlocked = int(gp["current_unlocked_level"]) if gp is not None else 1
                unv_unlocked = int(up["unverified_unlocked_level"]) if up is not None else 1
                unlocked_level = max(ver_unlocked, unv_unlocked)
                total_xp = int(gp["total_xp"]) if gp is not None else 0

                if level_number > unlocked_level:
                    conn.rollback()
                    return {"status": "locked", "current_unlocked_level": unlocked_level}

                mp = conn.execute(
                    """
                    SELECT completed, xp_awarded, best_stars, wrong_attempts, hints_revealed
                    FROM game_mission_progress
                    WHERE session_hash = ? AND mission_id = ?;
                    """,
                    (session_hash, mission_id),
                ).fetchone()
                completed = int(mp["completed"]) if mp is not None else 0
                best_stars = int(mp["best_stars"]) if mp is not None else 0
                wrong_attempts = int(mp["wrong_attempts"]) if mp is not None else 0
                hints_revealed = int(mp["hints_revealed"]) if mp is not None else 0

                if not is_correct:
                    conn.execute(
                        """
                        INSERT INTO game_mission_progress (
                            session_hash, mission_id, level_number, wrong_attempts, last_attempt_at
                        )
                        VALUES (?, ?, ?, 1, ?)
                        ON CONFLICT(session_hash, mission_id) DO UPDATE SET
                            wrong_attempts = game_mission_progress.wrong_attempts + 1,
                            last_attempt_at = excluded.last_attempt_at;
                        """,
                        (session_hash, mission_id, level_number, now_str),
                    )
                    conn.commit()
                    return {
                        "status": "incorrect",
                        "xp_earned": 0,
                        "total_xp": total_xp,
                        "stars_earned": 0,
                        "best_stars": best_stars,
                        "next_unlocked_level": None,
                        "current_unlocked_level": unlocked_level,
                    }

                attempt_stars = compute_mission_stars(
                    hints_revealed=hints_revealed,
                    wrong_attempts=wrong_attempts,
                )
                if completed == 0:
                    new_total_xp = total_xp + mission_xp
                    next_unlocked = (
                        level_number + 1 if level_number < total_levels else None
                    )
                    new_unlocked_level = max(
                        ver_unlocked,
                        next_unlocked if next_unlocked is not None else total_levels,
                    )
                    # Promote level cleanly out of unverified table if it was imported earlier.
                    conn.execute(
                        """
                        DELETE FROM game_mission_unverified_progress
                        WHERE session_hash = ? AND mission_id = ?;
                        """,
                        (session_hash, mission_id),
                    )
                    rem_unv_row = conn.execute(
                        """
                        SELECT COALESCE(SUM(xp_value), 0)
                        FROM game_mission_unverified_progress
                        WHERE session_hash = ? AND completed = 1;
                        """,
                        (session_hash,),
                    ).fetchone()
                    rem_unv_xp = int(rem_unv_row[0]) if rem_unv_row is not None else 0
                    conn.execute(
                        """
                        UPDATE game_guest_unverified_progress
                        SET unverified_total_xp = ?, updated_at = ?
                        WHERE session_hash = ?;
                        """,
                        (rem_unv_xp, now_str, session_hash),
                    )
                    conn.execute(
                        """
                        INSERT INTO game_mission_progress (
                            session_hash, mission_id, level_number,
                            completed, xp_awarded, best_stars,
                            first_completed_at, last_attempt_at
                        )
                        VALUES (?, ?, ?, 1, ?, ?, ?, ?)
                        ON CONFLICT(session_hash, mission_id) DO UPDATE SET
                            completed = 1,
                            xp_awarded = excluded.xp_awarded,
                            best_stars = MAX(game_mission_progress.best_stars, excluded.best_stars),
                            first_completed_at = COALESCE(
                                game_mission_progress.first_completed_at,
                                excluded.first_completed_at
                            ),
                            last_attempt_at = excluded.last_attempt_at;
                        """,
                        (
                            session_hash,
                            mission_id,
                            level_number,
                            mission_xp,
                            attempt_stars,
                            now_str,
                            now_str,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO game_guest_progress (
                            session_hash, current_unlocked_level, total_xp, updated_at
                        )
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(session_hash) DO UPDATE SET
                            current_unlocked_level = MAX(
                                game_guest_progress.current_unlocked_level,
                                excluded.current_unlocked_level
                            ),
                            total_xp = game_guest_progress.total_xp + ?,
                            updated_at = excluded.updated_at;
                        """,
                        (session_hash, new_unlocked_level, new_total_xp, now_str, mission_xp),
                    )
                    conn.commit()
                    return {
                        "status": "correct",
                        "newly_completed": True,
                        "xp_earned": mission_xp,
                        "total_xp": new_total_xp,
                        "stars_earned": attempt_stars,
                        "best_stars": attempt_stars,
                        "next_unlocked_level": next_unlocked,
                        "current_unlocked_level": max(new_unlocked_level, unv_unlocked),
                    }

                # Already solved earlier (or concurrent duplicate submission): award 0 XP and retain best stars.
                new_best = max(best_stars, attempt_stars)
                conn.execute(
                    """
                    UPDATE game_mission_progress
                    SET best_stars = ?, last_attempt_at = ?
                    WHERE session_hash = ? AND mission_id = ?;
                    """,
                    (new_best, now_str, session_hash, mission_id),
                )
                conn.commit()
                return {
                    "status": "correct",
                    "newly_completed": False,
                    "xp_earned": 0,
                    "total_xp": total_xp,
                    "stars_earned": new_best,
                    "best_stars": new_best,
                    "next_unlocked_level": None,
                    "current_unlocked_level": unlocked_level,
                }
            except BaseException:
                conn.rollback()
                raise

    # --- Game 2: Kali Linux Lab (separate tables, ON DELETE CASCADE with guest session) ---

    def get_kali_progress_snapshot(
        self, session_hash: str
    ) -> tuple[int, int, dict[str, dict[str, Any]]]:
        """Return (unlocked_level, total_xp, level_id -> stats) for Kali Linux Lab."""
        with self._connect() as conn:
            hdr = conn.execute(
                """
                SELECT current_unlocked_level, total_xp
                FROM game_kali_progress
                WHERE session_hash = ?;
                """,
                (session_hash,),
            ).fetchone()
            unlocked = int(hdr["current_unlocked_level"]) if hdr is not None else 1
            total_xp = int(hdr["total_xp"]) if hdr is not None else 0
            rows = conn.execute(
                """
                SELECT level_id, level_number, completed, xp_awarded,
                       best_stars, wrong_attempts, hints_revealed, commands_used,
                       first_completed_at
                FROM game_kali_level_progress
                WHERE session_hash = ?;
                """,
                (session_hash,),
            ).fetchall()
        by_id: dict[str, dict[str, Any]] = {}
        for r in rows:
            by_id[str(r["level_id"])] = {
                "level_number": int(r["level_number"]),
                "completed": bool(r["completed"]),
                "xp_awarded": int(r["xp_awarded"]),
                "best_stars": int(r["best_stars"]),
                "wrong_attempts": int(r["wrong_attempts"]),
                "hints_revealed": int(r["hints_revealed"]),
                "commands_used": int(r["commands_used"]),
                "first_completed_at": r["first_completed_at"],
            }
        return unlocked, total_xp, by_id

    def increment_kali_command_count(
        self,
        *,
        session_hash: str,
        level_id: str,
        level_number: int,
        now: datetime | None = None,
    ) -> int:
        """Increment integer-only command counter (never stores command text)."""
        now_dt = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
        now_str = now_dt.isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO game_kali_level_progress (
                    session_hash, level_id, level_number, commands_used, last_attempt_at
                )
                VALUES (?, ?, ?, 1, ?)
                ON CONFLICT(session_hash, level_id) DO UPDATE SET
                    commands_used = game_kali_level_progress.commands_used + 1,
                    last_attempt_at = excluded.last_attempt_at;
                """,
                (session_hash, level_id, level_number, now_str),
            )
            row = conn.execute(
                """
                SELECT commands_used FROM game_kali_level_progress
                WHERE session_hash = ? AND level_id = ?;
                """,
                (session_hash, level_id),
            ).fetchone()
            conn.commit()
            return int(row["commands_used"]) if row is not None else 1

    def reveal_next_kali_hint(
        self,
        *,
        session_hash: str,
        level_id: str,
        level_number: int,
        total_hints: int = 3,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically advance revealed Kali hint tier (1 -> 2 -> 3)."""
        now_dt = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
        now_str = now_dt.isoformat()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess is None or datetime.fromisoformat(str(sess["expires_at"])).astimezone(timezone.utc) <= now_dt:
                    conn.rollback()
                    return {"status": "invalid_session"}
                hdr = conn.execute(
                    "SELECT current_unlocked_level FROM game_kali_progress WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                unlocked = int(hdr["current_unlocked_level"]) if hdr is not None else 1
                if level_number > unlocked:
                    conn.rollback()
                    return {"status": "locked"}
                row = conn.execute(
                    """
                    SELECT hints_revealed FROM game_kali_level_progress
                    WHERE session_hash = ? AND level_id = ?;
                    """,
                    (session_hash, level_id),
                ).fetchone()
                current = int(row["hints_revealed"]) if row is not None else 0
                if current >= total_hints:
                    conn.commit()
                    return {
                        "status": "exhausted",
                        "hints_revealed": current,
                        "tier": None,
                    }
                next_tier = current + 1
                conn.execute(
                    """
                    INSERT INTO game_kali_level_progress (
                        session_hash, level_id, level_number, hints_revealed, last_attempt_at
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(session_hash, level_id) DO UPDATE SET
                        hints_revealed = excluded.hints_revealed,
                        last_attempt_at = excluded.last_attempt_at;
                    """,
                    (session_hash, level_id, level_number, next_tier, now_str),
                )
                conn.commit()
                return {
                    "status": "revealed",
                    "hints_revealed": next_tier,
                    "tier": next_tier,
                }
            except BaseException:
                conn.rollback()
                raise

    def record_kali_submission_outcome(
        self,
        *,
        session_hash: str,
        level_id: str,
        level_number: int,
        xp_reward: int,
        total_levels: int,
        is_correct: bool,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Atomically record Kali Lab password/output result, XP, stars, and next unlock."""
        now_dt = now.astimezone(timezone.utc) if now else datetime.now(timezone.utc)
        now_str = now_dt.isoformat()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess is None or datetime.fromisoformat(str(sess["expires_at"])).astimezone(timezone.utc) <= now_dt:
                    conn.rollback()
                    return {"status": "invalid_session"}
                hdr = conn.execute(
                    """
                    SELECT current_unlocked_level, total_xp
                    FROM game_kali_progress
                    WHERE session_hash = ?;
                    """,
                    (session_hash,),
                ).fetchone()
                unlocked = int(hdr["current_unlocked_level"]) if hdr is not None else 1
                total_xp = int(hdr["total_xp"]) if hdr is not None else 0
                if level_number > unlocked:
                    conn.rollback()
                    return {"status": "locked"}

                row = conn.execute(
                    """
                    SELECT completed, best_stars, wrong_attempts, hints_revealed
                    FROM game_kali_level_progress
                    WHERE session_hash = ? AND level_id = ?;
                    """,
                    (session_hash, level_id),
                ).fetchone()
                completed = bool(row["completed"]) if row is not None else False
                best_stars = int(row["best_stars"]) if row is not None else 0
                wrong_attempts = int(row["wrong_attempts"]) if row is not None else 0
                hints_revealed = int(row["hints_revealed"]) if row is not None else 0

                if not is_correct:
                    conn.execute(
                        """
                        INSERT INTO game_kali_level_progress (
                            session_hash, level_id, level_number, wrong_attempts, last_attempt_at
                        )
                        VALUES (?, ?, ?, 1, ?)
                        ON CONFLICT(session_hash, level_id) DO UPDATE SET
                            wrong_attempts = game_kali_level_progress.wrong_attempts + 1,
                            last_attempt_at = excluded.last_attempt_at;
                        """,
                        (session_hash, level_id, level_number, now_str),
                    )
                    conn.commit()
                    return {
                        "status": "incorrect",
                        "xp_earned": 0,
                        "total_xp": total_xp,
                        "stars_earned": 0,
                        "next_unlocked_level": None,
                    }

                attempt_stars = compute_mission_stars(
                    hints_revealed=hints_revealed, wrong_attempts=wrong_attempts
                )
                if not completed:
                    next_unlocked = level_number + 1 if level_number < total_levels else None
                    new_unlocked = max(unlocked, min(total_levels, level_number + 1))
                    new_total_xp = total_xp + xp_reward
                    conn.execute(
                        """
                        INSERT INTO game_kali_level_progress (
                            session_hash, level_id, level_number,
                            completed, xp_awarded, best_stars,
                            first_completed_at, last_attempt_at
                        )
                        VALUES (?, ?, ?, 1, ?, ?, ?, ?)
                        ON CONFLICT(session_hash, level_id) DO UPDATE SET
                            completed = 1,
                            xp_awarded = excluded.xp_awarded,
                            best_stars = MAX(game_kali_level_progress.best_stars, excluded.best_stars),
                            first_completed_at = COALESCE(
                                game_kali_level_progress.first_completed_at,
                                excluded.first_completed_at
                            ),
                            last_attempt_at = excluded.last_attempt_at;
                        """,
                        (
                            session_hash,
                            level_id,
                            level_number,
                            xp_reward,
                            attempt_stars,
                            now_str,
                            now_str,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO game_kali_progress (
                            session_hash, current_unlocked_level, total_xp, updated_at
                        )
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT(session_hash) DO UPDATE SET
                            current_unlocked_level = MAX(
                                game_kali_progress.current_unlocked_level,
                                excluded.current_unlocked_level
                            ),
                            total_xp = game_kali_progress.total_xp + ?,
                            updated_at = excluded.updated_at;
                        """,
                        (session_hash, new_unlocked, new_total_xp, now_str, xp_reward),
                    )
                    conn.commit()
                    return {
                        "status": "correct",
                        "xp_earned": xp_reward,
                        "total_xp": new_total_xp,
                        "stars_earned": attempt_stars,
                        "next_unlocked_level": next_unlocked,
                    }

                new_best = max(best_stars, attempt_stars)
                conn.execute(
                    """
                    UPDATE game_kali_level_progress
                    SET best_stars = ?, last_attempt_at = ?
                    WHERE session_hash = ? AND level_id = ?;
                    """,
                    (new_best, now_str, session_hash, level_id),
                )
                conn.commit()
                return {
                    "status": "correct",
                    "xp_earned": 0,
                    "total_xp": total_xp,
                    "stars_earned": new_best,
                    "next_unlocked_level": None,
                }
            except BaseException:
                conn.rollback()
                raise

    # --- Phase 14: Guest AI Hint Consent, Counts & Rate Limiting (Zero Raw Text Stored) ---

    def get_guest_ai_hint_consent(self, session_hash: str) -> bool:
        """Return whether this guest session explicitly accepted the AI hint privacy/cost notice."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT consent_accepted FROM game_ai_hint_consent WHERE session_hash = ?;",
                (session_hash,),
            ).fetchone()
            return bool(row and int(row["consent_accepted"]) == 1)

    def set_guest_ai_hint_consent(
        self,
        *,
        session_hash: str,
        accepted: bool,
        now: datetime | None = None,
    ) -> bool:
        """Persist guest-session AI hint consent server-side (never in browser storage)."""
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_str = _format_utc_ts(now_dt)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess is None or sess["expires_at"] <= now_str:
                    conn.rollback()
                    return False
                conn.execute(
                    """
                    INSERT INTO game_ai_hint_consent (session_hash, consent_accepted, accepted_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(session_hash) DO UPDATE SET
                        consent_accepted = excluded.consent_accepted,
                        accepted_at = excluded.accepted_at;
                    """,
                    (session_hash, 1 if accepted else 0, now_str if accepted else None),
                )
                conn.commit()
                return True
            except BaseException:
                conn.rollback()
                raise

    def get_guest_ai_hint_counts(
        self, session_hash: str
    ) -> tuple[int, dict[str, int]]:
        """Return (session_total_ai_hints, per_mission_ai_hints) integers only."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT mission_id, hints_used
                FROM game_ai_hint_usage
                WHERE session_hash = ?;
                """,
                (session_hash,),
            ).fetchall()
        per_mission: dict[str, int] = {}
        total = 0
        for row in rows:
            cnt = int(row["hints_used"])
            per_mission[str(row["mission_id"])] = cnt
            total += cnt
        return total, per_mission

    def record_ai_hint_request_if_allowed(
        self,
        *,
        session_hash: str,
        mission_id: str,
        level_number: int,
        max_per_mission_per_minute: int,
        max_per_mission: int,
        max_per_session: int,
        window_seconds: int = 60,
        now: datetime | None = None,
    ) -> tuple[bool, int, str, int, int]:
        """Atomically verify session, unlock, consent, per-minute, per-mission, and session caps.

        Never stores raw questions or replies — only timestamps and integer counts.
        Returns (allowed, retry_after_seconds, reason, mission_used, session_used).
        """
        now_dt = now or datetime.now(timezone.utc)
        if now_dt.tzinfo is None:
            now_dt = now_dt.replace(tzinfo=timezone.utc)
        now_str = _format_utc_ts(now_dt)
        cutoff_dt = now_dt - timedelta(seconds=window_seconds)
        cutoff_str = _format_utc_ts(cutoff_dt)

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                sess = conn.execute(
                    "SELECT expires_at FROM game_guest_sessions WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if sess is None or sess["expires_at"] <= now_str:
                    conn.rollback()
                    return False, 0, "invalid_session", 0, 0

                gp = conn.execute(
                    "SELECT current_unlocked_level FROM game_guest_progress WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                up = conn.execute(
                    "SELECT unverified_unlocked_level FROM game_guest_unverified_progress WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                unlocked_level = max(
                    int(gp["current_unlocked_level"]) if gp is not None else 1,
                    int(up["unverified_unlocked_level"]) if up is not None else 1,
                )
                if level_number > unlocked_level:
                    conn.rollback()
                    return False, 0, "locked", 0, 0

                c_row = conn.execute(
                    "SELECT consent_accepted FROM game_ai_hint_consent WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchone()
                if not c_row or int(c_row["consent_accepted"]) != 1:
                    conn.rollback()
                    return False, 0, "consent_required", 0, 0

                conn.execute(
                    "DELETE FROM game_ai_hint_rate_events WHERE session_hash = ? AND requested_at <= ?;",
                    (session_hash, cutoff_str),
                )

                # Load current integer counts
                usage_rows = conn.execute(
                    "SELECT mission_id, hints_used FROM game_ai_hint_usage WHERE session_hash = ?;",
                    (session_hash,),
                ).fetchall()
                mission_used = 0
                session_used = 0
                for ur in usage_rows:
                    cnt = int(ur["hints_used"])
                    session_used += cnt
                    if str(ur["mission_id"]) == mission_id:
                        mission_used = cnt

                if session_used >= max_per_session:
                    conn.commit()
                    return False, 3600, "session_cap", mission_used, session_used
                if mission_used >= max_per_mission:
                    conn.commit()
                    return False, 3600, "mission_cap", mission_used, session_used

                rate_rows = conn.execute(
                    """
                    SELECT requested_at
                    FROM game_ai_hint_rate_events
                    WHERE session_hash = ? AND mission_id = ? AND requested_at > ?
                    ORDER BY requested_at ASC;
                    """,
                    (session_hash, mission_id, cutoff_str),
                ).fetchall()
                if len(rate_rows) >= max_per_mission_per_minute:
                    oldest_dt = datetime.fromisoformat(rate_rows[0]["requested_at"])
                    if oldest_dt.tzinfo is None:
                        oldest_dt = oldest_dt.replace(tzinfo=timezone.utc)
                    elapsed = max(0.0, (now_dt - oldest_dt).total_seconds())
                    retry_after = max(1, int(window_seconds - elapsed) + 1)
                    conn.commit()
                    return False, retry_after, "rate_limit", mission_used, session_used

                conn.execute(
                    """
                    INSERT INTO game_ai_hint_rate_events (session_hash, mission_id, requested_at)
                    VALUES (?, ?, ?);
                    """,
                    (session_hash, mission_id, now_str),
                )
                conn.execute(
                    """
                    INSERT INTO game_ai_hint_usage (
                        session_hash, mission_id, hints_used, last_requested_at
                    )
                    VALUES (?, ?, 1, ?)
                    ON CONFLICT(session_hash, mission_id) DO UPDATE SET
                        hints_used = game_ai_hint_usage.hints_used + 1,
                        last_requested_at = excluded.last_requested_at;
                    """,
                    (session_hash, mission_id, now_str),
                )
                conn.commit()
                return True, 0, "ok", mission_used + 1, session_used + 1
            except BaseException:
                conn.rollback()
                raise
