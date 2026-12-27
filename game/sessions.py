"""Guest session lifecycle, progression, hints, rate limits, and answer checking (Phases 10-12)."""

from __future__ import annotations

import hashlib
import math
import re
import secrets
import threading
import time
from collections import deque
from datetime import datetime
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from config import SentinelSettings
from ai_service.byok import ByokRateLimitError, ByokRuntimeManager
from game.ai_hint_guard import (
    AiHintValidationError,
    build_game_hint_prompts,
    build_safe_fallback_guidance,
    validate_and_sanitize_ai_hint_reply,
    validate_and_sanitize_question,
)
from game.answer_key import (
    _ANSWER_KEY,
    AnswerValidationError,
    evaluate_answer,
    is_multi_choice_mission,
    validate_and_normalize_answer,
)
from game.generator import generate_mission_logs
from game.learning_links import (
    build_live_examples_response,
    get_mission_detection_types,
)
from game.missions import (
    MAX_POSSIBLE_XP,
    TOTAL_MISSION_COUNT,
    get_mission_definition,
    list_public_missions,
    list_raw_missions_ordered,
    to_public_mission,
)
from game.progress_file import (
    ProgressFileValidationError,
    build_demo_saves,
    build_progress_export,
    parse_and_validate_progress_bytes,
)
from game.kali_lab import (
    MAX_KALI_XP,
    TOTAL_KALI_LEVELS,
    KaliLevelDef,
    KaliTerminalResult,
    evaluate_kali_submission,
    execute_kali_command,
    get_kali_level,
    list_kali_levels_ordered,
)
from game.schemas import (
    AiHintConsentResponse,
    AiHintResponse,
    AiHintStatusResponse,
    AnswerSubmitResponse,
    DemoSavesResponse,
    GameProgressResponse,
    GuestCapacityReachedError,
    GuestSession,
    HintResponse,
    KaliLevelsResponse,
    KaliPublicLevelInfo,
    KaliSubmitResponse,
    MissionDefinition,
    MissionHint,
    MissionLiveExamplesResponse,
    MissionProgressEntry,
    ProgressExportFile,
    ProgressImportResponse,
    PublicMissionInfo,
)
from game.terminal import (
    TerminalExecutionResult,
    TerminalLimits,
    execute_terminal_command,
)
from game.terminal.engine import ALLOWED_GLOBAL_COMMANDS

if TYPE_CHECKING:
    from storage.sqlite_store import SQLiteEventStore

_TOKEN_FORMAT_RE = re.compile(r"^[A-Za-z0-9_-]{22,128}$")
_MAX_TRACKED_CLIENT_BUCKETS = 1024
_GENERIC_LOCKED_MESSAGE = "Mission is locked. Complete previous levels first."


class InvalidGuestSessionError(PermissionError):
    """Generic authentication failure for missing, malformed, forged, or expired cookies."""


class MissionLockedError(PermissionError):
    """Generic unlock-order denial containing zero information about locked mission internals."""


class SessionCreationRateLimitError(RuntimeError):
    """Raised when session creation rate limit is exceeded."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("Too many session requests. Please try again later.")
        self.retry_after_seconds = retry_after_seconds


class AnswerRateLimitError(RuntimeError):
    """Raised when per-guest per-mission answer attempts exceed limit."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("Too many answer attempts for this mission. Please wait.")
        self.retry_after_seconds = retry_after_seconds


class TerminalRateLimitError(RuntimeError):
    """Raised when per-minute, per-mission, or session terminal limits are exceeded."""

    def __init__(self, retry_after_seconds: int, *, reason: str = "rate_limit") -> None:
        if reason == "session_cap":
            msg = "Session terminal command limit reached for this guest session."
        elif reason == "mission_cap":
            msg = "Per-mission terminal command limit reached for this mission."
        else:
            msg = "Too many terminal commands per minute. Please slow down."
        super().__init__(msg)
        self.retry_after_seconds = retry_after_seconds
        self.reason = reason


class TransferRateLimitError(RuntimeError):
    """Raised when progress export/import rate limit is exceeded for a guest."""

    def __init__(self, retry_after_seconds: int, *, action: str = "import") -> None:
        super().__init__(
            f"Too many progress {action} requests. Please wait before trying again."
        )
        self.retry_after_seconds = retry_after_seconds
        self.action = action


class MissionNotFoundError(KeyError):
    """Raised when referencing an unknown mission ID."""


class AiHintConsentRequiredError(ValueError):
    """Raised when guest has not yet accepted the AI hint notice for this session."""


class AiHintRateLimitError(RuntimeError):
    """Raised when guest AI hint per-minute, per-mission, session, or BYOK quota is exceeded."""

    def __init__(self, retry_after_seconds: int, *, reason: str = "rate_limit") -> None:
        if reason == "session_cap":
            msg = "Session AI hint limit reached for this guest session."
        elif reason == "mission_cap":
            msg = "Per-mission AI hint limit reached for this mission."
        elif reason == "provider_rate_limit":
            msg = "Owner BYOK per-minute quota reached. Please wait a moment."
        else:
            msg = "Too many AI hint requests for this mission right now. Please wait."
        super().__init__(msg)
        self.retry_after_seconds = retry_after_seconds
        self.reason = reason


def generate_guest_token() -> str:
    """Create a cryptographically random 256-bit (>128-bit) URL-safe guest token."""
    return secrets.token_urlsafe(32)


def hash_guest_token(raw_token: str) -> str:
    """Validate token format strictly and return its SHA-256 hex digest."""
    if not raw_token or not isinstance(raw_token, str):
        raise InvalidGuestSessionError("Invalid or expired guest session.")
    if not _TOKEN_FORMAT_RE.fullmatch(raw_token):
        raise InvalidGuestSessionError("Invalid or expired guest session.")
    return hashlib.sha256(raw_token.encode("ascii")).hexdigest()


class GameService:
    """Coordinates guest sessions, progression, hints, terminal execution, and answers."""

    def __init__(
        self,
        settings: SentinelSettings,
        store: SQLiteEventStore,
        *,
        byok_manager: ByokRuntimeManager | None = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self._byok = byok_manager
        self._lock = threading.Lock()
        self._create_hits: dict[str, deque[float]] = {}
        self._virtual_fs: dict[tuple[str, str], MappingProxyType[str, str]] = {}

    def _enforce_create_rate_limit(self, client_key: str) -> None:
        limit = self.settings.game.session_create_rate_limit_per_minute
        window = float(self.settings.game.session_create_window_seconds)
        now_mono = time.monotonic()
        cutoff = now_mono - window

        with self._lock:
            if (
                client_key not in self._create_hits
                and len(self._create_hits) >= _MAX_TRACKED_CLIENT_BUCKETS
            ):
                oldest_key = next(iter(self._create_hits))
                del self._create_hits[oldest_key]
            bucket = self._create_hits.setdefault(client_key, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, math.ceil(window - (now_mono - bucket[0])))
                raise SessionCreationRateLimitError(retry_after_seconds=retry_after)
            bucket.append(now_mono)

    def create_guest_session(
        self,
        *,
        client_key: str = "127.0.0.1",
        existing_cookie: str | None = None,
        now: datetime | None = None,
    ) -> tuple[str, GuestSession]:
        """Rate-limit, purge expired guests, enforce capacity, and issue one random cookie."""
        self._enforce_create_rate_limit(client_key)

        replace_hash: str | None = None
        if existing_cookie:
            try:
                replace_hash = hash_guest_token(existing_cookie)
            except InvalidGuestSessionError:
                replace_hash = None

        raw_token = generate_guest_token()
        token_hash = hash_guest_token(raw_token)
        session = self.store.create_guest_session(
            session_hash=token_hash,
            ttl_hours=self.settings.game.session_ttl_hours,
            max_active_guests=self.settings.game.max_active_guests,
            replace_session_hash=replace_hash,
            now=now,
        )
        return raw_token, session

    def authenticate_guest_session(
        self,
        raw_cookie: str | None,
        *,
        now: datetime | None = None,
    ) -> GuestSession:
        """Validate cookie format, hash lookup, expiry, and update last_seen_at."""
        token_hash = hash_guest_token(raw_cookie or "")
        session = self.store.get_and_touch_guest_session(token_hash, now=now)
        if session is None:
            raise InvalidGuestSessionError("Invalid or expired guest session.")
        return session

    def erase_guest_session(self, session: GuestSession) -> bool:
        """Erase the calling guest's session, cascaded DB records, and virtual files."""
        with self._lock:
            stale_keys = [
                k for k in self._virtual_fs if k[0] == session.session_hash
            ]
            for k in stale_keys:
                del self._virtual_fs[k]
        return self.store.delete_guest_session(session.session_hash)

    def cleanup_expired_sessions(self, *, now: datetime | None = None) -> int:
        """Run explicit expired-guest cleanup returning deleted count."""
        deleted = self.store.cleanup_expired_guest_sessions(now=now)
        if deleted > 0:
            with self._lock:
                self._virtual_fs.clear()
        return deleted

    def get_guest_virtual_files(
        self,
        session: GuestSession,
        mission: MissionDefinition,
    ) -> MappingProxyType[str, str]:
        """Return isolated read-only virtual log files bound to this (guest, mission) pair."""
        cache_key = (session.session_hash, mission.id)
        with self._lock:
            cached = self._virtual_fs.get(cache_key)
            if cached is not None:
                return cached
            max_cached = max(32, self.settings.game.max_active_guests * 16)
            if len(self._virtual_fs) >= max_cached:
                oldest_key = next(iter(self._virtual_fs))
                del self._virtual_fs[oldest_key]

            generated = generate_mission_logs(mission_id=mission.id, seed=mission.seed)
            scoped = MappingProxyType(
                {
                    fname: generated[fname]
                    for fname in mission.allowed_files
                    if fname in generated
                }
            )
            self._virtual_fs[cache_key] = scoped
            return scoped

    def _require_mission_unlocked(
        self, session: GuestSession, definition: MissionDefinition
    ) -> int:
        unlocked_level = self.store.get_guest_unlocked_level(session.session_hash)
        if definition.level > unlocked_level:
            raise MissionLockedError(_GENERIC_LOCKED_MESSAGE)
        return unlocked_level

    def run_terminal_command(
        self,
        *,
        session: GuestSession,
        mission_id: str,
        command: str,
        custom_mission: MissionDefinition | None = None,
        custom_files: dict[str, str] | None = None,
        now: datetime | None = None,
    ) -> TerminalExecutionResult:
        """Enforce unlock, per-mission/rate/session caps, and run simulated command safely."""
        definition = custom_mission or get_mission_definition(mission_id)
        if definition is None:
            raise MissionNotFoundError(f"Mission not found: {mission_id}")

        self._require_mission_unlocked(session, definition)

        allowed, retry_after, _, reason = self.store.record_terminal_command_if_allowed(
            session_hash=session.session_hash,
            mission_id=definition.id,
            max_commands_per_minute=self.settings.game.terminal_max_commands_per_minute,
            max_commands_per_mission=self.settings.game.terminal_max_commands_per_mission,
            max_total_commands=self.settings.game.terminal_max_total_commands_per_session,
            window_seconds=self.settings.game.terminal_window_seconds,
            now=now,
        )
        if not allowed:
            if reason == "invalid_session" or (
                self.store.get_and_touch_guest_session(session.session_hash, now=now)
                is None
            ):
                raise InvalidGuestSessionError("Invalid or expired guest session.")
            raise TerminalRateLimitError(retry_after_seconds=retry_after, reason=reason)

        vfiles = (
            MappingProxyType(dict(custom_files))
            if custom_files is not None
            else self.get_guest_virtual_files(session, definition)
        )
        limits = TerminalLimits(
            max_command_chars=self.settings.game.terminal_max_command_chars,
            max_args_per_stage=self.settings.game.terminal_max_args_per_stage,
            max_total_args=self.settings.game.terminal_max_total_args,
            max_pipes=self.settings.game.terminal_max_pipes,
            max_lines_read=self.settings.game.terminal_max_lines_read,
            max_sort_bytes=self.settings.game.terminal_max_sort_bytes,
            max_output_lines=self.settings.game.terminal_max_output_lines,
            max_output_bytes=self.settings.game.terminal_max_output_bytes,
            timeout_ms=self.settings.game.terminal_timeout_ms,
        )
        # Campaign missions treat mission.allowed_commands strictly as recommendations
        # so players can use all 10 safe in-memory sandbox commands on every level.
        # Explicit custom_mission callers (e.g. unit tests) still enforce their allowlist.
        effective_allowed = (
            definition.allowed_commands
            if custom_mission is not None
            else tuple(sorted(ALLOWED_GLOBAL_COMMANDS))
        )
        return execute_terminal_command(
            command,
            virtual_files=vfiles,
            allowed_files=definition.allowed_files,
            allowed_commands=effective_allowed,
            recommended_commands=(
                definition.allowed_commands if custom_mission is None else None
            ),
            limits=limits,
        )

    def list_missions(self, *, session: GuestSession) -> list[PublicMissionInfo]:
        """Return answer-free mission catalog showing open, verified, unverified, and locked levels."""
        ver_unlocked, _, per_mission = self.store.get_guest_progress_snapshot(
            session.session_hash
        )
        unv_unlocked, _, unv_by_id = self.store.get_guest_unverified_snapshot(
            session.session_hash
        )
        return list_public_missions(
            unlocked_level=max(ver_unlocked, unv_unlocked),
            progress_by_id=per_mission,
            unverified_by_id=unv_by_id,
            terminal_command_limit=self.settings.game.terminal_max_commands_per_mission,
        )

    def get_mission(self, mission_id: str, *, session: GuestSession) -> PublicMissionInfo:
        """Return one unlocked answer-free mission or raise MissionNotFound / MissionLocked."""
        definition = get_mission_definition(mission_id)
        if definition is None:
            raise MissionNotFoundError(f"Mission not found: {mission_id}")
        unlocked_level = self._require_mission_unlocked(session, definition)
        _, _, per_mission = self.store.get_guest_progress_snapshot(session.session_hash)
        _, _, unv_by_id = self.store.get_guest_unverified_snapshot(session.session_hash)
        entry = per_mission.get(mission_id, {})
        unv_entry = unv_by_id.get(mission_id, {})
        ver_done = bool(entry.get("completed", False))
        unv_done = bool(unv_entry.get("completed", False)) and not ver_done
        return to_public_mission(
            definition,
            unlocked=definition.level <= unlocked_level,
            completed=ver_done,
            unverified_completed=unv_done,
            best_stars=int(entry.get("best_stars", 0)),
            unverified_best_stars=int(unv_entry.get("best_stars", 0)) if unv_done else 0,
            hints_revealed=int(entry.get("hints_revealed", 0)),
            terminal_commands_used=int(entry.get("terminal_commands_used", 0)),
            terminal_command_limit=self.settings.game.terminal_max_commands_per_mission,
        )

    def get_progress(self, *, session: GuestSession) -> GameProgressResponse:
        """Return per-guest progression keeping verified and unverified totals strictly separate."""
        ver_unlocked, ver_total_xp, per_mission = self.store.get_guest_progress_snapshot(
            session.session_hash
        )
        unv_unlocked, unv_total_xp, unv_by_id = self.store.get_guest_unverified_snapshot(
            session.session_hash
        )
        effective_unlocked = max(ver_unlocked, unv_unlocked)
        ordered = list_raw_missions_ordered()
        completed_levels: list[int] = []
        unverified_levels: list[int] = []
        total_stars = 0
        unv_total_stars = 0
        recomputed_unv_xp = 0
        entries: list[MissionProgressEntry] = []

        for m in ordered:
            is_unlocked = m.level <= effective_unlocked
            row = per_mission.get(m.id, {})
            unv_row = unv_by_id.get(m.id, {})
            is_completed = bool(row.get("completed", False)) if is_unlocked else False
            is_unv_completed = (
                bool(unv_row.get("completed", False))
                if (is_unlocked and not is_completed)
                else False
            )
            best_stars = int(row.get("best_stars", 0)) if is_unlocked else 0
            unv_stars = int(unv_row.get("best_stars", 0)) if is_unv_completed else 0
            unv_hints = int(unv_row.get("hints_used", 0)) if is_unv_completed else 0
            unv_xp = int(unv_row.get("xp_value", 0)) if is_unv_completed else 0
            hints_rev = int(row.get("hints_revealed", 0)) if is_unlocked else 0

            if is_completed:
                completed_levels.append(m.level)
            if is_unv_completed:
                unverified_levels.append(m.level)
                recomputed_unv_xp += unv_xp
            total_stars += best_stars
            unv_total_stars += unv_stars

            entries.append(
                MissionProgressEntry(
                    mission_id=m.id,
                    level=m.level,
                    title=m.title if is_unlocked else f"Level {m.level} (Locked)",
                    unlocked=is_unlocked,
                    completed=is_completed,
                    unverified_completed=is_unv_completed,
                    xp_awarded=int(row.get("xp_awarded", 0)) if is_unlocked else 0,
                    unverified_xp=unv_xp,
                    xp_reward=m.xp,
                    best_stars=best_stars,
                    unverified_best_stars=unv_stars,
                    wrong_attempts=int(row.get("wrong_attempts", 0)) if is_unlocked else 0,
                    hints_revealed=hints_rev,
                    unverified_hints_used=unv_hints,
                    terminal_commands_used=(
                        int(row.get("terminal_commands_used", 0)) if is_unlocked else 0
                    ),
                    terminal_command_limit=self.settings.game.terminal_max_commands_per_mission,
                    revealed_hints=m.hints[:hints_rev] if is_unlocked else (),
                    what_you_learned=m.what_you_learned if is_completed else None,
                    first_completed_at_utc=(
                        row.get("first_completed_at") if is_completed else None
                    ),
                )
            )

        final_unv_xp = max(recomputed_unv_xp, unv_total_xp) if unverified_levels else 0
        return GameProgressResponse(
            current_unlocked_level=effective_unlocked,
            verified_unlocked_level=ver_unlocked,
            unverified_unlocked_level=unv_unlocked,
            total_xp=ver_total_xp,
            verified_total_xp=ver_total_xp,
            unverified_total_xp=final_unv_xp,
            max_possible_xp=MAX_POSSIBLE_XP,
            completed_levels=tuple(completed_levels),
            unverified_completed_levels=tuple(unverified_levels),
            completed_count=len(completed_levels),
            unverified_completed_count=len(unverified_levels),
            total_levels=TOTAL_MISSION_COUNT,
            total_stars=total_stars,
            unverified_total_stars=unv_total_stars,
            max_stars=TOTAL_MISSION_COUNT * 3,
            has_unverified_progress=bool(unverified_levels),
            terminal_max_commands_per_mission=self.settings.game.terminal_max_commands_per_mission,
            levels=tuple(entries),
        )

    def export_progress(
        self,
        *,
        session: GuestSession,
        now: datetime | None = None,
    ) -> ProgressExportFile:
        """Rate-limit and export portable JSON containing zero PII, tokens, hashes, or timestamps."""
        allowed, retry_after, reason = self.store.record_transfer_if_allowed(
            session_hash=session.session_hash,
            action="export",
            max_per_minute=self.settings.game.progress_export_rate_limit_per_minute,
            window_seconds=self.settings.game.progress_transfer_window_seconds,
            now=now,
        )
        if not allowed:
            if reason == "invalid_session":
                raise InvalidGuestSessionError("Invalid or expired guest session.")
            raise TransferRateLimitError(retry_after_seconds=retry_after, action="export")

        _, _, per_mission = self.store.get_guest_progress_snapshot(session.session_hash)
        _, _, unv_by_id = self.store.get_guest_unverified_snapshot(session.session_hash)
        return build_progress_export(
            per_mission=per_mission,
            unverified_by_id=unv_by_id,
            format_version=self.settings.game.progress_format_version,
            game_id=self.settings.game.progress_game_id,
        )

    def import_progress(
        self,
        *,
        session: GuestSession,
        raw_bytes: bytes,
        now: datetime | None = None,
    ) -> ProgressImportResponse:
        """Rate-limit, validate strictly, and save progress solely as UNVERIFIED."""
        allowed, retry_after, reason = self.store.record_transfer_if_allowed(
            session_hash=session.session_hash,
            action="import",
            max_per_minute=self.settings.game.progress_import_rate_limit_per_minute,
            window_seconds=self.settings.game.progress_transfer_window_seconds,
            now=now,
        )
        if not allowed:
            if reason == "invalid_session":
                raise InvalidGuestSessionError("Invalid or expired guest session.")
            raise TransferRateLimitError(retry_after_seconds=retry_after, action="import")

        plan = parse_and_validate_progress_bytes(
            raw_bytes,
            expected_version=self.settings.game.progress_format_version,
            expected_game_id=self.settings.game.progress_game_id,
            max_bytes=self.settings.game.progress_max_import_bytes,
        )
        outcome = self.store.import_unverified_progress(
            session_hash=session.session_hash,
            levels=plan.levels,
            unverified_unlocked_level=plan.unverified_unlocked_level,
            now=now,
        )
        if outcome["status"] == "invalid_session":
            raise InvalidGuestSessionError("Invalid or expired guest session.")

        return ProgressImportResponse(
            imported_levels_count=int(outcome["imported_levels_count"]),
            skipped_verified_count=int(outcome["skipped_verified_count"]),
            unverified_unlocked_level=int(outcome["unverified_unlocked_level"]),
            effective_unlocked_level=int(outcome["effective_unlocked_level"]),
            verified_total_xp=int(outcome["verified_total_xp"]),
            unverified_total_xp=int(outcome["unverified_total_xp"]),
            notice=(
                "Imported progress is marked UNVERIFIED (casual play only) and never grants "
                "verified XP or overwrites verified completions. Anyone can edit a JSON progress file."
            ),
        )

    def list_demo_saves(self) -> DemoSavesResponse:
        """Return built-in valid unverified act starter saves."""
        saves = build_demo_saves(
            format_version=self.settings.game.progress_format_version,
            game_id=self.settings.game.progress_game_id,
        )
        return DemoSavesResponse(
            notice=(
                "Demo saves are fixed, valid, UNVERIFIED progress files for presenters "
                "to jump to the start of any Act via POST /game/import."
            ),
            saves=saves,
        )

    def reveal_next_hint(
        self,
        *,
        session: GuestSession,
        mission_id: str,
        now: datetime | None = None,
    ) -> HintResponse:
        """Reveal strictly the next unrevealed static hint tier for an unlocked mission."""
        definition = get_mission_definition(mission_id)
        if definition is None:
            raise MissionNotFoundError(f"Mission not found: {mission_id}")

        total_hints = len(definition.hints)
        status, hints_revealed, remaining = self.store.reveal_next_mission_hint(
            session_hash=session.session_hash,
            mission_id=definition.id,
            level_number=definition.level,
            max_hints=total_hints,
            now=now,
        )
        if status == "invalid_session":
            raise InvalidGuestSessionError("Invalid or expired guest session.")
        if status == "locked":
            raise MissionLockedError(_GENERIC_LOCKED_MESSAGE)
        if status == "all_revealed":
            return HintResponse(
                mission_id=definition.id,
                tier=None,
                hint=None,
                hints_revealed=hints_revealed,
                total_hints=total_hints,
                remaining_hints=0,
                all_hints_revealed=True,
            )

        hint_obj = definition.hints[hints_revealed - 1]
        return HintResponse(
            mission_id=definition.id,
            tier=hint_obj.tier,
            hint=hint_obj.text,
            hints_revealed=hints_revealed,
            total_hints=total_hints,
            remaining_hints=remaining,
            all_hints_revealed=(remaining == 0),
        )

    def submit_answer(
        self,
        *,
        session: GuestSession,
        mission_id: str,
        raw_answer: Any,
        now: datetime | None = None,
    ) -> AnswerSubmitResponse:
        """Enforce unlock, validate, rate-limit, check answer safely, and commit XP/stars."""
        definition = get_mission_definition(mission_id)
        if definition is None:
            raise MissionNotFoundError(f"Mission not found: {mission_id}")

        # Check unlock strictly BEFORE validating question type or counting attempts so
        # locked levels reveal zero information about their question shape or content.
        self._require_mission_unlocked(session, definition)

        validate_and_normalize_answer(
            definition.question_type,
            raw_answer,
            multi_choice=is_multi_choice_mission(mission_id),
            max_chars=self.settings.game.max_answer_chars,
            max_items=self.settings.game.max_list_answer_items,
        )

        allowed, retry_after, _ = self.store.record_mission_attempt_if_allowed(
            session_hash=session.session_hash,
            mission_id=mission_id,
            max_attempts_per_minute=self.settings.game.answer_max_attempts_per_minute,
            window_seconds=self.settings.game.answer_window_seconds,
            now=now,
        )
        if not allowed:
            if self.store.get_and_touch_guest_session(session.session_hash, now=now) is None:
                raise InvalidGuestSessionError("Invalid or expired guest session.")
            raise AnswerRateLimitError(retry_after_seconds=retry_after)

        start = time.perf_counter()
        matched = False
        try:
            matched = evaluate_answer(
                mission_id,
                raw_answer,
                max_chars=self.settings.game.max_answer_chars,
                max_items=self.settings.game.max_list_answer_items,
            )
        finally:
            min_seconds = self.settings.game.answer_check_min_duration_ms / 1000.0
            elapsed = time.perf_counter() - start
            remaining = min_seconds - elapsed
            if remaining > 0.0:
                time.sleep(remaining)

        outcome = self.store.record_mission_answer_outcome(
            session_hash=session.session_hash,
            mission_id=definition.id,
            level_number=definition.level,
            mission_xp=definition.xp,
            total_levels=TOTAL_MISSION_COUNT,
            is_correct=matched,
            now=now,
        )
        if outcome["status"] == "invalid_session":
            raise InvalidGuestSessionError("Invalid or expired guest session.")
        if outcome["status"] == "locked":
            raise MissionLockedError(_GENERIC_LOCKED_MESSAGE)

        if matched:
            return AnswerSubmitResponse(
                mission_id=definition.id,
                result="correct",
                xp_earned=int(outcome["xp_earned"]),
                total_xp=int(outcome["total_xp"]),
                stars_earned=int(outcome["stars_earned"]),
                what_you_learned=definition.what_you_learned,
                next_unlocked_level=outcome["next_unlocked_level"],
            )

        return AnswerSubmitResponse(
            mission_id=definition.id,
            result="incorrect",
            xp_earned=0,
            total_xp=int(outcome["total_xp"]),
            stars_earned=0,
            what_you_learned=None,
            next_unlocked_level=None,
        )

    # --- Game 2: Kali Linux Lab (separate progression tables, same guest session) ---

    def _to_kali_public(
        self,
        lvl: KaliLevelDef,
        *,
        unlocked_level: int,
        row: dict[str, Any],
    ) -> KaliPublicLevelInfo:
        is_unlocked = lvl.level <= unlocked_level
        completed = bool(row.get("completed", False)) if is_unlocked else False
        hints_rev = int(row.get("hints_revealed", 0)) if is_unlocked else 0
        revealed = (
            tuple(
                MissionHint(tier=idx + 1, text=lvl.hints[idx])
                for idx in range(min(hints_rev, len(lvl.hints)))
            )
            if is_unlocked
            else ()
        )
        return KaliPublicLevelInfo(
            id=lvl.id,
            level=lvl.level,
            tier=lvl.tier,
            title=lvl.title if is_unlocked else f"Level {lvl.level} (Locked)",
            challenge_type=lvl.challenge_type if is_unlocked else None,
            unlocked=is_unlocked,
            completed=completed,
            xp_reward=lvl.xp_reward,
            xp_awarded=int(row.get("xp_awarded", 0)) if is_unlocked else 0,
            best_stars=int(row.get("best_stars", 0)) if is_unlocked else 0,
            wrong_attempts=int(row.get("wrong_attempts", 0)) if is_unlocked else 0,
            hints_revealed=hints_rev,
            total_hints=len(lvl.hints),
            commands_used=int(row.get("commands_used", 0)) if is_unlocked else 0,
            story=lvl.story if is_unlocked else None,
            task=lvl.task if is_unlocked else None,
            recommended_commands=lvl.recommended_commands if is_unlocked else (),
            revealed_hints=revealed,
            what_you_learned=lvl.what_you_learned if completed else None,
        )

    def list_kali_levels(self, *, session: GuestSession) -> KaliLevelsResponse:
        unlocked, total_xp, by_id = self.store.get_kali_progress_snapshot(session.session_hash)
        items: list[KaliPublicLevelInfo] = []
        completed_count = 0
        total_stars = 0
        total_wrong = 0
        total_hints = 0
        total_cmds = 0
        for lvl in list_kali_levels_ordered():
            row = by_id.get(lvl.id, {})
            info = self._to_kali_public(lvl, unlocked_level=unlocked, row=row)
            items.append(info)
            if info.completed:
                completed_count += 1
            total_stars += info.best_stars
            total_wrong += int(row.get("wrong_attempts", 0))
            total_hints += int(row.get("hints_revealed", 0))
            total_cmds += int(row.get("commands_used", 0))
        return KaliLevelsResponse(
            current_unlocked_level=unlocked,
            total_xp=total_xp,
            max_possible_xp=MAX_KALI_XP,
            completed_count=completed_count,
            total_levels=TOTAL_KALI_LEVELS,
            total_stars=total_stars,
            max_stars=TOTAL_KALI_LEVELS * 3,
            total_wrong_attempts=total_wrong,
            total_hints_used=total_hints,
            total_commands_run=total_cmds,
            levels=tuple(items),
        )

    def get_kali_level_public(
        self, level_id: str, *, session: GuestSession
    ) -> KaliPublicLevelInfo:
        lvl = get_kali_level(level_id)
        if lvl is None:
            raise MissionNotFoundError(f"Kali level not found: {level_id}")
        unlocked, _, by_id = self.store.get_kali_progress_snapshot(session.session_hash)
        if lvl.level > unlocked:
            raise MissionLockedError(_GENERIC_LOCKED_MESSAGE)
        return self._to_kali_public(lvl, unlocked_level=unlocked, row=by_id.get(lvl.id, {}))

    def run_kali_terminal(
        self,
        *,
        session: GuestSession,
        level_id: str,
        command: str,
        cwd: str = "/home/kali",
        is_root: bool = False,
        now: datetime | None = None,
    ) -> KaliTerminalResult:
        lvl = get_kali_level(level_id)
        if lvl is None:
            raise MissionNotFoundError(f"Kali level not found: {level_id}")
        unlocked, _, _ = self.store.get_kali_progress_snapshot(session.session_hash)
        if lvl.level > unlocked:
            raise MissionLockedError(_GENERIC_LOCKED_MESSAGE)

        allowed, retry_after, _, reason = self.store.record_terminal_command_if_allowed(
            session_hash=session.session_hash,
            mission_id=f"kali:{lvl.id}",
            max_commands_per_minute=self.settings.game.terminal_max_commands_per_minute,
            max_commands_per_mission=self.settings.game.terminal_max_commands_per_mission,
            max_total_commands=self.settings.game.terminal_max_total_commands_per_session,
            window_seconds=self.settings.game.terminal_window_seconds,
            now=now,
        )
        if not allowed:
            if reason == "invalid_session":
                raise InvalidGuestSessionError("Invalid or expired guest session.")
            raise TerminalRateLimitError(retry_after_seconds=retry_after, reason=reason)

        self.store.increment_kali_command_count(
            session_hash=session.session_hash,
            level_id=lvl.id,
            level_number=lvl.level,
            now=now,
        )
        return execute_kali_command(lvl, command, cwd=cwd, is_root=is_root)

    def reveal_kali_hint(
        self,
        *,
        session: GuestSession,
        level_id: str,
        now: datetime | None = None,
    ) -> HintResponse:
        lvl = get_kali_level(level_id)
        if lvl is None:
            raise MissionNotFoundError(f"Kali level not found: {level_id}")
        outcome = self.store.reveal_next_kali_hint(
            session_hash=session.session_hash,
            level_id=lvl.id,
            level_number=lvl.level,
            total_hints=len(lvl.hints),
            now=now,
        )
        if outcome["status"] == "invalid_session":
            raise InvalidGuestSessionError("Invalid or expired guest session.")
        if outcome["status"] == "locked":
            raise MissionLockedError(_GENERIC_LOCKED_MESSAGE)
        hints_rev = int(outcome["hints_revealed"])
        remaining = max(0, len(lvl.hints) - hints_rev)
        tier = outcome.get("tier")
        return HintResponse(
            mission_id=lvl.id,
            tier=tier,
            hint=lvl.hints[tier - 1] if tier is not None else None,
            hints_revealed=hints_rev,
            total_hints=len(lvl.hints),
            remaining_hints=remaining,
            all_hints_revealed=(remaining == 0),
        )

    def submit_kali_answer(
        self,
        *,
        session: GuestSession,
        level_id: str,
        raw_answer: str,
        now: datetime | None = None,
    ) -> KaliSubmitResponse:
        lvl = get_kali_level(level_id)
        if lvl is None:
            raise MissionNotFoundError(f"Kali level not found: {level_id}")
        unlocked, _, _ = self.store.get_kali_progress_snapshot(session.session_hash)
        if lvl.level > unlocked:
            raise MissionLockedError(_GENERIC_LOCKED_MESSAGE)

        allowed, retry_after, _ = self.store.record_mission_attempt_if_allowed(
            session_hash=session.session_hash,
            mission_id=f"kali:{lvl.id}",
            max_attempts_per_minute=self.settings.game.answer_max_attempts_per_minute,
            window_seconds=self.settings.game.answer_window_seconds,
            now=now,
        )
        if not allowed:
            raise AnswerRateLimitError(retry_after_seconds=retry_after)

        start = time.perf_counter()
        matched = False
        try:
            matched = evaluate_kali_submission(lvl.id, raw_answer)
        finally:
            min_seconds = self.settings.game.answer_check_min_duration_ms / 1000.0
            rem = min_seconds - (time.perf_counter() - start)
            if rem > 0.0:
                time.sleep(rem)

        outcome = self.store.record_kali_submission_outcome(
            session_hash=session.session_hash,
            level_id=lvl.id,
            level_number=lvl.level,
            xp_reward=lvl.xp_reward,
            total_levels=TOTAL_KALI_LEVELS,
            is_correct=matched,
            now=now,
        )
        if outcome["status"] == "invalid_session":
            raise InvalidGuestSessionError("Invalid or expired guest session.")
        if outcome["status"] == "locked":
            raise MissionLockedError(_GENERIC_LOCKED_MESSAGE)

        return KaliSubmitResponse(
            level_id=lvl.id,
            result="correct" if matched else "incorrect",
            xp_earned=int(outcome["xp_earned"]),
            total_xp=int(outcome["total_xp"]),
            stars_earned=int(outcome["stars_earned"]),
            what_you_learned=lvl.what_you_learned if matched else None,
            next_unlocked_level=outcome["next_unlocked_level"],
        )

    # --- Phase 14: Optional BYOK AI Hints & Sanitized "See It Live" Links ---

    def _effective_unlocked_level(self, session_hash: str) -> int:
        ver_unlocked, _, _ = self.store.get_guest_progress_snapshot(session_hash)
        unv_unlocked, _, _ = self.store.get_guest_unverified_snapshot(session_hash)
        return max(ver_unlocked, unv_unlocked)

    def get_ai_hint_status(self, *, session: GuestSession) -> AiHintStatusResponse:
        """Return safe AI hint availability (no keys/endpoints) and per-guest counts."""
        ready, provider_label, model_id = (
            self._byok.is_ready_for_game_hints()
            if self._byok is not None
            else (False, None, None)
        )
        consent = self.store.get_guest_ai_hint_consent(session.session_hash)
        used_session, per_mission = self.store.get_guest_ai_hint_counts(
            session.session_hash
        )
        unlocked = self._effective_unlocked_level(session.session_hash)
        safe_mission_usage = {
            mid: cnt
            for mid, cnt in per_mission.items()
            if (defn := get_mission_definition(mid)) is not None and defn.level <= unlocked
        }
        return AiHintStatusResponse(
            available=ready,
            provider_label=provider_label if ready else None,
            model=model_id if ready else None,
            guest_consent_accepted=consent,
            per_mission_limit=self.settings.game.ai_hint_max_per_mission,
            per_mission_per_minute_limit=self.settings.game.ai_hint_max_per_mission_per_minute,
            per_session_limit=self.settings.game.ai_hint_max_per_session,
            used_in_session=used_session,
            mission_usage=safe_mission_usage,
        )

    def set_ai_hint_consent(
        self,
        *,
        session: GuestSession,
        accepted: bool,
        now: datetime | None = None,
    ) -> AiHintConsentResponse:
        """Store per-guest AI hint consent click strictly in SQLite (never browser storage)."""
        if not accepted:
            raise AiHintConsentRequiredError(
                "You must accept the AI hint notice to enable AI coaching."
            )
        saved = self.store.set_guest_ai_hint_consent(
            session_hash=session.session_hash, accepted=True, now=now
        )
        if not saved:
            raise InvalidGuestSessionError("Invalid or expired guest session.")
        return AiHintConsentResponse(
            guest_consent_accepted=True,
            notice=(
                "AI hints enabled for this guest session only. Remember: AI hints can be "
                "wrong and never reveal answers, logs, or your progress."
            ),
        )

    def request_ai_hint(
        self,
        *,
        session: GuestSession,
        mission_id: str,
        question: str,
        now: datetime | None = None,
    ) -> AiHintResponse:
        """Process an optional BYOK coaching hint safely with strict input/output guards."""
        definition = get_mission_definition(mission_id)
        if definition is None:
            raise MissionNotFoundError(f"Mission not found: {mission_id}")

        self._require_mission_unlocked(session, definition)
        sanitized_question = validate_and_sanitize_question(
            question,
            mission=definition,
            max_chars=self.settings.game.ai_hint_max_question_chars,
        )

        ready, provider_label, model_id = (
            self._byok.is_ready_for_game_hints()
            if self._byok is not None
            else (False, None, None)
        )
        used_session, per_mission = self.store.get_guest_ai_hint_counts(
            session.session_hash
        )
        mission_used = per_mission.get(definition.id, 0)
        max_m = self.settings.game.ai_hint_max_per_mission
        max_s = self.settings.game.ai_hint_max_per_session

        if not ready or self._byok is None:
            return AiHintResponse(
                mission_id=definition.id,
                ok=False,
                fallback_used=True,
                label="Static guidance (AI off)",
                provider_label=None,
                model=None,
                hint=build_safe_fallback_guidance(definition, reason="unconfigured"),
                notice=(
                    "Optional AI hints are turned off (no BYOK key configured in AI Settings). "
                    "Static 3-tier hints still work offline and nothing was sent anywhere."
                ),
                used_for_mission=mission_used,
                remaining_for_mission=max(0, max_m - mission_used),
                used_in_session=used_session,
                remaining_in_session=max(0, max_s - used_session),
            )

        if not self.store.get_guest_ai_hint_consent(session.session_hash):
            raise AiHintConsentRequiredError(
                "Accept the AI hint notice before asking your first AI question."
            )

        allowed, retry_after, reason, new_m_used, new_s_used = (
            self.store.record_ai_hint_request_if_allowed(
                session_hash=session.session_hash,
                mission_id=definition.id,
                level_number=definition.level,
                max_per_mission_per_minute=self.settings.game.ai_hint_max_per_mission_per_minute,
                max_per_mission=max_m,
                max_per_session=max_s,
                window_seconds=self.settings.game.ai_hint_window_seconds,
                now=now,
            )
        )
        if not allowed:
            if reason == "invalid_session":
                raise InvalidGuestSessionError("Invalid or expired guest session.")
            if reason == "locked":
                raise MissionLockedError(_GENERIC_LOCKED_MESSAGE)
            if reason == "consent_required":
                raise AiHintConsentRequiredError(
                    "Accept the AI hint notice before asking your first AI question."
                )
            raise AiHintRateLimitError(retry_after_seconds=retry_after, reason=reason)

        _, _, per_mission_snap = self.store.get_guest_progress_snapshot(
            session.session_hash
        )
        hints_revealed = int(per_mission_snap.get(definition.id, {}).get("hints_revealed", 0))
        revealed_hints = definition.hints[:hints_revealed]

        sys_prompt, usr_prompt = build_game_hint_prompts(
            definition,
            revealed_hints=revealed_hints,
            sanitized_question=sanitized_question,
        )

        try:
            res = self._byok.request_game_hint(
                system_prompt=sys_prompt,
                user_prompt=usr_prompt,
            )
        except ByokRateLimitError as exc:
            raise AiHintRateLimitError(
                retry_after_seconds=60, reason="provider_rate_limit"
            ) from exc

        answer_rec = _ANSWER_KEY[definition.id]
        raw_reply = str(res.get("reply") or "")
        safe_reply = None
        if res.get("ok") and not res.get("key_leaked"):
            safe_reply = validate_and_sanitize_ai_hint_reply(
                raw_reply,
                mission=definition,
                answer_record=answer_rec,
                max_chars=self.settings.game.ai_hint_max_reply_chars,
            )

        if safe_reply is None:
            fb_reason = "filtered" if res.get("ok") else "provider_error"
            return AiHintResponse(
                mission_id=definition.id,
                ok=False,
                fallback_used=True,
                label="Safe coaching fallback (AI hint withheld)",
                provider_label=provider_label,
                model=model_id,
                hint=build_safe_fallback_guidance(definition, reason=fb_reason),
                notice=(
                    "The model reply could not be shown safely without risking answer leaks or "
                    "safety issues. Showing safe non-spoiler guidance instead (XP/stars unchanged)."
                ),
                used_for_mission=new_m_used,
                remaining_for_mission=max(0, max_m - new_m_used),
                used_in_session=new_s_used,
                remaining_in_session=max(0, max_s - new_s_used),
            )

        return AiHintResponse(
            mission_id=definition.id,
            ok=True,
            fallback_used=False,
            label="AI hint (may be wrong)",
            provider_label=str(res.get("provider_label") or provider_label or ""),
            model=str(res.get("model") or model_id or ""),
            hint=safe_reply,
            notice=(
                f"AI hint (may be wrong) via {res.get('provider_label') or provider_label} "
                f"({res.get('model') or model_id}). Never affects XP or star ratings."
            ),
            used_for_mission=new_m_used,
            remaining_for_mission=max(0, max_m - new_m_used),
            used_in_session=new_s_used,
            remaining_in_session=max(0, max_s - new_s_used),
        )

    def get_mission_live_examples(
        self,
        *,
        session: GuestSession,
        mission_id: str,
    ) -> MissionLiveExamplesResponse:
        """Return sanitized live SOC honeypot examples linked to this mission (spoiler-guarded)."""
        definition = get_mission_definition(mission_id)
        if definition is None:
            raise MissionNotFoundError(f"Mission not found: {mission_id}")
        self._require_mission_unlocked(session, definition)

        _, _, per_mission = self.store.get_guest_progress_snapshot(session.session_hash)
        is_completed = bool(per_mission.get(definition.id, {}).get("completed", False))

        det_types = get_mission_detection_types(definition.id)
        matched: list[tuple[Any, Any]] = []
        seen_ids: set[str] = set()
        for dtype in det_types:
            rows = self.store.list_detections(detection_type=dtype, limit=3)
            for det in rows:
                if det.detection_id in seen_ids:
                    continue
                seen_ids.add(det.detection_id)
                ev = (
                    self.store.get_event_by_id(det.evidence_event_ids[0])
                    if det.evidence_event_ids
                    else None
                )
                matched.append((det, ev))
                if len(matched) >= 3:
                    break
            if len(matched) >= 3:
                break

        return build_live_examples_response(
            definition,
            is_completed=is_completed,
            detections_by_type=matched,
        )


__all__ = [
    "AiHintConsentRequiredError",
    "AiHintRateLimitError",
    "AiHintValidationError",
    "AnswerRateLimitError",
    "AnswerValidationError",
    "GameService",
    "GuestCapacityReachedError",
    "InvalidGuestSessionError",
    "MissionLockedError",
    "MissionNotFoundError",
    "ProgressFileValidationError",
    "SessionCreationRateLimitError",
    "TerminalRateLimitError",
    "TransferRateLimitError",
    "generate_guest_token",
    "hash_guest_token",
]
