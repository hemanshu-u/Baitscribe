"""Strict validation, export builder, and built-in Act demo saves for progress files (Phase 13).

Safety invariants:
- Export files contain zero session IDs, cookies, hashes, timestamps, answers, or commands.
- Import validation rejects the entire file on any error with a generic message that never
  echoes submitted JSON values or filenames back to callers.
- Built-in demo saves pass through the exact same validation path and are always marked unverified.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from game.missions import TOTAL_MISSION_COUNT, get_mission_definition, list_raw_missions_ordered
from game.schemas import DemoSaveEntry, ProgressExportFile, ProgressLevelEntry

_GENERIC_IMPORT_ERROR = (
    "Progress file rejected: must be valid UTF-8 JSON matching the expected version, "
    "known mission IDs, sequential completion order, valid stars/hints, and XP bounds."
)
_GENERIC_SIZE_ERROR = "Progress file exceeds the maximum allowed size."


class ProgressFileValidationError(ValueError):
    """Safe validation error that never echoes untrusted uploaded file content."""

    def __init__(self, message: str = _GENERIC_IMPORT_ERROR, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class ValidatedImportPlan:
    """Validated contiguous unverified completion plan ready for atomic SQLite storage."""

    levels: tuple[dict[str, Any], ...]
    unverified_unlocked_level: int
    claimed_total_xp: int


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ProgressFileValidationError()
        obj[key] = val
    return obj


def _reject_nonfinite_constant(_token: str) -> Any:
    raise ProgressFileValidationError()


def parse_and_validate_progress_bytes(
    raw_bytes: bytes,
    *,
    expected_version: int = 1,
    expected_game_id: str = "baitscribe-soc-detective",
    max_bytes: int = 16 * 1024,
) -> ValidatedImportPlan:
    """Parse raw UTF-8 JSON bytes strictly and validate every Phase 13 invariant."""
    if not raw_bytes:
        raise ProgressFileValidationError()
    if len(raw_bytes) > max_bytes:
        raise ProgressFileValidationError(_GENERIC_SIZE_ERROR, status_code=413)

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProgressFileValidationError() from exc

    # Reject pathologically deep nesting before json.loads to avoid RecursionError DoS.
    depth = 0
    in_str = False
    escaped = False
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in ("{", "["):
            depth += 1
            if depth > 16:
                raise ProgressFileValidationError()
        elif ch in ("}", "]"):
            depth = max(0, depth - 1)

    try:
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite_constant,
        )
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ProgressFileValidationError() from exc

    if not isinstance(data, dict):
        raise ProgressFileValidationError()

    expected_top_keys = {"format_version", "game_id", "total_xp", "levels"}
    if set(data.keys()) != expected_top_keys:
        raise ProgressFileValidationError()

    fmt_ver = data["format_version"]
    game_id = data["game_id"]
    claimed_xp = data["total_xp"]
    raw_levels = data["levels"]

    if not _is_strict_int(fmt_ver) or fmt_ver != expected_version:
        raise ProgressFileValidationError()
    if not isinstance(game_id, str) or game_id != expected_game_id:
        raise ProgressFileValidationError()
    if not _is_strict_int(claimed_xp) or claimed_xp < 0:
        raise ProgressFileValidationError()
    if not isinstance(raw_levels, list) or len(raw_levels) > TOTAL_MISSION_COUNT:
        raise ProgressFileValidationError()

    seen_ids: set[str] = set()
    completed_level_nums: set[int] = set()
    incomplete_level_nums: set[int] = set()
    max_possible_xp_from_completed = 0
    expected_item_keys = {"mission_id", "completed", "best_stars", "hints_used"}
    validated_entries: list[dict[str, Any]] = []

    for item in raw_levels:
        if not isinstance(item, dict) or set(item.keys()) != expected_item_keys:
            raise ProgressFileValidationError()

        mid = item["mission_id"]
        completed = item["completed"]
        best_stars = item["best_stars"]
        hints_used = item["hints_used"]

        if not isinstance(mid, str) or mid in seen_ids:
            raise ProgressFileValidationError()
        mission = get_mission_definition(mid)
        if mission is None:
            raise ProgressFileValidationError()
        seen_ids.add(mid)

        if not isinstance(completed, bool):
            raise ProgressFileValidationError()
        if not _is_strict_int(best_stars) or best_stars < 0 or best_stars > 3:
            raise ProgressFileValidationError()
        if not _is_strict_int(hints_used) or hints_used < 0 or hints_used > 3:
            raise ProgressFileValidationError()
        if not completed and best_stars > 0:
            raise ProgressFileValidationError()

        if completed:
            completed_level_nums.add(mission.level)
            max_possible_xp_from_completed += mission.xp
        else:
            incomplete_level_nums.add(mission.level)

        validated_entries.append(
            {
                "mission_id": mission.id,
                "level_number": mission.level,
                "completed": completed,
                "best_stars": best_stars,
                "hints_used": hints_used,
                "xp_value": mission.xp if completed else 0,
            }
        )

    # Completed levels must be strictly contiguous from level 1 with zero gaps.
    count_completed = len(completed_level_nums)
    expected_completed_set = set(range(1, count_completed + 1))
    if completed_level_nums != expected_completed_set:
        raise ProgressFileValidationError()

    if claimed_xp > max_possible_xp_from_completed:
        raise ProgressFileValidationError()

    validated_entries.sort(key=lambda row: row["level_number"])
    unlocked_level = min(TOTAL_MISSION_COUNT, count_completed + 1)

    return ValidatedImportPlan(
        levels=tuple(validated_entries),
        unverified_unlocked_level=unlocked_level,
        claimed_total_xp=claimed_xp,
    )


def build_progress_export(
    *,
    per_mission: dict[str, dict[str, Any]],
    unverified_by_id: dict[str, dict[str, Any]],
    format_version: int = 1,
    game_id: str = "baitscribe-soc-detective",
) -> ProgressExportFile:
    """Build portable export containing ONLY version, game ID, completed contiguous levels & XP."""
    ordered = list_raw_missions_ordered()
    export_levels: list[ProgressLevelEntry] = []
    total_xp = 0

    for mission in ordered:
        ver_row = per_mission.get(mission.id, {})
        unv_row = unverified_by_id.get(mission.id, {})
        ver_done = bool(ver_row.get("completed", False))
        unv_done = bool(unv_row.get("completed", False))

        if not (ver_done or unv_done):
            # Stop at the first gap so exports always stay valid contiguous files.
            break

        if ver_done:
            best_stars = int(ver_row.get("best_stars", 0))
            hints_used = int(ver_row.get("hints_revealed", 0))
            total_xp += int(ver_row.get("xp_awarded", mission.xp))
        else:
            best_stars = int(unv_row.get("best_stars", 0))
            hints_used = int(unv_row.get("hints_used", 0))
            total_xp += int(unv_row.get("xp_value", mission.xp))

        export_levels.append(
            ProgressLevelEntry(
                mission_id=mission.id,
                completed=True,
                best_stars=min(3, max(0, best_stars)),
                hints_used=min(3, max(0, hints_used)),
            )
        )

    return ProgressExportFile(
        format_version=format_version,
        game_id=game_id,
        total_xp=total_xp,
        levels=tuple(export_levels),
    )


def _make_act_demo_save(
    *,
    save_id: str,
    act_number: int,
    label: str,
    description: str,
    opens_level: int,
    format_version: int = 1,
    game_id: str = "baitscribe-soc-detective",
) -> DemoSaveEntry:
    ordered = list_raw_missions_ordered()
    completed_entries: list[ProgressLevelEntry] = []
    total_xp = 0
    for mission in ordered:
        if mission.level >= opens_level:
            break
        completed_entries.append(
            ProgressLevelEntry(
                mission_id=mission.id,
                completed=True,
                best_stars=0,
                hints_used=0,
            )
        )
        total_xp += mission.xp
    return DemoSaveEntry(
        id=save_id,
        act_number=act_number,
        label=label,
        description=description,
        opens_level=opens_level,
        unverified=True,
        progress_file=ProgressExportFile(
            format_version=format_version,
            game_id=game_id,
            total_xp=total_xp,
            levels=tuple(completed_entries),
        ),
    )


def build_demo_saves(
    *,
    format_version: int = 1,
    game_id: str = "baitscribe-soc-detective",
) -> tuple[DemoSaveEntry, ...]:
    """Return built-in valid unverified demo saves opening each Act's starting level."""
    specs = (
        (
            "act-1-start",
            1,
            "Act I Demo Save — Foundations (Level 1)",
            "Starts fresh at Level 1 with zero completed levels (unverified demo save).",
            1,
        ),
        (
            "act-2-recon",
            2,
            "Act II Demo Save — Recon & Brute Force (Level 11)",
            "Marks Levels 1-10 complete as UNVERIFIED to jump straight into Act II (opens Level 11).",
            11,
        ),
        (
            "act-3-web-cloud",
            3,
            "Act III Demo Save — Web, API & Cloud (Level 21)",
            "Marks Levels 1-20 complete as UNVERIFIED to jump straight into Act III (opens Level 21).",
            21,
        ),
        (
            "act-4-timelines-ai",
            4,
            "Act IV Demo Save — Timelines & AI Security (Level 31)",
            "Marks Levels 1-30 complete as UNVERIFIED to jump straight into Act IV (opens Level 31).",
            31,
        ),
        (
            "act-5-master-verdicts",
            5,
            "Act V Demo Save — Forensics & Final Verdicts (Level 41)",
            "Marks Levels 1-40 complete as UNVERIFIED to jump straight into Act V (opens Level 41).",
            41,
        ),
    )
    return tuple(
        _make_act_demo_save(
            save_id=sid,
            act_number=act_num,
            label=lbl,
            description=desc,
            opens_level=opens,
            format_version=format_version,
            game_id=game_id,
        )
        for sid, act_num, lbl, desc, opens in specs
    )
