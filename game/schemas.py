"""Pydantic schemas and session records for BaitScribe SOC Detective (Phases 10-12)."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

QuestionType = Literal["text", "number", "choice", "ordered_list"]


class GuestCapacityReachedError(RuntimeError):
    """Raised when active non-expired guest sessions reach configured limit."""


_SAFE_LOG_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_COMMAND_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
_SAFE_MISSION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{2,63}$")


class MissionHint(BaseModel):
    """Static progressive hint tier (1 to 3)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tier: Literal[1, 2, 3]
    text: str = Field(..., min_length=1, max_length=512)


class ChoicePrompt(BaseModel):
    """One sub-question inside a multi-part choice mission (e.g., Level 8 verdict)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    prompt: str = Field(..., min_length=5, max_length=300)
    options: tuple[str, ...] = Field(..., min_length=2, max_length=8)


class MissionDefinition(BaseModel):
    """Validated backend mission definition (strictly free of answer keys)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(..., min_length=3, max_length=64)
    level: int = Field(..., ge=1, le=100)
    title: str = Field(..., min_length=3, max_length=120)
    story: str = Field(..., min_length=10, max_length=2000)
    task: str = Field(..., min_length=10, max_length=1200)
    question_type: QuestionType
    choices: tuple[str, ...] | None = None
    choice_questions: tuple[ChoicePrompt, ...] | None = None
    allowed_files: tuple[str, ...] = Field(..., min_length=1, max_length=20)
    allowed_commands: tuple[str, ...] = Field(..., min_length=1, max_length=20)
    hints: tuple[MissionHint, ...] = Field(default=(), max_length=3)
    xp: int = Field(..., ge=0, le=5000)
    what_you_learned: str = Field(
        default="Correlate log timestamps, HTTP status codes, and signatures carefully.",
        min_length=10,
        max_length=1000,
    )
    seed: int = Field(..., ge=1, le=2_147_483_647)

    @field_validator("id")
    @classmethod
    def validate_id(cls, value: str) -> str:
        if not _SAFE_MISSION_ID_RE.fullmatch(value):
            raise ValueError("Mission ID must match ^[a-z0-9][a-z0-9_-]{2,63}$.")
        return value

    @field_validator("allowed_files")
    @classmethod
    def validate_allowed_files(cls, files: tuple[str, ...]) -> tuple[str, ...]:
        for name in files:
            if ".." in name or not _SAFE_LOG_FILENAME_RE.fullmatch(name):
                raise ValueError(f"Unsafe log filename in allowed_files: {name!r}")
        return files

    @field_validator("allowed_commands")
    @classmethod
    def validate_allowed_commands(cls, cmds: tuple[str, ...]) -> tuple[str, ...]:
        for cmd in cmds:
            if not _SAFE_COMMAND_RE.fullmatch(cmd):
                raise ValueError(f"Invalid command name in allowed_commands: {cmd!r}")
        return cmds

    @field_validator("hints")
    @classmethod
    def validate_hints_tiers(cls, hints: tuple[MissionHint, ...]) -> tuple[MissionHint, ...]:
        if hints:
            tiers = [h.tier for h in hints]
            if tiers != list(range(1, len(hints) + 1)):
                raise ValueError("Mission hints must use sequential tiers starting at 1.")
        return hints

    @model_validator(mode="after")
    def validate_choices_for_type(self) -> "MissionDefinition":
        if self.question_type == "choice":
            has_single = bool(self.choices and len(self.choices) >= 2)
            has_multi = bool(self.choice_questions and len(self.choice_questions) >= 2)
            if has_single == has_multi:
                raise ValueError(
                    "Choice missions must define either choices (>=2) or choice_questions (>=2), not both."
                )
        else:
            if self.choices is not None or self.choice_questions is not None:
                raise ValueError("choices and choice_questions are only valid for question_type='choice'.")
        return self


class PublicMissionInfo(BaseModel):
    """Sanitized public mission metadata returned over the API (locked levels redact details)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    level: int
    title: str
    unlocked: bool = True
    completed: bool = False
    unverified_completed: bool = False
    is_unverified: bool = False
    best_stars: int = 0
    unverified_best_stars: int = 0
    xp_reward: int = 0
    hints_revealed: int = 0
    total_hints: int = 3
    terminal_commands_used: int = 0
    terminal_command_limit: int = 150
    story: str | None = None
    task: str | None = None
    question_type: QuestionType | None = None
    choices: tuple[str, ...] | None = None
    choice_questions: tuple[ChoicePrompt, ...] | None = None
    allowed_files: tuple[str, ...] = ()
    allowed_commands: tuple[str, ...] = ()


class GuestSession(BaseModel):
    """Validated guest session state retrieved from SQLite via hashed cookie."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_hash: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime


class GuestSessionCreateResponse(BaseModel):
    """Public response for POST /game/session (never leaks token or hash)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["active"] = "active"
    created_at_utc: datetime
    expires_at_utc: datetime


class GuestSessionStatusResponse(BaseModel):
    """Public response for GET /game/session."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["active"] = "active"
    created_at_utc: datetime
    last_seen_at_utc: datetime
    expires_at_utc: datetime


class GuestSessionDeleteResponse(BaseModel):
    """Public response for DELETE /game/session."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["deleted"] = "deleted"
    session_erased: bool = True


class AnswerSubmitRequest(BaseModel):
    """Payload accepted by POST /game/answer."""

    model_config = ConfigDict(extra="forbid")

    mission_id: str = Field(..., min_length=3, max_length=64)
    answer: Any


class AnswerSubmitResponse(BaseModel):
    """Consistent response shape from POST /game/answer (never returns expected answers)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mission_id: str
    result: Literal["correct", "incorrect"]
    xp_earned: int = 0
    total_xp: int = 0
    stars_earned: int = 0
    what_you_learned: str | None = None
    next_unlocked_level: int | None = None


class HintRequest(BaseModel):
    """Payload accepted by POST /game/hint."""

    model_config = ConfigDict(extra="forbid")

    mission_id: str = Field(..., min_length=3, max_length=64)


class HintResponse(BaseModel):
    """Progressive single-tier hint response from POST /game/hint."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mission_id: str
    tier: Literal[1, 2, 3] | None = None
    hint: str | None = None
    hints_revealed: int
    total_hints: int = 3
    remaining_hints: int
    all_hints_revealed: bool


class MissionProgressEntry(BaseModel):
    """Per-level progression summary keeping verified and unverified fields separate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mission_id: str
    level: int
    title: str
    unlocked: bool
    completed: bool
    unverified_completed: bool = False
    xp_awarded: int
    unverified_xp: int = 0
    xp_reward: int
    best_stars: int
    unverified_best_stars: int = 0
    wrong_attempts: int
    hints_revealed: int
    unverified_hints_used: int = 0
    terminal_commands_used: int
    terminal_command_limit: int = 150
    revealed_hints: tuple[MissionHint, ...] = ()
    what_you_learned: str | None = None
    first_completed_at_utc: datetime | None = None


class GameProgressResponse(BaseModel):
    """Safe guest progression dashboard keeping verified and unverified totals separate."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    current_unlocked_level: int
    verified_unlocked_level: int = 1
    unverified_unlocked_level: int = 1
    total_xp: int
    verified_total_xp: int = 0
    unverified_total_xp: int = 0
    max_possible_xp: int
    completed_levels: tuple[int, ...]
    unverified_completed_levels: tuple[int, ...] = ()
    completed_count: int
    unverified_completed_count: int = 0
    total_levels: int
    total_stars: int
    unverified_total_stars: int = 0
    max_stars: int
    has_unverified_progress: bool = False
    terminal_max_commands_per_mission: int = 150
    levels: tuple[MissionProgressEntry, ...]


class ProgressLevelEntry(BaseModel):
    """Single level entry inside an exportable/importable progress JSON file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mission_id: str = Field(..., min_length=3, max_length=64)
    completed: bool
    best_stars: int = Field(..., ge=0, le=3)
    hints_used: int = Field(..., ge=0, le=3)


class ProgressExportFile(BaseModel):
    """Portable progress JSON (no session ID, cookie, hash, timestamps, answers, or commands)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    format_version: int
    game_id: str
    total_xp: int = Field(..., ge=0)
    levels: tuple[ProgressLevelEntry, ...]


class ProgressImportResponse(BaseModel):
    """Response returned after validating and saving an unverified progress file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["imported"] = "imported"
    verification_status: Literal["unverified"] = "unverified"
    imported_levels_count: int
    skipped_verified_count: int
    unverified_unlocked_level: int
    effective_unlocked_level: int
    verified_total_xp: int
    unverified_total_xp: int
    notice: str


class DemoSaveEntry(BaseModel):
    """Built-in act starter save that passes the exact same POST /game/import validation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    act_number: int
    label: str
    description: str
    opens_level: int
    unverified: Literal[True] = True
    progress_file: ProgressExportFile


class DemoSavesResponse(BaseModel):
    """List of built-in unverified demo saves for presenter jump-ahead."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    notice: str
    saves: tuple[DemoSaveEntry, ...]


# --- Game 2: Kali Linux Lab Schemas ---


class KaliPublicLevelInfo(BaseModel):
    """Answer-free Kali Lab level descriptor (locked levels redact story/task/hints)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str
    level: int
    tier: Literal["Beginner", "Intermediate", "Advanced", "Expert", "Master"]
    title: str
    challenge_type: Literal["password_gate", "output_match", "command_puzzle"] | None = None
    unlocked: bool
    completed: bool = False
    xp_reward: int
    xp_awarded: int = 0
    best_stars: int = 0
    wrong_attempts: int = 0
    hints_revealed: int = 0
    total_hints: int = 3
    commands_used: int = 0
    story: str | None = None
    task: str | None = None
    recommended_commands: tuple[str, ...] = ()
    revealed_hints: tuple[MissionHint, ...] = ()
    what_you_learned: str | None = None


class KaliLevelsResponse(BaseModel):
    """All 16 Kali Lab levels plus guest summary stats."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    current_unlocked_level: int
    total_xp: int
    max_possible_xp: int
    completed_count: int
    total_levels: int
    total_stars: int
    max_stars: int
    total_wrong_attempts: int = 0
    total_hints_used: int = 0
    total_commands_run: int = 0
    levels: tuple[KaliPublicLevelInfo, ...]


class KaliTerminalRequest(BaseModel):
    """Request payload for executing a simulated Kali command inside one level."""

    model_config = ConfigDict(extra="forbid")

    level_id: str = Field(..., min_length=3, max_length=64)
    command: str = Field(..., min_length=1, max_length=256)
    cwd: str = Field(default="/home/kali", max_length=128)
    is_root: bool = False


class KaliTerminalResponse(BaseModel):
    """Simulated Kali terminal response carrying updated sandbox cwd and root state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    output: str
    truncated: bool
    ok: bool
    cwd: str
    is_root: bool


class KaliLevelIdRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level_id: str = Field(..., min_length=3, max_length=64)


class KaliSubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    level_id: str = Field(..., min_length=3, max_length=64)
    answer: str = Field(..., min_length=1, max_length=256)


class KaliSubmitResponse(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    level_id: str
    result: Literal["correct", "incorrect"]
    xp_earned: int
    total_xp: int
    stars_earned: int
    what_you_learned: str | None = None
    next_unlocked_level: int | None = None


class TerminalExecuteRequest(BaseModel):
    """Payload accepted by POST /game/terminal."""

    model_config = ConfigDict(extra="forbid")

    mission_id: str = Field(..., min_length=3, max_length=64)
    command: str = Field(..., min_length=1, max_length=256)


class TerminalExecuteResponse(BaseModel):
    """Strict output envelope for simulated terminal commands."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    output: str
    truncated: bool
    ok: bool


# --- Phase 14: Optional AI Hints & Learning Links Schemas ---


class AiHintStatusResponse(BaseModel):
    """Non-secret status of owner BYOK setup and guest-session hint consent/quotas."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    available: bool
    provider_label: str | None = None
    model: str | None = None
    guest_consent_accepted: bool = False
    per_mission_limit: int = 10
    per_mission_per_minute_limit: int = 3
    per_session_limit: int = 40
    used_in_session: int = 0
    mission_usage: dict[str, int] = Field(default_factory=dict)
    static_hints_notice: str = (
        "Static 3-tier hints always work offline without any API key or network request."
    )


class AiHintConsentRequest(BaseModel):
    """Explicit server-persisted guest consent click before sending first AI hint."""

    model_config = ConfigDict(extra="forbid")

    accepted: Literal[True]


class AiHintConsentResponse(BaseModel):
    """Safe confirmation of guest-session AI hint consent."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    guest_consent_accepted: bool
    notice: str


class AiHintRequest(BaseModel):
    """Payload accepted by POST /game/ai-hint (strict <=300 char question limit)."""

    model_config = ConfigDict(extra="forbid")

    mission_id: str = Field(..., min_length=3, max_length=64)
    question: str = Field(..., min_length=1, max_length=300)


class AiHintResponse(BaseModel):
    """Plain-text AI coaching hint response (zero raw keys, answers, or options)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mission_id: str
    ok: bool
    fallback_used: bool
    label: str
    provider_label: str | None = None
    model: str | None = None
    hint: str
    notice: str
    used_for_mission: int = 0
    remaining_for_mission: int = 10
    used_in_session: int = 0
    remaining_in_session: int = 40


class LiveExampleCard(BaseModel):
    """Sanitized real honeypot detection summary shown as a 'See It Live' example."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    detection_id: str
    detection_type: str
    mitre_id: str
    mitre_name: str
    mitre_tactic: str
    severity: str
    heuristic_score: float
    event_count: int
    created_at_utc: datetime
    summary: str
    sanitized_evidence_preview: str


class MissionLiveExamplesResponse(BaseModel):
    """'See It Live' educational link response scoped cleanly against mission spoilers."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    mission_id: str
    unlocked_for_live: bool
    spoiler_protected: bool = False
    topic_label: str
    detection_types: tuple[str, ...] = ()
    mitre_id: str | None = None
    bridge_note: str = ""
    how_to_try_locally: str = ""
    notice: str
    examples: tuple[LiveExampleCard, ...] = ()
