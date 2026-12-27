"""Central configuration for BaitScribe.

Safety invariants enforced here:
- All listeners bind to 127.0.0.1 only (never 0.0.0.0 or public interfaces).
- Only explicitly fake dummy credentials are permitted for honeypot traps.
- Local storage paths stay inside the project workspace.
"""

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_SUSPICIOUS_SECRET_PREFIXES = ("sk-", "ghp_", "github_pat_", "AKIA", "xoxb-", "xoxp-")


class DummyAccount(BaseModel):
    """Fake credential pair used solely as a honeypot trap."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=64)
    note: str = Field(default="Fake decoy account for lab trap only", max_length=128)

    @field_validator("password")
    @classmethod
    def reject_real_secret_patterns(cls, value: str) -> str:
        """Guard against accidentally placing real API keys or tokens in decoy accounts."""
        for prefix in _SUSPICIOUS_SECRET_PREFIXES:
            if value.startswith(prefix):
                raise ValueError(
                    f"Credential looks like a real secret prefix ({prefix}); only dummy trap values are allowed."
                )
        return value


class DetectionThresholds(BaseModel):
    """Configurable rule thresholds for Phase 4 heuristic detection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    analysis_window_minutes: int = Field(default=15, ge=1, le=1440)
    brute_force_min_attempts: int = Field(default=3, ge=2, le=1000)
    brute_force_fast_gap_seconds: float = Field(default=5.0, gt=0.0, le=300.0)
    credential_stuffing_min_unique_users: int = Field(default=3, ge=2, le=500)
    scanning_min_unique_paths: int = Field(default=4, ge=2, le=500)
    suspicious_upload_min_bytes: int = Field(default=4096, ge=1, le=10 * 1024 * 1024)
    max_evidence_events: int = Field(default=100, ge=1, le=500)


class AlertingConfig(BaseModel):
    """Configurable alerting, rate-limiting, and optional webhook settings."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    alert_severities: tuple[Literal["low", "medium", "high", "critical"], ...] = (
        "high",
        "critical",
    )
    alert_escalation_min_delta: int = Field(default=10, ge=1, le=1000)
    alert_cooldown_seconds: int = Field(default=60, ge=0, le=86400)
    alert_rate_window_minutes: int = Field(default=15, ge=1, le=1440)
    max_alerts_per_ip_per_window: int = Field(default=5, ge=1, le=500)
    webhook_enabled: bool = False
    webhook_url: str = ""
    webhook_timeout_seconds: float = Field(default=2.0, gt=0.1, le=30.0)

    @field_validator("webhook_url")
    @classmethod
    def validate_webhook_url(cls, value: str) -> str:
        """Allow empty string when disabled, or http/https URL when set."""
        stripped = value.strip()
        if not stripped:
            return ""
        parsed = urlparse(stripped)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("webhook_url must be empty or a valid http/https URL.")
        return stripped


class GameSettings(BaseModel):
    """Configurable guest session, cap, and answer-checking limits for SOC Detective."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    cookie_name: str = Field(default="baitscribe_guest", pattern=r"^[A-Za-z0-9_]{3,64}$")
    cookie_secure: bool = False
    session_ttl_hours: float = Field(default=24.0, gt=0.0, le=720.0)
    max_active_guests: int = Field(default=200, ge=1, le=10000)
    session_create_rate_limit_per_minute: int = Field(default=10, ge=1, le=600)
    session_create_window_seconds: int = Field(default=60, ge=1, le=3600)
    answer_max_attempts_per_minute: int = Field(default=10, ge=1, le=120)
    answer_window_seconds: int = Field(default=60, ge=1, le=3600)
    max_answer_chars: int = Field(default=256, ge=8, le=1024)
    max_list_answer_items: int = Field(default=20, ge=1, le=100)
    answer_check_min_duration_ms: float = Field(default=15.0, ge=0.0, le=500.0)

    # Phase 11 simulated terminal safety, output, and abuse limits.
    terminal_max_command_chars: int = Field(default=256, ge=16, le=1024)
    terminal_max_args_per_stage: int = Field(default=16, ge=2, le=64)
    terminal_max_total_args: int = Field(default=32, ge=4, le=128)
    terminal_max_pipes: int = Field(default=3, ge=0, le=10)
    terminal_max_lines_read: int = Field(default=500, ge=1, le=5000)
    terminal_max_sort_bytes: int = Field(default=65536, ge=256, le=1024 * 1024)
    terminal_max_output_lines: int = Field(default=80, ge=1, le=1000)
    terminal_max_output_bytes: int = Field(default=8192, ge=64, le=65536)
    terminal_max_commands_per_minute: int = Field(default=30, ge=1, le=600)
    terminal_max_commands_per_mission: int = Field(default=150, ge=1, le=5000)
    terminal_max_total_commands_per_session: int = Field(default=8000, ge=1, le=50000)
    terminal_window_seconds: int = Field(default=60, ge=1, le=3600)
    terminal_timeout_ms: float = Field(default=250.0, ge=10.0, le=5000.0)

    # Phase 13 progress file export/import safety and rate limits.
    progress_format_version: int = Field(default=1, ge=1, le=10)
    progress_game_id: str = Field(
        default="baitscribe-soc-detective", pattern=r"^[a-z0-9-]{3,64}$"
    )
    progress_max_import_bytes: int = Field(default=16 * 1024, ge=1024, le=64 * 1024)
    progress_export_rate_limit_per_minute: int = Field(default=10, ge=1, le=120)
    progress_import_rate_limit_per_minute: int = Field(default=10, ge=1, le=120)
    progress_transfer_window_seconds: int = Field(default=60, ge=1, le=3600)

    # Phase 14 optional BYOK AI hint safety, quota, and length limits.
    ai_hint_max_question_chars: int = Field(default=300, ge=32, le=500)
    ai_hint_max_reply_chars: int = Field(default=550, ge=100, le=1200)
    ai_hint_max_per_mission_per_minute: int = Field(default=3, ge=1, le=30)
    ai_hint_max_per_mission: int = Field(default=10, ge=1, le=100)
    ai_hint_max_per_session: int = Field(default=40, ge=1, le=500)
    ai_hint_window_seconds: int = Field(default=60, ge=1, le=3600)


DEFAULT_DUMMY_ACCOUNTS: tuple[DummyAccount, ...] = (
    DummyAccount(
        username="admin",
        password="decoy-admin-pass-not-real",
        note="Decoy cloud admin credential for HTTP/SSH trap",
    ),
    DummyAccount(
        username="root",
        password="decoy-root-pass-not-real",
        note="Decoy root credential for SSH/Telnet trap",
    ),
    DummyAccount(
        username="guest",
        password="decoy-guest-pass-not-real",
        note="Decoy low-privilege credential for lab simulation",
    ),
)


class SentinelSettings(BaseSettings):
    """Validated central settings for the local BaitScribe lab."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    app_name: str = "BaitScribe"
    version: str = "0.1.0"
    environment: Literal["local_lab"] = "local_lab"

    # Network isolation: loopback only.
    bind_host: str = "127.0.0.1"
    api_port: int = 8000
    dashboard_port: int = 5173
    ssh_honeypot_port: int = 2222
    telnet_honeypot_port: int = 2323
    http_honeypot_port: int = 8080
    api_honeypot_port: int = 8081

    # Phase 6 API security headers.
    required_csrf_header_name: str = "X-Sentinel-Request"
    required_csrf_header_value: str = "1"

    # Local paths (SQLite + file-based logs/reports).
    logs_dir: Path = Path("logs")
    events_log_filename: str = "events.jsonl"
    sqlite_db_path: Path = Path("storage/sentinelcloud.db")
    sample_logs_dir: Path = Path("sample_logs")
    sample_reports_dir: Path = Path("sample_reports")

    # Untrusted payload and service safety limits.
    max_raw_input_bytes: int = 4096
    max_log_file_bytes: int = 5 * 1024 * 1024
    max_log_backups: int = 3
    max_ssh_connections: int = 16
    ssh_session_timeout_seconds: int = 60
    ssh_max_auth_attempts: int = 6
    ssh_max_commands_per_session: int = 50
    max_http_connections: int = 32
    max_http_request_bytes: int = 16 * 1024
    max_upload_bytes: int = 256 * 1024
    http_keepalive_timeout_seconds: int = 15

    # Optional local-only Ollama integration (disabled by default).
    ollama_enabled: bool = False
    ollama_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "llama3.2:3b"
    llm_timeout_seconds: float = 5.0
    max_llm_evidence_chars: int = 1500

    # Optional BYOK cloud summary limits (keys stored strictly in backend RAM, never on disk).
    byok_enabled_by_default: bool = False
    byok_timeout_seconds: float = 12.0
    byok_max_output_tokens: int = 512
    byok_max_requests_per_minute: int = 10
    byok_max_response_bytes: int = 65536

    # Phase 4 heuristic rule thresholds.
    detection_thresholds: DetectionThresholds = DetectionThresholds()

    # Phase 5 alerting & optional webhook settings (webhook disabled by default).
    alerting: AlertingConfig = AlertingConfig()

    # Phase 10 guest-only SOC Detective learning game settings.
    game: GameSettings = GameSettings()

    # Honeypot credential safety policy.
    dummy_credentials_only: bool = True
    dummy_accounts: tuple[DummyAccount, ...] = DEFAULT_DUMMY_ACCOUNTS

    @field_validator("bind_host")
    @classmethod
    def enforce_loopback_only(cls, value: str) -> str:
        """Prevent accidental exposure on 0.0.0.0 or external network interfaces."""
        if value != "127.0.0.1":
            raise ValueError(
                "Security policy requires bind_host to be '127.0.0.1' only."
            )
        return value

    @field_validator(
        "api_port",
        "dashboard_port",
        "ssh_honeypot_port",
        "telnet_honeypot_port",
        "http_honeypot_port",
        "api_honeypot_port",
    )
    @classmethod
    def enforce_unprivileged_port(cls, value: int) -> int:
        """Require standard unprivileged TCP port numbers."""
        if not (1024 <= value <= 65535):
            raise ValueError("Ports must be unprivileged (1024-65535).")
        return value

    @field_validator("max_raw_input_bytes")
    @classmethod
    def enforce_raw_input_cap(cls, value: int) -> int:
        """Keep untrusted input bounds positive and memory-safe."""
        if not (1 <= value <= 16384):
            raise ValueError("max_raw_input_bytes must be between 1 and 16384.")
        return value

    @field_validator("max_log_file_bytes")
    @classmethod
    def enforce_log_file_cap(cls, value: int) -> int:
        """Ensure JSONL log rotation threshold stays positive and bounded."""
        if not (1024 <= value <= 50 * 1024 * 1024):
            raise ValueError("max_log_file_bytes must be between 1 KB and 50 MB.")
        return value

    @field_validator(
        "max_log_backups",
        "max_ssh_connections",
        "ssh_session_timeout_seconds",
        "ssh_max_auth_attempts",
        "ssh_max_commands_per_session",
        "max_http_connections",
        "http_keepalive_timeout_seconds",
    )
    @classmethod
    def enforce_positive_limits(cls, value: int) -> int:
        """Ensure connection, timeout, and rotation limits are strictly positive."""
        if value < 1:
            raise ValueError("Operational limits must be >= 1.")
        return value

    @field_validator("max_http_request_bytes", "max_upload_bytes")
    @classmethod
    def enforce_http_payload_caps(cls, value: int) -> int:
        """Cap HTTP request and upload body sizes to protect local memory."""
        if not (256 <= value <= 10 * 1024 * 1024):
            raise ValueError("HTTP payload limits must be between 256 bytes and 10 MB.")
        return value

    @field_validator("ollama_url")
    @classmethod
    def enforce_local_ollama_url(cls, value: str) -> str:
        """Ensure optional LLM calls never leave localhost."""
        parsed = urlparse(value)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
            raise ValueError(
                "ollama_url must use http://127.0.0.1 or http://localhost."
            )
        return value

    @field_validator("max_llm_evidence_chars")
    @classmethod
    def enforce_llm_evidence_cap(cls, value: int) -> int:
        """Limit untrusted text sent to optional local LLM."""
        if not (100 <= value <= 8000):
            raise ValueError("max_llm_evidence_chars must be between 100 and 8000.")
        return value

    @field_validator("llm_timeout_seconds", "byok_timeout_seconds")
    @classmethod
    def enforce_llm_timeout(cls, value: float) -> float:
        """Keep optional LLM timeout short and bounded."""
        if not (0.1 <= value <= 60.0):
            raise ValueError("llm timeout must be between 0.1 and 60.0 seconds.")
        return value

    @field_validator("byok_enabled_by_default")
    @classmethod
    def enforce_byok_default_off(cls, value: bool) -> bool:
        """Ensure BYOK cloud AI starts disabled by default."""
        if value is not False:
            raise ValueError("byok_enabled_by_default must remain False.")
        return value

    @field_validator("byok_max_output_tokens")
    @classmethod
    def enforce_byok_output_tokens(cls, value: int) -> int:
        """Cap BYOK output tokens tightly."""
        if not (32 <= value <= 512):
            raise ValueError("byok_max_output_tokens must be between 32 and 512.")
        return value

    @field_validator("byok_max_requests_per_minute")
    @classmethod
    def enforce_byok_rate_limit(cls, value: int) -> int:
        """Enforce positive per-minute BYOK request rate limit."""
        if not (1 <= value <= 60):
            raise ValueError("byok_max_requests_per_minute must be between 1 and 60.")
        return value

    @field_validator("dummy_credentials_only")
    @classmethod
    def enforce_dummy_credentials_policy(cls, value: bool) -> bool:
        """Disallow turning off the dummy-credentials-only policy."""
        if value is not True:
            raise ValueError("dummy_credentials_only must remain True.")
        return value

    def public_summary(self) -> dict[str, object]:
        """Return safe configuration status without exposing any credential values."""
        return {
            "environment": self.environment,
            "bind_host": self.bind_host,
            "api_port": self.api_port,
            "honeypot_ports": {
                "ssh": self.ssh_honeypot_port,
                "telnet": self.telnet_honeypot_port,
                "http_login": self.http_honeypot_port,
                "api": self.api_honeypot_port,
            },
            "logs_dir": str(self.logs_dir),
            "dummy_credentials_only": self.dummy_credentials_only,
            "dummy_account_count": len(self.dummy_accounts),
            "max_raw_input_bytes": self.max_raw_input_bytes,
            "ollama_enabled": self.ollama_enabled,
            "byok_default_off": not self.byok_enabled_by_default,
            "game_session_ttl_hours": self.game.session_ttl_hours,
            "game_max_active_guests": self.game.max_active_guests,
        }


@lru_cache(maxsize=1)
def get_settings() -> SentinelSettings:
    """Return a cached SentinelSettings instance."""
    return SentinelSettings()
