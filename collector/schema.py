"""Validated event schema for SentinelCloud.

All attacker-supplied fields (raw_input, session_id, metadata) are treated as
untrusted data: strictly typed, size-bounded, and never evaluated or executed.
"""

import math
import re
from datetime import datetime, timezone
from enum import Enum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator

MAX_RAW_INPUT_BYTES = 4096
MAX_METADATA_KEYS = 32
MAX_METADATA_VALUE_BYTES = 512

_METADATA_KEY_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")

MetadataScalar = str | int | float | bool | None


class ServiceName(str, Enum):
    """Allowed SentinelCloud honeypot or system event sources."""

    SSH = "ssh"
    TELNET = "telnet"
    HTTP_LOGIN = "http_login"
    API = "api"
    SYSTEM = "system"


class SentinelEvent(BaseModel):
    """Normalized, immutable representation of a single captured event."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(
        default_factory=lambda: str(uuid4()),
        min_length=1,
        max_length=64,
        pattern=r"^[a-zA-Z0-9_-]{1,64}$",
        description="Unique event identifier.",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timezone-aware UTC timestamp.",
    )
    source_ip: IPvAnyAddress = Field(
        ...,
        description="Validated IPv4 or IPv6 source address.",
    )
    service: ServiceName = Field(
        ...,
        description="Honeypot service that captured the event.",
    )
    event_type: str = Field(
        ...,
        min_length=1,
        max_length=64,
        pattern=r"^[a-z0-9][a-z0-9_.-]{0,63}$",
        description="Normalized lowercase event classification slug.",
    )
    session_id: str = Field(
        ...,
        min_length=1,
        max_length=128,
        pattern=r"^[a-zA-Z0-9._:-]{1,128}$",
        description="Safe session identifier without whitespace or path traversal.",
    )
    raw_input: str = Field(
        default="",
        description="Untrusted attacker input captured as inert UTF-8 text (max 4096 bytes).",
    )
    metadata: dict[str, MetadataScalar] = Field(
        default_factory=dict,
        description="Bounded flat key-value metadata (scalar values only).",
    )

    @field_validator("timestamp")
    @classmethod
    def ensure_utc_timestamp(cls, value: datetime) -> datetime:
        """Require timezone-aware datetimes and normalize any offset to UTC."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware (UTC).")
        return value.astimezone(timezone.utc)

    @field_validator("session_id")
    @classmethod
    def reject_path_traversal(cls, value: str) -> str:
        """Block '..' sequences so session IDs are safe in logs or filenames."""
        if ".." in value:
            raise ValueError("session_id must not contain '..'.")
        return value

    @field_validator("raw_input")
    @classmethod
    def validate_untrusted_raw_input(cls, value: str) -> str:
        """Reject NUL bytes and cap untrusted input to MAX_RAW_INPUT_BYTES UTF-8 bytes."""
        if "\x00" in value:
            raise ValueError("raw_input must not contain NUL bytes.")
        byte_len = len(value.encode("utf-8"))
        if byte_len > MAX_RAW_INPUT_BYTES:
            raise ValueError(
                f"raw_input exceeds maximum size of {MAX_RAW_INPUT_BYTES} bytes (got {byte_len})."
            )
        return value

    @field_validator("metadata")
    @classmethod
    def validate_metadata_bounds(
        cls, value: dict[str, MetadataScalar]
    ) -> dict[str, MetadataScalar]:
        """Bound metadata key count, key format, and scalar value size."""
        if len(value) > MAX_METADATA_KEYS:
            raise ValueError(
                f"metadata exceeds maximum of {MAX_METADATA_KEYS} keys."
            )
        for key, item in value.items():
            if not _METADATA_KEY_RE.match(key):
                raise ValueError(f"Invalid metadata key format: {key!r}")
            if isinstance(item, str):
                if "\x00" in item:
                    raise ValueError(
                        f"Metadata value for {key!r} must not contain NUL bytes."
                    )
                if len(item.encode("utf-8")) > MAX_METADATA_VALUE_BYTES:
                    raise ValueError(
                        f"Metadata string for {key!r} exceeds {MAX_METADATA_VALUE_BYTES} bytes."
                    )
            elif isinstance(item, float) and not math.isfinite(item):
                raise ValueError(f"Metadata float for {key!r} must be finite.")
        return value
