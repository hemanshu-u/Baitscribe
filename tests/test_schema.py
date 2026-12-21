"""Tests for the validated SentinelEvent Pydantic schema."""

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from collector.schema import (
    MAX_METADATA_KEYS,
    MAX_METADATA_VALUE_BYTES,
    MAX_RAW_INPUT_BYTES,
    SentinelEvent,
    ServiceName,
)


def test_valid_event_defaults_and_json_serialization() -> None:
    """Valid event generates UUID event_id, UTC timestamp, and clean JSON output."""
    event = SentinelEvent(
        source_ip="127.0.0.1",
        service=ServiceName.SSH,
        event_type="command_exec",
        session_id="sess-ssh-001",
        raw_input="whoami; cat /etc/passwd",
        metadata={"username": "root", "attempt": 1, "accepted": False},
    )

    assert len(event.event_id) >= 32
    assert event.timestamp.tzinfo == timezone.utc
    assert str(event.source_ip) == "127.0.0.1"
    assert event.service is ServiceName.SSH
    assert event.raw_input == "whoami; cat /etc/passwd"

    dumped = event.model_dump(mode="json")
    assert dumped["source_ip"] == "127.0.0.1"
    assert dumped["service"] == "ssh"


def test_ipv6_and_timezone_offset_normalized_to_utc() -> None:
    """Offset-aware timestamps convert to UTC and IPv6 addresses validate cleanly."""
    ist_tz = timezone(timedelta(hours=5, minutes=30))
    local_time = datetime(2026, 12, 21, 14, 30, 0, tzinfo=ist_tz)

    event = SentinelEvent(
        timestamp=local_time,
        source_ip="::1",
        service="http_login",
        event_type="login_attempt",
        session_id="http_01",
        raw_input="POST /login",
    )

    assert event.timestamp.tzinfo == timezone.utc
    assert event.timestamp.hour == 9
    assert event.timestamp.minute == 0
    assert str(event.source_ip) == "::1"


def test_naive_timestamp_rejected() -> None:
    """Naive datetimes without timezone info must be rejected."""
    with pytest.raises(ValidationError, match="timezone-aware"):
        SentinelEvent(
            timestamp=datetime(2026, 12, 21, 12, 0, 0),
            source_ip="127.0.0.1",
            service="api",
            event_type="http_request",
            session_id="sess-1",
        )


@pytest.mark.parametrize(
    "bad_ip",
    ["not-an-ip", "999.999.999.999", "127.0.0.1; rm -rf /", ""],
)
def test_invalid_source_ip_rejected(bad_ip: str) -> None:
    """Malformed or injection-like IP values must be rejected."""
    with pytest.raises(ValidationError):
        SentinelEvent(
            source_ip=bad_ip,
            service="ssh",
            event_type="login_attempt",
            session_id="sess-1",
        )


def test_invalid_service_rejected() -> None:
    """Unknown service names are rejected."""
    with pytest.raises(ValidationError):
        SentinelEvent(
            source_ip="127.0.0.1",
            service="unknown_rdp",
            event_type="login_attempt",
            session_id="sess-1",
        )


@pytest.mark.parametrize(
    "bad_session",
    ["../etc/passwd", "sess..1", "bad session", "sess\nid", ""],
)
def test_unsafe_session_id_rejected(bad_session: str) -> None:
    """Session IDs containing traversal, spaces, or newlines are rejected."""
    with pytest.raises(ValidationError):
        SentinelEvent(
            source_ip="127.0.0.1",
            service="api",
            event_type="http_request",
            session_id=bad_session,
        )


def test_raw_input_byte_limit_and_nul_rejected() -> None:
    """raw_input enforces MAX_RAW_INPUT_BYTES in UTF-8 bytes and rejects NUL bytes."""
    exact_limit = "A" * MAX_RAW_INPUT_BYTES
    ok_event = SentinelEvent(
        source_ip="127.0.0.1",
        service="api",
        event_type="payload_probe",
        session_id="sess-ok",
        raw_input=exact_limit,
    )
    assert len(ok_event.raw_input) == MAX_RAW_INPUT_BYTES

    with pytest.raises(ValidationError, match="maximum size"):
        SentinelEvent(
            source_ip="127.0.0.1",
            service="api",
            event_type="payload_probe",
            session_id="sess-too-big",
            raw_input="A" * (MAX_RAW_INPUT_BYTES + 1),
        )

    # Multi-byte UTF-8 characters (4 bytes each) must respect byte limit, not char count.
    with pytest.raises(ValidationError, match="maximum size"):
        SentinelEvent(
            source_ip="127.0.0.1",
            service="api",
            event_type="payload_probe",
            session_id="sess-multibyte",
            raw_input="\U0001f680" * ((MAX_RAW_INPUT_BYTES // 4) + 1),
        )

    with pytest.raises(ValidationError, match="NUL"):
        SentinelEvent(
            source_ip="127.0.0.1",
            service="ssh",
            event_type="command_exec",
            session_id="sess-nul",
            raw_input="ls\x00whoami",
        )


def test_untrusted_payloads_stored_inert_and_extra_fields_forbidden() -> None:
    """Shell/SQL/XSS payloads remain inert text; unknown fields and mutation fail."""
    payload = "$(id); DROP TABLE users; <script>alert(1)</script>"
    event = SentinelEvent(
        source_ip="127.0.0.1",
        service="http_login",
        event_type="sqli_probe",
        session_id="sess-inert",
        raw_input=payload,
    )
    assert event.raw_input == payload

    with pytest.raises(ValidationError):
        event.raw_input = "tampered"  # type: ignore[misc]

    with pytest.raises(ValidationError):
        SentinelEvent(
            source_ip="127.0.0.1",
            service="api",
            event_type="http_request",
            session_id="sess-extra",
            unexpected_field="nope",  # type: ignore[call-arg]
        )


def test_metadata_bounds_enforced() -> None:
    """Nested dicts, too many keys, or oversized string values are rejected."""
    with pytest.raises(ValidationError):
        SentinelEvent(
            source_ip="127.0.0.1",
            service="api",
            event_type="http_request",
            session_id="sess-nested",
            metadata={"nested": {"evil": "dict"}},  # type: ignore[dict-item]
        )

    too_many = {f"k{i}": i for i in range(MAX_METADATA_KEYS + 1)}
    with pytest.raises(ValidationError, match="maximum"):
        SentinelEvent(
            source_ip="127.0.0.1",
            service="api",
            event_type="http_request",
            session_id="sess-keys",
            metadata=too_many,
        )

    with pytest.raises(ValidationError, match="exceeds"):
        SentinelEvent(
            source_ip="127.0.0.1",
            service="api",
            event_type="http_request",
            session_id="sess-val",
            metadata={"ua": "x" * (MAX_METADATA_VALUE_BYTES + 1)},
        )
