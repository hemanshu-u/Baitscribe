"""Tests for the BaitScribe FastAPI /health endpoint."""

from datetime import datetime

from fastapi.testclient import TestClient

from ai_service.app import create_app
from config import SentinelSettings


def test_health_endpoint_returns_ok_and_isolation_status() -> None:
    """GET /health returns HTTP 200 with safe config metadata and no passwords."""
    settings = SentinelSettings(_env_file=None)
    client = TestClient(create_app(settings))

    response = client.get("/health")

    assert response.status_code == 200
    payload = response.json()

    assert payload["status"] == "ok"
    assert payload["app"] == "BaitScribe"
    assert payload["environment"] == "local_lab"
    assert payload["bind_host"] == "127.0.0.1"
    assert payload["dummy_credentials_only"] is True
    assert payload["dummy_account_count"] == len(settings.dummy_accounts)
    assert payload["ollama_enabled"] is False

    # Confirm timestamp_utc is a valid timezone-aware ISO datetime.
    parsed_ts = datetime.fromisoformat(payload["timestamp_utc"])
    assert parsed_ts.tzinfo is not None

    # Confirm no decoy passwords leak through /health.
    body_text = response.text
    for acct in settings.dummy_accounts:
        assert acct.password not in body_text
