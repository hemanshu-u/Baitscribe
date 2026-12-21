"""Tests for central SentinelCloud configuration guardrails."""

import pytest
from pydantic import ValidationError

from config import DummyAccount, SentinelSettings


def test_default_settings_are_loopback_and_dummy_only() -> None:
    """Default configuration binds strictly to 127.0.0.1 and uses dummy accounts only."""
    settings = SentinelSettings(_env_file=None)

    assert settings.bind_host == "127.0.0.1"
    assert settings.dummy_credentials_only is True
    assert len(settings.dummy_accounts) >= 1
    assert settings.ollama_enabled is False


@pytest.mark.parametrize("bad_host", ["0.0.0.0", "192.168.1.10", "localhost", "::"])
def test_non_loopback_bind_host_rejected(bad_host: str) -> None:
    """Binding outside 127.0.0.1 must fail validation."""
    with pytest.raises(ValidationError, match="127.0.0.1"):
        SentinelSettings(_env_file=None, bind_host=bad_host)


def test_disabling_dummy_credentials_only_rejected() -> None:
    """dummy_credentials_only cannot be turned off."""
    with pytest.raises(ValidationError, match="dummy_credentials_only"):
        SentinelSettings(_env_file=None, dummy_credentials_only=False)


def test_real_secret_prefix_in_dummy_account_rejected() -> None:
    """Secret-like token prefixes are blocked even inside decoy accounts."""
    with pytest.raises(ValidationError, match="real secret prefix"):
        DummyAccount(username="admin", password="sk-live-not-allowed-here")


def test_remote_ollama_url_rejected() -> None:
    """Optional Ollama URL cannot point to remote hosts."""
    with pytest.raises(ValidationError, match="127.0.0.1"):
        SentinelSettings(_env_file=None, ollama_url="https://example.com:11434")


def test_public_summary_omits_dummy_passwords() -> None:
    """public_summary must never expose even decoy passwords."""
    settings = SentinelSettings(_env_file=None)
    summary_text = str(settings.public_summary())

    for acct in settings.dummy_accounts:
        assert acct.password not in summary_text
