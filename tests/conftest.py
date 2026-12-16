"""The suite is offline, whatever the shell has set for a live demo."""

import pytest


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.delenv("STEWARD_GATEWAY_URL", raising=False)
    monkeypatch.delenv("STEWARD_LIVE", raising=False)
