"""The suite is offline, whatever the shell has set for a live demo."""

import os

import pytest

# Some test modules load findings when they are imported, before any fixture runs.
os.environ.pop("STEWARD_LIVE", None)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.delenv("STEWARD_GATEWAY_URL", raising=False)
