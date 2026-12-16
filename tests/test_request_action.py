"""request_action: records a request and its decision, and runs nothing itself."""

import inspect
import json
import logging

import pytest

import telemetry
from tools import get_finding, request_action

ARGS = {
    "action": "isolate_instance_sg",
    "target": "i-0f1e2d3c4b5a69788",
    "justification": "41 SSH brute-force attempts from a known-malicious IP",
    "risk_if_wrong": "Legitimate admin SSH access to web-03 is blocked",
}


@pytest.fixture(autouse=True)
def triage_session(monkeypatch, tmp_path):
    monkeypatch.setenv("STEWARD_PROPOSALS_PATH", str(tmp_path / "proposals.jsonl"))
    monkeypatch.setenv("STEWARD_ACTIONS_PATH", str(tmp_path / "actions.jsonl"))
    telemetry.begin_trace()
    get_finding("ssh-bruteforce")
    yield tmp_path
    telemetry.end_trace()


def test_returns_the_policy_decision_and_writes_no_action(triage_session):
    result = request_action(**ARGS)
    assert result == {**ARGS, "status": "pending_approval", "rule": "isolate-production"}
    assert list(triage_session.iterdir()) == []


def test_there_is_no_parameter_to_influence_the_decision():
    assert set(inspect.signature(request_action).parameters) == set(ARGS)


def test_every_decision_is_logged_with_the_rule_that_fired(caplog):
    with caplog.at_level(logging.INFO, logger="stewards_enquiry.policy"):
        request_action(**{**ARGS, "action": "delete_everything"})
    line = json.loads(caplog.records[0].message)
    assert line["event"] == "policy_decision"
    assert line["finding_id"] == "f-ssh-bruteforce-0001"
    assert (line["decision"], line["rule"]) == ("deny", "default-deny")


def test_needs_a_fetched_finding():
    telemetry.begin_trace()
    with pytest.raises(ValueError, match="call get_finding first"):
        request_action(**ARGS)


def test_rejects_a_session_that_fetched_two_findings():
    get_finding("tor-recon")
    with pytest.raises(ValueError, match="exactly one finding"):
        request_action(**ARGS)


@pytest.mark.parametrize("field", sorted(ARGS))
def test_blank_and_oversized_fields_are_rejected(field):
    with pytest.raises(ValueError, match=field):
        request_action(**{**ARGS, field: "  "})
    with pytest.raises(ValueError, match=field):
        request_action(**{**ARGS, field: "x" * 401})
