"""The optional gateway path, with the network call replaced."""

import pytest

import gateway
from tools import get_finding

FINDING = get_finding("tor-recon")


def request(status):
    return {
        "action": "revoke_iam_sessions",
        "target": "svc-scanner",
        "justification": "j",
        "risk_if_wrong": "r",
        "status": status,
        "rule": "revoke-sessions",
    }


def answer(monkeypatch, replies):
    """Make the gateway give these replies, keyed by Run or Propose."""
    calls = []

    def post(url, body):
        group = body["params"]["name"].split("___")[0]
        calls.append(group)
        return replies[group]

    monkeypatch.setenv(gateway.GATEWAY_URL_ENV, "https://gateway.invalid/mcp")
    monkeypatch.setattr(gateway, "_post", post)
    return calls


OK = {"result": {"isError": False, "content": [{"type": "text", "text": "{}"}]}}
NO = {
    "error": {
        "code": -32002,
        "message": "Tool Execution Denied: Tool call not allowed due to policy enforcement [x]",
    }
}
FAILED = {"result": {"isError": True, "content": [{"type": "text", "text": "Lambda failed"}]}}
BROKEN = {"error": {"code": -32603, "message": "Internal error"}}


@pytest.mark.parametrize(
    ("asked", "replies", "status", "rule", "calls"),
    [
        ("executed", {"Run": OK}, "executed", "revoke-sessions", ["Run"]),
        ("executed", {"Run": NO, "Propose": OK}, "pending_approval", "cedar", ["Run", "Propose"]),
        ("executed", {"Run": NO, "Propose": NO}, "denied", "cedar", ["Run", "Propose"]),
        ("executed", {"Run": BROKEN}, "denied", "gateway-error", ["Run"]),
        ("executed", {"Run": FAILED}, "denied", "gateway-error", ["Run"]),
        # Nothing runs when an approval is requested, so an outage must not lose it.
        (
            "pending_approval",
            {"Propose": BROKEN},
            "pending_approval",
            "revoke-sessions",
            ["Propose"],
        ),
        # Cedar cannot loosen a local decision: Run is never tried for these two.
        ("pending_approval", {"Propose": OK}, "pending_approval", "revoke-sessions", ["Propose"]),
        ("denied", {}, "denied", "revoke-sessions", []),
    ],
)
def test_send(monkeypatch, asked, replies, status, rule, calls):
    made = answer(monkeypatch, replies)
    sent = gateway.send(request(asked), FINDING)
    assert (sent["status"], sent["rule"]) == (status, rule)
    assert made == calls


def test_facts_come_from_the_finding():
    assert gateway.facts("revoke_iam_sessions", "anyone", FINDING) == {
        "target": "anyone",
        "finding_id": FINDING["id"],
        "severity": int(FINDING["severity"]),
        "environment": "unknown",
        "finding_targets": ["svc-scanner"],
    }
