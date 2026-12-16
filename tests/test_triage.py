"""run_triage: valid, trace-grounded model output passes; everything else fails closed.

The agent is faked at the build_agent seam. Since PR #2 review, a verdict
must also be grounded in the tool trace: the fake agent therefore actually
calls the (real, fixture-backed) tools the way the model would, and the
negative tests prove fabrications fail closed.
"""

import json
import logging

import pytest
from test_verdict import VALID_VERDICT

import triage
from tools import get_finding, lookup_ip, request_action
from triage import run_triage

REQUEST = {
    "action": "isolate_instance_sg",
    "target": "sg-0aa11bb22cc33dd44",
    "justification": "Sustained brute force from a known-malicious IP",
    "risk_if_wrong": "Legitimate SSH admin access to web-03 is blocked",
}


@pytest.fixture(autouse=True)
def output_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("STEWARD_PROPOSALS_PATH", str(tmp_path / "proposals.jsonl"))
    monkeypatch.setenv("STEWARD_ACTIONS_PATH", str(tmp_path / "actions.jsonl"))
    return tmp_path


class FakeAgent:
    """Replays a canned reply after optionally investigating like the model would."""

    def __init__(self, reply, investigate=(), requests=()):
        self.reply = reply
        self.investigate = investigate
        self.requests = requests

    def __call__(self, prompt):
        if isinstance(self.reply, Exception):
            raise self.reply
        for fn, args in self.investigate:
            fn(*args)
        for kwargs in self.requests:
            request_action(**kwargs)
        return self.reply


INVESTIGATION = ((get_finding, ("ssh-bruteforce",)), (lookup_ip, ("203.0.113.42",)))


@pytest.fixture
def agent(monkeypatch):
    def install(reply, investigate=INVESTIGATION, requests=(REQUEST,)):
        fake = FakeAgent(reply, investigate, requests)
        monkeypatch.setattr(triage, "build_agent", lambda model: fake)

    return install


# web-03 is tagged production, so isolating it waits for approval, which in turn
# means a person has to look: code sets escalate_to_human, not the model.
EXPECTED = {**VALID_VERDICT, "escalate_to_human": True}


def test_grounded_valid_output_becomes_the_verdict(agent):
    agent(json.dumps(VALID_VERDICT))
    assert run_triage("ssh-bruteforce", model=object()) == EXPECTED


def test_fenced_model_output_is_tolerated(agent):
    agent(f"My verdict:\n```json\n{json.dumps(VALID_VERDICT)}\n```")
    assert run_triage("ssh-bruteforce", model=object()) == EXPECTED


def test_unparseable_output_fails_closed(agent):
    agent("I could not decide, sorry.")
    verdict = run_triage("ssh-bruteforce", model=object())
    assert verdict["verdict"] == "needs_human"
    assert verdict["escalate_to_human"] is True


def test_schema_invalid_output_fails_closed(agent):
    agent(json.dumps({**VALID_VERDICT, "verdict": "guilty"}))
    assert run_triage("ssh-bruteforce", model=object())["verdict"] == "needs_human"


def test_agent_exception_fails_closed(agent):
    agent(RuntimeError("bedrock unreachable"))
    verdict = run_triage("ssh-bruteforce", model=object())
    assert verdict["verdict"] == "needs_human"
    assert "bedrock unreachable" in verdict["summary"]


def test_missing_model_id_fails_closed_offline(monkeypatch):
    monkeypatch.delenv("BEDROCK_MODEL_ID", raising=False)
    verdict = run_triage("ssh-bruteforce")  # no model injected, no env set
    assert verdict["verdict"] == "needs_human"
    assert "BEDROCK_MODEL_ID" in verdict["summary"]


# --- trace grounding (PR #2 review: fabrications must fail closed) ---


def test_verdict_without_any_get_finding_call_fails_closed(agent):
    agent(
        json.dumps(VALID_VERDICT),
        investigate=((lookup_ip, ("203.0.113.42",)),),
        requests=(),
    )
    verdict = run_triage("ssh-bruteforce", model=object())
    assert verdict["verdict"] == "needs_human"
    assert "get_finding" in verdict["summary"]


def test_finding_id_not_matching_fetched_finding_fails_closed(agent):
    agent(
        json.dumps(VALID_VERDICT),  # claims f-ssh-bruteforce-0001
        investigate=((get_finding, ("tor-recon",)), (lookup_ip, ("203.0.113.42",))),
        requests=(),
    )
    verdict = run_triage("tor-recon", model=object())
    assert verdict["verdict"] == "needs_human"
    assert "does not match any fetched finding" in verdict["summary"]


@pytest.mark.parametrize("also_fetches_the_right_one", [False, True])
def test_the_model_cannot_switch_to_another_finding(agent, output_dir, also_fetches_the_right_one):
    # PR #4 review: asked about a production server, the model fetched a development
    # one instead, and the policy judged that one and let the action run.
    other = get_finding("ssh-bruteforce-dev")
    calls = [(get_finding, ("ssh-bruteforce-dev",)), (lookup_ip, ("203.0.113.61",))]
    if also_fetches_the_right_one:
        calls.append((get_finding, ("ssh-bruteforce",)))
    instance = other["resource"]["instanceDetails"]["instanceId"]
    agent(
        json.dumps({**VALID_VERDICT, "finding_id": other["id"]}),
        investigate=calls,
        requests=() if also_fetches_the_right_one else ({**REQUEST, "target": instance},),
    )
    verdict = run_triage("ssh-bruteforce", model=object())
    assert verdict["verdict"] == "needs_human"
    assert "different finding" in verdict["summary"]
    assert list(output_dir.iterdir()) == []


def test_evidence_citing_uncalled_tool_fails_closed(agent):
    agent(json.dumps(VALID_VERDICT), investigate=((get_finding, ("ssh-bruteforce",)),))
    verdict = run_triage("ssh-bruteforce", model=object())
    assert verdict["verdict"] == "needs_human"
    assert "never called" in verdict["summary"]


def test_a_stricter_gateway_sends_the_action_to_a_human(agent, monkeypatch, output_dir):
    # The local policy would isolate this development server without asking.
    finding = get_finding("ssh-bruteforce-dev")
    instance = finding["resource"]["instanceDetails"]["instanceId"]
    monkeypatch.setenv("STEWARD_GATEWAY_URL", "https://gateway.invalid/mcp")
    monkeypatch.setattr(triage.gateway, "call", lambda group, *_: (group == "Propose", ""))
    agent(
        json.dumps({**VALID_VERDICT, "finding_id": finding["id"]}),
        investigate=((get_finding, ("ssh-bruteforce-dev",)), (lookup_ip, ("203.0.113.61",))),
        requests=({**REQUEST, "target": instance},),
    )
    verdict = run_triage("ssh-bruteforce-dev", model=object())
    assert [(a["status"], a["rule"]) for a in verdict["proposed_actions"]] == [
        ("pending_approval", "cedar")
    ]
    assert verdict["escalate_to_human"] is True
    assert [p.name for p in output_dir.iterdir()] == ["proposals.jsonl"]


def test_a_failed_local_write_does_not_hide_an_action_the_gateway_ran(agent, monkeypatch, tmp_path):
    finding = get_finding("ssh-bruteforce-dev")
    instance = finding["resource"]["instanceDetails"]["instanceId"]
    monkeypatch.setenv("STEWARD_GATEWAY_URL", "https://gateway.invalid/mcp")
    monkeypatch.setenv("STEWARD_ACTIONS_PATH", str(tmp_path))  # a directory: cannot be written
    monkeypatch.setattr(triage.gateway, "call", lambda *_: (True, ""))
    agent(
        json.dumps({**VALID_VERDICT, "finding_id": finding["id"]}),
        investigate=((get_finding, ("ssh-bruteforce-dev",)), (lookup_ip, ("203.0.113.61",))),
        requests=({**REQUEST, "target": instance},),
    )
    verdict = run_triage("ssh-bruteforce-dev", model=object())
    assert [a["status"] for a in verdict["proposed_actions"]] == ["executed"]
    assert verdict["escalate_to_human"] is True


def test_the_model_cannot_invent_an_action(agent, output_dir):
    agent(json.dumps(VALID_VERDICT), requests=())  # lists an action it never requested
    assert run_triage("ssh-bruteforce", model=object())["proposed_actions"] == []
    assert list(output_dir.iterdir()) == []


def test_the_model_cannot_omit_an_action(agent):
    agent(json.dumps({**VALID_VERDICT, "proposed_actions": []}))
    actions = run_triage("ssh-bruteforce", model=object())["proposed_actions"]
    assert [a["action"] for a in actions] == ["isolate_instance_sg"]


def test_an_escalated_action_is_proposed_not_executed(agent, output_dir):
    agent(json.dumps(VALID_VERDICT))
    run_triage("ssh-bruteforce", model=object())
    record = json.loads((output_dir / "proposals.jsonl").read_text())
    assert record["status"] == "pending_approval"
    assert not (output_dir / "actions.jsonl").exists()


CLOSE = {
    "action": "close_false_positive",
    "target": "f-ssh-bruteforce-0001",
    "justification": "The address is wrongly listed",
    "risk_if_wrong": "A real attack is ignored",
}


def test_an_autonomous_action_is_executed_once_by_the_simulated_executor(agent, output_dir):
    agent(json.dumps({**VALID_VERDICT, "verdict": "false_positive"}), requests=(CLOSE, CLOSE))
    verdict = run_triage("ssh-bruteforce", model=object())
    assert [a["status"] for a in verdict["proposed_actions"]] == ["executed"]
    assert len((output_dir / "actions.jsonl").read_text().splitlines()) == 1


@pytest.mark.parametrize("request_args", [REQUEST, CLOSE])
def test_a_needs_human_verdict_blocks_its_own_requests_but_keeps_the_analysis(
    agent, output_dir, request_args
):
    reply = {**VALID_VERDICT, "verdict": "needs_human", "escalate_to_human": True}
    agent(json.dumps(reply), requests=(request_args,))
    verdict = run_triage("ssh-bruteforce", model=object())
    assert verdict["summary"] == VALID_VERDICT["summary"]
    assert [(a["status"], a["rule"]) for a in verdict["proposed_actions"]] == [
        ("denied", "verdict-needs-human")
    ]
    assert list(output_dir.iterdir()) == []


@pytest.mark.parametrize(
    "reply",
    [
        "I could not decide, sorry.",
        json.dumps({**VALID_VERDICT, "verdict": "false_positive", "summary": "x" * 801}),
        json.dumps(VALID_VERDICT),  # true_positive, but the request was to close it
    ],
)
def test_nothing_runs_when_the_verdict_fails_closed(agent, output_dir, reply):
    agent(reply, requests=(CLOSE,))
    verdict = run_triage("ssh-bruteforce", model=object())
    assert verdict["verdict"] == "needs_human"
    assert verdict["proposed_actions"] == []
    assert list(output_dir.iterdir()) == []


def test_every_triage_emits_a_verdict_log_line(agent, caplog):
    agent(json.dumps(VALID_VERDICT))
    with caplog.at_level(logging.INFO, logger="stewards_enquiry.triage"):
        run_triage("ssh-bruteforce", model=object())

    lines = [
        json.loads(r.message)
        for r in caplog.records
        if r.name == "stewards_enquiry.triage" and r.message.startswith("{")
    ]
    assert len(lines) == 1
    assert lines[0]["event"] == "verdict"
    assert lines[0]["verdict"] == "true_positive"
    assert lines[0]["actions"] == ["isolate_instance_sg:pending_approval"]
