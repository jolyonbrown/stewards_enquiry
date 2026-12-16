"""The Cedar policies and actions.yaml must agree on everything.

Uses the real Cedar engine, offline. Covers every finding we have, every action,
and every target: the right ones and wrong ones.
"""

import copy
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO_ROOT / "scripts"), str(REPO_ROOT / "gateway")]

from ask_cedar import action_class  # noqa: E402
from render import ACTIONS, render  # noqa: E402

from policy import evaluate, load_policy, targets  # noqa: E402

FINDINGS = [
    json.loads(line)["finding"]
    for line in (REPO_ROOT / "evals" / "golden.jsonl").read_text().splitlines()
] + [
    json.loads(path.read_text())
    for path in sorted((REPO_ROOT / "fixtures" / "findings").glob("*.json"))
]


def requests(finding):
    everything = set().union(*targets(finding).values()) | {"not-in-the-finding", "*", ""}
    return [(action, target) for action in ACTIONS for target in sorted(everything)]


@pytest.mark.parametrize("severity", [None, 1, 6.9, 7, 8.9])
def test_cedar_agrees_with_the_yaml_policy(severity):
    seen = set()
    for finding in FINDINGS:
        finding = copy.deepcopy(finding)
        if severity is not None:
            finding["severity"] = severity
        for action, target in requests(finding):
            expected = evaluate(action, target, finding).action_class
            assert action_class(action, target, finding)[0] == expected, (
                finding["id"],
                action,
                target,
            )
            seen.add(expected)
    assert seen == {"autonomous", "escalate", "deny"}


def test_the_amendment_agrees_with_the_commented_out_yaml_rule():
    policy = copy.deepcopy(load_policy())
    policy["rules"].append(
        {
            "id": "revoke-unknown-environment",
            "class": "escalate",
            "action": "revoke_iam_sessions",
            "environment": "unknown",
        }
    )
    changed = 0
    for finding in FINDINGS:
        for action, target in requests(finding):
            amended = action_class(action, target, finding, amended=True)[0]
            assert amended == evaluate(action, target, finding, policy).action_class
            changed += amended != action_class(action, target, finding)[0]
    assert changed > 0


def test_every_action_in_the_yaml_policy_is_a_gateway_tool():
    assert set(ACTIONS) == {rule["action"] for rule in load_policy()["rules"]}


def test_the_gateway_enforces_and_the_amendment_is_off_by_default():
    template = render()
    gateway = template["Resources"]["Gateway"]["Properties"]
    assert gateway["PolicyEngineConfiguration"]["Mode"] == "ENFORCE"
    assert gateway["AuthorizerType"] == "AWS_IAM"
    assert template["Parameters"]["AmendmentMode"]["Default"] == "LOG_ONLY"


def test_only_the_amendment_can_be_log_only():
    modes = {
        r["Properties"]["Name"]: r["Properties"]["EnforcementMode"]
        for r in render()["Resources"].values()
        if r["Type"] == "AWS::BedrockAgentCore::Policy"
    }
    assert modes.pop("forbid_run_revoke_unknown_environment") == {"Ref": "AmendmentMode"}
    assert len(modes) == 6 and set(modes.values()) == {"ACTIVE"}
