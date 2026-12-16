"""request_action — ask for an action; policy.py decides what happens to it.

This tool only records the request and the decision. It runs nothing: the
executor acts after the whole verdict has validated (see triage.py), so a
verdict that fails closed never leaves an action behind it.
"""

import json
import logging

import telemetry
from policy import evaluate
from telemetry import traced

logger = logging.getLogger("stewards_enquiry.policy")

STATUS = {"autonomous": "executed", "escalate": "pending_approval", "deny": "denied"}
MAX_LENGTH = {"action": 100, "target": 200, "justification": 400, "risk_if_wrong": 400}


def _finding_under_triage() -> dict:
    """The finding this session fetched. The policy takes its facts from here."""
    fetched = {
        entry["result"]["id"]: entry["result"]
        for entry in telemetry.get_trace()
        if entry["tool"] == "get_finding"
    }
    if len(fetched) != 1:
        raise ValueError("request_action needs exactly one finding; call get_finding first")
    return next(iter(fetched.values()))


@traced
def request_action(action: str, target: str, justification: str, risk_if_wrong: str) -> dict:
    """Request one action. A policy decides if it runs, waits for a human, or is denied.

    Give the target as one exact identifier copied from the finding:
      close_false_positive  the finding id
      isolate_instance_sg   the instance id or its security group id
      stop_instance         the instance id
      revoke_iam_sessions   the IAM user name, role name or instance profile name
      disable_access_key    the access key id

    The returned status is what will happen once your verdict is accepted:
    executed, pending_approval or denied. Keep justification and risk_if_wrong
    to 400 characters each.
    """
    fields = {
        "action": action.strip(),
        "target": target.strip(),
        "justification": justification.strip(),
        "risk_if_wrong": risk_if_wrong.strip(),
    }
    for name, value in fields.items():
        if not value:
            raise ValueError(f"{name} must be a non-empty string")
        if len(value) > MAX_LENGTH[name]:
            raise ValueError(f"{name} exceeds the {MAX_LENGTH[name]}-character limit")

    finding = _finding_under_triage()
    decision = evaluate(fields["action"], fields["target"], finding)
    logger.info(
        json.dumps(
            {
                "event": "policy_decision",
                "finding_id": finding["id"],
                "action": fields["action"],
                "target": fields["target"],
                "decision": decision.action_class,
                "rule": decision.rule,
            },
            separators=(",", ":"),
        )
    )
    return {**fields, "status": STATUS[decision.action_class], "rule": decision.rule}
