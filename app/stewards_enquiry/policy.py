"""Decide what happens to a requested action. No model is involved.

The rules live in policy/actions.yaml. The facts they are checked against come
from the GuardDuty finding, never from the model's description of it.
"""

from functools import cache
from pathlib import Path
from typing import NamedTuple

import yaml

POLICY_FILE = Path(__file__).resolve().parent / "policy" / "actions.yaml"

# Most restrictive first.
CLASSES = ("deny", "escalate", "autonomous")


class Decision(NamedTuple):
    action_class: str
    rule: str


@cache
def load_policy(path: Path = POLICY_FILE) -> dict:
    policy = yaml.safe_load(path.read_text())
    for rule in policy["rules"]:
        unknown = set(rule) - {"id", "class", "action", "environment", "min_severity"}
        if unknown or rule["class"] not in CLASSES:
            # A misspelt condition must not silently widen a rule.
            raise ValueError(f"invalid policy rule: {rule}")
    return policy


def environment(finding: dict, non_production: list[str]) -> str:
    """'production', 'non_production', or 'unknown' if no instance is involved."""
    instance = finding["resource"].get("instanceDetails")
    if instance is None:
        return "unknown"
    values = [t["value"] for t in instance.get("tags", []) if t["key"].lower() == "environment"]
    if values and all(v.lower() in non_production for v in values):
        return "non_production"
    return "production"


def targets(finding: dict) -> dict[str, set[str]]:
    """The exact identifiers in this finding that each action may be aimed at."""
    instance = finding["resource"].get("instanceDetails") or {}
    key = finding["resource"].get("accessKeyDetails") or {}
    instance_ids = {instance.get("instanceId")} - {None}
    groups = {
        group["groupId"]
        for interface in instance.get("networkInterfaces", [])
        for group in interface.get("securityGroups", [])
    }
    profile = instance.get("iamInstanceProfile", {}).get("arn", "").split("/")[-1]
    return {
        "close_false_positive": {finding["id"]},
        "isolate_instance_sg": instance_ids | groups,
        "stop_instance": instance_ids,
        "revoke_iam_sessions": {key.get("userName"), profile} - {None, ""},
        "disable_access_key": {key.get("accessKeyId")} - {None},
    }


def evaluate(action: str, target: str, finding: dict, policy: dict | None = None) -> Decision:
    """Default deny; otherwise the most restrictive matching rule wins."""
    policy = policy or load_policy()
    where = environment(finding, policy["non_production_environments"])
    matches = [
        rule
        for rule in policy["rules"]
        if rule["action"] == action
        and rule.get("environment", where) == where
        and finding["severity"] >= rule.get("min_severity", 0)
    ]
    if not matches:
        return Decision("deny", "default-deny")
    if target not in targets(finding).get(action, set()):
        return Decision("deny", "target-not-in-finding")
    strictest = min(matches, key=lambda rule: CLASSES.index(rule["class"]))
    return Decision(strictest["class"], strictest["id"])
