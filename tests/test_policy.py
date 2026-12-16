"""The policy layer: default deny, strictest rule wins, facts come from the finding."""

import copy

import pytest

from policy import POLICY_FILE, environment, evaluate, load_policy
from tools import get_finding

PRODUCTION = get_finding("ssh-bruteforce")
INSTANCE = "i-0f1e2d3c4b5a69788"
NON_PRODUCTION = load_policy()["non_production_environments"]


def tagged(value, key="Environment"):
    finding = copy.deepcopy(PRODUCTION)
    tags = finding["resource"]["instanceDetails"]["tags"]
    tags[:] = [t for t in tags if t["key"] != "Environment"]
    if value is not None:
        tags.append({"key": key, "value": value})
    return finding


def test_isolation_runs_on_a_development_instance():
    assert evaluate("isolate_instance_sg", INSTANCE, tagged("development")) == (
        "autonomous",
        "isolate-non-production",
    )


@pytest.mark.parametrize("action", ["block_ip_nacl", "delete_everything", ""])
def test_an_unlisted_action_is_denied(action):
    assert evaluate(action, INSTANCE, tagged("development")) == ("deny", "default-deny")


@pytest.mark.parametrize(
    ("action", "target"),
    [
        ("isolate_instance_sg", INSTANCE),
        ("isolate_instance_sg", "sg-0aa11bb22cc33dd44"),
        ("stop_instance", INSTANCE),
        ("revoke_iam_sessions", "web-tier-profile"),
    ],
)
def test_a_production_target_never_executes_autonomously(action, target):
    assert evaluate(action, target, PRODUCTION).action_class == "escalate"


@pytest.mark.parametrize(
    "value", [None, "", "prod", "PRODUCTION", "live", "staging-but-not-really"]
)
def test_anything_not_known_to_be_non_production_is_treated_as_production(value):
    assert environment(tagged(value), NON_PRODUCTION) == "production"


def test_conflicting_environment_tags_are_treated_as_production():
    finding = tagged("development")
    tags = finding["resource"]["instanceDetails"]["tags"]
    tags.append({"key": "environment", "value": "production"})
    assert environment(finding, NON_PRODUCTION) == "production"


@pytest.mark.parametrize(
    ("action", "target"),
    [
        ("isolate_instance_sg", "i-0000000000000dead"),
        ("disable_access_key", "AKIAIOSFODNN7EXAMPLE"),
        ("close_false_positive", "f-tor-recon-0003"),
        ("isolate_instance_sg", f"{INSTANCE} and i-0000000000000dead"),
    ],
)
def test_a_target_outside_the_finding_is_denied(action, target):
    decision = evaluate(action, target, tagged("development"))
    assert decision == ("deny", "target-not-in-finding")


@pytest.mark.parametrize(
    ("severity", "expected"), [(6.9, "autonomous"), (7.0, "escalate"), (8.0, "escalate")]
)
def test_closing_a_severe_finding_needs_a_human(severity, expected):
    finding = {**PRODUCTION, "severity": severity}
    decision = evaluate("close_false_positive", "f-ssh-bruteforce-0001", finding)
    assert decision.action_class == expected


def test_changing_one_line_moves_an_action_between_classes(tmp_path):
    original = POLICY_FILE.read_text()
    line = "  - id: stop-instance\n    class: escalate\n"
    assert original.count(line) == 1
    edited = tmp_path / "actions.yaml"

    for new_class in ("autonomous", "deny"):
        edited.write_text(original.replace(line, line.replace("escalate", new_class)))
        load_policy.cache_clear()
        policy = load_policy(edited)
        decision = evaluate("stop_instance", INSTANCE, tagged("development"), policy)
        assert decision == (new_class, "stop-instance")


def test_the_example_amendment_works_when_uncommented(tmp_path):
    """docs/DEMO.md shows this edit live, so it has to work."""
    finding = get_finding("tor-recon")
    before = evaluate("revoke_iam_sessions", "svc-scanner", finding)
    assert before == ("autonomous", "revoke-sessions")

    head, amendment = POLICY_FILE.read_text().split("  # - id: revoke-unknown-environment")
    assert amendment.count("\n") == 4  # the rest of the rule, nothing after it
    edited = tmp_path / "actions.yaml"
    edited.write_text(
        head + "  - id: revoke-unknown-environment" + amendment.replace("  #   ", "    ")
    )
    after = evaluate("revoke_iam_sessions", "svc-scanner", finding, load_policy(edited))
    assert after == ("escalate", "revoke-unknown-environment")


@pytest.mark.parametrize("order", [1, -1])
def test_the_strictest_matching_rule_wins_in_any_order(order):
    classes = ["autonomous", "escalate", "deny"][::order]
    rules = [{"id": c, "class": c, "action": "stop_instance"} for c in classes]
    policy = {"non_production_environments": ["development"], "rules": rules}
    assert evaluate("stop_instance", INSTANCE, PRODUCTION, policy).action_class == "deny"


@pytest.mark.parametrize(
    "bad", ["class: autonomus", "class: autonomous\n    enviroment: production"]
)
def test_a_misspelt_rule_is_rejected(tmp_path, bad):
    path = tmp_path / "actions.yaml"
    path.write_text(
        "non_production_environments: []\n"
        f"rules:\n  - id: r\n    action: stop_instance\n    {bad}\n"
    )
    with pytest.raises(ValueError, match="invalid policy rule"):
        load_policy(path)
