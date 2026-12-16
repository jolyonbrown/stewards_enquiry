"""verdict module: schema validation, JSON extraction, and the fail-closed path."""

import jsonschema
import pytest

from verdict import extract_json_object, fail_closed_verdict, validate_verdict

VALID_VERDICT = {
    "finding_id": "f-ssh-bruteforce-0001",
    "verdict": "true_positive",
    "confidence": 0.9,
    "severity_assessment": "medium",
    "summary": "The instance received a sustained SSH brute-force from a known-malicious IP.",
    "evidence": [
        {"tool": "get_finding", "observation": "41 inbound SSH attempts from 203.0.113.42"},
        {"tool": "lookup_ip", "observation": "203.0.113.42 is malicious (score 97)"},
    ],
    "proposed_actions": [
        {
            "action": "isolate_instance_sg",
            "target": "sg-0aa11bb22cc33dd44",
            "justification": "Sustained brute force from a known-malicious IP",
            "risk_if_wrong": "Legitimate SSH admin access to web-03 is blocked",
            "status": "pending_approval",
            "rule": "isolate-production",
        }
    ],
    "escalate_to_human": False,
}


def test_valid_verdict_passes():
    assert validate_verdict(VALID_VERDICT) is VALID_VERDICT


@pytest.mark.parametrize(
    "mutation",
    [
        {"verdict": "guilty"},  # not in enum
        {"confidence": 1.5},  # out of range
        {"proposed_actions": [{"action": "stop_instance"}]},  # missing required fields
        {"extra_field": "x"},  # additionalProperties: false
        {"evidence": []},  # minItems: 1
    ],
)
def test_invalid_verdicts_are_rejected(mutation):
    with pytest.raises(jsonschema.ValidationError):
        validate_verdict({**VALID_VERDICT, **mutation})


def with_action(verdict_class, action, status):
    entry = dict(VALID_VERDICT["proposed_actions"][0], action=action, status=status)
    return {
        **VALID_VERDICT,
        "verdict": verdict_class,
        "escalate_to_human": verdict_class == "needs_human",
        "proposed_actions": [entry],
    }


def test_unknown_action_status_is_schema_invalid():
    action = dict(VALID_VERDICT["proposed_actions"][0], status="approved")
    with pytest.raises(jsonschema.ValidationError):
        validate_verdict({**VALID_VERDICT, "proposed_actions": [action]})


# --- cross-field policy rules (PR #2 review: schema-valid ≠ policy-valid) ---

NEEDS_HUMAN = {
    **VALID_VERDICT,
    "verdict": "needs_human",
    "proposed_actions": [],
    "escalate_to_human": True,
}


def test_needs_human_without_escalation_is_rejected():
    with pytest.raises(jsonschema.ValidationError):
        validate_verdict({**NEEDS_HUMAN, "escalate_to_human": False})


@pytest.mark.parametrize("status", ["executed", "pending_approval"])
@pytest.mark.parametrize(
    ("verdict_class", "action"),
    [
        ("needs_human", "isolate_instance_sg"),
        ("false_positive", "isolate_instance_sg"),
        ("benign_true_positive", "isolate_instance_sg"),
        ("true_positive", "close_false_positive"),
        ("needs_human", "close_false_positive"),
    ],
)
def test_action_must_follow_from_the_verdict(verdict_class, action, status):
    with pytest.raises(jsonschema.ValidationError, match="needs a"):
        validate_verdict(with_action(verdict_class, action, status))


def test_a_denied_request_does_not_invalidate_the_verdict():
    validate_verdict(with_action("needs_human", "delete_everything", "denied"))


def test_true_positive_needs_two_distinct_corroborating_tools():
    single_source = [
        {"tool": "get_finding", "observation": "one"},
        {"tool": "get_finding", "observation": "two"},
    ]
    with pytest.raises(jsonschema.ValidationError, match="two distinct tools"):
        validate_verdict({**VALID_VERDICT, "evidence": single_source})


def test_nan_confidence_is_rejected():
    with pytest.raises(jsonschema.ValidationError, match="finite"):
        validate_verdict({**NEEDS_HUMAN, "confidence": float("nan")})


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_extract_rejects_nonstandard_json_constants(constant):
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        extract_json_object('{"confidence": ' + constant + "}")


def test_extract_plain_json():
    assert extract_json_object('{"a": 1}') == {"a": 1}


def test_extract_json_from_fenced_and_prosed_text():
    text = 'Here is my verdict:\n```json\n{"a": {"b": 2}}\n```\nDone.'
    assert extract_json_object(text) == {"a": {"b": 2}}


@pytest.mark.parametrize("text", ["no json here", "[1, 2, 3]", ""])
def test_extract_rejects_non_objects(text):
    with pytest.raises(ValueError):
        extract_json_object(text)


def test_fail_closed_verdict_is_schema_valid_needs_human():
    verdict = fail_closed_verdict("f-x-1", reason="model unreachable")
    validate_verdict(verdict)
    assert verdict["verdict"] == "needs_human"
    assert verdict["escalate_to_human"] is True
    assert verdict["proposed_actions"] == []
    assert "model unreachable" in verdict["summary"]


def test_fail_closed_verdict_survives_hostile_inputs():
    verdict = fail_closed_verdict("  ", reason="x" * 2000)
    validate_verdict(verdict)
    assert verdict["finding_id"] == "unknown"
    assert len(verdict["summary"]) <= 800
