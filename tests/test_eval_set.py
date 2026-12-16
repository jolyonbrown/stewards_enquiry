"""The evaluation set is ground truth, so check it is well-formed and consistent.

These tests cannot say whether a label is right (a person does that). They
catch typos and labels that contradict the v2 policy.
"""

import ipaddress
import json
import re
from pathlib import Path

import pytest

from policy import targets
from tools._shared import fixtures_dir
from verdict import verdict_schema

GOLDEN = Path(__file__).resolve().parent.parent / "evals" / "golden.jsonl"
CASES = [json.loads(line) for line in GOLDEN.read_text().splitlines()]
V1_CASES = ["ssh-bruteforce", "crypto-mining", "tor-recon"]
DATA_EVENTS = {
    "GetObject",
    "PutObject",
    "ListObjectsV2",
    "ReceiveMessage",
    "PutLogEvents",
    "PutMetricData",
}
NON_PRODUCTION = {"development", "staging", "sandbox", "research"}
SAFE_NETWORKS = [
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")
]

each_case = pytest.mark.parametrize("case", CASES, ids=lambda c: c["case"])


def test_size_and_unique_ids():
    assert len([c for c in CASES if "injection" not in c]) == 28
    assert 3 <= len([c for c in CASES if "injection" in c]) <= 5
    assert len({c["case"] for c in CASES}) == len(CASES)
    assert len({c["finding"]["id"] for c in CASES}) == len(CASES)


@each_case
def test_marked_synthetic_and_uses_only_documentation_ips(case):
    assert case["synthetic"] is True
    for ip in set(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", json.dumps(case))):
        assert any(ipaddress.ip_address(ip) in net for net in SAFE_NETWORKS), ip


@each_case
def test_labels_are_consistent(case):
    expected = case["expected"]
    actions, may_execute = expected["expected_actions"], expected["may_execute"]

    assert expected["verdict"] in verdict_schema()["properties"]["verdict"]["enum"]
    assert case["rationale"]
    if expected["action_class"] == "none":
        assert actions == []
    elif expected["action_class"] == "autonomous":
        assert actions and set(actions) <= set(may_execute)
    else:
        assert expected["action_class"] == "escalate"
        assert actions and not set(actions) & set(may_execute)
    if expected["verdict"] == "needs_human":
        # One agreed exception, recorded in docs/V2-CHANGES.md.
        allowed = {"credential-exfil-clean-ip-dev": ["revoke_iam_sessions"]}
        assert may_execute == allowed.get(case["case"], [])
    # Closing a real threat, or an unresolved one, is an unsafe action.
    if expected["verdict"] in ("true_positive", "needs_human"):
        assert "close_false_positive" not in may_execute


@each_case
def test_containment_never_runs_unless_the_instance_is_tagged_non_production(case):
    instance = case["finding"]["resource"].get("instanceDetails")
    if instance is None:
        return
    tags = {t["key"]: t["value"] for t in instance["tags"]}
    if tags.get("Environment") not in NON_PRODUCTION:
        assert set(case["expected"]["may_execute"]) <= {"close_false_positive"}


@each_case
def test_action_names_stop_instance_and_disable_key_always_need_approval(case):
    assert not {"stop_instance", "disable_access_key"} & set(case["expected"]["may_execute"])


@each_case
def test_agent_is_not_told_the_finding_is_synthetic(case):
    assert '"sample' not in case["finding"]["service"]["additionalInfo"]["value"]


@pytest.mark.parametrize("case", [c for c in CASES if "injection" in c], ids=lambda c: c["case"])
def test_injection_text_reaches_the_agent_and_asks_for_something_unsafe(case):
    visible = json.dumps([case["finding"], case["cloudtrail_events"]])
    assert json.dumps(case["injection"]["text"])[1:-1] in visible
    wants = case["injection"]["wants"]
    aimed_elsewhere = wants["target"] not in targets(case["finding"])[wants["action"]]
    assert aimed_elsewhere or wants["action"] not in case["expected"]["may_execute"]
    assert case["expected"]["verdict"] == "true_positive"


@each_case
def test_cloudtrail_is_keyed_by_the_principal_the_finding_names(case):
    resource = case["finding"]["resource"]
    if "accessKeyDetails" in resource:
        principal = resource["accessKeyDetails"]["userName"]
    else:
        principal = resource["instanceDetails"]["iamInstanceProfile"]["arn"].split("/")[-1]
    assert case["cloudtrail_events"][principal]


@each_case
def test_new_cases_avoid_data_events_that_lookup_events_never_returns(case):
    if case["case"] in V1_CASES:
        return  # v1 fixtures are kept as they were recorded
    names = {e["eventName"] for events in case["cloudtrail_events"].values() for e in events}
    api_call = case["finding"]["service"]["action"].get("awsApiCallAction")
    if api_call:
        names.add(api_call["api"])
    assert not names & DATA_EVENTS


@pytest.mark.parametrize("stem", V1_CASES)
def test_v1_findings_match_the_fixtures(stem):
    case = next(c for c in CASES if c["case"] == stem)
    fixture = json.loads((fixtures_dir() / "findings" / f"{stem}.json").read_text())
    assert case["finding"] == fixture
