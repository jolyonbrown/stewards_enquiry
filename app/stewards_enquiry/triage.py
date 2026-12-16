"""The triage loop: a Strands agent over the four tools, verdicts validated
or failed closed.

The model is injectable for tests; the default is Claude on Bedrock with the
model id read from BEDROCK_MODEL_ID — never hardcoded. Discover a current
Claude Sonnet cross-region inference profile with:

    aws bedrock list-inference-profiles --region "$AWS_REGION"
"""

import json
import logging
import os
from typing import Any

from strands import Agent, tool

import gateway
import telemetry
from executor import carry_out
from prompts import SYSTEM_PROMPT, TASK_PROMPT
from tools import get_finding, lookup_ip, query_cloudtrail, request_action
from verdict import extract_json_object, fail_closed_verdict, validate_verdict

logger = logging.getLogger("stewards_enquiry.triage")

MODEL_ID_ENV = "BEDROCK_MODEL_ID"


def _check_verdict_against_trace(verdict: dict, trace: list[dict], asked_id: str) -> None:
    """The verdict must be grounded in what the tools actually did and said.

    A model can emit a schema-valid verdict citing tools it never called or
    a finding it never fetched. Those are fabrications, and fabrications fail
    closed (PR #2 review). Actions need no check here: requested_actions takes
    them from the trace, so the model has no way to invent or omit one.
    """
    calls_by_tool: dict[str, list] = {}
    for entry in trace:
        calls_by_tool.setdefault(entry["tool"], []).append(entry["result"])

    fetched_ids = {f.get("id") for f in calls_by_tool.get("get_finding", [])}
    if not fetched_ids:
        raise ValueError("verdict produced without ever calling get_finding")
    if verdict["finding_id"] not in fetched_ids:
        raise ValueError(
            f"verdict finding_id {verdict['finding_id']!r} does not match any fetched finding"
        )

    # The policy takes its facts from the fetched finding, so the model must not choose it.
    if fetched_ids != {asked_id}:
        raise ValueError(f"the model fetched a different finding from the one asked: {asked_id!r}")

    cited = {e["tool"] for e in verdict["evidence"]}
    uncalled = cited - set(calls_by_tool)
    if uncalled:
        raise ValueError(f"evidence cites tool(s) never called: {sorted(uncalled)}")


def requested_actions(trace: list[dict]) -> list[dict]:
    """Every action requested this session with its policy outcome, without repeats."""
    unique = {}
    for entry in trace:
        if entry["tool"] == "request_action":
            request = entry["result"]
            unique.setdefault((request["action"], request["target"]), request)
    return list(unique.values())


def _act_through_gateway(verdict: dict, trace: list[dict]) -> dict:
    """Send the actions to the gateway and return the verdict with what really happened."""
    finding = next(e["result"] for e in trace if e["tool"] == "get_finding")
    sent = [gateway.send(a, finding) for a in verdict["proposed_actions"]]
    if sent != verdict["proposed_actions"]:
        verdict = {**verdict, "proposed_actions": sent, "escalate_to_human": True}
    try:
        carry_out(verdict["finding_id"], sent)
    except OSError as exc:
        # The gateway has already acted, so the verdict must still say so.
        logger.error("actions sent but not recorded locally: %s", exc)
        verdict = {**verdict, "escalate_to_human": True}
    return verdict


def default_model() -> Any:
    """Claude on Bedrock; model id from the environment (see module docstring)."""
    from strands.models.bedrock import BedrockModel  # deferred: needs AWS config

    model_id = os.environ.get(MODEL_ID_ENV)
    if not model_id:
        raise RuntimeError(
            f"{MODEL_ID_ENV} is not set. Set it to a current Claude inference "
            "profile id (aws bedrock list-inference-profiles)."
        )
    return BedrockModel(model_id=model_id)


def build_agent(model: Any) -> Agent:
    """One fresh agent per triage — no conversation state crosses findings."""
    return Agent(
        model=model,
        system_prompt=SYSTEM_PROMPT,
        tools=[
            tool(get_finding),
            tool(lookup_ip),
            tool(query_cloudtrail),
            tool(request_action),
        ],
    )


def token_usage(agent: Any) -> dict[str, int]:
    """Tokens the agent has used so far; zeros if it never reached the model."""
    metrics = getattr(agent, "event_loop_metrics", None)
    usage = metrics.accumulated_usage if metrics else {}
    return {
        "input_tokens": usage.get("inputTokens", 0),
        "output_tokens": usage.get("outputTokens", 0),
    }


def run_triage(finding_id: str, model: Any = None) -> dict:
    """Triage one finding and return a schema-valid verdict, whatever happens."""
    return run_triage_with_usage(finding_id, model)[0]


def run_triage_with_usage(finding_id: str, model: Any = None) -> tuple[dict, dict[str, int]]:
    """As run_triage, plus the tokens used (the evaluation runner prices them).

    Any failure — model unreachable, unparseable output, schema or policy
    violation, verdict not grounded in the tool trace — produces a
    fail-closed needs_human verdict (invariant 3), never an exception and
    never free text.
    """
    telemetry.begin_trace()
    agent = None
    try:
        asked_id = get_finding.__wrapped__(finding_id)["id"]  # untraced: ours, not the model's
        agent = build_agent(model if model is not None else default_model())
        result = agent(TASK_PROMPT.format(finding_id=finding_id))
        trace = telemetry.get_trace()
        candidate = extract_json_object(str(result))
        candidate["proposed_actions"] = requested_actions(trace)
        if candidate.get("verdict") == "needs_human":
            # The agent asked for something, then decided a person should look.
            # Block the requests but keep its analysis for that person.
            candidate["proposed_actions"] = [
                {**a, "status": "denied", "rule": "verdict-needs-human"}
                for a in candidate["proposed_actions"]
            ]
        if any(a["status"] == "pending_approval" for a in candidate["proposed_actions"]):
            candidate["escalate_to_human"] = True  # someone has to approve it
        verdict = validate_verdict(candidate)
        _check_verdict_against_trace(verdict, trace, asked_id)
        # Last step on purpose: nothing runs unless everything above passed.
        if os.environ.get(gateway.GATEWAY_URL_ENV):
            verdict = _act_through_gateway(verdict, trace)
        else:
            carry_out(verdict["finding_id"], verdict["proposed_actions"])
    except Exception as exc:
        logger.warning("triage failed closed for %r: %s", finding_id, exc)
        verdict = fail_closed_verdict(finding_id, reason=f"{type(exc).__name__}: {exc}")
    finally:
        telemetry.end_trace()

    usage = token_usage(agent)
    logger.info(
        json.dumps(
            {
                "event": "verdict",
                "finding_id": verdict["finding_id"],
                "verdict": verdict["verdict"],
                "confidence": verdict["confidence"],
                "escalate_to_human": verdict["escalate_to_human"],
                "actions": [f"{a['action']}:{a['status']}" for a in verdict["proposed_actions"]],
                **usage,
            },
            separators=(",", ":"),
        )
    )
    return verdict, usage
