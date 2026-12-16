"""Call an action through AgentCore Gateway, where Cedar decides.

Optional: nothing here is used unless STEWARD_GATEWAY_URL is set. The Cedar
policies are in gateway/policies. They only see the arguments built by facts(),
which come from the GuardDuty finding and never from the model.
"""

import json
import logging
import math
import os
import urllib.request

from policy import environment, load_policy, targets

logger = logging.getLogger("stewards_enquiry.gateway")

GATEWAY_URL_ENV = "STEWARD_GATEWAY_URL"
DENIED = "not allowed due to policy enforcement"


def facts(action: str, target: str, finding: dict) -> dict:
    """The tool arguments, which are also everything Cedar can base a decision on."""
    return {
        "target": target,
        "finding_id": finding["id"],
        "severity": math.floor(finding["severity"]),
        "environment": environment(finding, load_policy()["non_production_environments"]),
        "finding_targets": sorted(targets(finding).get(action, set())),
    }


def _post(url: str, body: dict) -> dict:
    """POST to the gateway, signed with the caller's AWS credentials."""
    import botocore.session  # deferred: offline mode needs no AWS library
    from botocore.awsrequest import AWSRequest
    from botocore.model import ServiceId
    from botocore.signers import RequestSigner

    session = botocore.session.get_session()
    name = "bedrock-agentcore"
    signer = RequestSigner(
        ServiceId(name),
        url.split(".")[-3],  # https://<id>.gateway.bedrock-agentcore.<region>.amazonaws.com/mcp
        name,
        "v4",
        session.get_credentials(),
        session.get_component("event_emitter"),
    )
    request = AWSRequest(
        "POST",
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    signer.sign("InvokeGateway", request)
    prepared = request.prepare()
    with urllib.request.urlopen(
        urllib.request.Request(url, prepared.body, dict(prepared.headers)), timeout=30
    ) as response:
        return json.load(response)


def call(group: str, action: str, target: str, finding: dict, url: str | None = None) -> tuple:
    """Call <group>___<action>, group being Run or Propose. Returns (allowed, text).

    Only a policy denial returns False. Any other failure raises.
    """
    reply = _post(
        url or os.environ[GATEWAY_URL_ENV],
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": f"{group}___{action}",
                "arguments": facts(action, target, finding),
            },
        },
    )
    # A denial arrives as a JSON-RPC error (seen 2026-12-16); the docs show isError instead.
    error = reply.get("error")
    result = reply.get("result", {})
    text = error["message"] if error else result["content"][0]["text"]
    if not error and not result.get("isError"):
        return True, text
    if DENIED in text:
        return False, text
    raise RuntimeError(f"gateway error: {text}")


def send(requested: dict, finding: dict) -> dict:
    """Send one action through the gateway. Cedar can tighten the local decision, not loosen it."""
    if requested["status"] == "denied":
        return requested
    action, target = requested["action"], requested["target"]
    try:
        if requested["status"] == "executed" and call("Run", action, target, finding)[0]:
            return requested
        if call("Propose", action, target, finding)[0]:
            if requested["status"] == "executed":
                return {**requested, "status": "pending_approval", "rule": "cedar"}
            return requested
        return {**requested, "status": "denied", "rule": "cedar"}
    except Exception as exc:
        # Unreachable or unclear. An approval request stays in the queue; anything else
        # is not recorded as executed. Either way a human is told.
        logger.warning("gateway call failed for %s on %s: %s", action, target, exc)
        if requested["status"] == "pending_approval":
            return requested
        return {**requested, "status": "denied", "rule": "gateway-error"}
