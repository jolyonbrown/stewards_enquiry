"""Ask the Cedar policies about one action on a bundled finding.

uv run python scripts/ask_cedar.py <finding> <action> <target>          offline
uv run python scripts/ask_cedar.py <finding> <action> <target> --live   real gateway

Offline runs the Cedar engine locally on gateway/policies. Live calls the
deployed gateway (STEWARD_GATEWAY_URL); the action behind it is simulated.
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO_ROOT / "app" / "stewards_enquiry"), str(REPO_ROOT / "gateway")]

import cedarpy  # noqa: E402
from render import ACTIONS, AMENDMENT, TARGETS, policies  # noqa: E402

import gateway  # noqa: E402
from tools import get_finding  # noqa: E402

GATEWAY = "arn:aws:bedrock-agentcore:eu-west-2:000000000000:gateway/offline"


def _uid(kind: str, name: str) -> dict:
    return {"type": f"AgentCore::{kind}", "id": name}


ENTITIES = [
    {
        "uid": _uid("Action", f"{group}___{action}"),
        "attrs": {},
        "parents": [_uid("Action", group)],
    }
    for group in TARGETS
    for action in ACTIONS
]


def decide(
    group: str, action: str, target: str, finding: dict, amended: bool = False
) -> tuple[bool, list[str]]:
    """Whether Cedar allows <group>___<action>, and the policies that decided it."""
    active = {n: text for n, text in policies().items() if amended or n != AMENDMENT}
    result = cedarpy.is_authorized(
        {
            "principal": 'AgentCore::IamEntity::"agent"',
            "action": f'AgentCore::Action::"{group}___{action}"',
            "resource": f'AgentCore::Gateway::"{GATEWAY}"',
            "context": {"input": gateway.facts(action, target, finding)},
        },
        "\n".join(active.values()).replace("${GatewayArn}", GATEWAY),
        ENTITIES,
    )
    if result.diagnostics.errors:
        raise RuntimeError(result.diagnostics.errors)
    names = list(active)  # Cedar numbers policies in order: policy0, policy1...
    reasons = [names[int(r.removeprefix("policy"))] for r in result.diagnostics.reasons]
    return result.allowed, sorted(reasons)


def action_class(
    action: str, target: str, finding: dict, amended: bool = False
) -> tuple[str, list[str]]:
    """The class as actions.yaml names it: Run allowed, only Propose allowed, or neither."""
    runs, why = decide("Run", action, target, finding, amended)
    if runs:
        return "autonomous", why
    if decide("Propose", action, target, finding, amended)[0]:
        return "escalate", why or ["no permit to run it"]
    return "deny", why or ["no permit at all"]


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 3:
        raise SystemExit(__doc__)
    finding, action, target = get_finding(args[0]), args[1], args[2]
    if "--live" in sys.argv:
        for group in TARGETS:
            allowed, text = gateway.call(group, action, target, finding)
            print(f"{group}___{action}: {'ALLOWED' if allowed else 'DENIED'}\n  {text}")
    else:
        name, why = action_class(action, target, finding)
        print(f"{name} (Cedar: {', '.join(why)})")
