"""Build the gateway's CloudFormation template from template.yaml and policies/*.cedar.

uv run python gateway/render.py > gateway/build.json
"""

import json
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
AMENDMENT = "forbid_run_revoke_unknown_environment"

ACTIONS = {
    "close_false_positive": "Close the finding as a false positive.",
    "isolate_instance_sg": "Isolate one instance by its security group.",
    "stop_instance": "Stop one instance.",
    "revoke_iam_sessions": "Revoke the active sessions of one IAM user or role.",
    "disable_access_key": "Disable one access key.",
}
# Cedar cannot answer "ask a human", so every action exists twice.
TARGETS = {"Run": "Runs now.", "Propose": "Waits for a human; runs nothing."}

# What Cedar decides on. Our code fills these in from the finding, never the model.
INPUTS = {
    "target": {"Type": "string"},
    "finding_id": {"Type": "string"},
    "severity": {"Type": "integer", "Description": "Rounded down"},
    "environment": {"Type": "string", "Description": "production, non_production or unknown"},
    "finding_targets": {
        "Type": "array",
        "Items": {"Type": "string"},
        "Description": "The identifiers in the finding this action may be aimed at",
    },
}


def policies() -> dict[str, str]:
    """Name to Cedar text, permits first: a forbid with nothing to forbid is rejected."""
    files = sorted((HERE / "policies").glob("*.cedar"), key=lambda p: (p.stem[0] != "p", p.stem))
    return {p.stem: p.read_text() for p in files}


def target(name: str, note: str) -> dict:
    schema = {"Type": "object", "Properties": INPUTS, "Required": list(INPUTS)}
    tools = [
        {"Name": action, "Description": f"{text} {note} Simulated.", "InputSchema": schema}
        for action, text in ACTIONS.items()
    ]
    return {
        "Type": "AWS::BedrockAgentCore::GatewayTarget",
        "Properties": {
            "GatewayIdentifier": {"Fn::GetAtt": ["Gateway", "GatewayIdentifier"]},
            "Name": name,
            "CredentialProviderConfigurations": [{"CredentialProviderType": "GATEWAY_IAM_ROLE"}],
            "TargetConfiguration": {
                "Mcp": {
                    "Lambda": {
                        "LambdaArn": {"Fn::GetAtt": ["Actions", "Arn"]},
                        "ToolSchema": {"InlinePayload": tools},
                    }
                }
            },
        },
    }


def render() -> dict:
    template = yaml.safe_load((HERE / "template.yaml").read_text())
    resources = template["Resources"]
    resources["Actions"]["Properties"]["Code"] = {"ZipFile": (HERE / "handler.py").read_text()}
    for name, note in TARGETS.items():
        resources[f"{name}Target"] = target(name, note)

    # One at a time: each policy is checked against the ones already there.
    previous = [f"{name}Target" for name in TARGETS]
    for name, text in policies().items():
        resource_id = "Policy" + name.title().replace("_", "")
        resources[resource_id] = {
            "Type": "AWS::BedrockAgentCore::Policy",
            "DependsOn": previous,
            "Properties": {
                "PolicyEngineId": {"Fn::GetAtt": ["PolicyEngine", "PolicyEngineId"]},
                "Name": name,
                "Definition": {
                    "Cedar": {
                        "Statement": {
                            "Fn::Sub": [
                                text,
                                {"GatewayArn": {"Fn::GetAtt": ["Gateway", "GatewayArn"]}},
                            ]
                        }
                    }
                },
                "ValidationMode": "FAIL_ON_ANY_FINDINGS",
                "EnforcementMode": {"Ref": "AmendmentMode"} if name == AMENDMENT else "ACTIVE",
            },
        }
        previous = [resource_id]
    return template


if __name__ == "__main__":
    print(json.dumps(render(), indent=2))
