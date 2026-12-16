"""The action tools behind the gateway. Simulated: no AWS client, nothing is changed.

Cedar has already allowed the call by the time this runs. Run___* reports the
action as executed, Propose___* as waiting for a human.
"""

import json


def handler(event, context):
    group, action = context.client_context.custom["bedrockAgentCoreToolName"].split("___", 1)
    result = {
        "action": action,
        "target": event["target"],
        "finding_id": event["finding_id"],
        "status": "executed" if group == "Run" else "pending_approval",
        "simulated": True,
    }
    print(json.dumps(result))
    return result
