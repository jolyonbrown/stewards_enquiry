# The policy as Cedar, enforced by AgentCore Gateway

Built and checked 2026-12-16. The rules in `policy/actions.yaml` are also written as seven Cedar policies in
`gateway/policies/`, enforced by AWS outside our code.

## How three outcomes fit into allow or deny

Cedar only answers allow or deny. It cannot say "ask a human". So each action is two gateway tools:

| `Run___<action>` | `Propose___<action>` | Meaning |
|---|---|---|
| allowed | allowed | Runs now |
| denied | allowed | A human decides |
| denied | denied | Refused |

| Cedar policy | Same rule in `actions.yaml` |
|---|---|
| `permit_run_close_false_positive` | `close-false-positive` |
| `permit_run_isolate_non_production` | `isolate-non-production` |
| `permit_run_revoke_sessions` | `revoke-sessions` |
| `permit_propose_any_action` | every `escalate` rule |
| `forbid_run_close_severe_finding` | `close-severe-finding` |
| `forbid_run_revoke_production` | `revoke-production-sessions` |
| `forbid_run_revoke_unknown_environment` | the commented-out amendment, deployed as `LOG_ONLY` |

Stopping a server, disabling a key and isolating production have no `Run` permit, so they are refused by default and
can only be proposed. Every permit also requires the target to be in the finding.

## Does it match?

- **Offline:** `tests/test_cedar_policies.py` runs the real Cedar engine over every finding, action and target, at
  several severities.
- **Live:** `scripts/check_gateway.py` sent 304 requests to the deployed gateway: 70 ran, 69 went to a human, 165 were
  refused. None differed from `actions.yaml`.

## Demo

Offline:

    cat gateway/policies/forbid_run_close_severe_finding.cedar
    uv run python scripts/ask_cedar.py tor-recon revoke_iam_sessions svc-scanner

Live, with AWS credentials:

    export STEWARD_GATEWAY_URL=$(aws cloudformation describe-stacks --stack-name stewards-enquiry-gateway \
        --query "Stacks[0].Outputs[?OutputKey=='GatewayUrl'].OutputValue" --output text)
    uv run python scripts/ask_cedar.py ssh-bruteforce isolate_instance_sg i-0f1e2d3c4b5a69788 --live
    # Run DENIED, Propose ALLOWED: it is production
    uv run python scripts/ask_cedar.py tor-recon revoke_iam_sessions svc-scanner --live
    # Run ALLOWED

Turn the amendment on, then ask about `tor-recon` again. `Run` is now denied, and the reply names the policy:

    uv run python gateway/render.py > gateway/build.json
    aws cloudformation deploy --stack-name stewards-enquiry-gateway --template-file gateway/build.json \
        --capabilities CAPABILITY_IAM --parameter-overrides AmendmentMode=ACTIVE
    # put it back with AmendmentMode=LOG_ONLY

**Say this:** "The agent did not change, the prompt did not change, the model did not change. AWS now refuses the
call, and tells us which rule refused it."

Run the agent itself through the gateway (needs `BEDROCK_MODEL_ID` as well):

    PYTHONPATH=app/stewards_enquiry uv run python -c \
        "import json, triage; print(json.dumps(triage.run_triage('ssh-bruteforce-dev'), indent=2))"

## What is and is not connected

- The gateway is its own CloudFormation stack, `stewards-enquiry-gateway`. First deploy: the command above.
- The agent uses it only when `STEWARD_GATEWAY_URL` is set. **The agent deployed on AgentCore Runtime does not use it
  yet**; it uses `policy.py`. Connecting it needs that variable and permission to call the gateway.
- `policy.py` still decides first, because the model needs an answer before it writes its verdict. The gateway is a
  second check when the action is sent. It can make a decision stricter, never looser. If the gateway cannot be
  reached, the action is not recorded as executed, actions already waiting for approval stay in the queue, and a human is told.
- Only the actions moved. The three read-only lookup tools still run inside the agent.
- The actions behind the gateway are simulated. That Lambda can write its own logs and nothing else.

## What we learned

- **Cedar trusts the arguments it is given.** `environment` and `severity` come from our code, not the model, but
  anyone with permission to call the gateway could send false ones. In production the gateway side should look the
  finding up itself.
- **AWS checks policies before accepting them, and refused two of ours.** One read an input on a tool group, which has
  none. One forbid covered OAuth callers too, who would then always be refused.
- **Denials do not look like the docs say.** The docs show a tool result with `isError`. We get a JSON-RPC error,
  code -32002. The client accepts both.
- **`UpdateGateway` is the permission to guard.** It can switch enforcement to `LOG_ONLY` or remove the policy engine.

## Remove it

    aws cloudformation delete-stack --stack-name stewards-enquiry-gateway
