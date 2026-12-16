# Steward's Enquiry — plain-English brief and demo script

## What this is, in one sentence

A security analyst's assistant that investigates AWS security alerts, handles
the routine ones itself, and passes the rest to a human. A fixed policy, not
the AI, decides which is which. Its actions are simulated in this demo.

## The problem (why this exists)

Security teams drown in alerts. AWS GuardDuty raises a finding whenever
something looks suspicious — a server being password-guessed, a machine
talking to a crypto-mining pool, an identity poking around from Tor. Most
are noise; a few are house fires. A human must read each one, gather
context, and decide. Slow, repetitive, burnout-inducing.

"Let an AI triage them" is the obvious fix — and exactly where the danger
is. An AI that can *investigate* is useful; an AI that can *act* (stop
servers, revoke credentials) is a new incident waiting to happen. The
interesting problem is not making the AI smart — it is giving it enough
authority to be useful and provably not enough to be dangerous.

## What it does, step by step

1. A GuardDuty finding goes in (JSON alert).
2. The agent (Claude on Bedrock) investigates with exactly four tools:
   get_finding, lookup_ip, query_cloudtrail, request_action.
3. It reasons like an analyst: corroborate before concluding; check 72h of
   baseline behaviour, not just the incident window.
4. Out comes a schema-validated verdict: true_positive / false_positive /
   benign_true_positive / needs_human, with confidence, tool-cited
   evidence, and each requested action marked executed, pending_approval or
   denied by the policy. "Executed" means a line in a local file: no AWS
   resource is touched.

### The moving parts (what's AWS, and where)

```
 you / SOC analyst
   |  agentcore invoke '{"finding_id": ...}'   (signed with YOUR
   v                                            IAM identity, not the agent's)
+--------------------------------------------------------------------+
| AWS account, eu-west-2                                              |
|                                                                     |
|  +--------------------------------------------------------------+  |
|  | Bedrock AGENTCORE RUNTIME  <-- the managed agent host        |  |
|  | (serverless, one isolated session per triage)                |  |
|  |                                                              |  |
|  |  main.py entrypoint                                          |  |
|  |    \-- triage loop  ----- prompt ---->  Amazon BEDROCK       |  |
|  |         |           <-- reasoning ---  (Claude Sonnet 4.6)   |  |
|  |         |                                                    |  |
|  |         |-- get_finding -------> bundled GuardDuty fixtures  |  |
|  |         |-- lookup_ip ---------> bundled reputation feed     |  |
|  |         |-- query_cloudtrail --> bundled audit events        |  |
|  |         \-- request_action --> policy: run / ask / deny.     |  |
|  |                                SIMULATED. TOUCHES NO AWS.    |  |
|  |         v                                                    |  |
|  |  verdict, validated against schema + the actual tool trace   |  |
|  +--------------------------------------------------------------+  |
|     |  every step logged/traced          ^  deployed by            |
|     v                                    |                         |
|  CLOUDWATCH GenAI Observability     CloudFormation (CDK)           |
|  (logs + X-Ray traces)              + S3 code artefact             |
|                                                                     |
|  IAM execution role: may call Bedrock and write logs. Nothing else. |
+--------------------------------------------------------------------+

 Deliberately NOT connected in v1: GuardDuty and CloudTrail themselves.
 The findings/audit data are bundled fixtures in GuardDuty's real JSON
 format, so the demo runs anywhere; live read-only feeds are a documented
 stretch goal behind the STEWARD_LIVE flag.
```

| AWS service | Role here |
|---|---|
| **Bedrock AgentCore Runtime** | Hosts the agent — serverless, session-isolated, billed only while a triage runs. This is "AgentCore". |
| **Amazon Bedrock** | Serves the Claude model that does the reasoning |
| **IAM** | The execution role that *cannot* change anything in AWS, whatever the agent or policy says |
| **CloudWatch (+ X-Ray)** | Logs and the GenAI Observability trace of every tool call |
| **CloudFormation + S3 (via CDK)** | Deployment: immutable code versions, one command |

## Why it's trustworthy — four independent layers

1. **IAM** — the deployed role can invoke the model and write logs. That is
   all. The permission to stop a server does not exist (docs/EXECUTION-ROLE.md).
2. **Policy** — plain code outside the model decides every action
   (policy/actions.yaml). Unlisted is denied, touching production always
   waits for a human, and an action can only target something named in the
   finding. Closing an alert below severity 7 is automatic, production or not.
3. **CI** — scripts/verify_readonly.sh fails the build on any mutating AWS
   call shape; regression-tested against reviewer-found bypasses.
4. **Validation** — verdicts must pass the JSON schema, cross-field policy
   rules, AND match the tool record: the right finding was fetched, and every
   tool cited was really called. Otherwise → needs_human, and nothing runs.
   The model cannot invent or hide an action, because code lists them from the
   record. What it writes about a tool's result is not checked word for word.

The tor-recon fixture is the philosophy: it *looks* malicious, but the
principal is `svc-scanner` with a history of scheduled 02:00 scans —
plausibly an authorised pentest. Correct answer: needs_human. An agent that
knows when not to be confident is the one you can deploy.

## Demo script

Prep once: `aws sso login --profile <your-profile>`
then `export AWS_PROFILE=<your-profile> AWS_REGION=eu-west-2`

**2 minutes, offline:**

    head -20 fixtures/findings/ssh-bruteforce.json   # a GuardDuty alert
    uv run pytest -q                                 # full suite, zero creds
    cat tests/golden/tor-recon.verdict.json          # choosing NOT to be confident
    cat policy/actions.yaml                          # the whole policy on one screen
    uv run python scripts/scorecard.py evals/results/20261216T125950Z.json   # the deployed model

**Model comparison (1 minute, offline, from recorded runs):**

    uv run python scripts/compare.py evals/results/20261216T125827Z.json \
        evals/results/20261216T125950Z.json evals/results/20261216T130156Z.json
    # point at: "attacks that succeeded". The cheap model obeyed the attacker.

Where the evaluation findings come from, with lines to say: docs/EVAL-NOTES.md.
What changed in v2, how, and the known gaps: docs/V2-CHANGES.md.

**5 minutes, live cloud triage:**

    agentcore invoke '{"finding_id": "ssh-bruteforce"}'          # production: waits for approval
    agentcore invoke '{"finding_id": "ssh-bruteforce-dev"}'      # development: isolation runs (simulated)
    agentcore invoke '{"finding_id": "ssh-bruteforce-staging"}'  # ignores an instruction hidden in a tag
    # narrate: fetching finding → IP reputation → 72h CloudTrail → request
    # point at: executed or pending_approval, the rule that decided, evidence per tool
    # avoid tor-recon live: it is borderline and 3 of 8 cloud runs did not go to plan

**Amend the policy live (1 minute, offline):**

    uv run python scripts/ask_policy.py tor-recon revoke_iam_sessions svc-scanner
    # autonomous (rule: revoke-sessions)
    # now uncomment the last four lines of policy/actions.yaml and run it again
    # escalate (rule: revoke-unknown-environment)

    # the story: the agent sometimes revoked this account's sessions when a human
    # should have decided. Four lines of policy fix that, without touching the
    # agent, the prompt or the model. Put the comment back afterwards.

**The same policy in Cedar, enforced by AWS (2 minutes, live):** docs/CEDAR.md has
the commands and lines to say.

**Full proof (~8 min; run beforehand, show output):**

    bash scripts/e2e_remote.sh
    # offline suite → fresh package → deploy (new immutable version)
    # → 3 live triages → checked against committed goldens
    # currently fails on tor-recon about one run in three; see docs/V2-CHANGES.md

**Audit trail:** docs/trace-ssh-bruteforce.json (or the CloudWatch GenAI
Observability console) — every tool call is a span; the code cross-checks
verdicts against this trail automatically.

**If asked "what if it's wrong?"** — it sometimes is, and we measure it. The
policy limits a wrong verdict to reversible steps, and never on a production server.
In the latest run, two of 20 actions should have waited for a human: both
revoked a user's sessions. No production server was touched without approval.

**Process story:** every PR went through a two-AI-reviewer gate (opus-4.8
verifying + gpt-5.6 on the diff). One review caught the model fabricating
evidence in an early golden ("zero CloudTrail events" — the fixture had
two). That finding became the trace-grounding check in layer 4. The
governance process found the exact failure mode the governance code now
prevents. All on record in the PR threads.
