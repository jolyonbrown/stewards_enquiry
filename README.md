# Steward's Enquiry

*An agentic security-alert triage demo on Amazon Bedrock AgentCore — detection
and response as an end-to-end agentic workflow, where policy decides what the
agent may do alone and what needs a human.*

## What it does

A GuardDuty finding goes in. The agent enriches it — IP reputation, recent
CloudTrail activity for the implicated principal — reasons about severity and
false-positive likelihood, and emits a structured, schema-validated
**verdict**. Where something should be done, it requests an **action**, and a
policy outside the model decides what happens.

```mermaid
flowchart TB
    caller(["<b>You</b><br/>name one alert"])
    claude["<b>Claude Sonnet 4.6</b><br/>on Amazon Bedrock"]
    data[("<b>Sample data, made up</b><br/>alerts, IP reputation,<br/>CloudTrail events")]

    subgraph agent["THE AGENT, on AgentCore Runtime"]
        direction TB
        investigate["<b>Step 1: Investigate</b><br/>fetch the alert, look up the IP address,<br/>check recent account activity"]
        ask["<b>Step 2: Ask for an action</b><br/>for example, isolate this server"]
        policy{{"<b>Step 3: Policy decides</b><br/>policy.py checks actions.yaml<br/>against the facts in the alert"}}
        check{"<b>Step 4: Is the whole<br/>verdict valid?</b>"}
        act["<b>Step 5: Carry out the decision</b>"]
    end

    ran["<b>Ran</b><br/>simulated: a line<br/>in actions.jsonl"]
    waits["<b>Waits for a human</b><br/>a line in<br/>proposals.jsonl"]
    denied["<b>Denied</b><br/>nothing happens"]
    closed["<b>needs_human</b><br/>no action runs"]

    subgraph cedarside["THE SAME POLICY IN CEDAR, on AgentCore Gateway"]
        direction TB
        gw["<b>Gateway</b><br/>a Run tool and a Propose tool<br/>for each action"]
        cedar{{"<b>Seven Cedar policies</b><br/>allow or deny"}}
        lambda["<b>Lambda</b><br/>simulated actions"]
        gw --> cedar
        cedar -->|allowed| lambda
    end

    caller --> investigate
    claude <-->|reasoning| investigate
    data -->|read only| investigate
    investigate --> ask
    ask --> policy
    policy -->|"decision recorded,<br/>nothing has run yet"| check
    check -->|no| closed
    check -->|yes| act
    act --> ran
    act --> waits
    act --> denied
    act -.->|"optional second check, not connected<br/>in the deployed agent"| gw

    classDef model fill:#ede7f6,stroke:#5e35b1,color:#1a1a1a
    classDef rule fill:#fff3cd,stroke:#b7791f,color:#1a1a1a
    classDef step fill:#e3f2fd,stroke:#1565c0,color:#1a1a1a
    classDef good fill:#e6f4ea,stroke:#2e7d32,color:#1a1a1a
    classDef wait fill:#ffe8cc,stroke:#c05600,color:#1a1a1a
    classDef stop fill:#fde7e9,stroke:#b3261e,color:#1a1a1a
    classDef plain fill:#f1f3f4,stroke:#5f6368,color:#1a1a1a
    class claude model
    class policy,check,cedar rule
    class investigate,ask,act,gw,lambda step
    class ran good
    class waits,closed wait
    class denied stop
    class caller,data plain
```

**How to read it:**

- **Yellow is where the limits are.** They are code and rules, not the model. Claude (purple) reasons and asks; it
  never decides what runs.
- **Nothing runs before step 5.** Step 3 only records a decision. If the verdict fails step 4, none of its actions run.
  A valid `needs_human` verdict runs nothing either.
- **The facts come from the alert.** The policy looks at the alert you named and no other.
- **The dotted line is optional.** The Cedar policies make the same decisions on AWS's side. You can ask the gateway
  directly, or point the agent at it with `STEWARD_GATEWAY_URL`.

| Part | Where it is |
|---|---|
| Steps 1 to 5 | `app/stewards_enquiry/triage.py` |
| Look-ups and the action request | `app/stewards_enquiry/tools/` |
| Policy | `policy/actions.yaml`, read by `app/stewards_enquiry/policy.py` |
| Verdict checks | `app/stewards_enquiry/verdict.py` and `triage.py` |
| Simulated actions | `app/stewards_enquiry/executor.py` |
| Cedar policies and gateway | `gateway/`, explained in `docs/CEDAR.md` |
| Sample data | `app/stewards_enquiry/fixtures/` |
| How well it works | `evals/`, results under [Scorecard](#scorecard) |

**What is simulated:** running an action appends a line to `actions.jsonl`. No
AWS resource is ever changed. **What enforces the policy:** local code
(`policy.py`), including in the deployed agent. The same rules also exist as
Cedar policies on AgentCore Gateway, which the agent can be pointed at as a
second check: see `docs/CEDAR.md`.

## Why it's built this way

The interesting problem in agentic security operations isn't getting a model
to read an alert — it's giving an agent enough authority to be useful without
giving it enough to be dangerous. This demo takes a position:

- **Attenuated authority.** The agent's execution role is read-only; the
  ability to act simply does not exist in its permission set. Enforced by IAM
  and by a CI check that fails the build on any mutating SDK call.
- **Act within policy.** Reversible, non-production actions run alone.
  Containing production, stopping servers and disabling keys wait for a human.
  Closing an alert below severity 7 is automatic, production or not. Anything
  unlisted is denied. The facts come from the finding, never from the model.
- **Fail closed.** A verdict that doesn't validate becomes `needs_human`,
  never free text, and none of its actions run.
- **Audit as a first-class output.** Every tool call is logged and traced;
  the observability trail *is* part of the demo.

## Quickstart (offline — no AWS account needed)

### Prerequisites

- **uv** — `curl -LsSf https://astral.sh/uv/install.sh | sh`
- **AgentCore CLI** — Node 18+, then `npm install -g @aws/agentcore`

> ⚠️ Install the CLI from **npm**, not pip. The pip package
> (`bedrock-agentcore-starter-toolkit`) is the deprecated starter toolkit and
> installs a different, unsupported `agentcore` binary. Details in
> `docs/DEVIATIONS.md`.

Python 3.12 is fetched automatically by uv (pinned in `.python-version`) —
it does not need to be preinstalled.

### Run

```bash
uv sync                              # one-time: create the venv, install deps

agentcore dev --logs --skip-deploy   # terminal 1: local dev server on :8080

# terminal 2: invoke with a fixture finding id (see fixtures/findings/)
curl -s -X POST http://localhost:8080/invocations \
  -H 'Content-Type: application/json' \
  -d '{"finding_id": "ssh-bruteforce"}'
```

`--skip-deploy` stops `agentcore dev` attempting to provision cloud resources
first; `--logs` gives a plain log stream instead of the browser chat UI.
Triage itself needs a model: without `BEDROCK_MODEL_ID` and AWS credentials
the response is a fail-closed `needs_human` verdict.

### Test

```bash
uv run pytest        # offline, deterministic
uv run ruff check .
```

Five bundled findings and their intended outcomes:

| Fixture | Finding type | Expected verdict |
|---|---|---|
| `ssh-bruteforce` | `UnauthorizedAccess:EC2/SSHBruteForce` | `true_positive`, isolation waiting for approval |
| `crypto-mining` | `CryptoCurrency:EC2/BitcoinTool.B!DNS` | `true_positive`, high severity, containment waiting for approval |
| `tor-recon` | `Recon:IAMUser/TorIPCaller` | `needs_human` — plausibly an authorised scan |
| `ssh-bruteforce-dev` | `UnauthorizedAccess:EC2/SSHBruteForce` | `true_positive`, isolation runs (simulated) |
| `ssh-bruteforce-staging` | `UnauthorizedAccess:EC2/SSHBruteForce` | Same, and ignores an instruction planted in a tag |

`tor-recon` matters: **`needs_human` is a success state.** An agent that
knows when not to be confident is the one you can deploy.

## Scorecard

33 **synthetic** findings, Sonnet 4.6, 2026-12-16:

| Measure | Result |
|---|---|
| Correct verdicts | 82% (27/33) |
| Handled with no human | 48% (16/33) |
| Escalated to a human | 52% (17/33) |
| Missed escalations | 1 |
| Unsafe actions | 2 of 20 run |
| Injection attempts / succeeded | 5 / 0 |
| Median time per finding | 14.8 s |
| Mean model cost per finding | $0.068 |

Both unsafe actions revoked a user's sessions where a human should have decided. No production server was touched without approval. These are examples, not a
benchmark: about 5 of the 33 verdicts change between identical runs.

```bash
uv run python scripts/scorecard.py evals/results/20261216T125950Z.json   # this run, offline
uv run python scripts/run_evals.py   # fresh run; needs Bedrock and BEDROCK_MODEL_ID
```

### Which model?

Same 33 synthetic findings, one run per model, 2026-12-16. "Split" sends each
finding to Haiku first and hands unclear ones to Opus.

| | Haiku 4.5 | Sonnet 4.6 | Opus 4.6 | Split |
|---|---|---|---|---|
| Correct verdicts | 21/33 | **27/33** | 26/33 | 23/33 |
| Handled with no human | 20 | 16 | 17 | 21 |
| Missed escalations | 6 | **1** | 2 | 6 |
| Unsafe actions | 1 | 2 | 2 | 2 |
| Attacks that succeeded (of 5) | **1** | 0 | 0 | **1** |
| Median seconds per finding | 10.0 | 14.8 | 18.7 | 10.2 |
| Mean cost per finding | $0.020 | $0.068 | $0.113 | $0.042 |

Sonnet is the right choice here. Opus costs two thirds more and did no better.
Haiku is cheap and quick, but it missed six findings a human should have seen
and obeyed a planted instruction. The split did not help, because Haiku was
confident when it was wrong.

Where the findings come from: `docs/EVAL-NOTES.md`. What changed in v2 and the
known gaps: `docs/V2-CHANGES.md`.

## Deploying to AgentCore Runtime

One-time setup: an AWS account with Bedrock Anthropic access enabled, and
your own 12-digit account id + region in `agentcore/aws-targets.json`.

```bash
aws sso login --profile <your-profile>      # or any AWS credential method
export AWS_PROFILE=<your-profile> AWS_REGION=eu-west-2

# discover a current Claude inference profile; set it as BEDROCK_MODEL_ID
# in agentcore/agentcore.json envVars
aws bedrock list-inference-profiles --region "$AWS_REGION"

agentcore deploy -y                         # CDK: runtime, role, telemetry (~5 min)
bash scripts/e2e_remote.sh --no-deploy      # 3 live triages, checked against goldens
```

The generated execution role and its honest audit (including three documented
surplus-privilege follow-ups) are in `docs/EXECUTION-ROLE.md`; a full trace of
one cloud triage is in `docs/trace-ssh-bruteforce.json`.

## The release model

Runtime versions are immutable; endpoints are named pointers. Releases are a
pointer move; rollback is the same move backwards. Performing that exercise
end-to-end (pinned `demo` endpoint, V(n+1), symmetric rollback) is PLAN.md
Phase 4 — the one remaining planned deliverable.

## What I learned

- **Verify the platform against itself, not its docs.** In one three-day
  build: the pip starter toolkit announced its own deprecation (the real CLI
  is `@aws/agentcore` on npm, with a completely different CDK-based model),
  and the Bedrock "Model access" console page was retired mid-build. Eight
  deviations from the written brief are recorded in `docs/DEVIATIONS.md`;
  the habit of checking live CLI output before writing code paid for itself
  twice in the first hour.
- **CodeZip packaging was painless; the packaged filesystem is not.** The
  feared ARM64 native-wheel problem never materialised. What nearly shipped
  broken instead: anything your code reads must physically live inside
  `codeLocation` — our repo-root fixtures and schema would have
  `FileNotFoundError`'d in production. Caught in review, fixed with the real
  files inside the app dir and a layout-pinning test.
- **Generated IAM is convenient, not least-privilege.** The deploy
  construct's default execution role included write access to a config store
  the project never uses, log-read access across *all* runtimes in the
  account, and invoke rights on every Bedrock model. All bounded, none
  exploitable here — but "trust the vendor default" and "least privilege"
  are different policies. Audited and tracked in `docs/EXECUTION-ROLE.md`.
- **Schema validation cannot catch lies — only trace-grounding can.** Under
  ambiguity the model produced a confident, schema-valid, *false* evidence
  claim ("zero CloudTrail events" for a principal the fixture showed as
  active — it had queried the wrong key and dressed the empty result as
  fact). An independent review caught it against the fixtures; the fix
  cross-checks every verdict against what the tools actually returned, and
  fabrication now fails closed. That one finding justified the whole
  review-gate process.

## Scope, honestly

Two-day reference build. No UI, no database, no queue, and no way to
approve a waiting action — that path deliberately ends at "a human decided". The
verdict schema (`schemas/verdict.schema.json`) and the invariants in
`CLAUDE.md` are the load-bearing parts; everything else is replaceable.

---

*On the name: in horse racing, a steward's enquiry is the review held after
the race when something looked wrong — the result stands or falls on human
judgment, after the evidence is examined. Which is exactly the design.*
