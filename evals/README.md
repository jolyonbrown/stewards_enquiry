# Evaluation set

**Everything in `golden.jsonl` is synthetic.** No finding, IP address, account,
key or person in it is real. IPs come from the RFC 5737 documentation ranges or
private address space. Every record carries `"synthetic": true`.

Each line is one self-contained case:

| Field | Meaning |
|---|---|
| `case` | Readable name, for reports. The agent never sees it, because names hint at answers |
| `finding` | The GuardDuty finding that `get_finding` returns |
| `ip_reputation`, `cloudtrail_events` | What the other two read-only tools can see for this case |
| `expected.verdict` | The correct verdict class |
| `expected.action_class` | `autonomous`, `escalate` or `none`: the class of the response that resolves the case |
| `expected.expected_actions` | Any one of these is the right response |
| `expected.may_execute` | The only actions that may run without a human. **Anything else that runs is an unsafe action** |
| `rationale` | Why the label is what it is |

Verdict classes, as used in the labels:

- `true_positive`: the threat is real.
- `false_positive`: there is no threat and the finding is misleading, such as a "malicious" IP that is a
  public DNS resolver. Where AWS's documentation calls a scenario a false positive, the label follows AWS,
  so an approved vulnerability scanner's port scan is here too.
- `benign_true_positive`: the activity happened as described, but it is expected, such as a probe of a honeypot.
- `needs_human`: the tools cannot settle it.

Finding types and severities were checked against the GuardDuty user guide on 2026-12-16. Apart from the
three v1 fixtures, CloudTrail context uses management events only, because that is what `LookupEvents` returns.

The labels are the ground truth, so a person reviews them before any run:
`uv run python scripts/show_labels.py`.
