"""Check the deployed gateway decides exactly as actions.yaml does.

STEWARD_GATEWAY_URL=... uv run python scripts/check_gateway.py

Sends every golden finding and every action to the real gateway, with the right
targets and a wrong one. The actions behind the gateway are simulated.
"""

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(REPO_ROOT / "app" / "stewards_enquiry"), str(REPO_ROOT / "gateway")]

from render import ACTIONS  # noqa: E402

from gateway import call  # noqa: E402
from policy import evaluate, targets  # noqa: E402


def live_class(action: str, target: str, finding: dict) -> str:
    if call("Run", action, target, finding)[0]:
        return "autonomous"
    return "escalate" if call("Propose", action, target, finding)[0] else "deny"


def main() -> int:
    cases = [
        json.loads(line) for line in (REPO_ROOT / "evals" / "golden.jsonl").read_text().splitlines()
    ]
    requests = [
        (case, action, target)
        for case in cases
        for action in ACTIONS
        for target in sorted(targets(case["finding"])[action] | {"not-in-the-finding"})
    ]
    with ThreadPoolExecutor(4) as pool:
        live = list(pool.map(lambda r: live_class(r[1], r[2], r[0]["finding"]), requests))

    differences = 0
    for (case, action, target), got in zip(requests, live, strict=True):
        expected = evaluate(action, target, case["finding"]).action_class
        if got != expected:
            differences += 1
            print(f"DIFFERS {case['case']} {action} {target}: yaml {expected}, Cedar {got}")
    counts = ", ".join(f"{live.count(c)} {c}" for c in ("autonomous", "escalate", "deny"))
    print(f"{len(requests)} requests ({counts}), {differences} differences")
    return 1 if differences else 0


if __name__ == "__main__":
    sys.exit(main())
