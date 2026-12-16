"""Ask the policy about one action on a bundled finding. Offline; nothing runs.

uv run python scripts/ask_policy.py <finding> <action> <target>
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "app" / "stewards_enquiry"))

from policy import evaluate  # noqa: E402
from tools import get_finding  # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    finding, action, target = sys.argv[1:]
    decision = evaluate(action, target, get_finding(finding))
    print(f"{decision.action_class} (rule: {decision.rule})")
