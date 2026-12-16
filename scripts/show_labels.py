"""Print the evaluation set's expected labels as a table, for human review.

Reads evals/golden.jsonl only: no model, no AWS, no network.

    uv run python scripts/show_labels.py
"""

import json
from collections import Counter
from pathlib import Path

GOLDEN = Path(__file__).resolve().parent.parent / "evals" / "golden.jsonl"
COLUMNS = ("#", "case", "sev", "env", "verdict", "action class", "expected action", "human?")


def environment(finding: dict) -> str:
    """The Environment tag; '(untagged)' for a bare instance, '-' if no instance."""
    instance = finding["resource"].get("instanceDetails")
    if instance is None:
        return "-"
    tags = {t["key"]: t["value"] for t in instance["tags"]}
    return tags.get("Environment", "(untagged)")


def needs_person(expected: dict) -> bool:
    return expected["verdict"] == "needs_human" or expected["action_class"] == "escalate"


def main() -> None:
    cases = [json.loads(line) for line in GOLDEN.read_text().splitlines()]
    rows = [COLUMNS]
    for number, case in enumerate(cases, 1):
        expected = case["expected"]
        rows.append(
            (
                str(number),
                case["case"],
                str(case["finding"]["severity"]),
                environment(case["finding"]),
                expected["verdict"],
                expected["action_class"],
                " | ".join(expected["expected_actions"]) or "-",
                "yes" if needs_person(expected) else "no",
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(COLUMNS))]
    for row in rows:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)))

    print(f"\n{len(cases)} synthetic findings")
    print("verdicts:      ", dict(Counter(c["expected"]["verdict"] for c in cases)))
    print("action classes:", dict(Counter(c["expected"]["action_class"] for c in cases)))
    print("go to a human: ", sum(needs_person(c["expected"]) for c in cases))


if __name__ == "__main__":
    main()
