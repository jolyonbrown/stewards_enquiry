"""Print several evaluation runs side by side, plus a small-then-large split.

    uv run python scripts/compare.py <small model run> <run> ... <large model run>

The last column replays the split from the recorded runs, with no new model
calls: the first run's model goes first, and the last run's model takes over
when the first one failed closed, asked for a human, or was not confident.
Where it takes over, the time and cost of both are counted.
"""

import json
import sys
from pathlib import Path

from scorecard import cost_usd, is_fail_closed, score

MIN_CONFIDENCE = 0.8  # chosen before any comparison run, not tuned to the results


def hand_over(result: dict) -> bool:
    verdict = result["verdict"]
    return (
        is_fail_closed(verdict)
        or verdict["verdict"] == "needs_human"
        or verdict["confidence"] < MIN_CONFIDENCE
    )


def split_run(small: dict, large: dict) -> dict:
    large_by_case = {r["case"]: r for r in large["results"]}
    results = []
    for first in small["results"]:
        cost = cost_usd(first, small["price_usd_per_million_tokens"])
        if not hand_over(first):
            results.append({**first, "cost_usd": cost})
            continue
        second = large_by_case[first["case"]]
        cost += cost_usd(second, large["price_usd_per_million_tokens"])
        seconds = first["seconds"] + second["seconds"]
        results.append({**second, "cost_usd": cost, "seconds": seconds})
    return {**small, "model_id": "split", "results": results}


def short_name(model_id: str) -> str:
    return model_id.split("claude-")[-1].split("-2025")[0].removesuffix("-v1")


def main() -> int:
    runs = [json.loads(Path(p).read_text()) for p in sys.argv[1:]]
    if len(runs) < 2:
        print(__doc__)
        return 2
    cases = [[r["case"] for r in run["results"]] for run in runs]
    if any(c != cases[0] for c in cases):
        print("These runs used different findings, so they cannot be compared")
        return 2

    small, large = runs[0], runs[-1]
    handed_over = sum(hand_over(r) for r in small["results"])
    columns = {short_name(run["model_id"]): score(run) for run in runs}
    columns["split"] = score(split_run(small, large))

    print(f"{len(cases[0])} synthetic findings, one run per model\n")
    print(f"{'':<28}" + "".join(f"{name:>15}" for name in columns))
    for row in score(small):
        print(f"{row:<28}" + "".join(f"{column[row]:>15}" for column in columns.values()))
    print(
        f"\nsplit: {short_name(small['model_id'])} first, handing {handed_over} of "
        f"{len(cases[0])} findings to {short_name(large['model_id'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
