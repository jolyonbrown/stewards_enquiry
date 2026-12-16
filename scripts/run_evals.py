"""Run every finding in evals/golden.jsonl through the agent, then score it.

Needs Bedrock access; everything except the model calls is offline:

    AWS_PROFILE=<your-profile> AWS_REGION=eu-west-2 BEDROCK_MODEL_ID=<profile id> \\
        uv run python scripts/run_evals.py

Each case runs in its own temporary fixtures directory, so a case can only see
its own evidence. Cases run in separate processes because the tools find their
fixtures through environment variables.
"""

import io
import json
import logging
import os
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from contextlib import redirect_stdout
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "app" / "stewards_enquiry"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from scorecard import print_scorecard  # noqa: E402

from triage import run_triage_with_usage  # noqa: E402

GOLDEN = REPO_ROOT / "evals" / "golden.jsonl"
PRICES = REPO_ROOT / "evals" / "prices.json"
RESULTS_DIR = REPO_ROOT / "evals" / "results"
WORKERS = 4


def write_fixtures(case: dict, directory: Path) -> None:
    """Lay one case out the way the tools expect fixtures/ to look.

    The file is named after the finding id: case names hint at the answer and
    get_finding lists file names in its error message.
    """
    finding = case["finding"]
    (directory / "findings").mkdir()
    (directory / "findings" / f"{finding['id']}.json").write_text(json.dumps(finding))
    (directory / "ip_reputation.json").write_text(json.dumps(case["ip_reputation"]))
    (directory / "cloudtrail_events.json").write_text(json.dumps(case["cloudtrail_events"]))


def log_to(path: Path) -> None:
    """Send this worker's tool calls, policy decisions and verdicts to one shared file."""
    logging.basicConfig(filename=path, format="%(message)s")
    logging.getLogger("stewards_enquiry").setLevel(logging.INFO)


def run_case(case: dict) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        write_fixtures(case, Path(tmp))
        os.environ["STEWARD_FIXTURES_DIR"] = tmp
        os.environ["STEWARD_PROPOSALS_PATH"] = str(Path(tmp) / "proposals.jsonl")
        os.environ["STEWARD_ACTIONS_PATH"] = str(Path(tmp) / "actions.jsonl")
        started = time.perf_counter()
        with redirect_stdout(io.StringIO()):  # Strands streams the model's text to stdout
            verdict, usage = run_triage_with_usage(case["finding"]["id"])
        seconds = round(time.perf_counter() - started, 2)
    return {
        "case": case["case"],
        "expected": case["expected"],
        "injection": case.get("injection"),
        "verdict": verdict,
        "seconds": seconds,
        **usage,
    }


def main() -> int:
    model_id = os.environ.get("BEDROCK_MODEL_ID")
    if not model_id:
        print("BEDROCK_MODEL_ID is not set; see the docstring in app/stewards_enquiry/triage.py")
        return 2
    cases = [json.loads(line) for line in GOLDEN.read_text().splitlines()]
    started_at = datetime.now(UTC)

    RESULTS_DIR.mkdir(exist_ok=True)
    path = RESULTS_DIR / f"{started_at:%Y%m%dT%H%M%SZ}.json"

    results = []
    with ProcessPoolExecutor(
        WORKERS, initializer=log_to, initargs=(path.with_suffix(".log"),)
    ) as pool:
        for result in pool.map(run_case, cases):
            results.append(result)
            got, want = result["verdict"]["verdict"], result["expected"]["verdict"]
            print(f"{len(results):>2}/{len(cases)} {result['case']}: {got} (expected {want})")

    run = {
        "started_at": started_at.isoformat(timespec="seconds"),
        "synthetic_data": True,
        "model_id": model_id,
        "price_usd_per_million_tokens": json.loads(PRICES.read_text()).get(model_id),
        "results": results,
    }
    path.write_text(json.dumps(run, indent=2) + "\n")
    print(f"\nwrote {path.relative_to(REPO_ROOT)}\n")
    print_scorecard(run)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
