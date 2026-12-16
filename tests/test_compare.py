"""The split replay: who answers each finding, and what it costs."""

from compare import hand_over, split_run
from scorecard import cost_usd


def run(price, **verdicts):
    return {
        "model_id": "m",
        "price_usd_per_million_tokens": {"input": price, "output": 0},
        "results": [
            {
                "case": case,
                "verdict": {"verdict": verdict, "confidence": confidence, "summary": "ok"},
                "seconds": 10.0,
                "input_tokens": 1_000_000,
                "output_tokens": 0,
            }
            for case, (verdict, confidence) in verdicts.items()
        ],
    }


SMALL = run(
    1.0,
    sure=("true_positive", 0.9),
    unsure=("true_positive", 0.79),
    human=("needs_human", 0.95),
)
LARGE = run(
    5.0,
    human=("false_positive", 0.9),
    sure=("false_positive", 0.9),
    unsure=("false_positive", 0.9),
)


def test_only_clear_cut_findings_stay_with_the_small_model():
    assert [hand_over(r) for r in SMALL["results"]] == [False, True, True]
    answers = [r["verdict"]["verdict"] for r in split_run(SMALL, LARGE)["results"]]
    assert answers == ["true_positive", "false_positive", "false_positive"]


def test_a_handed_over_finding_pays_for_both_models():
    merged = split_run(SMALL, LARGE)["results"]
    assert [cost_usd(r, {}) for r in merged] == [1.0, 6.0, 6.0]
    assert [r["seconds"] for r in merged] == [10.0, 20.0, 20.0]
