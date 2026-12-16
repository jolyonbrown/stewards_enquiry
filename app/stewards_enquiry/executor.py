"""The simulated executor. It appends to local files and calls no AWS API.

executed          one line in actions.jsonl
pending_approval  one line in proposals.jsonl, for a human to decide
denied            already in the policy log; nothing is written here
"""

import json
import os
from datetime import UTC, datetime
from pathlib import Path

ACTIONS_PATH_ENV = "STEWARD_ACTIONS_PATH"
PROPOSALS_PATH_ENV = "STEWARD_PROPOSALS_PATH"


def _append(path: Path, finding_id: str, actions: list[dict]) -> None:
    if not actions:
        return
    now = datetime.now(UTC).isoformat(timespec="seconds")
    lines = [
        json.dumps({"finding_id": finding_id, "created_at": now, **action}, separators=(",", ":"))
        for action in actions
    ]
    with path.open("a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def carry_out(finding_id: str, actions: list[dict]) -> None:
    """Record a validated verdict's actions. Call only after validation."""
    pending = [a for a in actions if a["status"] == "pending_approval"]
    executed = [a for a in actions if a["status"] == "executed"]
    # Proposals first: if that write fails, nothing has been executed.
    _append(Path(os.environ.get(PROPOSALS_PATH_ENV, "proposals.jsonl")), finding_id, pending)
    _append(Path(os.environ.get(ACTIONS_PATH_ENV, "actions.jsonl")), finding_id, executed)
