"""The recorded files of a run set, and how to read a run's outcome from them.

Each run folder holds METADATA. Its status says how the run ended, and
is_sample reports the one status that means the pipeline accepted a sample.
The run set folder holds ROWS, one line per attempt.

The writer that collected these files from the pipeline is not published.
"""

from __future__ import annotations

import json
from pathlib import Path

METADATA = "metadata.json"
TRACE = "traces/vuln-injection.json"
ROWS = "executions.jsonl"


def is_sample(record: dict) -> bool:
    """is_sample reports whether record is a run that the pipeline accepted as a sample."""
    return record.get("status") == "success"


def stored_rows(folder: Path) -> dict[str, dict]:
    """stored_rows returns the rows of folder/ROWS, by execution name."""
    path = folder / ROWS
    lines = path.read_text().splitlines() if path.exists() else []
    rows = [json.loads(line) for line in lines if line.strip()]
    return {row.get("execution_name"): row for row in rows}
