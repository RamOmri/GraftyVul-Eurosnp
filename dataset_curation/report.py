from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
CONTEXTS = PROJECT_DIR / "data" / "code-contexts"
SUMMARIES = PROJECT_DIR / "data" / "semantic-embeddings" / "summaries"

COLUMNS = ("built", "dropped", "described", "with cwe", "with tests", "flow steps")


def main(argv: list[str] | None = None) -> int:
    rows = tally(CONTEXTS, SUMMARIES)
    if not rows:
        print(f"no code context under {CONTEXTS}", file=sys.stderr)
        return 1

    print(table(rows))
    return 0


def tally(contexts: Path, summaries: Path) -> dict[str, dict[str, int]]:
    rows: dict[str, dict[str, int]] = {}
    for path in sorted(contexts.glob("*.json")):
        document = json.loads(path.read_text())
        row = rows.setdefault(source_of(document, path), dict.fromkeys(COLUMNS, 0))
        row["built"] += 1
        row["with cwe"] += 1 if document.get("cwe") else 0
        row["with tests"] += 1 if document.get("test_suite") else 0
        row["flow steps"] += steps(document.get("data_flow") or "")
        row["described"] += 1 if (summaries / path.stem).is_dir() else 0

    for path in sorted((contexts / "dropped").glob("*")):
        row = rows.setdefault(prefix(path.name), dict.fromkeys(COLUMNS, 0))
        row["dropped"] += 1

    return rows


def source_of(document: dict, path: Path) -> str:
    return document.get("source") or prefix(path.stem)


def prefix(name: str) -> str:
    from .cli import COMMANDS

    named = [dataset for dataset in COMMANDS if name.startswith(f"{dataset}-")]
    return max(named, key=len) if named else name.split("-", 1)[0]


def steps(flow: str) -> int:
    return sum(1 for line in flow.split("\n") if line.startswith("  ") and ":" in line)


def table(rows: dict[str, dict[str, int]]) -> str:
    names = sorted(rows)
    width = max(len("dataset"), *(len(name) for name in names))
    header = f"{'dataset':<{width}}  " + "  ".join(f"{name:>10}" for name in COLUMNS)
    lines = [header, "-" * len(header)]

    for name in names:
        row = rows[name]
        shown = dict(row)
        shown["flow steps"] = row["flow steps"] // max(row["built"], 1)
        lines.append(
            f"{name:<{width}}  "
            + "  ".join(f"{shown[column]:>10}" for column in COLUMNS)
        )

    totals = {column: sum(rows[name][column] for name in names) for column in COLUMNS}
    totals["flow steps"] = totals["flow steps"] // max(totals["built"], 1)
    lines.append("-" * len(header))
    lines.append(
        f"{'all':<{width}}  " + "  ".join(f"{totals[column]:>10}" for column in COLUMNS)
    )
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
