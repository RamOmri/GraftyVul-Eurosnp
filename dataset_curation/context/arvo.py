from __future__ import annotations

import argparse
import contextlib
import json
import re
import sqlite3
from pathlib import Path

from . import curate

NAME = "arvo"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "arvo"

DATABASE = "arvo.db"
SELECTION_FILE = "selection.json"

SLUG_PATTERN = re.compile(r"github\.com/([^/]+/[^/.]+)")
URL_FIELDS = ("repo_addr", "repo_url", "patch_url", "fix", "project")

QUERY = "SELECT * FROM arvo WHERE localId IN ({0}) ORDER BY localId"


def run(args: argparse.Namespace) -> int:
    root = Path(getattr(args, NAME, "") or DEFAULT_DATASET)
    return curate.run(samples(root), args)


def samples(root: Path) -> list[curate.Sample]:
    selection = root / SELECTION_FILE
    if not selection.exists():
        return []

    found = []
    for row in records(root / DATABASE, selected(selection)):
        slug = slug_of(row)
        if slug and fix_commit(row):
            found.append(sample(row, slug))
    return found


def selected(selection: Path) -> list[str]:
    return [str(name) for name in json.loads(selection.read_text())["selected"]]


def records(database: Path, ids: list[str]) -> list[dict]:
    with contextlib.closing(
        sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    ) as connection:
        connection.row_factory = sqlite3.Row
        places = ",".join("?" * len(ids))
        return [dict(row) for row in connection.execute(QUERY.format(places), ids)]


def sample(row: dict, slug: str) -> curate.Sample:
    crash = crash_type(row)
    return curate.Sample(
        sample_id=sample_id(row),
        source=NAME,
        slug=slug,
        fix_commit=fix_commit(row),
        title=crash or sample_id(row),
        heading=crash or sample_id(row),
    )


def sample_id(row: dict) -> str:
    return f"{NAME}-{row['localId']}".lower()


def fix_commit(row: dict) -> str:
    named = str(row.get("fix_commit") or "").split()
    return named[0] if named and len(named[0]) >= 7 else ""


def crash_type(row: dict) -> str:
    return str(row.get("crash_type") or "").strip()


def slug_of(row: dict) -> str:
    for field in URL_FIELDS:
        match = SLUG_PATTERN.search(str(row.get(field) or ""))
        if match:
            return match.group(1)
    return ""
