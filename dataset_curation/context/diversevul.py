from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from . import curate

NAME = "diversevul"

DEFAULT_DATASET = (
    Path(__file__).resolve().parents[2] / "data" / "datasets" / "diversevul"
)

SAMPLES_FILE = "samples.jsonl"
METADATA_FILE = "diversevul_20230702_metadata.json"
SELECTION_FILE = "selection.json"

SLUG_PATTERN = re.compile(r"github\.com/([^/]+/[^/.]+)")
URL_FIELDS = ("repo_url", "project_url", "commit_url", "repo_addr", "project")


def run(args: argparse.Namespace) -> int:
    root = Path(getattr(args, NAME, "") or DEFAULT_DATASET)
    return curate.run(samples(root), args)


def samples(root: Path) -> list[curate.Sample]:
    selection = root / SELECTION_FILE
    if not selection.exists():
        return []

    kept = selected(selection)
    repositories = by_commit(root)

    found = []
    for row in read_records(root / SAMPLES_FILE):
        if key(row) not in kept:
            continue
        slug = slug_of(row) or repositories.get(commit_of(row), "")
        if slug:
            found.append(sample(row, slug))
    return found


def selected(selection: Path) -> set[str]:
    return {str(name) for name in json.loads(selection.read_text())["selected"]}


def by_commit(root: Path) -> dict[str, str]:
    metadata = root / METADATA_FILE
    if not metadata.exists():
        return {}

    found = {}
    for record in read_records(metadata):
        commit = commit_of(record)
        slug = slug_of(record)
        if commit and slug:
            found[commit] = slug
    return found


def read_records(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return loaded if isinstance(loaded, list) else [loaded]


def sample(row: dict, slug: str) -> curate.Sample:
    return curate.Sample(
        sample_id=sample_id(row),
        source=NAME,
        slug=slug,
        fix_commit=commit_of(row),
        cwe=cwe(row),
        title=title(row),
        heading=cwe(row) or sample_id(row),
    )


def sample_id(row: dict) -> str:
    return f"{NAME}-{key(row)}".lower()


def key(row: dict) -> str:
    return str(row["hash"])


def commit_of(row: dict) -> str:
    return str(row.get("commit_id") or "").strip()


def slug_of(row: dict) -> str:
    for field in URL_FIELDS:
        match = SLUG_PATTERN.search(str(row.get(field) or ""))
        if match:
            return match.group(1)
    return ""


def cwe(row: dict) -> str:
    listed = row.get("cwe") or []
    return str(listed[0]).strip().upper() if listed else ""


def title(row: dict) -> str:
    return cwe(row) or sample_id(row)
