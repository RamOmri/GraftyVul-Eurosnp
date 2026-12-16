from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from . import curate

NAME = "cvefixes"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "cvefixes"

INDEX = "index.json"
SELECTION = "selection.json"

SLUG_PATTERN = re.compile(r"github\.com/([^/]+/[^/]+?)(?:\.git)?/?$")
COMMIT_PATTERN = re.compile(r"^[0-9a-fA-F]{7,40}$")
SHORT_SHA = 12


def run(args: argparse.Namespace) -> int:
    root = Path(getattr(args, NAME, "") or DEFAULT_DATASET)
    return curate.run(samples(root), args)


def samples(root: Path) -> list[curate.Sample]:
    kept = selected(root / SELECTION)
    return [sample(row) for row in read_rows(root / INDEX) if identifier(row) in kept]


def read_rows(index: Path) -> list[dict[str, str]]:
    rows = json.loads(index.read_text())
    return [row for row in rows if slug(row) and fix_commit(row)]


def selected(selection: Path) -> set[str]:
    if not selection.exists():
        raise RuntimeError(
            f"{selection} is missing, so prepare {NAME} before you curate it"
        )
    return set(json.loads(selection.read_text())["selected"])


def sample(row: dict[str, str]) -> curate.Sample:
    repository = slug(row)
    commit = fix_commit(row)
    weakness = cwe(row)

    return curate.Sample(
        sample_id=sample_id(repository, commit),
        source=NAME,
        slug=repository,
        fix_commit=commit,
        cwe=weakness,
        cve=cve(row),
        title=cve(row),
        heading=weakness or cve(row),
        language="",
        extensions=(),
    )


def identifier(row: dict[str, str]) -> str:
    return f"{cve(row)}@{fix_commit(row)}"


def sample_id(repository: str, commit: str) -> str:
    return f"{NAME}-{repository.split('/')[-1]}-{commit[:SHORT_SHA]}".lower()


def slug(row: dict[str, str]) -> str:
    match = SLUG_PATTERN.search((row.get("repo_url") or "").strip())
    return match.group(1) if match else ""


def fix_commit(row: dict[str, str]) -> str:
    commit = (row.get("hash") or "").strip()
    return commit if COMMIT_PATTERN.match(commit) else ""


def cve(row: dict[str, str]) -> str:
    return (row.get("cve") or "").strip().upper()


def cwe(row: dict[str, str]) -> str:
    return (row.get("cwe") or "").strip().upper()
