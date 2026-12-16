from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from . import curate

NAME = "pyvul"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "pyvul"

INDEX = "index.json"
SELECTION = "selection.json"


COMMIT_PATTERN = re.compile(r"github\.com/([^/]+/[^/]+)/commit/([0-9a-fA-F]{7,40})")
SHORT_SHA = 12


def run(args: argparse.Namespace) -> int:
    root = Path(getattr(args, "pyvul", "") or DEFAULT_DATASET)
    return curate.run(samples(root), args)


def samples(root: Path) -> list[curate.Sample]:
    kept = selected(root / SELECTION)
    return [sample(row) for row in read_rows(root / INDEX) if row["commit"] in kept]


def read_rows(index: Path) -> list[dict[str, str]]:
    rows = json.loads(index.read_text())
    return [row for row in rows if (row.get("commit") or "").strip()]


def selected(selection: Path) -> set[str]:
    return set(json.loads(selection.read_text())["selected"])


def sample(row: dict[str, str]) -> curate.Sample:
    slug, fix_commit = target(row["commit"])
    identifier = sample_id(slug, fix_commit)
    weakness = cwe(row)

    return curate.Sample(
        sample_id=identifier,
        source=NAME,
        slug=slug,
        fix_commit=fix_commit,
        cwe=weakness,
        title=weakness or identifier,
        heading=weakness or identifier,
        language="",
        extensions=(),
    )


def target(url: str) -> tuple[str, str]:
    match = COMMIT_PATTERN.search(url)
    if not match:
        raise RuntimeError(f"{url} names no GitHub commit")
    return match.group(1), match.group(2)


def sample_id(slug: str, fix_commit: str) -> str:
    repository = slug.split("/")[-1]
    return f"{NAME}-{repository}-{fix_commit[:SHORT_SHA]}".lower()


def cwe(row: dict[str, str]) -> str:
    return (row.get("cwe") or "").strip().upper()
