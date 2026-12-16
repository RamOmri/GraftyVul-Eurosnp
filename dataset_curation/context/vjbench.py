from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

from . import curate, joern
from .vul4j import patch_target, trim

NAME = "vjbench"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "vjbench"

INDEX = Path("llm-vul") / "VJBench_dataset.csv"
SELECTION = "selection.json"

LANGUAGE = joern.JAVA
EXTENSIONS = (".java",)

CWE_PATTERN = re.compile(r"CWE-\d+")


def run(args: argparse.Namespace) -> int:
    return curate.run(samples(Path(getattr(args, NAME, DEFAULT_DATASET))), args)


def samples(dataset: Path) -> list[curate.Sample]:
    return [sample(row) for row in read_rows(dataset)]


def read_rows(dataset: Path) -> list[dict[str, str]]:
    chosen = selected(dataset)
    with (dataset / INDEX).open(newline="") as handle:
        return [row for row in csv.DictReader(handle) if identifier(row) in chosen]


def selected(dataset: Path) -> set[str]:
    path = dataset / SELECTION
    if not path.exists():
        raise RuntimeError(f"{path} is missing, so prepare {NAME} before you curate it")
    return set(json.loads(path.read_text())["selected"])


def sample(row: dict[str, str]) -> curate.Sample:
    slug, fix_commit, base = patch_target(row)
    return curate.Sample(
        sample_id=sample_id(row),
        source=NAME,
        slug=slug,
        fix_commit=fix_commit,
        base_commit=base,
        cwe=cwe(row),
        cve=cve(row),
        title=cve(row) or identifier(row),
        heading=cwe(row) or identifier(row),
        language=LANGUAGE,
        extensions=EXTENSIONS,
        trim=trim,
    )


def identifier(row: dict[str, str]) -> str:
    return (row.get("Vulnerability IDs") or "").strip()


def sample_id(row: dict[str, str]) -> str:
    return f"{NAME}-{identifier(row).lower()}"


def cve(row: dict[str, str]) -> str:
    return (row.get("CVE ID") or "").strip()


def cwe(row: dict[str, str]) -> str:
    match = CWE_PATTERN.search(row.get("CWE Type") or "")
    return match.group(0) if match else ""
