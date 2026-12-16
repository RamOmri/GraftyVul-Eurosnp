from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from . import curate, joern
from .vul4py import trim

NAME = "osv"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "osv"

RECORDS = "records"
SELECTION = "selection.json"

LANGUAGE = joern.PYTHON
EXTENSIONS = (".py",)

COMMIT_PATTERN = re.compile(
    r"github\.com/([^/]+/[^/]+?)(?:\.git)?/commit/([0-9a-f]{7,40})"
)


def run(args: argparse.Namespace) -> int:
    return curate.run(samples(Path(getattr(args, NAME, DEFAULT_DATASET))), args)


def samples(dataset: Path) -> list[curate.Sample]:
    found = []
    for record in read_records(dataset):
        fixed = fix_commit(record)
        if fixed:
            found.append(sample(record, *fixed))
    return found


def read_records(dataset: Path) -> list[dict]:
    records = dataset / RECORDS
    return [
        json.loads((records / f"{chosen}.json").read_text())
        for chosen in selected(dataset)
    ]


def selected(dataset: Path) -> list[str]:
    path = dataset / SELECTION
    if not path.exists():
        raise RuntimeError(f"{path} is missing, so prepare {NAME} before you curate it")
    return json.loads(path.read_text())["selected"]


def sample(record: dict, slug: str, fixed: str) -> curate.Sample:
    return curate.Sample(
        sample_id=sample_id(record),
        source=NAME,
        slug=slug,
        fix_commit=fixed,
        cwe=cwe(record),
        cve=cve(record),
        title=title(record),
        heading=cwe(record) or identifier(record),
        language=LANGUAGE,
        extensions=EXTENSIONS,
        trim=trim,
    )


def identifier(record: dict) -> str:
    return record["id"].strip()


def sample_id(record: dict) -> str:
    return f"{NAME}-{identifier(record).lower()}"


def fix_commit(record: dict) -> tuple[str, str] | None:
    for reference in record.get("references") or []:
        match = COMMIT_PATTERN.search(reference.get("url") or "")
        if match:
            return match.group(1), match.group(2)
    return None


def cwe(record: dict) -> str:
    specific = record.get("database_specific") or {}
    named = specific.get("cwe_ids") or record.get("cwe_ids") or []
    return next(iter(named), "")


def cve(record: dict) -> str:
    aliases = record.get("aliases") or []
    return next((alias for alias in aliases if alias.startswith("CVE-")), "")


def title(record: dict) -> str:
    return (record.get("summary") or "").strip() or identifier(record)
