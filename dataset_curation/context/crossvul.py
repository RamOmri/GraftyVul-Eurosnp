from __future__ import annotations

import argparse
import json
import re
import zipfile
from pathlib import Path

from ..prepare import crossvul as prepared
from ..prepare import sampling
from . import curate

NAME = "crossvul"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "crossvul"

METADATA = "metadata.json"

COMMIT_PATTERN = re.compile(r"github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})")
CWE_PATTERN = re.compile(r"^CWE-\d+$")


def run(args: argparse.Namespace) -> int:
    dataset = Path(getattr(args, NAME, DEFAULT_DATASET))
    return curate.run(samples(dataset), args)


def samples(dataset: Path) -> list[curate.Sample]:
    records = records_by_file(dataset)
    chosen = selected(dataset)

    found: dict[str, curate.Sample] = {}
    dropped = 0
    for identifier in chosen:
        record = records.get(leaf(identifier))
        target = patch_target(record) if record else None
        if not target:
            dropped += 1
            continue
        found.setdefault(sample_id(identifier), sample(identifier, record, target))

    if dropped:
        print(
            f"dropped {dropped} of the {len(chosen)} selected files, because "
            f"{METADATA} names no GitHub repository and commit for them"
        )
    return list(found.values())


def records_by_file(dataset: Path) -> dict[str, dict]:
    with zipfile.ZipFile(dataset / prepared.ARCHIVE) as opened:
        records = json.loads(opened.read(f"{prepared.ROOT}{METADATA}"))

    return {
        held["database_name"]: record
        for record in records
        for held in record.get("files") or ()
    }


def selected(dataset: Path) -> list[str]:
    chosen = json.loads((dataset / sampling.SELECTION_FILE).read_text())
    return chosen["selected"]


def sample(identifier: str, record: dict, target: tuple[str, str]) -> curate.Sample:
    slug, fix_commit = target
    named = cwe(identifier)
    cve = (record.get("cve") or "").strip()

    return curate.Sample(
        sample_id=sample_id(identifier),
        source=NAME,
        slug=slug,
        fix_commit=fix_commit,
        cwe=named,
        cve=cve,
        title=cve or sample_id(identifier),
        heading=named or cve,
        language="",
        extensions=(),
    )


def sample_id(identifier: str) -> str:
    numbered = leaf(identifier)[len(prepared.VULNERABLE) :].split("_")[0]
    return f"{NAME}-{numbered}".lower()


def leaf(identifier: str) -> str:
    return identifier.rsplit("/", 1)[-1]


def cwe(identifier: str) -> str:
    directory = identifier.split("/")[0]
    return directory if CWE_PATTERN.match(directory) else ""


def patch_target(record: dict) -> tuple[str, str] | None:
    match = COMMIT_PATTERN.search(record.get("url") or "")
    if not match:
        return None
    return match.group(1), match.group(2)
