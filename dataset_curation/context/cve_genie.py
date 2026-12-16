from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from . import curate

NAME = "cve-genie"

DEFAULT_DATASET = (
    Path(__file__).resolve().parents[2] / "data" / "datasets" / "cve-genie"
)

CHECKOUT = "cve-genie"
RECORDS = "src/data/large_scale/data.json"
SELECTION = "selection.json"

COMMIT_PATTERN = re.compile(r"github\.com/([^/]+/[^/]+)/commit/([0-9a-fA-F]{7,40})")
CWE_PATTERN = re.compile(r"^CWE-\d+$")


def run(args: argparse.Namespace) -> int:
    root = Path(getattr(args, "cve_genie", "") or DEFAULT_DATASET)
    return curate.run(samples(root), args)


def samples(root: Path) -> list[curate.Sample]:
    records = json.loads((root / CHECKOUT / RECORDS).read_text())
    kept = selected(root / SELECTION)

    missing = [cve for cve in kept if cve not in records]
    if missing:
        raise RuntimeError(
            f"{RECORDS} holds no CVE record for {', '.join(missing)}, "
            f"so these reproductions name no fix commit"
        )

    return [sample(cve, records[cve]) for cve in kept]


def selected(selection: Path) -> list[str]:
    return list(json.loads(selection.read_text())["selected"])


def sample(cve: str, record: dict) -> curate.Sample:
    slug, fix_commit = target(cve, record)
    weakness, name = cwe(record)
    identifier = cve.strip().upper()

    return curate.Sample(
        sample_id=f"{NAME}-{identifier}".lower(),
        source=NAME,
        slug=slug,
        fix_commit=fix_commit,
        cwe=weakness,
        cve=identifier,
        title=", ".join(part for part in (identifier, name or weakness) if part),
        heading=name or identifier,
    )


def target(cve: str, record: dict) -> tuple[str, str]:
    for patch in record.get("patch_commits") or []:
        match = COMMIT_PATTERN.search(patch.get("url") or "")
        if match:
            return match.group(1), match.group(2)
    raise RuntimeError(f"the patch commits of {cve} name no GitHub commit")


def cwe(record: dict) -> tuple[str, str]:
    for entry in record.get("cwe") or []:
        label = (entry.get("id") or "").strip().upper()
        if label.isdigit():
            label = f"CWE-{label}"
        if CWE_PATTERN.match(label):
            return label, (entry.get("value") or "").strip()
    return "", ""
