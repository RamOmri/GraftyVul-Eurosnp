"""The GraftyVul samples of the repair harness, and the prompt of a sample.

A sample folder holds no source tree. The clean application of a target
repository is the folder <target repositories>/<name>/repo, which the sample's
app image holds too. patches.tree.patched_application copies it and applies
vuln.patch, which adds the feature that holds the vulnerability, as
apply-sample does in the sample's container.
"""

from __future__ import annotations

import json
import random
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from experiments.metadata import METADATA, is_sample
from patches.diff import HUNK, file_sections

SEED = 20261128


@dataclass(frozen=True)
class Graft:
    """Graft is one accepted GraftyVul sample."""

    name: str
    folder: Path
    target_repo: str
    cwe: str

    @classmethod
    def from_metadata(cls, folder: Path, record: dict) -> Graft:
        return cls(
            name=record["execution_name"],
            folder=folder,
            target_repo=record["target_repo"],
            cwe=record["cwe"],
        )


def load_grafts(samples: Path) -> list[Graft]:
    """load_grafts returns each accepted sample in a folder directly under samples."""
    records = (
        (path.parent, json.loads(path.read_text()))
        for path in sorted(samples.glob(f"*/{METADATA}"))
    )
    return [
        Graft.from_metadata(folder, record)
        for folder, record in records
        if is_sample(record)
    ]


def cwe_stratified_sample(grafts: list[Graft], count: int) -> list[Graft]:
    """cwe_stratified_sample returns count of grafts at random with SEED, so each CWE keeps its share of grafts.

    Each CWE gets its share of count, rounded down. The CWEs with the largest
    remainders then get one more sample each, until the sample holds count
    samples. A count above the number of grafts is an error.
    """
    if count > len(grafts):
        raise ValueError(f"a sample of {count} needs {count} samples, and there are {len(grafts)}")

    grafts_by_cwe = defaultdict(list)
    for graft in sorted(grafts, key=lambda graft: graft.folder.name):
        grafts_by_cwe[graft.cwe].append(graft)
    shares = {cwe: count * len(cwe_grafts) / len(grafts) for cwe, cwe_grafts in grafts_by_cwe.items()}
    sizes = {cwe: int(share) for cwe, share in shares.items()}
    by_remainder = sorted(shares, key=lambda cwe: (sizes[cwe] - shares[cwe], cwe))
    for cwe in by_remainder[: count - sum(sizes.values())]:
        sizes[cwe] += 1

    random_generator = random.Random(SEED)
    chosen_grafts = []
    for cwe in sorted(grafts_by_cwe):
        chosen_grafts += random_generator.sample(grafts_by_cwe[cwe], sizes[cwe])
    return chosen_grafts


def graft_report(graft: Graft, tree: Path) -> str:
    """The prompt for one sample: its weakness and the code that vuln.patch adds or changes.

    The vulnerable code is each part of tree that vuln.patch adds or changes,
    without the test files. No text comes from the sample's metadata, and a
    sample has no data flow.
    """
    patch = (graft.folder / "vuln.patch").read_text(errors="replace")
    blocks = []
    for path, section in file_sections(patch):
        if "test" in path.lower() or not (tree / path).is_file():
            continue

        lines = (tree / path).read_text(errors="replace").splitlines()
        for _, start, count in HUNK.findall(section):
            first, last = int(start), int(start) + int(count or 1) - 1
            blocks.append(
                f"{path} lines {first}-{last}:\n" + "\n".join(lines[first - 1 : last])
            )

    weakness = graft.cwe if graft.cwe.upper().startswith("CWE") else f"CWE-{graft.cwe}"
    return f"Weakness: {weakness}\n\nVulnerable code:\n" + "\n\n".join(blocks)
