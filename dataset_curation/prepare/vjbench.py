from __future__ import annotations

import csv
import re
import subprocess
from pathlib import Path

from . import sampling

NAME = "vjbench"
UPSTREAM = "https://github.com/lin-tan/llm-vul.git"
CHECKOUT = "llm-vul"
INDEX = "VJBench_dataset.csv"
CLONE_SIZE = "about 41 MiB"
CWE_PATTERN = re.compile(r"CWE-\d+")


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    destination = Path(target)
    checkout = destination / CHECKOUT
    index = checkout / INDEX

    if index.exists() and (destination / sampling.SELECTION_FILE).exists():
        print(f"VJBench is already at {checkout}, so nothing was fetched.")
        return 0

    destination.mkdir(parents=True, exist_ok=True)
    if index.exists():
        print(f"VJBench is already at {checkout}, so only the selection is rewritten.")
        return choose(destination, index, cap, take_all)
    print(f"VJBench lives in the llm-vul repository, {CLONE_SIZE} to clone.")
    clone(checkout)

    if not index.exists():
        print(f"The clone at {checkout} holds no {INDEX}, so there is nothing to read.")
        return 1

    rows = read_rows(index)
    print(f"{index} lists {len(rows)} reproducible Java vulnerabilities.")
    print(f"{without_cwe(rows)} of them name no CWE, so they go in one stratum.")

    kept = rows if take_all else sampling.select(rows, cwe_of, identifier, cap)
    path = sampling.record(destination, kept, cwe_of, identifier)
    print(sampling.report(kept, cwe_of))
    print(f"The chosen vulnerability identifiers are in {path}.")
    print(f"Each identifier names a row of {index}, which gives the project and fix.")
    return 0


def choose(destination: Path, index: Path, cap: int, take_all: bool) -> int:
    rows = read_rows(index)
    print(f"{index} lists {len(rows)} reproducible Java vulnerabilities.")
    print(f"{without_cwe(rows)} of them name no CWE, so they go in one stratum.")

    kept = rows if take_all else sampling.select(rows, cwe_of, identifier, cap)
    path = sampling.record(destination, kept, cwe_of, identifier)
    print(sampling.report(kept, cwe_of))
    print(f"The chosen vulnerability identifiers are in {path}.")
    return 0


def clone(checkout: Path) -> None:
    command = ["git", "clone", "--depth", "1", UPSTREAM, str(checkout)]
    result = subprocess.run(command, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"git clone of {UPSTREAM} failed with status {result.returncode}"
        )


def read_rows(index: Path) -> list[dict[str, str]]:
    with index.open(newline="") as handle:
        rows = [row for row in csv.DictReader(handle) if identifier(row)]
    if not rows:
        raise RuntimeError(f"{index} lists no vulnerability identifiers")
    return rows


def identifier(row: dict[str, str]) -> str:
    return (row.get("Vulnerability IDs") or "").strip()


def cwe_of(row: dict[str, str]) -> str:
    match = CWE_PATTERN.search(row.get("CWE Type") or "")
    return match.group(0) if match else ""


def without_cwe(rows: list[dict[str, str]]) -> int:
    return sum(1 for row in rows if not cwe_of(row))
