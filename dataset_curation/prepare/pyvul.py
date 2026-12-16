from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from . import sampling

NAME = "pyvul"
REPOSITORY = "https://github.com/billquan/PyVul.git"
PAPER = "https://arxiv.org/abs/2509.04260"
CHECKOUT = "PyVul"
COMMITS = "dataset/commit_level_dataset.out"
CWES = "dataset/commits_cwe_map.json"
FUNCTIONS = "dataset/function_level_dataset.out"
REPRODUCTION = "benchmark_curation/data_collection/clone_checkout_commit.py"
INDEX = "index.json"
CLONE_BYTES = 7 * 1000**2


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    root = Path(target)
    index = root / INDEX
    checkout = root / CHECKOUT

    if index.exists():
        print(
            f"PyVul is already prepared: {index} lists the chosen fix commits and "
            f"{checkout} holds the clone, so nothing was fetched."
        )
        return 0

    if not (checkout / ".git").is_dir():
        if shutil.which("git") is None:
            print(
                "git is missing, and PyVul is published only as a git repository, so "
                "install git and run this again."
            )
            return 1
        root.mkdir(parents=True, exist_ok=True)
        print(
            f"cloning {REPOSITORY}, about {CLONE_BYTES} bytes and the artefact of "
            f"{PAPER}, into {checkout}."
        )
        if not clone(checkout):
            return 1

    commits = read_commits(checkout / COMMITS)
    if not commits:
        print(f"{checkout / COMMITS} lists no fix commits, so nothing was sampled.")
        return 1

    cwes = read_cwes(checkout / CWES)
    rows = [{"commit": url, "cwe": cwes.get(url, "")} for url in commits]
    missing = sum(1 for row in rows if not row["cwe"])

    print(
        f"{checkout / COMMITS} lists {len(rows)} vulnerability fixing commits as GitHub "
        f"commit URLs, and {checkout / FUNCTIONS} holds the matching function pairs."
    )
    print(
        f"{checkout / CWES} gives a CWE for {len(rows) - missing} of those commits and "
        f"none for {missing}."
    )
    print(
        f"the commits themselves are not vendored: checking out each project at its "
        f"fix commit needs {checkout / REPRODUCTION}, which clones every repository."
    )

    if take_all:
        kept = sorted(rows, key=identifier)
        print(f"all {len(kept)} fix commits were kept because take_all was asked for.")
    else:
        kept = sampling.select(rows, cwe_of, identifier, cap)
        print(sampling.report(kept, cwe_of))

    index.write_text(json.dumps(kept, indent=2, sort_keys=True) + "\n")
    selection = sampling.record(root, kept, cwe_of, identifier)
    print(
        f"wrote {len(kept)} fix commits to {index} and listed the chosen commit URLs "
        f"in {selection}."
    )
    return 0


def clone(checkout: Path) -> bool:
    command = ["git", "clone", "--depth", "1", REPOSITORY, str(checkout)]
    finished = subprocess.run(command, check=False, capture_output=True, text=True)
    if finished.returncode:
        print(
            f"git clone of {REPOSITORY} failed with exit code "
            f"{finished.returncode}: {finished.stderr.strip()[-400:]}"
        )
        return False
    return True


def read_commits(path: Path) -> list[str]:
    if not path.is_file():
        print(f"{path} is missing from the clone.")
        return []

    seen = {}
    for line in path.read_text().splitlines():
        url = line.strip()
        if url:
            seen[url] = None
    return list(seen)


def read_cwes(path: Path) -> dict[str, str]:
    if not path.is_file():
        print(
            f"{path} is missing, so no commit keeps a CWE and the sample is unstratified."
        )
        return {}
    return {
        url: str(label or "") for url, label in json.loads(path.read_text()).items()
    }


def identifier(row: dict) -> str:
    return row["commit"]


def cwe_of(row: dict) -> str:
    return row["cwe"]
