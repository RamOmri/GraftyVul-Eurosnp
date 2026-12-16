from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from . import sampling

NAME = "cve-genie"
REPOSITORY = "https://github.com/BUseclab/cve-genie.git"
PAPER = "https://arxiv.org/abs/2509.01835"
CHECKOUT = "cve-genie"
CASES = "results/reproduced_cves"
INPUTS = "src/data/large_scale/data.json"
INDEX = "index.json"
CLONE_BYTES = 69 * 1000**2


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    root = Path(target)
    index = root / INDEX
    checkout = root / CHECKOUT

    if index.exists():
        print(
            f"CVE-Genie is already prepared: {index} lists the chosen reproductions "
            f"inside {checkout / CASES}, so nothing was cloned."
        )
        return 0

    if not (checkout / ".git").is_dir():
        if shutil.which("git") is None:
            print(
                "git is missing, and the CVE-Genie reproductions are published only as "
                "a git repository, so install git and run this again."
            )
            return 1
        root.mkdir(parents=True, exist_ok=True)
        print(
            f"cloning {REPOSITORY}, about {CLONE_BYTES} bytes, into {checkout}; it "
            f"carries the reproduced CVE environments of "
            f"{PAPER}."
        )
        if not clone(checkout):
            return 1

    cases = checkout / CASES
    if not cases.is_dir():
        print(f"{cases} is missing from the clone, so delete {checkout} and try again.")
        return 1

    cwes = input_cwes(checkout / INPUTS)
    rows = [
        {
            "cve": case.name,
            "cwe": cwes.get(case.name, ""),
            "path": str(case.relative_to(root)),
        }
        for case in sorted(cases.iterdir())
        if case.is_dir()
    ]
    if not rows:
        print(f"{cases} holds no reproduced CVE directories, so nothing was sampled.")
        return 1

    missing = [row["cve"] for row in rows if not row["cwe"]]
    print(
        f"{cases} holds {len(rows)} reproduced CVE environments, each with the agent "
        f"conversations, an exploit script and a verifier script."
    )
    print(
        f"the CWE of each one comes from {checkout / INPUTS}, the CVE records the run "
        f"was given, which names a CWE for {len(rows) - len(missing)} environments; the "
        f"{sampling.UNKNOWN} stratum takes the other {len(missing)}, "
        f"namely {', '.join(missing) or 'none'}."
    )

    if take_all:
        kept = sorted(rows, key=identifier)
        print(f"all {len(kept)} environments were kept because take_all was asked for.")
    else:
        kept = sampling.select(rows, cwe_of, identifier, cap)
        print(sampling.report(kept, cwe_of))

    index.write_text(json.dumps(kept, indent=2, sort_keys=True) + "\n")
    selection = sampling.record(root, kept, cwe_of, identifier)
    print(
        f"wrote {len(kept)} environments to {index} and listed the chosen CVE "
        f"identifiers in {selection}."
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


def input_cwes(path: Path) -> dict[str, str]:
    if not path.is_file():
        print(
            f"{path} is missing, so no CVE keeps a CWE and the sample is unstratified."
        )
        return {}

    records = json.loads(path.read_text())
    return {cve: first_cwe(record) for cve, record in records.items()}


def first_cwe(record: dict) -> str:
    for entry in record.get("cwe") or []:
        label = (entry.get("id") or "").strip()
        if label:
            return label
    return ""


def identifier(row: dict) -> str:
    return row["cve"]


def cwe_of(row: dict) -> str:
    return row["cwe"]
