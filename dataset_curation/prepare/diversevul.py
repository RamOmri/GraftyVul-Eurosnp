from __future__ import annotations

import json
import subprocess
from pathlib import Path

from . import sampling

NAME = "diversevul"

DRIVE = "https://drive.usercontent.google.com/download?id={0}&export=download&confirm=t"
DATASET_ID = "12IWKhmLhq7qn5B_iXgn5YerOQtkH-6RG"
METADATA_ID = "19cJ7avNtsziaYkrrYuW7FeFdvgrxoNLc"
README = "https://github.com/wagner-group/diversevul"

DATASET_FILE = "diversevul_20230702.json"
METADATA_FILE = "diversevul_20230702_metadata.json"
SAMPLES_FILE = "samples.jsonl"

DATASET_BYTES = 736915162
METADATA_BYTES = 2200902

VULNERABLE = 1


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    root = Path(target)
    dataset = root / DATASET_FILE
    metadata = root / METADATA_FILE

    if dataset.exists():
        print(f"DiverseVul is already at {dataset}, so nothing was fetched.")
    else:
        print(
            f"The DiverseVul records are {size(DATASET_BYTES)} and the commit "
            f"metadata {size(METADATA_BYTES)}, both on Google Drive."
        )
        if download(DATASET_ID, dataset) or download(METADATA_ID, metadata):
            return 1

    if quota_page(dataset):
        print(
            f"Google Drive served its quota page rather than the data. Open "
            f"{README} in a browser, follow its dataset link, sign in to Google "
            f"Drive, download the file by hand and save it as {dataset}, then run "
            f"this script again."
        )
        return 1

    rows = vulnerable(dataset)
    if not rows:
        print(f"{dataset} holds no vulnerable function, so there is nothing to keep.")
        return 1

    print(
        f"{dataset} holds {len(rows)} vulnerable functions, which are the samples; "
        f"its non-vulnerable functions are left where they are."
    )

    kept = rows if take_all else sampling.select(rows, cwe_of, identifier, cap)
    samples = root / SAMPLES_FILE
    samples.write_text("".join(json.dumps(row) + "\n" for row in kept))
    written = sampling.record(root, kept, cwe_of, identifier)

    print(f"{sampling.report(kept, cwe_of)}, named in {written}.")
    print(f"Wrote the kept functions to {samples}.")
    return 0


def vulnerable(dataset: Path) -> list[dict]:
    rows = []
    with dataset.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            if row.get("target") == VULNERABLE:
                rows.append(row)
    return rows


def cwe_of(row: dict) -> str:
    listed = row.get("cwe") or []
    return listed[0] if listed else ""


def identifier(row: dict) -> str:
    return str(row["hash"])


def quota_page(dataset: Path) -> bool:
    with dataset.open("rb") as handle:
        return not handle.read(1).startswith(b"{")


def download(file_id: str, path: Path) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")

    if subprocess.run(
        ["curl", "-fL", "--retry", "3", "--output", str(partial), DRIVE.format(file_id)]
    ).returncode:
        print(
            f"curl could not download Google Drive file {file_id}, so {path} was not written."
        )
        return 1

    partial.replace(path)
    print(f"Wrote {path}.")
    return 0


def size(count: int) -> str:
    if count >= 1 << 30:
        return f"{count / (1 << 30):.1f} GiB"
    return f"{count / (1 << 20):.0f} MiB"
