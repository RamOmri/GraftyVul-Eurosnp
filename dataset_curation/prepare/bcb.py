"""BigCloneBench clone pairs, as CodeXGLUE releases them.

1. Download the CodeXGLUE function file and its three split files.
2. Read the pairs that the splits label clone.
3. Write a seeded random sample of them to clones.json.

CodeXGLUE keeps no file path for a function, only its id.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import clones, sampling
from .vgx import download, size

NAME = "bcb"

COMMIT = "90f11dc34f14fb3995631f4cab53d9b8ed9d2ecd"
RAW = (
    "https://raw.githubusercontent.com/microsoft/CodeXGLUE/{0}/"
    "Code-Code/Clone-detection-BigCloneBench/dataset/{1}"
)
FUNCTIONS = "data.jsonl"
SPLITS = ("train.txt", "valid.txt", "test.txt")
DOWNLOAD_BYTES = 47955874

RAW_DIR = "codexglue"
LANGUAGE = "java"


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    root = Path(target)
    raw = root / RAW_DIR

    if clones.prepared(root, cap, take_all):
        return 0

    missing = [name for name in (FUNCTIONS, *SPLITS) if not (raw / name).exists()]
    if missing:
        print(
            f"The CodeXGLUE release of BigCloneBench is {size(DOWNLOAD_BYTES)} "
            f"across {len(missing)} files."
        )
    if any(download(RAW.format(COMMIT, name), raw / name) for name in missing):
        return 1

    records = map(json.loads, (raw / FUNCTIONS).read_text().splitlines())
    functions = {record["idx"]: record["func"] for record in records}

    rows = [
        line.split()
        for split in SPLITS
        for line in (raw / split).read_text().splitlines()
    ]
    pairs = sorted({(first, second) for first, second, label in rows if label == "1"})

    clones.write(
        root,
        RAW.format(COMMIT, ""),
        pairs,
        lambda name: {"language": LANGUAGE, "function": functions[name]},
        cap,
        take_all,
    )
    return 0
