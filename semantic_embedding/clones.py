"""Feature summaries of the clone dataset fragments, written beside the pair each belongs to.

Each pair gets <output>/<dataset>/<pair>/ holding pair.json and one feature.txt
per fragment under first/ and second/. The model sees one fragment per call, so
neither summary knows its partner.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from dataset_curation.prepare.clones import CLONES_FILE

from . import llm
from .codecontext import MAX_BLOCK_CHARS
from .descriptors import describe, write
from .prompts import build_code_feature_prompt

PROJECT_DIR = Path(__file__).resolve().parents[1]
DATASETS = ("clcdsa", "bcb")
DEFAULT_DATASETS = PROJECT_DIR / "data" / "datasets"
DEFAULT_OUTPUT = PROJECT_DIR / "data" / "semantic-embeddings" / "clones"
SIDES = ("first", "second")
FEATURE = "feature"
UNSAFE = re.compile(r"[^\w.-]+")
RUN_ERRORS = (OSError, *llm.ASK_ERRORS)


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)

    work = [
        (directory, fragments[pair[side]]["code"], side)
        for dataset in arguments.dataset or DATASETS
        for fragments, pairs in [load(Path(arguments.datasets) / dataset)]
        for pair, directory in placed(
            Path(arguments.output) / dataset, pairs, fragments
        )
        for side in SIDES
    ]
    if not work:
        print("clone summaries: no pair found", file=sys.stderr)
        return 1

    with ThreadPoolExecutor(max_workers=max(1, arguments.jobs)) as pool:
        failures = sum(pool.map(lambda job: describe_side(arguments, *job), work))
    print(f"clone summaries: {len(work) - failures} of {len(work)} fragments described")
    return 1 if failures else 0


def load(root: Path) -> tuple[dict[str, dict], list[dict]]:
    """The fragments by identifier and the pairs in the clones.json under root."""
    clones = json.loads((root / CLONES_FILE).read_text())["clones"]
    fragments = {
        side["id"]: {"code": side["function"], "language": side["language"]}
        for clone in clones
        for side in clone["pair"]
    }
    pairs = [
        {
            "id": clone["id"],
            "first": clone["pair"][0]["id"],
            "second": clone["pair"][1]["id"],
        }
        for clone in clones
    ]
    return fragments, pairs


def placed(
    root: Path, pairs: list[dict], fragments: dict[str, dict]
) -> list[tuple[dict, Path]]:
    """Write pair.json for each pair, and return each pair with its directory."""
    out = []
    for pair in pairs:
        directory = root / UNSAFE.sub("_", pair["id"])
        directory.mkdir(parents=True, exist_ok=True)
        record = pair | {
            "languages": [fragments[pair[side]]["language"] for side in SIDES]
        }
        (directory / "pair.json").write_text(json.dumps(record, sort_keys=True) + "\n")
        out.append((pair, directory))
    return out


def describe_side(
    arguments: argparse.Namespace, directory: Path, code: str, side: str
) -> int:
    name = f"{directory.name}/{side}"
    if not arguments.force and (directory / side / f"{FEATURE}.txt").exists():
        print(f"{name} already described")
        return 0

    try:
        described = describe(
            code[:MAX_BLOCK_CHARS],
            arguments.model,
            build=build_code_feature_prompt,
            tasks=(FEATURE,),
        )
        write(directory, side, described)
    except RUN_ERRORS as error:
        print(f"{name} failed: {error}", file=sys.stderr)
        return 1

    print(f"{name} described")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="semantic-embedding-clones",
        description="Write a feature summary for each fragment of each clone pair",
    )
    parser.add_argument(
        "--dataset",
        action="append",
        choices=DATASETS,
        help="a clone dataset, repeat for more; every one when left out",
    )
    parser.add_argument("--datasets", default=str(DEFAULT_DATASETS))
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--model", default=llm.MODEL, help="the model to ask")
    parser.add_argument(
        "--jobs", type=int, default=1, help="how many fragments to describe at once"
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="describe a fragment again even when its file is already written",
    )
    return parser


if __name__ == "__main__":
    raise SystemExit(main())
