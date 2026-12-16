from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import codecontext, llm, runs
from .descriptors import describe, sample_dir, write
from .prompts import TASKS

PROJECT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_CONTEXTS = PROJECT_DIR / "data" / "code-contexts"
DEFAULT_OUTPUT = PROJECT_DIR / "data" / "semantic-embeddings" / "summaries"

RUN_ERRORS = (OSError, RuntimeError, *llm.ASK_ERRORS)


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)

    wanted = arguments.sample or listed(arguments)
    if not wanted:
        print(
            f"semantic-embedding: nothing to describe in {source(arguments)}",
            file=sys.stderr,
        )
        return 1

    with ThreadPoolExecutor(max_workers=max(1, arguments.jobs)) as pool:
        failures = sum(
            pool.map(lambda sample_id: describe_one(arguments, sample_id), wanted)
        )
    return 1 if failures else 0


def describe_one(arguments: argparse.Namespace, sample_id: str) -> int:
    if not arguments.force and described_already(Path(arguments.output), sample_id):
        print(f"{sample_id} already described")
        return 0

    try:
        described = describe(feature(arguments, sample_id), arguments.model)
        written = write(Path(arguments.output), sample_id, described)
    except RUN_ERRORS as error:
        print(f"{sample_id} failed: {error}", file=sys.stderr)
        return 1

    print(f"{sample_id} wrote {len(written)} descriptors")
    return 0


def source(arguments: argparse.Namespace) -> Path:
    return Path(arguments.runs or arguments.contexts)


def listed(arguments: argparse.Namespace) -> list[str]:
    if arguments.runs:
        return runs.sample_ids(source(arguments))
    return codecontext.sample_ids(source(arguments))


def feature(arguments: argparse.Namespace, sample_id: str) -> str:
    if arguments.runs:
        return runs.format_run(sample_dir(source(arguments), sample_id))
    return codecontext.format_sample(codecontext.load(source(arguments), sample_id))


def described_already(output: Path, sample_id: str) -> bool:
    directory = output / sample_id
    return all((directory / f"{task}.txt").exists() for task in TASKS)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="semantic-embedding",
        description="Describe a code context or a GraftyVul run as three generalisable descriptors",
    )
    parser.add_argument(
        "--sample",
        action="append",
        help="a sample id or run folder name, repeat for more; every one when left out",
    )
    parser.add_argument(
        "--contexts",
        default=str(DEFAULT_CONTEXTS),
        help="the directory holding the code context JSON files",
    )
    parser.add_argument(
        "--runs",
        default="",
        help="a directory of GraftyVul run folders; describes each run from its patch, "
        "exploit and test script instead of a code context",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help="where the per sample directory goes",
    )
    parser.add_argument("--model", default=llm.MODEL, help="the model to ask")
    parser.add_argument(
        "--jobs", type=int, default=1, help="how many samples to describe at once"
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="describe a sample again even when its files are already written",
    )
    return parser
