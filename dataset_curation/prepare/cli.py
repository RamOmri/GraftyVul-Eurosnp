from __future__ import annotations

import argparse
import sys

from . import DATASETS, prepare_for, target_for
from .sampling import CAP


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list:
        for name in sorted(DATASETS):
            print(f"{name:12} {DATASETS[name]}")
        return 0

    if not args.dataset:
        parser.error("name a dataset, or pass --list")

    try:
        prepare = prepare_for(args.dataset)
    except RuntimeError as error:
        print(f"prepare: {error}", file=sys.stderr)
        return 1

    target = args.target or str(target_for(args.dataset))
    try:
        return prepare(target=target, cap=args.cap, take_all=args.all)
    except RuntimeError as error:
        print(f"{args.dataset}: {error}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dataset_curation.prepare",
        description="Fetch one vulnerability or code clone dataset into data/datasets",
    )
    parser.add_argument("dataset", nargs="?", default="", help="the dataset to prepare")
    parser.add_argument("--list", action="store_true", help="list the datasets")
    parser.add_argument("--target", default="", help="where to put it")
    parser.add_argument(
        "--cap",
        type=int,
        default=CAP,
        help=f"the most samples to keep, {CAP} by default",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="keep every sample rather than a sample of them",
    )
    return parser
