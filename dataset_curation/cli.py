from __future__ import annotations

import argparse
from collections.abc import Callable

from experiments.graftyvul_contexts import contexts as graftyvul

from . import llm
from .context import (
    arvo,
    crossvul,
    cve_genie,
    cvefixes,
    diversevul,
    juliet,
    lava_m,
    osv,
    pyvul,
    vjbench,
    vgx,
    vul4j,
    vul4py,
)

COMMANDS: dict[str, Callable[[argparse.Namespace], int]] = {
    "vul4j": vul4j.run,
    "vul4py": vul4py.run,
    "vjbench": vjbench.run,
    "osv": osv.run,
    "pyvul": pyvul.run,
    "cve-genie": cve_genie.run,
    "diversevul": diversevul.run,
    "arvo": arvo.run,
    "crossvul": crossvul.run,
    "lava-m": lava_m.run,
    "juliet": juliet.run,
    "cvefixes": cvefixes.run,
    "vgx": vgx.run,
    "graftyvul": graftyvul.run,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dataset_curation")
    parser.add_argument("command", help="the dataset to curate")
    parser.add_argument(
        "--csv", default=str(vul4j.DEFAULT_CSV), help="path to vul4j_dataset.csv"
    )
    parser.add_argument(
        "--vul4py",
        default=str(vul4py.DEFAULT_DATASET),
        help="the Vul4Py dataset checkout",
    )
    parser.add_argument(
        "--data", default="data", help="directory the code contexts are written under"
    )
    parser.add_argument(
        "--cache", default="cache", help="directory for the fetched GitHub responses"
    )
    parser.add_argument(
        "--sample", default="", help="build one sample, such as vul4j-10"
    )
    parser.add_argument(
        "--model",
        default=llm.MODEL,
        help="the model that names the feature tests",
    )
    parser.add_argument(
        "--target",
        type=int,
        default=0,
        help="stop once the dataset holds this many code contexts",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="build at most this many samples, the ones not built yet first",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="rebuild a sample that is already built or already dropped",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    run = COMMANDS.get(args.command)
    if run is None:
        parser.error(
            f"{args.command} is not a dataset: the datasets are {', '.join(COMMANDS)}"
        )
    return run(args)
