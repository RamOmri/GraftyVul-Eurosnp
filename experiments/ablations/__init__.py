"""The ablation arms. Every arm runs the same code contexts on the same target repos."""

from __future__ import annotations

import argparse
import json

from experiments.launch import ABLATIONS

INPUTS = ABLATIONS / "contexts.json"


def plan(args: argparse.Namespace) -> dict[str, list[str]]:
    """Return each code context of an arm with its target repos.

    --context and --repo replace the lists that INPUTS holds.
    """
    listed = inputs()
    repos = args.repo or listed["target_repos"]
    return {name: list(repos) for name in args.context or listed["contexts"]}


def inputs() -> dict[str, list[str]]:
    """Return the code contexts and the target repos that INPUTS holds."""
    return json.loads(INPUTS.read_text())
