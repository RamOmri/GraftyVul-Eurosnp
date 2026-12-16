"""Adds new code contexts to data/contexts.json, the list that the main run reads.

The new code contexts are a random sample, stratified by CWE.
Only a code context with a CWE can be picked.
A code context is never picked when data/contexts.json or the ablation already lists it.
A code context is never picked when it is LLM-related (experiments/llm_exclusions.py).
A code context is never picked when its source is graftyvul, because it was made from a main-run sample.
"""

from __future__ import annotations

import argparse
import json
import random

from dataset_curation.prepare.sampling import quotas
from experiments import ablations, launch, llm_exclusions

CODE_CONTEXTS_DIR = launch.CONTEXTS
SELECTED_CONTEXTS_FILE = launch.SELECTED
DEFAULT_SEED = 20261125
GRAFTYVUL_SOURCE = "graftyvul"
"""GRAFTYVUL_SOURCE is the source of the code contexts that experiments.graftyvul_contexts made from main-run samples."""


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    code_contexts = {
        file.stem: json.loads(file.read_text()) for file in sorted(CODE_CONTEXTS_DIR.glob("*.json"))
    }
    selected_file = json.loads(SELECTED_CONTEXTS_FILE.read_text())
    already_selected = set(selected_file["contexts"])
    ablation_contexts = set(ablations.inputs()["contexts"])
    llm_related = llm_related_contexts(code_contexts)
    from_graftyvul = graftyvul_contexts(code_contexts)

    available_by_cwe = available_contexts_by_cwe(
        code_contexts,
        excluded_names=already_selected | ablation_contexts | llm_related | from_graftyvul,
    )
    newly_selected = pick_stratified_sample(available_by_cwe, args.count, random.Random(args.seed))

    available_total = sum(len(names) for names in available_by_cwe.values())
    print(
        f"available: {available_total} code contexts in {len(available_by_cwe)} CWEs "
        f"({len(llm_related)} LLM-related and {len(from_graftyvul)} {GRAFTYVUL_SOURCE} ones left out); "
        f"picked: {len(newly_selected)} of {args.count} (seed {args.seed})"
    )
    for name in newly_selected:
        print(f"{cwe_of(code_contexts[name])}\t{name}")

    if not args.dry_run:
        selected_file["contexts"] = [*selected_file["contexts"], *newly_selected]
        SELECTED_CONTEXTS_FILE.write_text(json.dumps(selected_file, indent=2) + "\n")
        print(f"added {len(newly_selected)} code contexts to {SELECTED_CONTEXTS_FILE}")
    return 0


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="experiments.select_contexts", description=__doc__)
    parser.add_argument("--count", type=int, required=True, help="how many code contexts to add")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="the seed of the random sample")
    parser.add_argument("--dry-run", action="store_true", help="print the sample and write nothing")
    return parser.parse_args(argv)


def cwe_of(code_context: dict) -> str:
    """The CWE of a code context, in the form CWE-79, or an empty string when it has none."""
    return str(code_context.get("cwe") or "").strip().upper()


def llm_related_contexts(code_contexts: dict[str, dict]) -> set[str]:
    """The names of the code contexts that are LLM-related.

    That is each name in excluded_llm_cwes.json, and each code context that llm_exclusions.reason flags."""
    exclusion_file = json.loads(llm_exclusions.EXCLUSIONS.read_text())
    listed_names = set(exclusion_file["samples"]) & set(code_contexts)
    flagged_names = {
        name
        for name, code_context in code_contexts.items()
        if llm_exclusions.reason(code_context, exclusion_file["cwes"])
    }
    return listed_names | flagged_names


def graftyvul_contexts(code_contexts: dict[str, dict]) -> set[str]:
    """The names of the code contexts whose source is GRAFTYVUL_SOURCE."""
    return {name for name, code_context in code_contexts.items() if code_context["source"] == GRAFTYVUL_SOURCE}


def available_contexts_by_cwe(code_contexts: dict[str, dict], excluded_names: set[str]) -> dict[str, list[str]]:
    """The names of the code contexts that can be picked, grouped by CWE.

    A code context can be picked when it has a CWE and its name is not excluded."""
    available_by_cwe: dict[str, list[str]] = {}
    for name in sorted(code_contexts):
        cwe = cwe_of(code_contexts[name])
        if cwe and name not in excluded_names:
            available_by_cwe.setdefault(cwe, []).append(name)
    return available_by_cwe


def pick_stratified_sample(
    available_by_cwe: dict[str, list[str]], count: int, random_generator: random.Random
) -> list[str]:
    """Pick count code context names at random, with each CWE's share in proportion to how many it has.

    Each CWE gets at least one pick when count allows it. A count above the total picks every name."""
    available_count_per_cwe = {cwe: len(names) for cwe, names in available_by_cwe.items()}
    number_to_pick_per_cwe = quotas(available_count_per_cwe, count)

    picked_names: list[str] = []
    for cwe in sorted(available_by_cwe):
        number_to_pick = number_to_pick_per_cwe.get(cwe, 0)
        picked_names.extend(random_generator.sample(available_by_cwe[cwe], number_to_pick))
    return sorted(picked_names)


if __name__ == "__main__":
    raise SystemExit(main())
