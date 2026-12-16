"""Command line: python3 -m experiments.patch_plausibility --patches PATCHES --model MODEL
[--without-exploit --sample-count N --seed SEED] [--dry-run].

It asks one judge model about each repair patch under PATCHES, the patches of
one repair model such as data/patches/main/claude-haiku-5-5, and writes the
answers to data/patch-plausibility/<folder>-<model>.json, such as
main-claude-haiku-5-5.json. A patch needs no grade. The grades of the
repair_models grader are compared with the answers later.

--without-exploit runs the ablation: the prompt holds no exploit.sh, and the
answers go to <folder>-<model>-without-exploit.json. It judges the patches of
N samples that SEED picks from the samples with a grades.jsonl in every arm
folder next to PATCHES.

GLM 5.3 runs through OpenRouter on the provider of the main run, with
OPENROUTER_API_KEY. A Claude judge reads ANTHROPIC_API_KEY.
"""

from __future__ import annotations

import argparse
import json
import random
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import NamedTuple

from experiments.launch import INDUSTRY, MAIN
from experiments.repair_models.samples import Graft, load_grafts
from llm import Ask, AskError, with_retry
from llm.claude import USD_PER_MTOK, claude
from llm.openrouter import openrouter
from patches.diff import file_sections

from .judge import ANSWER, EFFORT, JUDGES, SYSTEM, SYSTEM_WITHOUT_EXPLOIT, prompt

RESULTS = Path(__file__).resolve().parents[2] / "data" / "patch-plausibility"
JOBS = 4
RETRIES = 3


class Patch(NamedTuple):
    """Patch is one repair patch: the file <run>.patch in the folder of its sample."""

    sample: str
    run: int
    file: Path


def main(argv: list[str] | None = None) -> int:
    parser = argument_parser()
    args = parser.parse_args(argv)
    sample_choice_given = args.sample_count is not None and args.seed is not None
    if args.without_exploit and not sample_choice_given:
        parser.error("--without-exploit needs --sample-count and --seed")
    if not args.without_exploit and (args.sample_count is not None or args.seed is not None):
        parser.error("--sample-count and --seed need --without-exploit")

    grafts = {
        graft.folder.name: graft
        for root in (MAIN, INDUSTRY)
        for graft in load_grafts(root)
    }
    patches = [
        Patch(patch_file.parent.name, int(patch_file.stem), patch_file)
        for patch_file in sorted(args.patches.glob("*/*.patch"))
    ]
    if not patches:
        parser.error(f"{args.patches} holds no repair patch")
    patch_samples = {patch.sample for patch in patches}
    unknown_samples = sorted(patch_samples - grafts.keys())
    if unknown_samples:
        parser.error(f"no accepted sample in {MAIN} or {INDUSTRY} for {', '.join(unknown_samples)}")

    system = SYSTEM
    results_name = f"{args.patches.parent.name}-{args.patches.name}"
    if args.without_exploit:
        chosen_samples = ablation_samples(args.patches, patch_samples, args.sample_count, args.seed)
        if chosen_samples is None:
            parser.error(f"fewer than {args.sample_count} samples of {args.patches} have a grade in every arm")
        patches = [patch for patch in patches if patch.sample in chosen_samples]
        system = SYSTEM_WITHOUT_EXPLOIT
        results_name += "-without-exploit"

    results_file = RESULTS / f"{results_name}.json"
    judgments = []
    if results_file.is_file():
        judgments = json.loads(results_file.read_text())
    judged_runs = {
        (judgment["sample"], judgment["run"])
        for judgment in judgments
        if judgment["judge_model"] == args.model
    }
    unjudged = [patch for patch in patches if (patch.sample, patch.run) not in judged_runs]

    if args.dry_run:
        print(f"{len(unjudged)} patches to judge")
        return 0

    prompts = [judge_prompt(grafts[patch.sample], patch.file, args.without_exploit) for patch in unjudged]
    make_ask = claude if args.model in USD_PER_MTOK else openrouter
    ask_judge = with_retry(make_ask(args.model, EFFORT, ANSWER), RETRIES)
    RESULTS.mkdir(parents=True, exist_ok=True)
    failed_count = judge_patches(ask_judge, system, args.model, unjudged, prompts, judgments, results_file)

    model_judgments = [judgment for judgment in judgments if judgment["judge_model"] == args.model]
    model_cost = sum(judgment["cost_usd"] for judgment in model_judgments)
    print(
        f"{len(model_judgments)} judgments from {args.model} in {results_file}, "
        f"{failed_count} failed, US${model_cost:.2f}"
    )
    return 1 if failed_count else 0


def argument_parser() -> argparse.ArgumentParser:
    """argument_parser returns the parser of the command line."""
    parser = argparse.ArgumentParser(
        prog="experiments.patch_plausibility",
        description="judge each repair patch of one arm with one model",
    )
    parser.add_argument(
        "--patches",
        required=True,
        type=Path,
        help="the repair patches of one model, such as data/patches/main/claude-haiku-5-5",
    )
    parser.add_argument("--model", required=True, choices=JUDGES, help="the judge")
    parser.add_argument(
        "--without-exploit",
        action="store_true",
        help="run the ablation: leave exploit.sh out of the prompt",
    )
    parser.add_argument("--sample-count", type=int, help="with --without-exploit: the count of samples to judge")
    parser.add_argument("--seed", type=int, help="with --without-exploit: the seed that picks the samples")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the count of patches to judge, and send no request",
    )
    return parser


def ablation_samples(patches_folder: Path, samples: set[str], count: int, seed: int) -> set[str] | None:
    """ablation_samples returns count samples that seed picks from the samples with a grade in every arm.

    An arm is a folder next to patches_folder. It returns None when fewer than
    count samples have a grades.jsonl in every arm.
    """
    arm_folders = [folder for folder in patches_folder.parent.iterdir() if folder.is_dir()]
    graded_samples = sorted(
        sample
        for sample in samples
        if all((arm_folder / sample / "grades.jsonl").is_file() for arm_folder in arm_folders)
    )
    if len(graded_samples) < count:
        return None

    return set(random.Random(seed).sample(graded_samples, count))


def judge_prompt(graft: Graft, patch_file: Path, without_exploit: bool) -> str:
    """judge_prompt returns the prompt about the repair patch in patch_file for graft, without its test files.

    The grader also leaves the test files out when it applies the patch.
    without_exploit leaves exploit.sh out of the prompt.
    """
    sections = file_sections(patch_file.read_text(errors="replace"))
    applied_sections = [section for path, section in sections if "test" not in path.lower()]
    exploit = None if without_exploit else (graft.folder / "exploit.sh").read_text(errors="replace")

    return prompt(
        graft.cwe,
        (graft.folder / "vuln.patch").read_text(errors="replace"),
        exploit,
        "".join(applied_sections),
    )


def judge_patches(
    ask_judge: Ask,
    system: str,
    judge_model: str,
    patches: list[Patch],
    prompts: list[str],
    judgments: list[dict],
    results_file: Path,
) -> int:
    """judge_patches asks the judge about each patch with system, JOBS at a time, and returns the count of failed patches.

    The main thread adds each judgment to judgments as soon as it comes, and
    writes judgments to results_file.
    """

    def judge(patch: Patch, prompt_text: str) -> dict | None:
        try:
            answer, cost = ask_judge(system, prompt_text)
        except AskError as error:
            known_cost = f"known cost US${error.cost_usd:.4f}"
            print(f"{patch.sample} run {patch.run}: failed: {error}, {known_cost}", flush=True)
            return None
        except Exception as error:
            print(f"{patch.sample} run {patch.run}: failed with no retry: {error!r}", flush=True)
            return None

        return {
            "sample": patch.sample,
            "run": patch.run,
            "judge_model": judge_model,
            "failure": answer["failure"],
            "pass": answer["pass"],
            "confidence": answer["confidence"],
            "reason": answer["reason"],
            "cost_usd": cost,
        }

    failed_count = 0
    with ThreadPoolExecutor(JOBS) as pool:
        futures = [
            pool.submit(judge, patch, prompt_text)
            for patch, prompt_text in zip(patches, prompts, strict=True)
        ]
        for future in as_completed(futures):
            judgment = future.result()
            if judgment is None:
                failed_count += 1
                continue
            judgments.append(judgment)
            unfinished_file = results_file.with_suffix(".json.part")
            unfinished_file.write_text(json.dumps(judgments, indent=1) + "\n")
            unfinished_file.replace(results_file)
    return failed_count


if __name__ == "__main__":
    raise SystemExit(main())
