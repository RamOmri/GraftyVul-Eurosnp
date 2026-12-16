"""Command line: python3 -m experiments.repair_models repair --source SAMPLES --model MODEL, or grade --source SAMPLES.

SAMPLES is a folder of GraftyVul samples, such as data/main. repair runs the
model RUNS times on up to SAMPLE_COUNT samples of the folder, each run in a new
session, into data/patches/<folder>/<model>/<sample>/. The first repair of a
folder draws the samples at random, stratified by CWE, and saves their names
to data/patches/<folder>/samples.json. A folder with fewer accepted samples
gives all of them. Each later repair of the folder takes
the same samples. grade starts each sample with each of its patches, writes
<sample>/grades.jsonl and prints the pass rate of each model.

A Claude model reads ANTHROPIC_API_KEY, and GLM 5.3 reads FIREWORKS_API_KEY.
GLM 5.3 on Wafer reads OPENROUTER_API_KEY and writes into the GLM 5.3 folder,
so it runs only the runs that folder still lacks.
"""

from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING

from experiments.repair_models.grade import TARGET_REPOS, grade_model, read_rows
from experiments.repair_models.samples import Graft, cwe_stratified_sample, graft_report, load_grafts
from patches.tree import patched_application

if TYPE_CHECKING:
    import anthropic

PATCHES = Path(__file__).resolve().parents[2] / "data" / "patches"
SAMPLE_COUNT = 200
RUNS = 5
SAMPLES_AT_ONCE = 4


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="experiments.repair_models")
    commands = parser.add_subparsers(dest="command", required=True)
    repair = commands.add_parser("repair", help=f"run the model {RUNS} times on up to {SAMPLE_COUNT} samples of the folder")
    repair.add_argument("--source", required=True, type=Path, help="the folder of samples, such as data/main")
    repair.add_argument("--model", required=True, help="the model that writes the patches, one with a price in repair.py")
    grade = commands.add_parser("grade", help="grade each patch of each model of the folder")
    grade.add_argument("--source", required=True, type=Path, help="the folder of samples, such as data/main")
    args = parser.parse_args(argv)

    grafts_by_name = {graft.folder.name: graft for graft in load_grafts(args.source)}
    if not grafts_by_name:
        parser.error(f"{args.source} holds no accepted sample")
    source_patches = PATCHES / args.source.name

    if args.command == "grade":
        if not source_patches.is_dir():
            parser.error(f"{source_patches} holds no repair patches")
        model_folders = sorted(folder for folder in source_patches.iterdir() if folder.is_dir())
        for model_folder in model_folders:
            print("\n".join(grade_model(model_folder, grafts_by_name.values())))
        return 0

    from experiments.repair_models.repair import FOLDERS, MODELS, client_for

    if args.model not in MODELS:
        parser.error(f"no price for the model {args.model}: the models are {', '.join(sorted(MODELS))}")

    samples_file = source_patches / "samples.json"
    if samples_file.is_file():
        sample_names = json.loads(samples_file.read_text())
    else:
        count = min(SAMPLE_COUNT, len(grafts_by_name))
        drawn = cwe_stratified_sample(list(grafts_by_name.values()), count)
        sample_names = [graft.folder.name for graft in drawn]
        source_patches.mkdir(parents=True, exist_ok=True)
        samples_file.write_text(json.dumps(sample_names, indent=1) + "\n")
    unknown_samples = [name for name in sample_names if name not in grafts_by_name]
    if unknown_samples:
        parser.error(f"{samples_file} names samples that are not accepted in {args.source}: {', '.join(unknown_samples)}")

    client = client_for(args.model)
    model_folder = source_patches / FOLDERS.get(args.model, args.model.rsplit("/", 1)[-1])

    def repair_listed(graft: Graft) -> None:
        repair_sample(client, args.model, graft, model_folder / graft.folder.name)

    with ThreadPoolExecutor(SAMPLES_AT_ONCE) as pool:
        list(pool.map(repair_listed, [grafts_by_name[name] for name in sample_names]))
    return 0


def repair_sample(client: anthropic.Anthropic, model: str, graft: Graft, folder: Path) -> None:
    """repair_sample runs model on the vulnerable tree of graft until folder holds RUNS attempts.

    Each run is a new session. Patches go to <folder>/<run>.patch and one row
    per run to <folder>/attempts.jsonl. A failure stops only this sample.
    """
    from experiments.repair_models.repair import propose_patch_from_report, record_attempt

    attempts_file = folder / "attempts.jsonl"
    recorded_runs = {attempt["run"] for attempt in read_rows(attempts_file)}
    runs = [run for run in range(1, RUNS + 1) if run not in recorded_runs]
    if not runs:
        return

    application = TARGET_REPOS / graft.target_repo / "repo"
    try:
        with patched_application(application, graft.folder / "vuln.patch") as patched:
            report = graft_report(graft, patched.tree)
            folder.mkdir(parents=True, exist_ok=True)
            with attempts_file.open("a") as rows:
                for run in runs:
                    attempt = propose_patch_from_report(client, report, patched.tree, model)
                    record_attempt(rows, folder, run, attempt)
    except Exception as error:
        print(f"{graft.name}: failed: {error}", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
