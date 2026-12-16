"""The curation samples of the main-run GraftyVul samples that a repair model fixed."""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

from dataset_curation.context import curate
from experiments.launch import MAIN, PROJECT_DIR
from experiments.repair_models.grade import TARGET_REPOS, shortest_passing_patch
from experiments.repair_models.samples import Graft, load_grafts
from patches.diff import file_sections
from patches.tree import copy_application

NAME = "graftyvul"
PATCHES = PROJECT_DIR / "data" / "patches" / "main"
ROOTS = PROJECT_DIR / "cache" / "graftyvul-roots"


def run(args: argparse.Namespace) -> int:
    return curate.run(samples(), args)


def samples() -> list[curate.Sample]:
    """samples returns one curation sample per main-run graft with a passing repair patch."""
    model_folders = sorted(folder for folder in PATCHES.iterdir() if folder.is_dir())
    found = []
    for graft in load_grafts(MAIN):
        fix = shortest_passing_patch(model_folders, graft.folder.name)
        if fix is None:
            continue
        cwe = f"CWE-{graft.cwe}"
        found.append(
            curate.Sample(
                sample_id=f"{NAME}-{graft.folder.name}",
                source=NAME,
                slug=f"{NAME}/{graft.folder.name}",
                fix_commit="",
                cwe=cwe,
                title=cwe,
                heading=cwe,
                root=staged(graft),
                patch_files=tuple(
                    (path, section[section.index("\n@@") + 1 :])
                    for path, section in file_sections(fix.read_text(errors="replace"))
                    if "\n@@" in section
                ),
            )
        )
    return found


def staged(graft: Graft) -> Path:
    """staged returns the graft's target repo with its vuln.patch applied, copied once under ROOTS."""
    root = ROOTS / graft.folder.name / graft.target_repo
    if root.is_dir():
        return root

    unfinished = root.with_name(f"{root.name}.unfinished")
    copy_application(TARGET_REPOS / graft.target_repo / "repo", unfinished)
    subprocess.run(
        ["git", "apply", "--whitespace=nowarn", str((graft.folder / "vuln.patch").resolve())],
        cwd=unfinished,
        check=True,
        capture_output=True,
    )
    unfinished.rename(root)
    return root
