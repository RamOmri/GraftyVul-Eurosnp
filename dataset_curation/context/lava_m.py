from __future__ import annotations

import argparse
import difflib
import json
import re
import subprocess
from pathlib import Path

from ..prepare import lava_m as corpus
from . import curate, joern

NAME = "lava-m"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "lava-m"

SOURCE_DIR = "coreutils-8.24-lava-safe"
SELECTION_FILE = "selection.json"

LANGUAGE = joern.C
EXTENSIONS = (".c", ".h")

ATTACK_PATTERN = re.compile(r"lava_get\((\d+)\)")


def run(args: argparse.Namespace) -> int:
    root = Path(getattr(args, "lava_m", "") or DEFAULT_DATASET)
    return curate.run(samples(root), args)


def samples(root: Path) -> list[curate.Sample]:
    kept = selected(root / SELECTION_FILE)
    corpus_dir = root / corpus.CORPUS_DIRECTORY

    found = []
    for program, bugs in sorted(corpus.bug_lists(corpus_dir).items()):
        tree = corpus_dir / program / SOURCE_DIR
        places = attack_points(tree)
        for bug in bugs:
            if kept and corpus.identifier((program, bug)) not in kept:
                continue
            path = places.get(bug)
            if path:
                found.append(sample(tree, program, bug, path))
    return found


def selected(selection: Path) -> set[str]:
    if not selection.exists():
        return set()
    return {str(name) for name in json.loads(selection.read_text())["selected"]}


def attack_points(tree: Path) -> dict[str, str]:
    found: dict[str, str] = {}
    for path in sorted(tree.rglob("*")):
        if path.suffix not in EXTENSIONS or not path.is_file():
            continue
        for bug in ATTACK_PATTERN.findall(path.read_text(errors="replace")):
            found.setdefault(bug, str(path.relative_to(tree)))
    return found


def sample(tree: Path, program: str, bug: str, path: str) -> curate.Sample:
    name = f"{program}-{bug}"
    heading = f"{program} bug {bug}"
    return curate.Sample(
        sample_id=f"{NAME}-{name}",
        source=NAME,
        slug=f"{NAME}/{name}",
        fix_commit="",
        title=heading,
        heading=heading,
        language=LANGUAGE,
        extensions=EXTENSIONS,
        root=tree,
        patch_files=((path, patch(tree, path, bug)),),
    )


def patch(tree: Path, path: str, bug: str) -> str:
    injected = (tree / path).read_text(errors="replace")
    return hunks(injected, original(tree, path), f"lava_get({bug})")


def original(tree: Path, path: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(tree), "show", f"HEAD:{path}"],
        capture_output=True,
        check=True,
    )
    return result.stdout.decode("utf-8", errors="replace")


def hunks(vulnerable: str, repaired: str, marker: str) -> str:
    found: list[list[str]] = []
    for line in difflib.unified_diff(
        vulnerable.splitlines(), repaired.splitlines(), lineterm=""
    ):
        if line.startswith("@@"):
            found.append([line])
        elif found:
            found[-1].append(line)
    return "\n".join(
        "\n".join(hunk) for hunk in found if any(marker in line for line in hunk)
    )
