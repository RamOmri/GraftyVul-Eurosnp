from __future__ import annotations

import argparse
import difflib
import json
import re
from pathlib import Path

from . import curate, joern

NAME = "vgx"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "vgx"

SAMPLES_DIR = Path("samples") / "generated"
ROOTS_DIR = "roots"
SELECTION_FILE = "selection.json"

LANGUAGE = joern.C
EXTENSIONS = (".c", ".h")

ORIGINAL = "0"
INJECTED = "1"

NAME_PATTERN = re.compile(r"^(?P<stem>.+)_(?P<revision>\d+)\.c$")

STATEMENT_END = (";", "{", "}")


def run(args: argparse.Namespace) -> int:
    return curate.run(samples(DEFAULT_DATASET), args)


def samples(dataset: Path) -> list[curate.Sample]:
    found = []
    for stem, revisions in sorted(paired(dataset).items()):
        made = sample(dataset, stem, revisions)
        if made:
            found.append(made)
    return found


def paired(dataset: Path) -> dict[str, dict[str, Path]]:
    kept = selected(dataset / SELECTION_FILE)

    held: dict[str, dict[str, Path]] = {}
    for path in sorted((dataset / SAMPLES_DIR).glob("*.c")):
        if kept and path.name not in kept:
            continue
        match = NAME_PATTERN.match(path.name)
        if match:
            held.setdefault(match.group("stem"), {})[match.group("revision")] = path

    return {
        stem: revisions
        for stem, revisions in held.items()
        if ORIGINAL in revisions and INJECTED in revisions
    }


def selected(selection: Path) -> set[str]:
    if not selection.exists():
        return set()
    return set(json.loads(selection.read_text())["selected"])


def sample(
    dataset: Path, stem: str, revisions: dict[str, Path]
) -> curate.Sample | None:
    injected = revisions[INJECTED]
    diff = patch(statements(read(injected)), statements(read(revisions[ORIGINAL])))
    if not diff:
        return None

    heading = f"vulnerability injected into {stem}"
    return curate.Sample(
        sample_id=f"{NAME}-{stem.lower()}",
        source=NAME,
        slug=f"{NAME}/{stem}",
        fix_commit="",
        title=heading,
        heading=heading,
        language=LANGUAGE,
        extensions=EXTENSIONS,
        root=staged(dataset, stem, injected),
        patch_files=((injected.name, diff),),
    )


def statements(body: str) -> str:
    found = []
    current: list[str] = []
    for token in body.split():
        current.append(token)
        if token in STATEMENT_END:
            found.append(" ".join(current))
            current = []
    if current:
        found.append(" ".join(current))
    return "\n".join(found) + "\n"


def patch(vulnerable: str, original: str) -> str:
    found: list[list[str]] = []
    for row in difflib.unified_diff(
        vulnerable.splitlines(), original.splitlines(), lineterm=""
    ):
        if row.startswith("@@"):
            found.append([row])
        elif found:
            found[-1].append(row)
    return "\n".join("\n".join(hunk) for hunk in found)


def staged(dataset: Path, stem: str, injected: Path) -> Path:
    root = dataset / ROOTS_DIR / stem
    root.mkdir(parents=True, exist_ok=True)
    (root / injected.name).write_text(statements(read(injected)))
    return root


def read(path: Path) -> str:
    return path.read_text(errors="replace")
