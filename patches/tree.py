"""Copies of an application: the files that git tracks, and a copy with a patch applied."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .diff import added_lines


def copy_application(application: Path, tree: Path) -> None:
    """copy_application copies application to tree.

    In a git checkout it copies the files that git tracks, so no build output
    comes with it. Elsewhere it copies each file.
    """
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=application, capture_output=True, text=True)
    if tracked.returncode:
        shutil.copytree(application, tree, symlinks=True)
        return

    for name in filter(None, tracked.stdout.split("\0")):
        (tree / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(application / name, tree / name, follow_symlinks=False)


@dataclass(frozen=True)
class Patched:
    """Patched is the patched copy of an application, with the line numbers that the patch adds to each file."""

    tree: Path
    added_lines: dict[str, frozenset[int]]


@contextmanager
def patched_application(application: Path, patch: Path) -> Generator[Patched]:
    """patched_application gives a copy of application with patch applied, in a folder that it removes at the end.

    The copy has the name of the folder above application, which is the target
    repository. The added lines come from the diff of the copy, so each number
    is a line of a file in the copy.
    """
    with tempfile.TemporaryDirectory(prefix="patched-") as scratch:
        tree = Path(scratch) / application.parent.name
        copy_application(application, tree)

        def git(*arguments: str) -> str:
            return subprocess.run(
                ["git", "-c", "core.quotepath=off", *arguments],
                cwd=tree,
                check=True,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
            ).stdout

        git("init", "-q")
        git("add", "-A", "-f")
        clean = git("write-tree").strip()
        git("apply", "--index", "--whitespace=nowarn", str(patch.resolve()))
        diff = git("diff", "--cached", "--unified=0", "--no-color", "--no-renames", clean)
        yield Patched(tree, added_lines(diff))
