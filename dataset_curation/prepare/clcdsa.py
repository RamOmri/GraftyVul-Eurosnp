"""CLCDSA cross language clone pairs of contest solutions.

1. Clone CLCDSA with git when the checkout is absent.
2. Find the Java, Python and C# solution files under "Source Codes".
3. Pair two solutions to one problem in two languages: the i-th in one with the i-th in the other.
4. Write a seeded random sample of the pairs to clones.json.
"""

from __future__ import annotations

import subprocess
from itertools import combinations
from pathlib import Path

from . import clones, sampling

NAME = "clcdsa"

UPSTREAM = "https://github.com/Kawser-nerd/CLCDSA.git"
CHECKOUT = "CLCDSA"
SOURCES = "Source Codes"
CLONE_SIZE = "about 72 MiB to clone and 424 MiB checked out"

LANGUAGES = {".cs": "csharp", ".java": "java", ".py": "python"}


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    root = Path(target)
    sources = root / CHECKOUT / SOURCES

    if clones.prepared(root, cap, take_all):
        return 0

    if not sources.is_dir():
        print(f"CLCDSA lives in {UPSTREAM}, {CLONE_SIZE}.")
        clone(root / CHECKOUT)

    found = pairs(sources)
    if not found:
        print(f"{sources} holds no clone pair, so its layout has changed.")
        return 1

    clones.write(
        root,
        UPSTREAM,
        found,
        lambda name: {
            "language": LANGUAGES[Path(name).suffix],
            "file": name,
            "function": (sources / name).read_text(encoding="utf-8", errors="replace"),
        },
        cap,
        take_all,
    )
    return 0


def clone(checkout: Path) -> None:
    checkout.parent.mkdir(parents=True, exist_ok=True)
    command = ["git", "clone", "--depth", "1", UPSTREAM, str(checkout)]
    result = subprocess.run(command, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"git clone of {UPSTREAM} failed with status {result.returncode}"
        )


def pairs(sources: Path) -> list[tuple[str, str]]:
    """pairs returns the clone pairs of solution paths, relative to sources."""
    problems: dict[Path, dict[str, list[str]]] = {}
    for path in sorted(sources.glob("*/*/*/*")):
        if path.suffix in LANGUAGES and path.is_file() and path.stat().st_size:
            solutions = problems.setdefault(path.parent, {})
            name = path.relative_to(sources).as_posix()
            solutions.setdefault(LANGUAGES[path.suffix], []).append(name)

    found = []
    for solutions in problems.values():
        for first, second in combinations(sorted(solutions), 2):
            found.extend(zip(solutions[first], solutions[second], strict=False))
    return sorted(found)
