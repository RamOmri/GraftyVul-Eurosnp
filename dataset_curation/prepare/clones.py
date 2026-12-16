"""The clones.json file that each clone dataset writes.

1. prepared checks whether clones.json already holds the same cap and --all setting.
2. write takes a seeded random sample of the clone pairs, or every pair with --all.
3. write stores the sample in clones.json, sorted by pair id.
"""

from __future__ import annotations

import json
import random
from collections.abc import Callable
from pathlib import Path

CLONES_FILE = "clones.json"
SEED = 0


def prepared(root: Path, cap: int, take_all: bool) -> bool:
    """prepared tells whether root/clones.json already holds this sample."""
    output = root / CLONES_FILE
    if not output.exists():
        return False

    held = json.loads(output.read_text())
    if (held["cap"], held["all"]) != (cap, take_all):
        return False

    print(f"{output} already holds this sample, so nothing was fetched.")
    return True


def write(
    root: Path,
    source: str,
    pairs: list[tuple[str, str]],
    fragment: Callable[[str], dict],
    cap: int,
    take_all: bool,
) -> None:
    """write stores a sample of pairs in root/clones.json.

    fragment returns the language, any file and the function of one fragment id.
    """
    kept = (
        pairs if take_all else random.Random(SEED).sample(pairs, min(cap, len(pairs)))
    )
    clones = sorted(
        (
            {
                "id": f"{first}-{second}",
                "pair": [{"id": name, **fragment(name)} for name in (first, second)],
            }
            for first, second in kept
        ),
        key=lambda clone: clone["id"],
    )

    output = root / CLONES_FILE
    output.write_text(
        json.dumps(
            {
                "source": source,
                "seed": SEED,
                "cap": cap,
                "all": take_all,
                "clones": clones,
            },
            indent=2,
        )
        + "\n"
    )
    print(f"Kept {len(kept)} of {len(pairs)} clone pairs in {output}.")
