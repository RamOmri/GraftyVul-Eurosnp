"""Version of the harness files the GraftyVul pipeline copies into every generated case.

Cases vendor ``config.py``, ``setup.py``, ``testing.py`` and their helpers, so
each copy is stamped with ``HARNESS_VERSION`` and ``test.json`` records it.
``HARNESS_SOURCES_SHA256`` records the digest of the sources that version
describes.

``install`` writes that same set of files into a directory. A case that takes
its harness from the per-target-repository image gets them from the image
build, and a case that vendors them gets them from the pipeline stage that
writes the case. Both paths call this function, so the two layouts cannot drift.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .config import TargetRepo

HARNESS_VERSION = "2026.11.25.2"
HARNESS_SOURCES_SHA256 = "995033bc21d0850f883b3c48d26ba51a4fe7070e9dd7c721323a5a19ae7f1ab6"
HEADER_PREFIX = "# graftyvul-harness-version: "

REQUIRED_FILES = ("setup.py", "run_setup.py", "helpers.py", "config.py")

_PACKAGE_DIR = Path(__file__).parent
_NOT_COPIED = {"__init__.py", "topology_entrypoint.py"}


def header() -> str:
    """The comment line stamped into each copied harness file."""
    return f"{HEADER_PREFIX}{HARNESS_VERSION}"


def stamp(content: str) -> str:
    """Insert the version header, keeping a shebang on the first line."""
    if content.startswith("#!"):
        shebang, _, rest = content.partition("\n")
        return f"{shebang}\n{header()}\n{rest}"
    return f"{header()}\n{content}"


def harness_sources() -> list[Path]:
    """Every source file a case can vendor, in a stable order."""
    candidates = [
        _PACKAGE_DIR / "config.py",
        *(_PACKAGE_DIR / "setup").glob("*.py"),
        *(_PACKAGE_DIR / "setup").glob("seed_*.sh"),
        *(_PACKAGE_DIR / "testing").glob("*.py"),
    ]
    return sorted(
        (p for p in candidates if p.name not in _NOT_COPIED and not p.name.endswith("_test.py")),
        key=lambda p: p.relative_to(_PACKAGE_DIR).as_posix(),
    )


def harness_sources_sha256() -> str:
    """Digest over the relative path and bytes of every harness source."""
    digest = hashlib.sha256()
    for path in harness_sources():
        digest.update(path.relative_to(_PACKAGE_DIR).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def install(target_repo: "TargetRepo", dest_dir: Path) -> dict[str, object]:
    """Write the harness files ``test.sh`` runs into ``dest_dir``.

    ``test.sh`` calls ``run_setup.py`` and ``run_tests.py`` from its own
    directory, so the files must sit beside it. The copy functions rewrite the
    relative imports, which makes each file run on its own from any directory.
    """
    from .setup import copy_setup_runner, copy_setup_scripts
    from .testing import copy_test_runner, copy_test_scripts

    dest_dir.mkdir(parents=True, exist_ok=True)

    steps = {
        "setup_scripts": copy_setup_scripts(target_repo, dest_dir),
        "setup_runner": copy_setup_runner(dest_dir),
        "test_scripts": copy_test_scripts(target_repo, dest_dir),
        "test_runner": copy_test_runner(dest_dir),
    }
    failed = [name for name, ok in steps.items() if not ok]
    absent = [f for f in REQUIRED_FILES if not (dest_dir / f).exists()]
    return {
        "success": not failed and not absent,
        "failed_steps": failed,
        "missing_files": absent,
        "harness_version": HARNESS_VERSION,
    }


def main(argv: list[str] | None = None) -> int:
    """Install the harness from the command line, for the image build."""
    from .config import TargetRepo

    parser = argparse.ArgumentParser(description=install.__doc__)
    parser.add_argument("repo", choices=[r.value for r in TargetRepo])
    parser.add_argument("dest")
    args = parser.parse_args(argv)

    result = install(TargetRepo(args.repo), Path(args.dest))
    json.dump(result, sys.stdout)
    sys.stdout.write("\n")
    return 0 if result["success"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
