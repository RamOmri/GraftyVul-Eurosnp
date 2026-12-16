from __future__ import annotations

from pathlib import Path

from patches.diff import file_sections

from .codecontext import MAX_BLOCK_CHARS, MAX_TOTAL_CHARS

PATCH = "vuln.patch"
SCRIPTS = (
    ("exploit.sh", "The exploit that triggers the vulnerability"),
    ("test.sh", "The script that runs the feature tests"),
)


def sample_ids(runs_dir: Path) -> list[str]:
    """Every run folder under runs_dir that holds a patch, which only an accepted sample has."""
    return sorted(path.parent.name for path in runs_dir.glob(f"*/{PATCH}"))


def format_run(run_dir: Path) -> str:
    """The summariser input for one GraftyVul run, shaped like a formatted code context.

    Each file the patch changes becomes its own section, as each code block of a
    code context does, and the exploit and the test script follow it. The same
    per section and total limits apply.
    """
    patch = read(run_dir / PATCH)
    if not patch.strip():
        raise RuntimeError(f"no {PATCH} in {run_dir}")

    parts = [
        f"## The patch to the file {path}\n\n{body[:MAX_BLOCK_CHARS].strip()}"
        for path, body in file_sections(patch)
    ]
    for name, heading in SCRIPTS:
        body = read(run_dir / name)[:MAX_BLOCK_CHARS].strip()
        if body:
            parts.append(f"## {heading}\n\n{body}")

    return "\n\n".join(parts)[:MAX_TOTAL_CHARS]


def read(path: Path) -> str:
    return path.read_text(errors="replace") if path.is_file() else ""
