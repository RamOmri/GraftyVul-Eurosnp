"""The folders that hold the runs of the main run, the industry run and each ablation arm.

One run grafts one code context into one target repo. Its folder holds the
sample files and the agent trace. config names the arm, or "main" for the main
run and "industry" for the industry run.

The launcher that started these runs on a deployed pipeline is not published.
Every published experiment reads the recorded runs from these folders.
The artefact does not include the industry runs, because they hold the industry
partner's code. INDUSTRY names a folder that is not in the artefact, and a
reader of it finds no runs.
"""

from __future__ import annotations

from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
CONTEXTS = PROJECT_DIR / "data" / "code-contexts"
ABLATIONS = PROJECT_DIR / "data" / "ablations"
MAIN = PROJECT_DIR / "data" / "main"
INDUSTRY = PROJECT_DIR / "data" / "industry"
SELECTED = PROJECT_DIR / "data" / "contexts.json"
"""SELECTED lists the code contexts of the main run, one entry per source finding."""


def config_dir(config: str) -> Path:
    """config_dir returns the folder that holds the runs of config."""
    return {"main": MAIN, "industry": INDUSTRY}.get(config) or ABLATIONS / config


def context_path(name: str) -> Path:
    """context_path returns the code context file of the source finding name."""
    return CONTEXTS / f"{name}.json"
