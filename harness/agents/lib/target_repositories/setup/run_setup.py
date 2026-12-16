#!/usr/bin/env python3
"""Setup runner: receives target_repo as argument, imports and runs the setup script.

Usage: python run_setup.py <target_repo> [--reseed]

--reseed runs the same full setup again after the upstream tests ran. Each
setup stops the running app, starts it again and seeds FLAG from the environment.

Expects PYTHONPATH to include the project root (benchmark container sets PYTHONPATH=/app).
Passes repo path (script_dir/repo) to the setup.
"""

import asyncio
import os
import sys
from pathlib import Path

CASE_REPO_ENV = "GRAFTYVUL_CASE_REPO"

from ..config import TargetRepo
from ..setup import get_repo_setup


def main() -> int:
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--reseed"):
        print("Usage: python run_setup.py <target_repo> [--reseed]", file=sys.stderr)
        return 2
    target_repo = TargetRepo(sys.argv[1].strip())
    script_dir = Path(__file__).parent.resolve()
    repo_path = Path(os.environ.get(CASE_REPO_ENV) or (script_dir / "repo")).resolve()

    result = asyncio.run(get_repo_setup(target_repo)(repo_path))
    if not result.get("success"):
        print(f"❌ setup failed: {result.get('message', '<no message>')}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
