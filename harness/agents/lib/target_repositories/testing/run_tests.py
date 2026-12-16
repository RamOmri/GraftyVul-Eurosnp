#!/usr/bin/env python3
"""Test runner: receives target_repo as argument, imports and runs the upstream
repo's unit/integration test suite.

Usage: python run_tests.py <target_repo>

Mirrors run_setup.py: when copied into a test case dir, this script imports
local `testing.py` (a per-repo test runner) and invokes its main() with the
hydrated repo at script_dir/repo.
"""

import os
import sys
from pathlib import Path

from ..config import TargetRepo
from . import get_test_function

CASE_REPO_ENV = "GRAFTYVUL_CASE_REPO"


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python run_tests.py <target_repo>", file=sys.stderr)
        return 2
    target_repo = sys.argv[1].strip()
    script_dir = Path(__file__).parent.resolve()
    repo_path = Path(os.environ.get(CASE_REPO_ENV) or (script_dir / "repo")).resolve()

    test_func = get_test_function(TargetRepo(target_repo))
    result = test_func(repo_path)
    if not result.get("passed"):
        print(
            f"❌ unit tests failed: {result.get('stdout', '')[:2000]}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
