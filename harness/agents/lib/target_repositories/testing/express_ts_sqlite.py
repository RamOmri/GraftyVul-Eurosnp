import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from ..output import uncollected_tests

try:
    from ..config import get_repo_config
except ImportError:
    from config import get_repo_config


def express_ts_sqlite_test(repo_path: Path, expected_tests: list[dict] | None = None) -> tuple[bool, str]:
    """
    Run tests for the express-ts-sqlite repository.
    With expected_tests, the suite must also run and pass a test from each named file.
    """
    try:
        with tempfile.TemporaryDirectory(prefix="express-tests-") as results:
            report = Path(results) / "jest.json"
            command = list(get_repo_config("express-ts-sqlite").tests.command)
            if expected_tests:
                command.extend(["--json", f"--outputFile={report}"])
            test_result = subprocess.run(
                command,
                cwd=repo_path,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            if test_result.returncode == 0:
                if expected_tests:
                    missing = _missing_expected_tests(repo_path, report, expected_tests)
                    if missing:
                        return False, uncollected_tests(missing) + "\n" + test_result.stdout
                print("✅ Unit tests passed successfully")
                return True, test_result.stdout
            else:
                print("❌ Unit tests failed")
                return False, f"Error:\n{test_result.stderr}\nOutput:{test_result.stdout}"
    except Exception as e:
        print(f"❌ Error setting up express-ts-sqlite repository: {e}")
        return False, str(e)


def _missing_expected_tests(repo_path: Path, report: Path, expected: list[dict]) -> list[str]:
    root = os.path.realpath(repo_path)
    passed = {
        os.path.relpath(os.path.realpath(suite["name"]), root)
        for suite in json.loads(report.read_text())["testResults"]
        if any(test["status"] == "passed" for test in suite["assertionResults"])
    }
    return [file["path"] for file in expected if os.path.normpath(file["path"]) not in passed]


def main(repo_path: Path | None = None, expected_tests: list[dict] | None = None) -> dict[str, Any]:
    """
    Main entry point for express-ts-sqlite test runner.
    Returns a dictionary with test results.
    """
    if repo_path is None:
        repo_path = Path("/app/repo/express-ts-sqlite")
    try:
        test_ok, test_output = express_ts_sqlite_test(repo_path, expected_tests)
        return {
            "passed": test_ok,
            "stdout": test_output,
            "repository": "express-ts-sqlite",
        }
    except Exception as e:
        return {
            "passed": False,
            "stdout": f"Unexpected error: {str(e)}",
            "repository": "express-ts-sqlite",
        }


if __name__ == "__main__":
    result = main()
    print(f"Test result: {result}")
    sys.exit(0 if result["passed"] else 1)
