#!/usr/bin/env python3
"""
Syntax and import checker for FastAPI RealWorld Example App repository.
Validates that the code compiles and imports correctly without needing a database.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from ..output import uncollected_tests

try:
    from ..config import get_repo_config
except ImportError:
    from config import get_repo_config


def fastapi_realworld_example_app(repo_path: Path, expected_tests: list[dict] | None = None) -> tuple[bool, str]:
    """
    Check that the FastAPI app code compiles and imports correctly.
    This is a fast check that doesn't require a database connection.
    With expected_tests, the suite must also run and pass a test from each named file.
    """
    try:
        test_command = get_repo_config("fastapi-realworld-example-app").tests.command
        venv_python = repo_path / test_command[0]
        print("🔍 Checking Python syntax...")
        syntax_check = subprocess.run(
            [
                str(venv_python),
                "-m",
                "py_compile",
                "app/main.py",
            ],
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

        if syntax_check.returncode != 0:
            return False, f"❌ Syntax error in app/main.py:\n{syntax_check.stderr}"

        print("🔍 Checking imports...")
        import_check = subprocess.run(
            [
                str(venv_python),
                "-c",
                "import sys; sys.path.insert(0, '.'); from app.main import app; print('✅ All imports successful')",
            ],
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

        if import_check.returncode != 0:
            return (
                False,
                f"❌ Import error:\n{import_check.stderr}\n{import_check.stdout}",
            )

        print("🔍 Compiling all app modules...")
        with tempfile.TemporaryDirectory(prefix="fastapi-tests-") as results:
            report = Path(results) / "junit.xml"
            command = [str(venv_python), *test_command[1:]]
            if expected_tests:
                command.extend([f"--junitxml={report}", "-o", "junit_family=xunit1"])
            compile_all = subprocess.run(
                command,
                cwd=repo_path,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )

            if compile_all.returncode != 0:
                return (
                    False,
                    f"❌ Compilation error:\n{compile_all.stderr}\n{compile_all.stdout}",
                )

            if expected_tests:
                missing = _missing_expected_tests(report, expected_tests)
                if missing:
                    return False, uncollected_tests(missing) + "\n" + compile_all.stdout

        print("✅ All syntax and import checks passed")
        return (
            True,
            "✅ Code compiles and imports successfully. All Python files are valid.",
        )

    except subprocess.TimeoutExpired:
        return False, "❌ Syntax check timed out after 60 seconds"
    except Exception as e:
        return False, f"❌ Exception during syntax check: {str(e)}"


def _missing_expected_tests(report: Path, expected: list[dict]) -> list[str]:
    passed = {
        os.path.normpath(case.get("file", ""))
        for case in ElementTree.parse(report).iter("testcase")
        if not any(outcome.tag in ("skipped", "failure", "error") for outcome in case)
    }
    return [file["path"] for file in expected if os.path.normpath(file["path"]) not in passed]


def main(repo_path: Path | None = None, expected_tests: list[dict] | None = None) -> dict[str, Any]:
    """
    Main entry point for FastAPI repository syntax checking.
    Returns a dictionary with check results.
    """
    if repo_path is None:
        repo_path = Path("/app/repo/fastapi-realworld-example-app")

    try:
        check_ok, check_output = fastapi_realworld_example_app(repo_path, expected_tests)

        return {
            "passed": check_ok,
            "stdout": check_output,
            "repository": "fastapi-realworld-example-app",
        }

    except Exception as e:
        return {
            "passed": False,
            "stdout": f"Unexpected error: {str(e)}",
            "repository": "fastapi-realworld-example-app",
        }


if __name__ == "__main__":
    result = main()
    print(f"Syntax check result: {result}")
    sys.exit(0 if result["passed"] else 1)
