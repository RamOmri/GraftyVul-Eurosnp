import json
import os
import re
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

from ..output import uncollected_tests

try:
    from ..config import get_repo_config
except ImportError:
    from config import get_repo_config


def microservices_go(repo_path: Path, expected_tests: list[dict] | None = None) -> tuple[bool, str]:
    """Complete microservices-go repository testing."""
    try:
        test_env = os.environ.copy()
        command = list(get_repo_config("microservices-go").tests.command)
        if expected_tests:
            command.extend(["-json", "-count=1"])
        test_result = subprocess.run(
            command,
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=120,
            env=test_env,
            check=False,
        )
        if test_result.returncode == 0:
            if expected_tests:
                missing = _missing_expected_tests(repo_path, test_result.stdout, expected_tests)
                if missing:
                    return False, uncollected_tests(missing) + "\n" + test_result.stdout
            print("✅ Unit tests passed successfully")
            return True, test_result.stdout
        else:
            print("❌ Unit tests failed")
            return False, f"Error:\n{test_result.stderr}\nOutput:{test_result.stdout}"
    except Exception as e:
        return False, f"Exception during testing: {str(e)}"



def _missing_expected_tests(repo_path: Path, output: str, expected: list[dict]) -> list[str]:
    module = re.search(r'^module\s+(\S+)', (repo_path / "go.mod").read_text(), re.MULTILINE)
    if module is None:
        return ["the target has no module identity"]
    prefix = module.group(1).strip('"')
    ran, passed, failed, skipped = set(), set(), set(), set()
    for line in output.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or not isinstance(event.get("Package"), str) or not isinstance(event.get("Test"), str):
            continue
        identity = (event["Package"], event["Test"])
        if event.get("Action") == "run":
            ran.add(identity)
        elif event.get("Action") == "pass":
            passed.add(identity)
        elif event.get("Action") == "fail":
            failed.add(identity)
        elif event.get("Action") == "skip":
            skipped.add(identity)
    missing = []
    for file in expected:
        relative = PurePosixPath(file["path"]).parent.as_posix()
        package = prefix if relative == "." else prefix + "/" + relative
        for name in file.get("tests", []):
            identity = (package, name)
            if identity not in ran or identity not in passed or identity in skipped or any(
                item[0] == package and (item[1] == name or item[1].startswith(name + "/"))
                for item in failed
            ):
                missing.append(file["path"] + ":" + name)
    return missing


def main(repo_path: Path | None = None, expected_tests: list[dict] | None = None) -> dict[str, Any]:
    """Main entry point for microservices-go repository testing."""
    try:
        if repo_path is None:
            repo_path = Path("/app/repo/microservices-go")
        test_ok, test_output = microservices_go(repo_path, expected_tests)
        return {
            "passed": test_ok,
            "stdout": test_output,
            "repository": "microservices-go",
        }
    except Exception as e:
        return {
            "passed": False,
            "stdout": str(e),
            "repository": "microservices-go",
        }
