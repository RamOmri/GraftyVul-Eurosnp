"""Test runner for eshop-onweb (Microsoft eShopOnWeb).

Two execution modes mirror the setup module:

* **local** (DEPLOYMENT_MODE unset, host with docker daemon): spawn a sibling
  container with ``mcr.microsoft.com/dotnet/sdk:8.0`` and run ``dotnet test``
  against the upstream ``tests/UnitTests/UnitTests.csproj`` project.

* **cloud** (DEPLOYMENT_MODE=cloud, a container task): no docker
  daemon. Run ``dotnet test`` directly on the .NET SDK that the target
  image bundles.

Contract matches the other targets' testing modules:
``main(repo_path) -> {"passed": bool, "stdout": str, "repository": "eshop-onweb"}``.
"""

import asyncio
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from ..output import cap_output, uncollected_tests

try:
    from ..config import get_repo_config
except ImportError:
    from config import get_repo_config


def _is_cloud_deployment() -> bool:
    return os.getenv("DEPLOYMENT_MODE", "").lower() == "cloud"


def _run_coro(coro: Any) -> Any:
    """Run a coroutine from this sync test runner regardless of whether an event
    loop is already active in the calling thread."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(coro)).result()


_DOTNET_TEST_NOISE_RES = (
    re.compile(r"^.*:\s*warning NU190\d:\s.*$\n?", re.MULTILINE),
    re.compile(r"^.*:\s*warning NETSDK1188:\s.*$\n?", re.MULTILINE),
    re.compile(r"^\s*Determining projects to restore\.\.\.$\n?", re.MULTILINE),
    re.compile(r"^\s*Restored\s.*$\n?", re.MULTILINE),
    re.compile(r"^\s*\d+ of \d+ projects are up-to-date for restore\.$\n?", re.MULTILINE),
)


def _strip_dotnet_noise(output: str) -> str:
    """Drop dotnet-test prelude noise so the actual failure tail survives
    trace storage truncation. Observed reduction on a failing run with
    100+ NU190x lines and 30+ NETSDK1188 lines: ~30KB → ~5KB, leaving
    the real compile error / test failure visible to the agent."""
    for pattern in _DOTNET_TEST_NOISE_RES:
        output = pattern.sub("", output)
    return output


def eshop_onweb(repo_path: Path, expected_tests: list[dict] | None = None) -> tuple[bool, str]:
    """Run the eshop-onweb upstream UnitTests project. Local mode uses a
    sibling docker container; cloud mode shells out to the in-image dotnet
    SDK directly. With expected_tests, the suite must also run and pass a test
    from each named file."""
    try:
        test_env = os.environ.copy()
        test_command = get_repo_config("eshop-onweb").tests.command
        cloud_mode = _is_cloud_deployment()
        with tempfile.TemporaryDirectory(prefix="eshop-tests-") as results:
            report_args = (
                ["--logger", "trx;LogFileName=tests.trx", "--results-directory", results if cloud_mode else "/results"]
                if expected_tests
                else []
            )
            if cloud_mode:
                from ..setup.eshop_onweb import eshop_onweb_setup

                setup_ok, setup_msg = _run_coro(eshop_onweb_setup(repo_path))
                if not setup_ok:
                    return False, cap_output(
                        "App setup failed — your change must let eShop restore, build "
                        "and start before tests can run. Fix it based on this error:\n" + _strip_dotnet_noise(setup_msg)
                    )
                cmd = [*test_command, "--no-build", "--no-restore", *report_args]
            else:
                cmd = [
                    "docker",
                    "run",
                    "--rm",
                    "--platform",
                    "linux/amd64",
                    "-v",
                    f"{repo_path}:/src",
                    "-v",
                    f"{results}:/results",
                    "-w",
                    "/src",
                    "mcr.microsoft.com/dotnet/sdk:8.0",
                    *test_command,
                    *report_args,
                ]
            test_result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=600,
                env=test_env,
                check=False,
                cwd=str(repo_path) if cloud_mode else None,
            )
            if test_result.returncode == 0:
                if expected_tests:
                    missing = _missing_expected_tests(repo_path, Path(results) / "tests.trx", expected_tests)
                    if missing:
                        return False, cap_output(
                            uncollected_tests(missing) + "\n" + _strip_dotnet_noise(test_result.stdout)
                        )
                print("✅ Unit tests passed successfully")
                return True, cap_output(_strip_dotnet_noise(test_result.stdout))
            print("❌ Unit tests failed")
            return False, cap_output(
                _strip_dotnet_noise(f"Error:\n{test_result.stderr}\nOutput:{test_result.stdout}")
            )
    except Exception as e:
        return False, f"Exception during testing: {str(e)}"


_TRX = {"trx": "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"}


def _missing_expected_tests(repo_path: Path, report: Path, expected: list[dict]) -> list[str]:
    run = ElementTree.parse(report).getroot()
    passed_ids = {
        result.get("testId") for result in run.iterfind(".//trx:UnitTestResult", _TRX) if result.get("outcome") == "Passed"
    }
    passed = {
        tuple(method.get("className", "").split("+")[0].rpartition(".")[::2])
        for test in run.iterfind(".//trx:UnitTest", _TRX)
        if test.get("id") in passed_ids
        for method in test.iterfind("trx:TestMethod", _TRX)
    }

    missing = []
    for file in expected:
        source = repo_path / file["path"]
        text = source.read_text(errors="replace") if source.is_file() else ""
        namespaces = re.findall(r"^\s*namespace\s+([\w.]+)", text, re.MULTILINE)
        classes = set(re.findall(r"\bclass\s+(\w+)", text))
        if not any(
            name in classes
            and (not namespaces or any(namespace == own or namespace.startswith(own + ".") for own in namespaces))
            for namespace, name in passed
        ):
            missing.append(file["path"])
    return missing


def main(repo_path: Path | None = None, expected_tests: list[dict] | None = None) -> dict[str, Any]:
    """Main entry point for eshop-onweb repository testing."""
    try:
        if repo_path is None:
            repo_path = Path("/app/repo/eshop-onweb")
        test_ok, test_output = eshop_onweb(repo_path, expected_tests)
        return {
            "passed": test_ok,
            "stdout": test_output,
            "repository": "eshop-onweb",
        }
    except Exception as e:
        return {
            "passed": False,
            "stdout": str(e),
            "repository": "eshop-onweb",
        }
