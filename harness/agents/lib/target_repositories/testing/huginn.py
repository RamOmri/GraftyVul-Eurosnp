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

REPO_NAME = "huginn"
APP_SECRET_TOKEN = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
TEST_DATABASE_NAME = "huginn_test"
FORMATTER_FILENAME = ".huginn_harness_formatter.rb"
TEST_TIMEOUT = 1800
PREPARE_TIMEOUT = 600

CLOUD_DB = {"host": "localhost", "port": "5433", "name": "main", "user": "main", "password": "main"}
LOCAL_DB = {
    "host": "localhost",
    "port": "5432",
    "name": "huginn_production",
    "user": "postgres",
    "password": "postgres",
}

FORMATTER_SOURCE = """class HarnessFormatter
  RSpec::Core::Formatters.register self, :example_passed, :example_failed, :example_pending

  def initialize(output)
    @output = output
  end

  def example_passed(notification)
    emit('PASS', notification)
  end

  def example_failed(notification)
    emit('FAIL', notification)
  end

  def example_pending(notification)
    emit('PEND', notification)
  end

  private

  def emit(status, notification)
    @output.puts "HARNESS_TEST #{status} #{notification.example.id} #{notification.example.full_description}"
    @output.flush
  end
end
"""


def is_cloud_deployment() -> bool:
    return os.getenv("DEPLOYMENT_MODE", "").lower() == "cloud"


def topology_override(name: str) -> str | None:
    return os.environ.get(f"GRAFTYVUL_TOPOLOGY_DB_{name.upper()}", "").strip() or None


def database_settings() -> dict[str, str]:
    host = topology_override("host")
    if host:
        return {
            "host": host,
            "port": topology_override("port") or "5432",
            "name": topology_override("name") or CLOUD_DB["name"],
            "user": topology_override("user") or CLOUD_DB["user"],
            "password": topology_override("password") or CLOUD_DB["password"],
        }
    return dict(CLOUD_DB) if is_cloud_deployment() else dict(LOCAL_DB)


def test_env(db: dict[str, str]) -> dict[str, str]:
    env = dict(os.environ)
    env.update(
        {
            "RAILS_ENV": "test",
            "RACK_ENV": "test",
            "RSPEC_TASK": "spec:nofeatures",
            "DATABASE_ADAPTER": "postgresql",
            "DATABASE_HOST": db["host"],
            "DATABASE_PORT": db["port"],
            "DATABASE_USERNAME": db["user"],
            "DATABASE_PASSWORD": db["password"],
            "TEST_DATABASE_NAME": TEST_DATABASE_NAME,
            "APP_SECRET_TOKEN": APP_SECRET_TOKEN,
            "USE_JQ": "jq",
            "USE_GRAPHVIZ_DOT": "dot",
            "DISABLE_SPRING": "1",
        }
    )
    env.pop("CI", None)
    return env


def write_formatter(repo_path: Path) -> Path:
    formatter = repo_path.parent / FORMATTER_FILENAME
    formatter.write_text(FORMATTER_SOURCE)
    return formatter


def prepare_test_database(repo_path: Path, env: dict[str, str]) -> tuple[bool, str]:
    result = subprocess.run(
        ["bundle", "exec", "rake", "db:create", "db:migrate"],
        cwd=repo_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=PREPARE_TIMEOUT,
        check=False,
    )
    if result.returncode != 0:
        combined = (result.stdout + result.stderr).strip()
        detail = combined if len(combined) <= 4000 else f"{combined[:2000]}\n...\n{combined[-2000:]}"
        return False, f"preparing {TEST_DATABASE_NAME} failed:\n{detail}"
    return True, ""


def huginn_test(repo_path: Path, expected_tests: list[dict] | None = None) -> tuple[bool, str]:
    """Run the rspec suite. With expected_tests, it must also run and pass a test from each named file."""
    try:
        db = database_settings()
        env = test_env(db)

        prepared, prepare_output = prepare_test_database(repo_path, env)
        if not prepared:
            print("Could not prepare the huginn test database")
            return False, prepare_output

        formatter = write_formatter(repo_path)
        command = [
            *get_repo_config(REPO_NAME).tests.command,
            "--require",
            str(formatter),
            "--format",
            "HarnessFormatter",
            "--format",
            "progress",
        ]

        with tempfile.TemporaryDirectory(prefix="huginn-tests-") as results:
            report = Path(results) / "rspec.json"
            if expected_tests:
                command.extend(["--format", "json", "--out", str(report)])
            test_result = subprocess.run(
                command,
                cwd=repo_path,
                env=env,
                capture_output=True,
                text=True,
                timeout=TEST_TIMEOUT,
                check=False,
            )
            if test_result.returncode == 0:
                if expected_tests:
                    missing = _missing_expected_tests(report, expected_tests)
                    if missing:
                        return False, uncollected_tests(missing) + "\n" + test_result.stdout
                print("Unit tests passed successfully")
                return True, test_result.stdout
            print("Unit tests failed")
            return False, f"Error:\n{test_result.stderr}\nOutput:{test_result.stdout}"
    except Exception as e:
        print(f"Error running huginn tests: {e}")
        return False, str(e)


def _missing_expected_tests(report: Path, expected: list[dict]) -> list[str]:
    passed = {
        os.path.normpath(example["id"].partition("[")[0])
        for example in json.loads(report.read_text())["examples"]
        if example["status"] == "passed"
    }
    return [file["path"] for file in expected if os.path.normpath(file["path"]) not in passed]


def main(repo_path: Path | None = None, expected_tests: list[dict] | None = None) -> dict[str, Any]:
    if repo_path is None:
        repo_base = Path(os.getenv("VULN_INJECTION_REPO_BASE", "/app/repo"))
        repo_path = repo_base / REPO_NAME
    try:
        test_ok, test_output = huginn_test(repo_path, expected_tests)
        return {"passed": test_ok, "stdout": test_output, "repository": REPO_NAME}
    except Exception as e:
        return {"passed": False, "stdout": f"Unexpected error: {str(e)}", "repository": REPO_NAME}


if __name__ == "__main__":
    result = main()
    print(f"Test result: {result}")
    sys.exit(0 if result["passed"] else 1)
