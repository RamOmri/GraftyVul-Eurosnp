"""Upstream-test runner for spring-support-portal.

Runs ``mvn -B -ntp test`` in-process inside the harness container — Maven
and JDK 21 are baked into the workflow-base image alongside Go/Node so this
mirrors the in-process pattern used by ``microservices_go`` (`go test`) and
``express_ts_sqlite`` (`npm test`). A sibling Maven container can't see the
cloned repo because /app/repo lives in the harness container's writable
layer, not on the host filesystem.

Testcontainers in the integration tests still works: the docker.sock is
mounted into the harness container so Testcontainers reaches the host
docker daemon and spawns its ephemeral postgres on the shared network.

The test function follows the synchronous contract used by the other
targets in this package: ``main(repo_path) -> dict[str, Any]`` returning
``{"passed": bool, "stdout": str, "repository": "spring-support-portal"}``.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from ..output import cap_output, uncollected_tests
from ..setup.helpers import (
    reset_postgres_schema,
    topology_db_credential,
    topology_db_host,
    topology_db_port,
)

try:
    from ..config import get_repo_config
except ImportError:
    from config import get_repo_config

TEST_TIMEOUT_SECONDS = 1800  # 30 min — covers cold dep download + full test run

_TEST_DB_NAME = "spring_test"

_SPRING_BOOT_CONDITIONS_RE = re.compile(
    r"\n=+\nCONDITIONS EVALUATION REPORT\n=+\n.*?"
    r"(?=\n=+\n[A-Z][A-Z ]+\n=+\n|"
    r"\n[0-9]{4}-[0-9]{2}-[0-9]{2}|"
    r"\n\*{3,}|"
    r"\n\[ERROR\]|"
    r"\Z)",
    re.DOTALL,
)


_SPRING_BOOT_LOG_NOISE_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.Z]+\s+(?:INFO|DEBUG|TRACE)\s+.*$\n?",
    re.MULTILINE,
)


_MAVEN_INFO_NOISE_RE = re.compile(
    r"^\[INFO\](?!.*(?:Tests run|FAILED|ERROR|Failure)).*$\n?",
    re.MULTILINE,
)


_SUREFIRE_CONTEXT_LINE_RE = re.compile(
    r"\s+for\s+\[(?:Web)?MergedContextConfiguration[^\n]*",
)


_STACK_FRAME_NOISE_PREFIXES = (
    "java.",
    "javax.",
    "sun.",
    "jdk.",
    "com.sun.",
    "org.springframework.",
    "org.springdoc.",
    "org.junit.",
    "org.opentest4j.",
    "org.junit.platform.",
    "org.apache.",
    "org.hibernate.",
    "org.eclipse.",
    "org.testcontainers.",
    "org.testng.",
    "net.bytebuddy.",
    "net.sf.",
    "io.netty.",
    "jakarta.",
    "kotlin.",
)
_STACK_FRAME_RE = re.compile(r"^\s+at\s+([a-zA-Z0-9_.$]+)\.[a-zA-Z0-9_$<>]+\(", re.MULTILINE)


def _drop_framework_frames(output: str) -> str:
    def keep(match: re.Match) -> str:
        symbol = match.group(1)
        return "" if symbol.startswith(_STACK_FRAME_NOISE_PREFIXES) else match.group(0)

    lines = output.split("\n")
    kept_lines: list[str] = []
    dropped_in_a_row = 0
    for line in lines:
        m = _STACK_FRAME_RE.match(line)
        if m and m.group(1).startswith(_STACK_FRAME_NOISE_PREFIXES):
            dropped_in_a_row += 1
            continue
        if dropped_in_a_row:
            kept_lines.append(f"\t... {dropped_in_a_row} framework frames hidden ...")
            dropped_in_a_row = 0
        kept_lines.append(line)
    if dropped_in_a_row:
        kept_lines.append(f"\t... {dropped_in_a_row} framework frames hidden ...")
    return "\n".join(kept_lines)


_MEMORY_ADDR_RE = re.compile(r"@[0-9a-f]{4,}")


def _collapse_duplicate_exceptions(output: str) -> str:
    blocks = re.split(r"(?=\n\S+Exception[:\s]|\nCaused by: \S+Exception)", output)
    seen: dict[str, int] = {}
    out: list[str] = []
    for block in blocks:
        exc_match = re.search(r"((?:Caused by: )?[A-Za-z0-9_.$]+Exception)", block)
        if not exc_match:
            out.append(block)
            continue
        frames = re.findall(r"^\s+at\s+([a-zA-Z0-9_.$]+\.[a-zA-Z0-9_$<>]+)\(", block, re.MULTILINE)
        if frames:
            fp = exc_match.group(1) + "|" + "|".join(frames[:3])
        else:
            msg_line = block.lstrip().splitlines()[0] if block.strip() else ""
            msg_cleaned = _MEMORY_ADDR_RE.sub("@X", msg_line)[:120]
            fp = exc_match.group(1) + "|msg:" + msg_cleaned
        seen[fp] = seen.get(fp, 0) + 1
        if seen[fp] == 1:
            out.append(block)
        elif seen[fp] == 2:
            out.append(f"\n[{exc_match.group(1)} — duplicate, omitted (count in summary footer)]\n")
    result = "".join(out)
    dups = [(fp.split("|")[0], n) for fp, n in seen.items() if n > 1]
    if dups:
        footer = "\n--- duplicate exception summary ---\n"
        for exc, n in dups:
            footer += f"  {exc}: {n} occurrences\n"
        result += footer
    return result


def _strip_spring_boot_noise(output: str) -> str:
    """Multi-pass filter:
      1. Drop CONDITIONS EVALUATION REPORT block (autoconfig debug).
      2. Drop Spring Boot framework INFO/DEBUG/TRACE log lines.
      3. Drop routine Maven [INFO] scaffolding lines.
      4. Drop `at <framework>` stack frames, replace runs with a one-liner.
      5. Collapse duplicate exception stacks (common when the same bean
         failure hits 30 tests).
    Reduction on a real failing run: ~750 KB → ~30 KB. The agent still
    sees the actual exception class, app-code frames, and Maven failure
    summary — everything load-bearing for diagnosis."""
    output = _SPRING_BOOT_CONDITIONS_RE.sub(
        "\n[CONDITIONS EVALUATION REPORT — filtered]\n",
        output,
    )
    output = _SPRING_BOOT_LOG_NOISE_RE.sub("", output)
    output = _MAVEN_INFO_NOISE_RE.sub("", output)
    output = _SUREFIRE_CONTEXT_LINE_RE.sub(" [ContextConfig hidden]", output)
    output = _collapse_duplicate_exceptions(output)
    output = _drop_framework_frames(output)
    return output


def _is_cloud_deployment() -> bool:
    return os.getenv("DEPLOYMENT_MODE", "").lower() == "cloud"


def _topology_test_db_env() -> dict[str, str]:
    """Point src/test/resources/application-test.yml at the realizer's postgres
    sidecar.

    That profile reads TEST_DB_URL/TEST_DB_USER/TEST_DB_PASSWORD and defaults to
    localhost:5433/main — the cloud-task sidecar convention. In a realized topology
    postgres is a separate compose service on its own host and port, so without
    this the test JVM dials localhost, gets no connection, and every Spring
    context fails to start. That surfaces as a "feature regression" and gets
    blamed on whatever change is under test.
    """
    host = topology_db_host()
    if not host:
        return {}

    port = topology_db_port() or "5432"
    env = {"TEST_DB_URL": f"jdbc:postgresql://{host}:{port}/{_TEST_DB_NAME}"}
    if user := topology_db_credential("user"):
        env["TEST_DB_USER"] = user
    if password := topology_db_credential("password"):
        env["TEST_DB_PASSWORD"] = password
    return env


def _reset_test_db(callbacks: Path) -> list[str]:
    """Give the test JVM an empty database of its own before every run, and return the Maven arguments that seed it.

    The suite is not idempotent: each integration test registers a fixed
    username and dereferences ``accessToken`` from the response, so on a second
    run against the same rows the register endpoint returns 400 and 22 of 34
    tests die on a NullPointerException. That reads as a regression caused by
    whatever change is under test.

    The database is separate from the one the app serves, because the app is
    live while this runs and its schema holds the seeded flag. Resetting the
    app's own database here would delete the flag mid-run.

    The feature tests log in as the users that setup registers in the app, such as agentone@example.com.
    The schema exists only after the test context runs the Flyway migrations, so an afterMigrate callback in
    callbacks copies the app's users into the test database at that point. The arguments add callbacks to the
    Flyway locations of the test profile.
    """
    host = topology_db_host()
    if not host:
        return []

    port = topology_db_port() or "5432"
    user = topology_db_credential("user") or "postgres"
    password = topology_db_credential("password") or "postgres"
    admin_db = topology_db_credential("name") or "main"

    created = subprocess.run(
        ["psql", "-h", host, "-p", port, "-U", user, "-d", admin_db,
         "-tAc", f"SELECT 1 FROM pg_database WHERE datname = '{_TEST_DB_NAME}'"],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "PGPASSWORD": password},
        check=False,
    )
    if created.stdout.strip() != "1":
        subprocess.run(
            ["psql", "-h", host, "-p", port, "-U", user, "-d", admin_db,
             "-v", "ON_ERROR_STOP=1", "-c", f'CREATE DATABASE "{_TEST_DB_NAME}"'],
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "PGPASSWORD": password},
            check=True,
        )

    if not reset_postgres_schema(host, port, user, password, _TEST_DB_NAME):
        raise RuntimeError(f"could not reset the {_TEST_DB_NAME} schema")

    users = subprocess.run(
        ["psql", "-h", host, "-p", port, "-U", user, "-d", admin_db,
         "-tAc", "SELECT json_agg(json_build_array(username, email, password_hash, role)) FROM users"],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "PGPASSWORD": password},
        check=False,
    )
    if users.returncode != 0:
        raise RuntimeError(f"could not read the app's users from {admin_db}: {users.stderr.strip()}")
    (callbacks / "afterMigrate.sql").write_text(
        "".join(
            "INSERT INTO users (username, email, password_hash, role) VALUES ("
            + ", ".join("'" + value.replace("'", "''") + "'" for value in row)
            + ") ON CONFLICT DO NOTHING;\n"
            for row in json.loads(users.stdout.strip() or "null") or []
        )
    )
    return [f"-Dspring.flyway.locations=classpath:db/migration,filesystem:{callbacks}"]


def spring_support_portal(repo_path: Path, expected_tests: list[dict] | None = None) -> tuple[bool, str]:
    """Run the Maven suite. With expected_tests, it must also run and pass a test from each named file."""
    try:
        env = os.environ.copy()
        env.setdefault("TESTCONTAINERS_RYUK_DISABLED", "false")
        env.update(_topology_test_db_env())
        cmd = list(get_repo_config("spring-support-portal").tests.command)
        if _is_cloud_deployment() or topology_db_host():
            cmd.append("-Dtests.use-testcontainers=false")
        reports = repo_path / "target" / "surefire-reports"
        if expected_tests:
            shutil.rmtree(reports, ignore_errors=True)
        with tempfile.TemporaryDirectory(prefix="spring-test-users-") as callbacks:
            cmd.extend(_reset_test_db(Path(callbacks)))
            test_result = subprocess.run(
                cmd,
                cwd=repo_path,
                capture_output=True,
                text=True,
                timeout=TEST_TIMEOUT_SECONDS,
                env=env,
                check=False,
            )

        if test_result.returncode == 0:
            if expected_tests:
                missing = _missing_expected_tests(reports, expected_tests)
                if missing:
                    return False, cap_output(
                        uncollected_tests(missing) + "\n" + _strip_spring_boot_noise(test_result.stdout)
                    )
            print("✅ Unit tests passed successfully")
            return True, cap_output(_strip_spring_boot_noise(test_result.stdout))
        print("❌ Unit tests failed")
        return False, cap_output(
            _strip_spring_boot_noise(f"Error:\n{test_result.stderr}\nOutput:{test_result.stdout}")
        )
    except subprocess.TimeoutExpired as e:
        return False, f"Timeout after {TEST_TIMEOUT_SECONDS}s: {e}"
    except Exception as e:
        return False, f"Exception during testing: {str(e)}"


def _missing_expected_tests(reports: Path, expected: list[dict]) -> list[str]:
    passed = {
        case.get("classname", "").split("$")[0]
        for report in reports.glob("TEST-*.xml")
        for case in ElementTree.parse(report).iter("testcase")
        if not any(outcome.tag in ("skipped", "failure", "error") for outcome in case)
    }
    return [
        file["path"]
        for file in expected
        if file["path"].removeprefix("src/test/java/").removesuffix(".java").replace("/", ".") not in passed
    ]


def main(repo_path: Path | None = None, expected_tests: list[dict] | None = None) -> dict[str, Any]:
    """Main entry point for spring-support-portal upstream tests."""
    try:
        if repo_path is None:
            repo_path = Path("/app/repo/spring-support-portal")
        test_ok, test_output = spring_support_portal(repo_path, expected_tests)
        return {
            "passed": test_ok,
            "stdout": test_output,
            "repository": "spring-support-portal",
        }
    except Exception as e:
        return {
            "passed": False,
            "stdout": str(e),
            "repository": "spring-support-portal",
        }
