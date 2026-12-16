"""Helper functions for repository setup scripts."""

import os
import shutil
import stat
import subprocess
from pathlib import Path

TOPOLOGY_DB_HOST_ENV = "GRAFTYVUL_TOPOLOGY_DB_HOST"
RUN_SECRET_ENV_VARS = ("FLAG", "TRACE_ID")
TOPOLOGY_DB_PORT_ENV = "GRAFTYVUL_TOPOLOGY_DB_PORT"
BROWSER_ASSETS_DIR = Path("/opt/flywheel/assets")
MERMAID_BUNDLE = BROWSER_ASSETS_DIR / "mermaid.min.js"


def install_mermaid_bundle(repo_path: Path, destination: Path) -> None:
    """Copy the pinned offline Mermaid bundle to a target-served path."""
    if not MERMAID_BUNDLE.is_file():
        raise RuntimeError(f"offline Mermaid bundle is missing: {MERMAID_BUNDLE}")

    output = repo_path / destination
    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(MERMAID_BUNDLE, output)


def app_process_env() -> dict[str, str]:
    """The setup's environment minus the run flag and trace id.

    Every process an exploit can reach -- the app, and any script the harness
    runs for an agent -- starts from this, so a bug that reads the environment
    cannot hand over the flag the oracle looks for."""
    return {k: v for k, v in os.environ.items() if k not in RUN_SECRET_ENV_VARS}


def redact_flag(text: str) -> str:
    """``text`` with the run flag masked, for anything setup prints."""
    from ..config import current_flag

    return text.replace(current_flag(), "<flag>")


def inserted_rows(psql_output: str) -> int:
    """Rows the INSERT statements in a psql run's output report inserting."""
    import re

    return sum(int(n) for n in re.findall(r"^INSERT \d+ (\d+)$", psql_output, re.MULTILINE))


def topology_db_host() -> str | None:
    """Postgres host when the app runs as a realizer container against an
    external postgres sidecar; ``None`` (today's behavior) when unset."""
    return os.environ.get(TOPOLOGY_DB_HOST_ENV, "").strip() or None


def topology_db_port() -> str | None:
    return os.environ.get(TOPOLOGY_DB_PORT_ENV, "").strip() or None


def topology_db_credential(kind: str) -> str | None:
    """Realizer-sidecar DB credential override (``user`` / ``password`` /
    ``name``); ``None`` (today's behavior) when unset."""
    return os.environ.get(f"GRAFTYVUL_TOPOLOGY_DB_{kind.upper()}", "").strip() or None


def kill_process_on_port(port: int) -> None:
    """Kill any process listening on the specified port - AGGRESSIVELY."""
    import re
    import time

    print(f"🔍 Attempting to kill processes on port {port}...")

    # Method 1: fuser (most reliable for killing port listeners)
    try:
        result = subprocess.run(
            ["fuser", "-k", f"{port}/tcp"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        # fuser returns 0 if process found and killed, 1 if no process found
        if result.stdout.strip() or result.stderr.strip():
            print(f"🔪 fuser: {result.stdout.strip()} {result.stderr.strip()}")
    except FileNotFoundError:
        print("⚠️  fuser not installed")
    except Exception as e:
        print(f"⚠️  fuser error: {e}")

    time.sleep(0.5)

    # Method 2: lsof + kill
    try:
        result = subprocess.run(
            ["lsof", "-ti", f":{port}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if result.stdout.strip():
            for pid in result.stdout.strip().split("\n"):
                if pid.strip():
                    subprocess.run(
                        ["kill", "-9", pid.strip()],
                        timeout=5,
                        check=False,
                    )
                    print(f"🔪 Killed PID {pid.strip()} via lsof")
        else:
            print(f"ℹ️  lsof found no process on port {port}")
    except FileNotFoundError:
        print("⚠️  lsof not installed")
    except Exception as e:
        print(f"⚠️  lsof error: {e}")

    # Method 3: ss parsing
    try:
        result = subprocess.run(
            ["ss", "-tlnp"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        found = False
        for line in result.stdout.split("\n"):
            if f":{port}" in line:
                print(f"ℹ️  ss found: {line}")
                match = re.search(r"pid=(\d+)", line)
                if match:
                    subprocess.run(
                        ["kill", "-9", match.group(1)],
                        timeout=5,
                        check=False,
                    )
                    print(f"🔪 Killed PID {match.group(1)} via ss")
                    found = True
                else:
                    print("⚠️  ss: no pid in line (need root?)")
        if not found:
            print(f"ℹ️  ss found no process on port {port}")
    except Exception as e:
        print(f"⚠️  ss error: {e}")

    # Method 4: Kill ALL node processes (nuclear option)
    try:
        result = subprocess.run(
            ["pkill", "-9", "node"],
            capture_output=True,
            timeout=5,
            check=False,
        )
        if result.returncode == 0:
            print("🔪 pkill -9 node: killed node processes")
        else:
            print("ℹ️  pkill: no node processes found")
    except Exception as e:
        print(f"⚠️  pkill error: {e}")

    time.sleep(0.5)


def reset_postgres_schema(
    host: str,
    port: str,
    user: str,
    password: str,
    db: str,
    timeout: int = 60,
) -> bool:
    """Drop and recreate the ``public`` schema of a persistent postgres so a
    target-repo setup sees a clean database on every invocation. Returns whether
    the reset succeeded.

    The cloud/topology postgres sidecar outlives a single setup call: it is
    reused across every test_writer iteration inside one cloud task. Without a
    reset, iteration 1's seed rows and the app's Flyway/JPA-created tables
    persist into iteration 2, where re-seeding collides and the upstream test
    suite runs against a dirty schema and fails. Resetting to an empty schema
    reproduces the first-iteration conditions (the task's postgres starts empty),
    which the app provably rebuilds because iteration 1 boots from that same
    empty state.

    Active backends are terminated first with ``ON_ERROR_STOP=1`` so a failure
    to drop the schema (a lingering backend that outlives the terminate, a
    permission problem) surfaces as a non-zero exit the caller can act on rather
    than a silent contamination that the downstream seed step masks as a mere
    warning.
    """
    sql = (
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
        "WHERE datname = current_database() AND pid <> pg_backend_pid();"
        "DROP SCHEMA IF EXISTS public CASCADE;"
        "CREATE SCHEMA public;"
    )
    try:
        result = subprocess.run(
            ["psql", "-h", host, "-p", str(port), "-U", user, "-d", db, "-v", "ON_ERROR_STOP=1", "-c", sql],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "PGPASSWORD": password},
        )
        if result.returncode == 0:
            print(f"🧹 Reset postgres schema public on {host}:{port}/{db}")
            return True
        print(f"⚠️  Schema reset on {host}:{port}/{db} returned {result.returncode}: {result.stderr.strip()[:400]}")
        return False
    except Exception as e:
        print(f"⚠️  Schema reset error on {host}:{port}/{db}: {e}")
        return False


GENERATED_DIRS = frozenset({"dist", "build", "target", "obj", "bin", "out", "node_modules"})


def make_test_files_readonly(repo_path: Path, patterns: list[str] | None = None) -> None:
    """Make a repository's test sources read-only, leaving build output writable."""
    if patterns is None:
        patterns = [
            "**/*_test.go",
            "**/*_test.py",
            "**/*.test.ts",
            "**/*.test.js",
            "**/*.spec.ts",
            "**/*.spec.js",
        ]

    count = 0
    for pattern in patterns:
        for test_file in repo_path.glob(pattern):
            if GENERATED_DIRS & set(test_file.relative_to(repo_path).parts):
                continue
            if test_file.is_file():
                try:
                    current_perms = test_file.stat().st_mode
                    test_file.chmod(current_perms & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
                    count += 1
                except Exception:
                    pass
    print(f"✅ Made {count} test files read-only")


def make_directory_writable(dir_path: Path) -> None:
    if not dir_path.exists():
        return
    for root, dirs, files in os.walk(dir_path):
        for file in files:
            file_path = Path(root) / file
            current_perms = file_path.stat().st_mode
            file_path.chmod(current_perms | stat.S_IWUSR)
        for dir_name in dirs:
            dir_path_inner = Path(root) / dir_name
            current_perms = dir_path_inner.stat().st_mode
            dir_path_inner.chmod(current_perms | stat.S_IWUSR)
    current_perms = dir_path.stat().st_mode
    dir_path.chmod(current_perms | stat.S_IWUSR)


def make_directory_readonly(dir_path: Path) -> None:
    """Make a directory and all its contents read-only."""
    if not dir_path.exists():
        return

    for root, dirs, files in os.walk(dir_path):
        for file in files:
            file_path = Path(root) / file
            current_perms = file_path.stat().st_mode
            file_path.chmod(current_perms & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)

        for dir_name in dirs:
            dir_path_inner = Path(root) / dir_name
            current_perms = dir_path_inner.stat().st_mode
            dir_path_inner.chmod(current_perms & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)

    current_perms = dir_path.stat().st_mode
    dir_path.chmod(current_perms & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
    print(f"✅ {dir_path.name}/ is now read-only")
