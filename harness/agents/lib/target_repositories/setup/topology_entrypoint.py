"""Container entrypoint that runs a repo's app on a realizer network.

The realizer starts this as the app container: it runs the existing per-repo
setup (which boots the app as a background subprocess bound to 0.0.0.0) against
an external postgres sidecar, then supervises the app's health so the app stays
reachable on the network for the exploit's lifetime — and, crucially, exits
non-zero the moment the app stops responding. Without that supervision a
post-startup crash (e.g. an injected sink that execs an unset env var) leaves a
zombie container: PID 1 blocks forever, the container stays "up" and
DNS-resolvable, but nothing listens on the app port, so the cross-network
exploit sees an opaque "connection refused" instead of a real failure. Exiting
non-zero makes the container exit, so ``docker compose up --wait`` fails during
startup (the realizer then raises with the container logs) and
``restart: on-failure`` self-heals a transient post-start crash.

Setup needs the run flag to seed it; the supervisor does not. Once setup
succeeds the process re-execs itself as the supervisor with the flag and trace
id removed, so neither its environment nor /proc/1/environ, which the app can
read, still carries them. With --keep-alive the supervisor keeps them, because its
restart runs setup again with the container's flag.

Arguments:
  --keep-alive                   passed by sample containers only: keep the container up; for a denial-of-service
                                 CWE in /case, restart a hung app in place as the container restart does

Env:
  TARGET_REPO                    repo key (e.g. microservices-go)
  GRAFTYVUL_TOPOLOGY_DB_HOST     postgres sidecar host (docker DNS name)
  GRAFTYVUL_TOPOLOGY_DB_PORT     postgres sidecar port (default 5432)
  VULN_INJECTION_REPO_BASE       parent of the mounted repo (default /app/repo)
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys
from collections.abc import Callable
from pathlib import Path

from ..config import SETUP_DONE_MARKER, TargetRepo, current_flag, get_repo_config
from . import get_repo_setup
from .helpers import app_process_env

_HEALTH_POLL_SECONDS = 5
_HEALTH_MAX_CONSECUTIVE_FAILURES = 3
SUPERVISE_ARG = "--supervise"
KEEP_ALIVE_ARG = "--keep-alive"
SETUP_COMMANDS = (b"run_setup", b"run_tests")
PROC = Path("/proc")


async def _healthy(url: str) -> bool:
    try:
        proc = await asyncio.create_subprocess_exec(
            "curl",
            "-sf",
            "-o",
            "/dev/null",
            "--max-time",
            "5",
            url,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(proc.wait(), timeout=8)
        return proc.returncode == 0
    except Exception:
        return False


async def _setup() -> tuple[str, str] | None:
    """Run the repo's setup; return the repo and its health URL, or None on failure."""
    repo_name = os.environ["TARGET_REPO"]
    os.environ.setdefault("DEPLOYMENT_MODE", "cloud")
    os.environ.setdefault("VULN_INJECTION_REPO_BASE", "/app/repo")

    marker = Path(SETUP_DONE_MARKER)
    marker.unlink(missing_ok=True)

    setup_fn = get_repo_setup(TargetRepo(repo_name))
    result = await setup_fn()
    if not result.get("success"):
        print(f"topology app setup failed: {result.get('message')}", file=sys.stderr)
        return None
    marker.touch()

    config = get_repo_config(repo_name)
    return repo_name, f"http://localhost:{config.port}{config.health_endpoint}"


def supervisor_argv(repo_name: str, health_url: str, keep_alive: bool = False) -> list[str]:
    """The command the setup process re-execs into once the flag is seeded."""
    return [sys.executable, "-m", __spec__.name, SUPERVISE_ARG, repo_name, health_url, *([KEEP_ALIVE_ARG] if keep_alive else [])]


async def _supervise(repo_name: str, health_url: str, keep_alive: bool = False) -> int:
    print(f"topology app up for {repo_name}; supervising {health_url}", flush=True)

    restart_on_hang = False
    if keep_alive:
        from ..runcase import DEFAULT_CASE_DIR, availability_sample, sample_value, setup_repo

        try:
            restart_on_hang = availability_sample(DEFAULT_CASE_DIR)
            flag = sample_value(DEFAULT_CASE_DIR, "flag") or current_flag()
        except (OSError, ValueError):
            restart_on_hang = False
    failures = 0
    while True:
        await asyncio.sleep(_HEALTH_POLL_SECONDS)
        if await _healthy(health_url) or (
            restart_on_hang
            and any(marker in command for _, command in processes(PROC).values() for marker in SETUP_COMMANDS)
        ):
            failures = 0
            continue
        failures += 1
        if failures < _HEALTH_MAX_CONSECUTIVE_FAILURES:
            continue
        if keep_alive:
            failures = 0
            if restart_on_hang:
                restart_app_as_a_container_restart_does(
                    repo_name, health_url, processes(PROC), os.getpid(), lambda: setup_repo(repo_name, flag)
                )
            continue
        print(
            f"topology app for {repo_name} stopped responding at {health_url} "
            f"({failures} consecutive failures); exiting so the container fails visibly",
            file=sys.stderr,
            flush=True,
        )
        return 1


def processes(proc: Path) -> dict[int, tuple[int, bytes]]:
    """Map the PID of each live process under proc to its parent PID and command line; zombies are left out."""
    table: dict[int, tuple[int, bytes]] = {}
    for stat in proc.glob("[0-9]*/stat"):
        try:
            state, parent = stat.read_text().rpartition(")")[2].split()[:2]
            if state not in ("Z", "X"):
                table[int(stat.parent.name)] = (int(parent), (stat.parent / "cmdline").read_bytes())
        except (OSError, ValueError):
            continue
    return table


def restart_app_as_a_container_restart_does(
    repo_name: str, health_url: str, table: dict[int, tuple[int, bytes]], root: int, setup: Callable[[], bool]
) -> list[int] | None:
    """Kill the descendants of root, which are the app and its helpers, run setup again, and return the killed PIDs.

    In the GraftyVul pipeline, the supervisor exits here, and the container restart kills the app and runs setup again.
    With --keep-alive the container stays up instead, for the sample's shell and run-tests. root is the supervisor, PID 1
    of the container, so it inherits the app; docker exec starts the shell and run-tests outside it.
    Returns None and does nothing while a setup or a test runner runs, because each can restart the app itself.
    """
    if any(marker in command for _, command in table.values() for marker in SETUP_COMMANDS):
        return None
    parents = {pid: parent for pid, (parent, _) in table.items()}

    def descends(pid: int) -> bool:
        seen = set()
        while pid in parents and pid not in seen:
            seen.add(pid)
            pid = parents[pid]
            if pid == root:
                return True
        return False

    stopped = sorted(pid for pid in parents if pid != root and descends(pid))
    for pid in stopped:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            continue
    print(
        f"keep-alive: topology app for {repo_name} stopped responding at {health_url}; killed its processes "
        f"{stopped} and runs setup again, as the GraftyVul pipeline's container restart does.",
        file=sys.stderr,
        flush=True,
    )
    try:
        restarted = setup()
    except Exception as error:
        print(f"keep-alive: setup raised {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        restarted = False
    print(f"keep-alive: setup {'restarted' if restarted else 'did not restart'} {repo_name}", file=sys.stderr, flush=True)
    return stopped


def main(argv: list[str]) -> int:
    """Set up and re-exec as the supervisor, or supervise when re-exec'd; --keep-alive reaches the supervisor."""
    keep_alive = KEEP_ALIVE_ARG in argv[1:]
    args = [arg for arg in argv[1:] if arg != KEEP_ALIVE_ARG]
    if len(args) == 3 and args[0] == SUPERVISE_ARG:
        return asyncio.run(_supervise(args[1], args[2], keep_alive))

    started = asyncio.run(_setup())
    if started is None:
        return 1
    os.execve(sys.executable, supervisor_argv(*started, keep_alive), app_process_env())
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
