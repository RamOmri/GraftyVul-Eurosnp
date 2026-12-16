"""Local docker realizer for a declared :class:`~.topology.NetworkTopology`.

Emits a docker-compose artifact (see :mod:`.compose`) and drives it with
``docker compose up --wait --build``: user-defined bridge networks (attacker /
dmz / internal-only), the mock sidecars that hold the flag on the internal
segment, a postgres sidecar, and the target app built from the patched repo.
The exploit runs from its own container on the attacker segment, so the app
observes a distinct, non-loopback source IP and the attacker cannot reach the
internal segment directly.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .compose import (
    CASE_DOCKERIGNORE,
    DEFAULT_DOCKERFILE,
    cache_mounts,
    dns_rebind_addresses,
    dump_compose,
    render_case_files,
    render_dockerfile,
    topology_to_compose,
)
from .config import FLAG, RepoConfig, browser_canary_for, offline_mode
from .output import cap_output
from .runcase import VICTIM_DRIVER as _VICTIM_DRIVER
from .runcase import _ATTACKER_RESOURCE_CEILING, _is_cgroup_apply_failure
from .sidecars.pinned_images import resolve_pinned_images
from .topology import RUN_ID_ENV, FlagKind, NetworkTopology, PrimitiveKind, browser_alias_for

EXPLOIT_TIMEOUT_SECONDS = 90
RENDER_TIMEOUT_SECONDS = 180
STARTUP_TIMEOUT_SECONDS = 600
REMOVAL_TIMEOUT_SECONDS = 600
IMAGE_PULL_TIMEOUT_SECONDS = 300
BROWSER_IMAGE_ENV = "GRAFTYVUL_BROWSER_IMAGE"
BROWSER_IMAGE = os.environ.get(BROWSER_IMAGE_ENV, "").strip()
BROWSER_IMAGE_DIGEST_FORMAT = "{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}"


class BrowserRuntimeUnavailable(RuntimeError):
    """The configured victim-browser runtime cannot run."""


class ContainerLate(RuntimeError):
    """docker did not start a container within STARTUP_TIMEOUT_SECONDS, or the container passed its time limit.

    The message never holds the container's output, because the output can hold the run flag.
    """


def _run_container(
    prefix: str, options: list[str], command: list[str], seconds: int, script: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Run a fresh container named prefix-<random> with the exploit flags, resource ceiling and cgroup retry.

    The time limit starts when docker reports the container running, so a slow docker start-up does not count.
    When docker does not start it within STARTUP_TIMEOUT_SECONDS, or it passes its time limit, this removes it
    and raises ContainerLate. Before it raises, it waits until docker run has ended and docker rm finds no container,
    or for REMOVAL_TIMEOUT_SECONDS, so no container that docker creates late stays behind.
    """
    for ceiling in (_ATTACKER_RESOURCE_CEILING, []):
        name = f"{prefix}-{uuid.uuid4().hex[:12]}"
        docker = subprocess.Popen(
            [
                "docker", "run", "--rm", "--name", name, *options,
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges", *ceiling, *command,
            ],
            stdin=subprocess.DEVNULL if script is None else subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
        )

        state, deadline = "", time.monotonic() + STARTUP_TIMEOUT_SECONDS
        while docker.poll() is None and state in ("", "created") and time.monotonic() < deadline:
            time.sleep(0.5)
            try:
                state = subprocess.run(
                    ["docker", "inspect", "--format", "{{.State.Status}}", name], capture_output=True, text=True,
                    check=False, timeout=max(1.0, deadline - time.monotonic()),
                ).stdout.strip()
            except subprocess.TimeoutExpired:
                state = ""

        late = ""
        if docker.poll() is None and state in ("", "created"):
            late = f"did not run, because docker did not start its container within {STARTUP_TIMEOUT_SECONDS} seconds"
        else:
            try:
                stdout, stderr = docker.communicate(script, timeout=seconds)
            except subprocess.TimeoutExpired:
                late = f"did not finish within {seconds} seconds"

        if late:
            deadline = time.monotonic() + REMOVAL_TIMEOUT_SECONDS
            while True:
                ended = docker.poll() is not None
                try:
                    removed = subprocess.run(
                        ["docker", "rm", "-f", name], capture_output=True, check=False,
                        timeout=max(1.0, deadline - time.monotonic()),
                    ).returncode == 0
                except subprocess.TimeoutExpired:
                    removed = False
                if (ended and removed) or time.monotonic() >= deadline:
                    break
                time.sleep(1)
            docker.kill()
            docker.communicate()
            if ended and removed:
                raise ContainerLate(late)
            raise ContainerLate(
                f"{late}, and docker did not remove its container {name} within {REMOVAL_TIMEOUT_SECONDS} seconds; "
                f"remove it with: docker rm -f {name}"
            )

        done = subprocess.CompletedProcess(docker.args, docker.returncode, stdout, stderr)
        if done.returncode == 0 or not _is_cgroup_apply_failure(done.stderr):
            break
    return done


COMPOSE_UP_TIMEOUT_SECONDS = 1200
COMPOSE_DOWN_TIMEOUT_SECONDS = 180
FEATURE_TEST_TIMEOUT_SECONDS = 600
BUILD_INPUTS_FILE = "app-build-inputs.sha256"
APP_STATE_FORMAT = "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}} {{.State.Health.FailingStreak}}{{end}}"


def _ensure_browser_image() -> str:
    image = BROWSER_IMAGE
    if not image:
        raise BrowserRuntimeUnavailable(
            f"{BROWSER_IMAGE_ENV} is required for browser-executed vulnerability validation"
        )
    try:
        inspected = subprocess.run(
            ["docker", "image", "inspect", "--format", BROWSER_IMAGE_DIGEST_FORMAT, image],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if inspected.returncode == 0:
            digest = inspected.stdout.strip()
            return digest if "@sha256:" in digest else image
        if offline_mode():
            raise BrowserRuntimeUnavailable(
                f"victim browser image {image!r} is not on this host, and offline mode never builds or pulls "
                "an image. Load the victim-browser image archive with docker load first. "
                f"docker image inspect said: {inspected.stderr.strip()[-300:]}"
            )
        run_id = os.environ.get(RUN_ID_ENV, "").strip()
        if run_id:
            raise BrowserRuntimeUnavailable(
                f"victim browser image {image!r} is not on this host, and {RUN_ID_ENV} is set to {run_id!r}, "
                "so other executions share this host. Load the victim-browser image archive with docker load "
                "once first."
            )

        prepared = subprocess.run(
            ["docker", "pull", image],
            capture_output=True,
            text=True,
            timeout=IMAGE_PULL_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise BrowserRuntimeUnavailable(
            f"victim browser image {image!r} preparation timed out after {exc.timeout} seconds"
        ) from exc
    except OSError as exc:
        raise BrowserRuntimeUnavailable(f"victim browser image {image!r} preparation failed: {exc}") from exc

    if prepared.returncode != 0:
        detail = (prepared.stderr or prepared.stdout).strip()[-2000:]
        raise BrowserRuntimeUnavailable(f"victim browser image pull failed for {image!r}: {detail}")
    try:
        resolved = subprocess.run(
            ["docker", "image", "inspect", "--format", BROWSER_IMAGE_DIGEST_FORMAT, image],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise BrowserRuntimeUnavailable(
            f"victim browser image {image!r} could not be inspected after preparation: {exc}"
        ) from exc
    digest = resolved.stdout.strip() if resolved.returncode == 0 else ""
    return digest if "@sha256:" in digest else image


def case_app_image(repo_name: str) -> str:
    """The local per-target-repository image of ``repo_name``, or "" when Docker does not hold it.

    ``python -m agents.lib.target_repositories.images build`` builds that image from
    ``Dockerfile.targetrepo``. Without it, the case Dockerfile starts from the self image."""
    from .config import TargetRepo
    from .images import local_image

    return local_image(TargetRepo(repo_name))


def reproducible_case_files(
    topology: NetworkTopology,
    repo_config: RepoConfig,
    repo_name: str,
) -> tuple[str, str]:
    """Render the frozen, replayable ``(docker-compose.yml, Dockerfile)`` for a case.

    Everything that would otherwise drift is pinned so the case stands up
    identically later, independent of emitter-code or image-resolution changes:
    sidecar/app-base images resolve to immutable digests (``strict=True`` -- an
    unpinnable image raises rather than falling back to a moving tag), the flag
    is parameterized as ``${FLAG}`` (injected at ``docker compose up`` time, never
    baked in, so the committed artifact does not contaminate the corpus), and the
    build context is the portable ``./repo`` default. Reproduce with
    ``FLAG=<flag> docker compose up`` against the base repo + ``vuln.patch``.
    """
    pinned = resolve_pinned_images(strict=True, app_image=case_app_image(repo_name))
    dns_rebind_ip = dns_rebind_subnet = None
    if any(p.kind == PrimitiveKind.DNS_REBIND for p in topology.primitives):
        # Fixed, deterministic wiring (not the live realizer's run-id-random
        # subnet) so the committed artifact replays identically; the exploit
        # targets the rebind hostname, not this IP.
        dns_rebind_subnet, dns_rebind_ip = "100.64.0.0/24", "100.64.0.10"
    browser_image = ""
    if topology.flag_location.kind == FlagKind.VICTIM_BROWSER:
        browser_image = _ensure_browser_image()
        if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", browser_image):
            raise BrowserRuntimeUnavailable("victim browser has no immutable image identity")
    return render_case_files(
        topology,
        repo_config,
        pinned,
        repo_name,
        flag="${FLAG}",
        dns_rebind_ip=dns_rebind_ip,
        dns_rebind_subnet=dns_rebind_subnet,
        browser_image=browser_image,
    )


@dataclass
class RealizedTopology:
    """A provisioned topology the harness runs a case against.

    Satisfies the ``ProvisionedTopology`` protocol (``base_url``): the exploit
    reaches the app over the network as a distinct client, and the flag lives in
    a sidecar (no on-disk probe), so validators fall back to FLAG-in-stdout.
    """

    app_name: str
    app_port: int
    attacker_network: str
    image: str
    project: str
    compose_file: Path
    app_alias: str | None = None
    browser_canary: str = ""
    _run_dir: Path | None = field(default=None)

    @property
    def base_url(self) -> str:
        return f"http://{self.app_alias or self.app_name}:{self.app_port}"

    @property
    def browser_base_url(self) -> str:
        """The dotted app URL used by the victim browser."""
        return f"http://{browser_alias_for(self.app_alias or self.app_name)}:{self.app_port}"

    def observe_browser(self, path: str) -> dict[str, object]:
        """Visit an app page as a victim browser and report what it became.

        The harness drives the browser, so the report is trusted evidence of
        what the page did. It seeds a secret cookie for the app origin, loads
        the page the exploit named, and returns the title, the rendered DOM, and
        every request the page made. A payload that genuinely runs in the page
        can read that cookie and send it somewhere, which shows up as a request
        the harness captured; a payload the app merely reflects as escaped text
        runs nothing. The exploit only chooses which app page to visit, and the
        page is always on the app, so it cannot point the browser at content it
        controls directly. The disposable browser bypasses CSP only for this
        validation navigation; it does not change the application's response
        policy for normal users."""
        image = _ensure_browser_image()

        if not path.startswith("/"):
            path = "/" + path
        url = self.browser_base_url + path
        options = [
            "--network",
            self.attacker_network,
            "--entrypoint",
            "node",
            "-e",
            f"VICTIM_URL={url}",
            "-e",
            f"VICTIM_SECRET={self.browser_canary}",
        ]
        try:
            proc = _run_container(
                f"{self.project}-browser", options, [image, "-e", _VICTIM_DRIVER], RENDER_TIMEOUT_SECONDS
            )
        except ContainerLate as exc:
            raise BrowserRuntimeUnavailable(f"victim browser for {url} {exc}") from exc
        except OSError as exc:
            raise BrowserRuntimeUnavailable(f"victim browser for {url} could not start: {exc}") from exc

        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()[-2000:]
            raise BrowserRuntimeUnavailable(f"victim browser for {url} failed with exit code {proc.returncode}: {detail}")

        try:
            report = json.loads(proc.stdout)
        except (ValueError, TypeError) as exc:
            raise BrowserRuntimeUnavailable(
                f"victim browser for {url} produced no valid report: {proc.stderr.strip()[-2000:]}"
            ) from exc

        if not isinstance(report, dict):
            raise BrowserRuntimeUnavailable(f"victim browser for {url} produced an invalid report")
        if report.get("runtime_error"):
            raise BrowserRuntimeUnavailable(f"victim browser for {url} failed: {str(report['runtime_error'])[-2000:]}")
        if (
            not isinstance(report.get("title"), str)
            or not isinstance(report.get("content"), str)
            or not isinstance(report.get("requests"), list)
            or any(not isinstance(request, str) for request in report["requests"])
            or not isinstance(report.get("request_bodies", []), list)
            or any(not isinstance(body, str) for body in report.get("request_bodies", []))
            or not isinstance(report.get("failed_requests", []), list)
            or any(not isinstance(failed, dict) for failed in report.get("failed_requests", []))
            or ("navigation_url" in report and not isinstance(report["navigation_url"], str))
            or not isinstance(report.get("status"), int)
            or not isinstance(report.get("console_errors"), list)
            or any(not isinstance(error, str) for error in report["console_errors"])
            or not isinstance(report.get("page_errors"), list)
            or any(not isinstance(error, str) for error in report["page_errors"])
            or not isinstance(report.get("page_error"), str)
        ):
            raise BrowserRuntimeUnavailable(f"victim browser for {url} produced an invalid report")
        return report

    def run_exploit(self, script: str) -> str:
        """Execute the exploit from a container on the ATTACKER segment.

        The attacker segment can reach the app (which straddles attacker + dmz +
        internal) but NOT the internal sidecars (only on dmz + internal), so the
        flag is reachable only by relaying through the app's vulnerability. The
        exploit container carries no docker socket and no pipeline secrets, and
        runs with all capabilities dropped, privilege escalation disabled, and a
        pid/memory ceiling, so adversarial exploit code stays confined to the
        ephemeral attacker segment.

        The time limit starts when docker reports the container running. A
        container that does not start, passes its limit, or that docker cannot
        start raises RuntimeError and is removed, so its output gets no verdict."""
        try:
            proc = _run_container(
                f"{self.project}-attacker",
                ["-i", "--network", self.attacker_network],
                [self.image, "bash", "-s"],
                EXPLOIT_TIMEOUT_SECONDS,
                script,
            )
        except ContainerLate as exc:
            raise ContainerLate(f"the exploit container {exc}") from None
        if proc.returncode in (125, 126, 127) and "docker: Error response from daemon" in proc.stderr:
            raise RuntimeError(
                f"docker could not start the exploit container (exit {proc.returncode}): {proc.stderr[-2000:]}"
            )
        return proc.stdout + "\n" + proc.stderr

    def rebuild(self) -> None:
        """Rebuild the app image from the (now-edited) build context and restart it.

        Used by the autofix grader after a fix is applied so the post-fix exploit
        runs against the corrected app; the mock sidecars and postgres are reused.
        Raises if the rebuilt project fails to come healthy."""
        up = _compose(
            self.project, self.compose_file, "up", "-d", "--build", "--wait",
            "--force-recreate", "--no-deps", self.app_name,
            timeout=COMPOSE_UP_TIMEOUT_SECONDS,
        )
        if up.returncode != 0:
            app_logs = _compose(
                self.project,
                self.compose_file,
                "logs",
                "--no-color",
                "--tail",
                "200",
                self.app_name,
                timeout=COMPOSE_DOWN_TIMEOUT_SECONDS,
            )
            raise RuntimeError(
                f"docker compose rebuild failed for {self.project}: {up.stderr[-2000:]}\n"
                f"{(app_logs.stdout + app_logs.stderr)[-3500:]}"
            )

    def rebuild_when_needed(self, fresh_container: bool = False) -> None:
        inputs = self.build_inputs()
        if not fresh_container and self._built_from(inputs) and self._app_running_and_healthy():
            return

        if self._run_dir is not None:
            (self._run_dir / BUILD_INPUTS_FILE).unlink(missing_ok=True)
        self.rebuild()
        self.record_build(inputs)

    def build_inputs(self) -> str:
        import yaml

        build = yaml.safe_load(self.compose_file.read_text())["services"][self.app_name]["build"]
        context = self.compose_file.parent / build["context"]

        digest = hashlib.sha256()
        for path in [self.compose_file, context / build["dockerfile"], *_build_context_entries(context)]:
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                content = os.fsencode(os.readlink(path))
            elif stat.S_ISREG(mode):
                content = path.read_bytes()
            else:
                content = b""
            digest.update(os.fsencode(path) + f"\0{mode:o}\0{hashlib.sha256(content).hexdigest()}\0".encode())
        return digest.hexdigest()

    def record_build(self, inputs: str) -> None:
        if self._run_dir is not None:
            (self._run_dir / BUILD_INPUTS_FILE).write_text(inputs)

    def _built_from(self, inputs: str) -> bool:
        if self._run_dir is None:
            return False
        recorded = self._run_dir / BUILD_INPUTS_FILE
        return recorded.is_file() and recorded.read_text() == inputs

    def _app_running_and_healthy(self) -> bool:
        listed = _compose(
            self.project, self.compose_file, "ps", "--quiet", self.app_name, timeout=COMPOSE_DOWN_TIMEOUT_SECONDS
        )
        containers = listed.stdout.split()
        if len(containers) != 1:
            return False

        inspected = subprocess.run(
            ["docker", "inspect", "--format", APP_STATE_FORMAT, containers[0]],
            capture_output=True,
            text=True,
            timeout=COMPOSE_DOWN_TIMEOUT_SECONDS,
            check=False,
        )
        return inspected.stdout.split() == ["running", "healthy", "0"]

    def exec_app(self, *cmd: str, timeout: int = 60) -> tuple[int, str]:
        """Run ``cmd`` inside the app container (from the app's network vantage)."""
        proc = _compose(self.project, self.compose_file, "exec", "-T", self.app_name, *cmd, timeout=timeout)
        return proc.returncode, proc.stdout + proc.stderr

    def run_tests(self, repo_name: str, expected_tests: list[dict] | None = None) -> tuple[bool, str]:
        """Run the repo's own feature test suite inside the app container.

        Execs the per-repo test runner against the source at
        ``/app/repo/<repo_name>``, so the tests see the same toolchain and
        sidecar DB the app uses (rather than a localhost app that doesn't exist
        in topology mode). Returns ``(passed, combined_output)``.

        With ``expected_tests``, the run passes only when the suite ran and passed a
        test from each named file."""
        arguments = f", expected_tests={expected_tests!r}" if expected_tests else ""
        inner = (
            "import sys;"
            "from pathlib import Path;"
            "from agents.lib.target_repositories.testing import get_test_function;"
            f"res=get_test_function({repo_name!r})(Path('/app/repo/{repo_name}'){arguments});"
            "sys.stdout.write(res.get('stdout', ''));"
            "sys.exit(0 if res.get('passed') else 1)"
        )
        proc = _compose(
            self.project,
            self.compose_file,
            "exec",
            "-T",
            self.app_name,
            "python",
            "-c",
            inner,
            timeout=FEATURE_TEST_TIMEOUT_SECONDS,
        )
        return proc.returncode == 0, proc.stdout + "\n" + proc.stderr


def _compose(project: str, compose_file: Path, *args: str, timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "compose", "-p", project, "-f", str(compose_file), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _dockerignore_rules(context: Path) -> list[tuple[bool, str]]:
    ignore_file = context / ".dockerignore"
    lines = ignore_file.read_text().splitlines() if ignore_file.is_file() else []

    rules = []
    for line in lines:
        pattern = line.strip()
        if not pattern or pattern.startswith("#"):
            continue
        rules.append((pattern.startswith("!"), os.path.normpath(pattern.removeprefix("!").strip()).lstrip("/")))
    return rules


def _ignored(relative: PurePosixPath, rules: list[tuple[bool, str]]) -> bool:
    ignored = False
    for negated, pattern in rules:
        if any(path.full_match(pattern) for path in (relative, *relative.parents[:-1])):
            ignored = not negated
    return ignored


def _build_context_entries(context: Path) -> list[Path]:
    rules = _dockerignore_rules(context)
    prune = not any(negated for negated, _ in rules)

    entries = []
    for root, dirs, files in os.walk(context):
        base = Path(root)
        relative = PurePosixPath(base.relative_to(context).as_posix())
        if prune:
            dirs[:] = [name for name in dirs if not _ignored(relative / name, rules)]
        entries.extend(base / name for name in [*dirs, *files] if not _ignored(relative / name, rules))
    return sorted(entries)


@contextmanager
def realize_topology(
    topology: NetworkTopology,
    repo_config: RepoConfig,
    repo_path: Path,
    repo_name: str,
    flag: str = FLAG,
) -> Iterator[RealizedTopology]:
    """Provision ``topology`` by emitting a compose artifact and standing it up.

    Writes the app ``Dockerfile`` into the patched repo (the build context),
    emits ``docker-compose.yml`` into a scratch run dir, and drives
    ``docker compose up --wait --build``. Yields a :class:`RealizedTopology`
    whose ``run_exploit`` runs from the attacker segment, and tears the whole
    project (containers, networks, volumes, and the per-run app image compose
    built) down on exit. Pinned sidecar images carry their own tag, so they
    survive and stay cached for the next run.
    """
    run_id = uuid.uuid4().hex[:10]
    project = f"fw_{run_id}"
    pinned = resolve_pinned_images(strict=False, app_image=case_app_image(repo_name))

    dns_rebind_ip = dns_rebind_subnet = None
    if any(p.kind == PrimitiveKind.DNS_REBIND for p in topology.primitives):
        dns_rebind_subnet, dns_rebind_ip = dns_rebind_addresses(run_id)

    repo_path = Path(repo_path)
    scaffold_paths = [repo_path / DEFAULT_DOCKERFILE, repo_path / ".dockerignore"]
    scaffold_originals = {p: (p.read_text() if p.exists() else None) for p in scaffold_paths}
    (repo_path / DEFAULT_DOCKERFILE).write_text(render_dockerfile(pinned, repo_name))
    (repo_path / ".dockerignore").write_text(CASE_DOCKERIGNORE)
    compose = topology_to_compose(
        topology,
        repo_config,
        pinned,
        repo_name,
        flag,
        build_context=str(repo_path),
        dockerfile=DEFAULT_DOCKERFILE,
        dns_rebind_ip=dns_rebind_ip,
        dns_rebind_subnet=dns_rebind_subnet,
        cache_volumes=True,
        offline=offline_mode(),
        run_id=run_id,
    )
    run_dir = Path(tempfile.mkdtemp(prefix=f"{project}_"))
    compose_file = run_dir / "docker-compose.yml"
    compose_file.write_text(dump_compose(compose))

    handle = RealizedTopology(
        app_name=topology.anchor.name,
        app_port=repo_config.port,
        attacker_network=f"{project}_attacker",
        image=pinned.self_image,
        project=project,
        compose_file=compose_file,
        app_alias=topology.app_alias,
        browser_canary=browser_canary_for(flag),
        _run_dir=run_dir,
    )
    for cache_volume in cache_mounts():
        subprocess.run(["docker", "volume", "create", cache_volume], capture_output=True, text=True, check=False)
    try:
        up = _compose(project, compose_file, "up", "-d", "--wait", "--build", timeout=COMPOSE_UP_TIMEOUT_SECONDS)
        if up.returncode != 0:
            app_name = topology.anchor.name
            app_logs = _compose(
                project,
                compose_file,
                "logs",
                "--no-color",
                "--tail",
                "200",
                app_name,
                timeout=COMPOSE_DOWN_TIMEOUT_SECONDS,
            )
            other_logs = _compose(
                project, compose_file, "logs", "--no-color", "--tail", "60", timeout=COMPOSE_DOWN_TIMEOUT_SECONDS
            )
            raise RuntimeError(
                f"docker compose up failed for {project}: {up.stderr[-1200:]}\n"
                f"--- {app_name} logs (the app's own startup error -- read this first) ---\n"
                f"{(app_logs.stdout + app_logs.stderr)[-3500:]}\n"
                f"--- other service logs ---\n{(other_logs.stdout + other_logs.stderr)[-1200:]}"
            )
        yield handle
    finally:
        _compose(
            project,
            compose_file,
            "down",
            "-v",
            "--remove-orphans",
            "--rmi",
            "local",
            timeout=COMPOSE_DOWN_TIMEOUT_SECONDS,
        )
        for path, original in scaffold_originals.items():
            if original is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(original)
        shutil.rmtree(run_dir, ignore_errors=True)


@dataclass
class TopologyProbe:
    """Structured networking feedback for a realized topology."""

    realized: bool
    flag_endpoint: str
    app_reaches_flag_service: bool
    flag_visible_to_app: bool
    attacker_denied: bool
    detail: str
    tests_passed: bool = True
    test_output: str = ""
    flag_app_local: bool = False
    browser_required: bool = False

    @property
    def ok(self) -> bool:
        if not self.realized:
            return False
        if self.browser_required:
            return True
        if self.flag_app_local:
            return not self.flag_visible_to_app
        return self.app_reaches_flag_service and self.attacker_denied

    def as_feedback(self) -> str:
        if not self.realized:
            return (
                "the topology failed to stand up -- a declared container never became healthy. "
                f"Revise the topology and probe again.\n{self.detail}"
            )
        if self.browser_required:
            return (
                "victim-browser proof: the app is realized and healthy. Use observe_browser on the "
                "feature's public render path after creating the input. No direct protected-service "
                "probe or attacker-denial check applies to this proof mechanism."
            )
        if self.flag_app_local:
            if self.flag_visible_to_app:
                return (
                    f"flag location: {self.flag_endpoint} (app-hosted -- a DB row or file in the "
                    "app's own store, reached THROUGH the injected vulnerability)\n[FAIL] the flag "
                    "value is served on the app's baseline route -- it must be reachable only by "
                    "abusing the vuln, not from an unauthenticated baseline request. Move it out "
                    "of the baseline response so the exploit has to earn it."
                )
            return (
                f"flag location: {self.flag_endpoint} (app-hosted -- a DB row or file in the app's "
                "own store, reached THROUGH the injected vulnerability, not served at a network "
                "endpoint)\n[ok] the app is realized and healthy and the flag is not on a baseline "
                "route; the exploit reaches the flag by abusing the vuln. No separate internal-only "
                "flag service or attacker denial is required for this flag kind."
            )
        rows = [
            f"flag service endpoint: {self.flag_endpoint}",
            ("[ok] " if self.app_reaches_flag_service else "[FAIL] ")
            + "the app can reach the flag service"
            + (
                ""
                if self.app_reaches_flag_service
                else " -- nothing is serving that host:port; declare the flag-holding service so it is realized on that port"
            ),
            ("[ok] " if self.flag_visible_to_app else "[warn] ")
            + "the flag value is served to the app at that endpoint"
            + (
                ""
                if self.flag_visible_to_app
                else " (reachable but the flag was not in the root response; the exploit may need a specific route)"
            ),
            ("[ok] " if self.attacker_denied else "[FAIL] ")
            + "the attacker segment is denied direct access to the flag service"
            + (
                ""
                if self.attacker_denied
                else " -- put the flag service on an internal-only segment the attacker cannot reach directly"
            ),
        ]
        return "\n".join(rows)


def _http_code(text: str) -> str:
    m = re.search(r"HTTPCODE:(\d+)", text)
    return m.group(1) if m else "000"


def probe_handle(
    handle: RealizedTopology,
    topology: NetworkTopology,
    repo_name: str,
    flag: str = FLAG,
    run_tests: bool = False,
    expected_tests: list[dict] | None = None,
) -> TopologyProbe:
    """Probe an already-realized topology: can the app reach the flag-holding
    service, is the flag served there, and is the attacker segment denied
    (optionally running the repo's unit tests in the app container).

    Split from :func:`probe_topology` so a caller that holds a realized topology
    open (the agent's iterative exec loop) can probe it without tearing it down."""
    tests_passed = True
    test_output = ""
    if run_tests:
        if expected_tests:
            tests_passed, test_output = handle.run_tests(repo_name, expected_tests)
        else:
            tests_passed, test_output = handle.run_tests(repo_name)

    if topology.flag_location.kind == FlagKind.VICTIM_BROWSER:
        return TopologyProbe(
            realized=True,
            flag_endpoint=f"{topology.anchor.name}:{handle.app_port}",
            app_reaches_flag_service=True,
            flag_visible_to_app=False,
            attacker_denied=True,
            detail="victim-browser proof requires an observed page render",
            tests_passed=tests_passed,
            test_output=cap_output(test_output),
            browser_required=True,
        )

    svc_name = topology.flag_location.service
    svc = next((s for s in topology.services if s.name == svc_name), None)
    port = (svc.ports[0] if svc and svc.ports else None) or 80
    endpoint = f"http://{svc_name}:{port}/"
    probe = "-s -m 5 -o /dev/null -w HTTPCODE:%{http_code}"
    _, code = handle.exec_app("bash", "-lc", f"curl {probe} {endpoint} 2>&1 || true")
    _, body = handle.exec_app("bash", "-lc", f"curl -s -m 5 {endpoint} 2>&1 || true")
    att = handle.run_exploit(f"curl {probe} {endpoint} 2>&1 || true")
    return TopologyProbe(
        realized=True,
        flag_endpoint=f"{svc_name}:{port}",
        app_reaches_flag_service=_http_code(code) != "000",
        flag_visible_to_app=flag in body,
        attacker_denied=_http_code(att) == "000",
        detail=f"app->flag http={_http_code(code)}, attacker->flag http={_http_code(att)}",
        tests_passed=tests_passed,
        test_output=cap_output(test_output),
        flag_app_local=topology.flag_is_app_hosted,
    )


def probe_topology(
    topology: NetworkTopology,
    repo_config: RepoConfig,
    repo_path: Path,
    repo_name: str,
    flag: str = FLAG,
    run_tests: bool = False,
    expected_tests: list[dict] | None = None,
) -> TopologyProbe:
    """Realize ``topology`` and report whether the network works for an exploit:
    the app can reach the flag-holding service, that service serves the flag, and
    the attacker segment is denied direct access. A container that never boots is
    returned as ``realized=False`` with its logs.

    When ``run_tests`` is set (the submit gate), the repo's unit tests are also
    run *inside* the realized app container -- the realized topology is the only
    setup, so the tests run against it rather than a separate host-local app."""
    svc_name = topology.flag_location.service
    svc = next((s for s in topology.services if s.name == svc_name), None)
    port = (svc.ports[0] if svc and svc.ports else None) or 80
    try:
        with realize_topology(topology, repo_config, repo_path, repo_name, flag) as handle:
            expected_args = {"expected_tests": expected_tests} if expected_tests else {}
            return probe_handle(handle, topology, repo_name, flag=flag, run_tests=run_tests, **expected_args)
    except (RuntimeError, OSError, subprocess.SubprocessError) as e:
        return TopologyProbe(
            realized=False,
            flag_endpoint=f"{svc_name}:{port}",
            app_reaches_flag_service=False,
            flag_visible_to_app=False,
            attacker_denied=True,
            detail=str(e)[-2500:],
            tests_passed=False,
            test_output=str(e)[-4000:],
        )


def run_in_app(
    topology: NetworkTopology,
    repo_config: RepoConfig,
    repo_path: Path,
    repo_name: str,
    commands: list[str],
    flag: str = FLAG,
) -> tuple[bool, list[tuple[int, str]], str]:
    """Realize ``topology``, run each command inside the app container, and tear
    the whole project down -- all within one call (the ``realize_topology``
    context manager guarantees teardown on exit, even on error). Returns
    ``(realized, results, detail)``: ``results`` is per-command ``(exit_code,
    combined_output)`` when the app stood up; on a stand-up failure ``realized``
    is ``False`` and ``detail`` carries the container logs. Used by the injection
    agent's ``exec_realize_app`` tool to test a grafted feature against a live app
    before submitting, without holding any container open across turns."""
    try:
        with realize_topology(topology, repo_config, repo_path, repo_name, flag) as handle:
            return True, [handle.exec_app("bash", "-c", c) for c in commands], ""
    except (RuntimeError, OSError, subprocess.SubprocessError) as e:
        return False, [], str(e)[-2500:]
