from __future__ import annotations

import contextlib
import dataclasses
import json
import shutil
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from urllib.parse import urlsplit

from .compose import (
    CASE_DOCKERIGNORE,
    DEFAULT_DOCKERFILE,
    cache_mounts,
    dns_rebind_addresses,
    dump_compose,
    render_dockerfile,
    topology_to_compose,
)
from .config import (
    FLAG,
    browser_canary_for,
    current_flag,
    get_oracle_targets,
    get_repo_config,
    get_repo_language,
    get_repo_seams,
    offline_mode,
)
from .context import load_repo_context
from .realizer import (
    BrowserRuntimeUnavailable,
    COMPOSE_DOWN_TIMEOUT_SECONDS,
    COMPOSE_UP_TIMEOUT_SECONDS,
    RealizedTopology,
    _compose,
    case_app_image,
    probe_handle,
)
from .realizer import (
    probe_topology as _probe_oneshot,
)
from .realizer import (
    reproducible_case_files as _reproducible_case_files,
)
from .realizer import (
    run_in_app as _run_in_app_oneshot,
)
from .sidecars.pinned_images import resolve_pinned_images
from .topology import (
    NetworkTopology,
    PrimitiveKind,
    implicit_topology,
    topology_enabled,
)

Args = dict[str, object]

ORIGINAL_DOCKERIGNORE = "repository.dockerignore"


class BridgeError(ValueError):
    pass


def _require(args: Args, key: str) -> object:
    if key not in args:
        raise BridgeError(f"missing required arg {key!r}")
    return args[key]


def _str(args: Args, key: str) -> str:
    value = _require(args, key)
    if not isinstance(value, str):
        raise BridgeError(f"arg {key!r} must be a string, got {type(value).__name__}")
    return value


def _opt_str(args: Args, key: str) -> str | None:
    value = args.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise BridgeError(f"arg {key!r} must be a string, got {type(value).__name__}")
    return value


def _bool(args: Args, key: str, default: bool) -> bool:
    value = args.get(key, default)
    if not isinstance(value, bool):
        raise BridgeError(f"arg {key!r} must be a bool, got {type(value).__name__}")
    return value


def _int(args: Args, key: str, default: int) -> int:
    value = args.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise BridgeError(f"arg {key!r} must be an int, got {type(value).__name__}")
    return value


def _str_list(args: Args, key: str) -> list[str]:
    value = _require(args, key)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise BridgeError(f"arg {key!r} must be a list of strings")
    return [item for item in value if isinstance(item, str)]


def _mapping(args: Args, key: str) -> dict[str, object]:
    value = _require(args, key)
    if not isinstance(value, dict):
        raise BridgeError(f"arg {key!r} must be an object, got {type(value).__name__}")
    return {str(k): v for k, v in value.items()}


def _browser_required(args: Args) -> bool:
    context = args.get("validation_context", {})
    if context is None:
        return False
    if not isinstance(context, dict):
        raise BridgeError(f"arg 'validation_context' must be an object, got {type(context).__name__}")
    required = context.get("browser_required", False)
    if not isinstance(required, bool):
        raise BridgeError(f"validation_context.browser_required must be a bool, got {type(required).__name__}")
    return required


def _topology(args: Args) -> NetworkTopology:
    return NetworkTopology.model_validate(_mapping(args, "topology"))


def _handle(args: Args) -> tuple[RealizedTopology, str]:
    raw = _mapping(args, "handle")
    run_dir = raw.get("run_dir")
    repo_path = raw.get("repo_path")
    app_alias = raw.get("app_alias")
    handle = RealizedTopology(
        app_name=str(raw["app_name"]),
        app_port=int(str(raw["app_port"])),
        attacker_network=str(raw["attacker_network"]),
        image=str(raw["image"]),
        project=str(raw["project"]),
        compose_file=Path(str(raw["compose_file"])),
        app_alias=str(app_alias) if app_alias else None,
        browser_canary=str(raw.get("browser_canary") or ""),
        _run_dir=Path(str(run_dir)) if run_dir else None,
    )
    return handle, str(repo_path) if repo_path else ""


def _handle_dict(handle: RealizedTopology, repo_path: str) -> dict[str, object]:
    return {
        "project": handle.project,
        "compose_file": str(handle.compose_file),
        "run_dir": str(handle._run_dir) if handle._run_dir else None,
        "app_name": handle.app_name,
        "app_port": handle.app_port,
        "attacker_network": handle.attacker_network,
        "image": handle.image,
        "app_alias": handle.app_alias,
        "browser_canary": handle.browser_canary,
        "repo_path": repo_path,
        "base_url": handle.base_url,
    }


def _probe_dict(probe: object) -> dict[str, object]:
    fields = dataclasses.asdict(probe)  # type: ignore[call-overload]
    fields["ok"] = probe.ok  # type: ignore[attr-defined]
    fields["feedback"] = probe.as_feedback()  # type: ignore[attr-defined]
    return fields


def _restore_repository_files(root: Path, run_dir: Path | None) -> None:
    (root / DEFAULT_DOCKERFILE).unlink(missing_ok=True)
    original = run_dir / ORIGINAL_DOCKERIGNORE if run_dir is not None else None
    if original is not None and original.exists():
        shutil.copyfile(original, root / ".dockerignore")
    else:
        (root / ".dockerignore").unlink(missing_ok=True)


def _teardown(handle: RealizedTopology, repo_path: str) -> subprocess.CompletedProcess[str]:
    try:
        return _compose(
            handle.project,
            handle.compose_file,
            "down",
            "-v",
            "--remove-orphans",
            "--rmi",
            "local",
            timeout=COMPOSE_DOWN_TIMEOUT_SECONDS,
        )
    finally:
        if repo_path:
            _restore_repository_files(Path(repo_path), handle._run_dir)
        if handle._run_dir is not None:
            shutil.rmtree(handle._run_dir, ignore_errors=True)


@contextlib.contextmanager
def _teardown_on_failure(handle: RealizedTopology, repo_path: str) -> Iterator[None]:
    try:
        yield
    except BaseException:
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            _teardown(handle, repo_path)
        raise


def _health_probes(project: str, compose_file: Path) -> str:
    listed = _compose(
        project, compose_file, "ps", "--all", "--quiet", timeout=COMPOSE_DOWN_TIMEOUT_SECONDS
    )
    containers = listed.stdout.split()
    if not containers:
        return listed.stderr.strip()
    probed = subprocess.run(
        ["docker", "inspect", "--format", "{{.Name}} {{.State.Status}} {{json .State.Health}}", *containers],
        capture_output=True,
        text=True,
        check=False,
        timeout=COMPOSE_DOWN_TIMEOUT_SECONDS,
    )
    return probed.stdout + probed.stderr


def _realize_persistent(
    topology: NetworkTopology,
    repo_path: str,
    repo_name: str,
    flag: str,
) -> RealizedTopology:
    repo_config = get_repo_config(repo_name)
    run_id = uuid.uuid4().hex[:10]
    project = f"fw_{run_id}"
    pinned = resolve_pinned_images(strict=False, app_image=case_app_image(repo_name))

    dns_rebind_ip = dns_rebind_subnet = None
    if any(p.kind == PrimitiveKind.DNS_REBIND for p in topology.primitives):
        dns_rebind_subnet, dns_rebind_ip = dns_rebind_addresses(run_id)

    root = Path(repo_path)
    run_dir = Path(tempfile.mkdtemp(prefix=f"{project}_"))
    if (root / ".dockerignore").exists():
        shutil.copyfile(root / ".dockerignore", run_dir / ORIGINAL_DOCKERIGNORE)
    compose_file = run_dir / "docker-compose.yml"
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

    with _teardown_on_failure(handle, repo_path):
        (root / DEFAULT_DOCKERFILE).write_text(render_dockerfile(pinned, repo_name))
        (root / ".dockerignore").write_text(CASE_DOCKERIGNORE)
        compose = topology_to_compose(
            topology,
            repo_config,
            pinned,
            repo_name,
            flag,
            build_context=str(root),
            dockerfile=DEFAULT_DOCKERFILE,
            dns_rebind_ip=dns_rebind_ip,
            dns_rebind_subnet=dns_rebind_subnet,
            cache_volumes=True,
            offline=offline_mode(),
            run_id=run_id,
        )
        compose_file.write_text(dump_compose(compose))
        for cache_volume in cache_mounts():
            subprocess.run(["docker", "volume", "create", cache_volume], capture_output=True, text=True, check=False)

        inputs = handle.build_inputs()
        up = _compose(project, compose_file, "up", "-d", "--wait", "--build", timeout=COMPOSE_UP_TIMEOUT_SECONDS)
        if up.returncode != 0:
            app_logs = _compose(
                project,
                compose_file,
                "logs",
                "--no-color",
                "--tail",
                "200",
                topology.anchor.name,
                timeout=COMPOSE_DOWN_TIMEOUT_SECONDS,
            )
            other_logs = _compose(
                project, compose_file, "logs", "--no-color", "--tail", "60", timeout=COMPOSE_DOWN_TIMEOUT_SECONDS
            )
            raise RuntimeError(
                f"docker compose up failed for {project}: {up.stderr[-1200:]}\n"
                f"--- {topology.anchor.name} logs ---\n"
                f"{(app_logs.stdout + app_logs.stderr)[-3500:]}\n"
                f"--- other service logs ---\n{(other_logs.stdout + other_logs.stderr)[-1200:]}\n"
                f"--- health probes ---\n{_health_probes(project, compose_file)[-1200:]}"
            )
        handle.record_build(inputs)
    return handle


def op_get_repo_config(args: Args) -> dict[str, object]:
    repo = _str(args, "repo")
    config = get_repo_config(repo)
    context = load_repo_context(_target_repo(repo))
    result = dataclasses.asdict(config)
    result["language"] = get_repo_language(repo)
    result["repo_url"] = context.get("repo_url")
    result["commit"] = context.get("commit")
    result["flag"] = FLAG
    result["oracle_targets"] = [
        {k: v for k, v in dataclasses.asdict(t).items() if k != "seed_sql"} for t in get_oracle_targets(repo)
    ]
    result["seams"] = [dataclasses.asdict(seam) for seam in get_repo_seams(repo)]
    return result


def op_repo_context(args: Args) -> dict[str, object]:
    return load_repo_context(_target_repo(_str(args, "repo")))


def op_validate_exploit(args: Args) -> dict[str, object]:
    from .exploit_validators import exec_app_container, get_exploit_validator

    repo = _str(args, "repo")
    stdout = _str(args, "stdout")
    browser_required = _browser_required(args)
    exec_in_container = None
    observe_browser = None
    if args.get("handle"):
        handle, _ = _handle(args)
        exec_in_container = exec_app_container(handle)
        observe_browser = handle.observe_browser
    try:
        triggered, msg = get_exploit_validator(repo)(
            stdout,
            exec_in_container=exec_in_container,
            observe_browser=observe_browser,
            browser_required=browser_required,
            availability_required=_bool(args.get("validation_context") or {}, "availability_required", False),
        )
    except BrowserRuntimeUnavailable as error:
        return {
            "triggered": False,
            "outcome": "runtime_unavailable",
            "message": str(error),
            "retryable": True,
        }
    return {
        "triggered": bool(triggered),
        "outcome": "verified" if triggered else "not_reproduced",
        "message": msg,
        "retryable": False,
    }


def _redact_browser_text(value: object, browser_secret: str) -> str:
    text = str(value or "")
    for secret in (browser_secret, current_flag()):
        if secret:
            text = text.replace(secret, "[redacted]")
    return text[:4000]


def _request_destination(value: object, browser_secret: str) -> str:
    raw = _redact_browser_text(value, browser_secret)
    parsed = urlsplit(raw)
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"[:4000]
    return raw.split("?", 1)[0]


def _error_category(value: object) -> str:
    text = str(value or "").lower()
    if "content security policy" in text or "csp" in text:
        return "content_security_policy"
    if "syntax" in text:
        return "syntax"
    if "referenceerror" in text or "typeerror" in text:
        return "javascript_runtime"
    if "timeout" in text or "net::" in text:
        return "navigation"
    return "runtime"


def _redacted_browser_errors(values: object, browser_secret: str) -> list[str]:
    if not isinstance(values, list):
        return []
    return [
        _redact_browser_text(value, browser_secret)[:1000]
        for value in values[:5]
        if str(value).strip()
    ]


def _browser_observation_report(report: dict[str, object], browser_secret: str) -> dict[str, object]:
    title = str(report.get("title") or "")
    content = str(report.get("content") or "")
    requests = report.get("requests") or []
    bodies = report.get("request_bodies") or []
    marker_seen = bool(browser_secret) and (
        browser_secret in title
        or any(browser_secret in str(request) for request in [*requests, *bodies])
    )
    flag_seen = current_flag() in content
    console_errors = _redacted_browser_errors(report.get("console_errors"), browser_secret)
    page_errors = _redacted_browser_errors(report.get("page_errors"), browser_secret)
    errors = [*console_errors, *page_errors]
    page_error = str(report.get("page_error") or "")
    return {
        "url": _request_destination(report.get("navigation_url") or "", browser_secret),
        "title": _redact_browser_text(title, browser_secret),
        "content": _redact_browser_text(content, browser_secret),
        "requests": [_request_destination(request, browser_secret) for request in requests],
        "status": int(report.get("status") or 0),
        "executed": marker_seen or flag_seen,
        "console_errors": console_errors,
        "page_errors": page_errors,
        "console_error_categories": sorted({_error_category(error) for error in errors}),
        "error": _redact_browser_text(page_error, browser_secret),
    }


def op_observe_browser(args: Args) -> dict[str, object]:
    handle, _ = _handle(args)
    path = _str(args, "path")
    try:
        handle.rebuild_when_needed()
    except RuntimeError as error:
        return {
            "outcome": "app_unavailable",
            "message": str(error),
            "report": {"url": "", "title": "", "content": "", "requests": [], "error": str(error)},
        }
    try:
        report = handle.observe_browser(path)
    except BrowserRuntimeUnavailable as error:
        return {
            "outcome": "runtime_unavailable",
            "message": str(error),
            "report": {"url": "", "title": "", "content": "", "requests": [], "error": str(error)},
        }
    return {
        "outcome": "observed",
        "message": "",
        "report": _browser_observation_report(report, handle.browser_canary),
    }


def op_topology_enabled(args: Args) -> dict[str, object]:
    return {"enabled": topology_enabled()}


def op_implicit_topology(args: Args) -> dict[str, object]:
    repo = _str(args, "repo")
    topology = implicit_topology(get_repo_config(repo))
    return topology.model_dump(mode="json")


def op_reproducible_case_files(args: Args) -> dict[str, object]:
    repo = _str(args, "repo")
    topology = _topology(args)
    compose_yaml, dockerfile = _reproducible_case_files(topology, get_repo_config(repo), repo)
    return {"compose_yaml": compose_yaml, "dockerfile": dockerfile, "app_image": case_app_image(repo)}


def op_run_setup(args: Args) -> dict[str, object]:
    import asyncio

    from .setup import get_repo_setup

    from .exploit_validators import record_health_baseline, record_secrets_baseline

    repo = _str(args, "repo")
    repo_path = _opt_str(args, "repo_path")
    setup_fn = get_repo_setup(_target_repo(repo))
    coro = setup_fn(Path(repo_path)) if repo_path else setup_fn()
    result = asyncio.run(coro)
    record_health_baseline(repo)
    record_secrets_baseline(repo)
    return {
        "success": bool(result.get("success", False)),
        "message": str(result.get("message", "")),
        "repository": str(result.get("repository", repo)),
    }


def op_validate_setup(args: Args) -> dict[str, object]:
    repo = _str(args, "repo")
    config = get_repo_config(repo)
    health_url = f"{config.base_url}{config.health_endpoint}"
    try:
        result = subprocess.run(
            ["curl", "-s", "--max-time", "5", "-o", "/dev/null", "-w", "%{http_code}", health_url],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "health_url": health_url, "status_code": "000", "detail": "health check timed out"}
    status_code = result.stdout.strip()
    ok = result.returncode == 0 and status_code.isdigit() and 200 <= int(status_code) < 300
    return {"ok": ok, "health_url": health_url, "status_code": status_code, "detail": result.stderr.strip()}


def op_realize_topology(args: Args) -> dict[str, object]:
    from .exploit_validators import exec_app_container, record_health_baseline, record_secrets_baseline

    topology = _topology(args)
    repo = _str(args, "repo")
    repo_path = _str(args, "repo_path")
    flag = _opt_str(args, "flag") or FLAG
    handle = _realize_persistent(topology, repo_path, repo, flag)
    with _teardown_on_failure(handle, repo_path):
        record_health_baseline(repo, exec_app_container(handle))
        record_secrets_baseline(repo, exec_app_container(handle))
    return _handle_dict(handle, repo_path)


def op_probe_topology(args: Args) -> dict[str, object]:
    topology = _topology(args)
    repo = _str(args, "repo")
    flag = _opt_str(args, "flag") or FLAG
    run_tests = _bool(args, "run_tests", False)
    expected = args.get("expected_tests")
    if expected is not None and (
        not isinstance(expected, list) or
        any(not isinstance(file, dict) or not isinstance(file.get("path"), str) or
            not isinstance(file.get("tests", []), list) or
            any(not isinstance(name, str) for name in file.get("tests", [])) for file in expected)
    ):
        raise BridgeError("expected_tests must name accepted test files, and for Go their test functions")
    expected_args = {"expected_tests": expected} if expected else {}
    if "handle" in args:
        handle, _ = _handle(args)
        handle.rebuild_when_needed(fresh_container=run_tests)
        probe = probe_handle(handle, topology, repo, flag=flag, run_tests=run_tests, **expected_args)
        return _probe_dict(probe)
    repo_path = _str(args, "repo_path")
    probe = _probe_oneshot(topology, get_repo_config(repo), Path(repo_path), repo, flag=flag, run_tests=run_tests, **expected_args)
    return _probe_dict(probe)


def op_run_in_app(args: Args) -> dict[str, object]:
    commands = _str_list(args, "commands")
    if "handle" in args:
        handle, _ = _handle(args)
        handle.rebuild_when_needed()
        results = [handle.exec_app("bash", "-c", command) for command in commands]
        return {
            "realized": True,
            "detail": "",
            "results": [
                {"command": command, "exit_code": code, "output": output}
                for command, (code, output) in zip(commands, results, strict=False)
            ],
        }
    topology = _topology(args)
    repo = _str(args, "repo")
    repo_path = _str(args, "repo_path")
    realized, results, detail = _run_in_app_oneshot(topology, get_repo_config(repo), Path(repo_path), repo, commands)
    return {
        "realized": realized,
        "detail": detail,
        "results": [
            {"command": command, "exit_code": code, "output": output}
            for command, (code, output) in zip(commands, results, strict=False)
        ],
    }


def _script_env(seeds_flag: bool) -> dict[str, str]:
    """The environment a script the bridge runs for an agent starts from.

    The run flag and trace id are stripped, so an exploit that echoes the
    environment proves nothing. A harness test.sh that seeds the app keeps FLAG
    for its own run_setup.py and unsets it before anything else runs."""
    from .setup.helpers import app_process_env

    env = app_process_env()
    if seeds_flag:
        env["FLAG"] = current_flag()
    return env


@contextlib.contextmanager
def _health_window(repo: str | None, exec_in_container: Callable[[str], tuple[int, str]] | None) -> Iterator[None]:
    from .exploit_validators import record_health_after_exploit, record_health_baseline

    if repo is None:
        yield
        return
    record_health_baseline(repo, exec_in_container)
    try:
        yield
    finally:
        record_health_after_exploit(repo, exec_in_container)


def op_run_script(args: Args) -> dict[str, object]:
    from .exploit_validators import exec_app_container

    script_path = _str(args, "script_path")
    where = _opt_str(args, "where") or "local"
    timeout = _int(args, "timeout", 60)
    repo = _opt_str(args, "repo")
    if where == "attacker":
        handle, _ = _handle(args)
        with _health_window(repo, exec_app_container(handle)):
            output = handle.run_exploit(Path(script_path).read_text())
        return {"exit_code": 0, "stdout": output, "stderr": "", "timed_out": False}
    cwd = _opt_str(args, "cwd") or str(Path(script_path).parent)
    try:
        with _health_window(repo, None):
            proc = subprocess.run(
                ["bash", script_path],
                cwd=cwd,
                env=_script_env(seeds_flag=bool(args.get("seeds_flag"))),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
    except subprocess.TimeoutExpired as exc:
        return {
            "exit_code": -1,
            "stdout": exc.stdout or "" if isinstance(exc.stdout, str) else "",
            "stderr": f"script timed out after {timeout}s",
            "timed_out": True,
        }
    return {"exit_code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr, "timed_out": False}


def op_cleanup_topology(args: Args) -> dict[str, object]:
    handle, repo_path = _handle(args)
    down = _teardown(handle, repo_path)
    return {"cleaned": down.returncode == 0, "detail": (down.stdout + down.stderr).strip()[-1200:]}


def op_ping(args: Args) -> dict[str, object]:
    docker_ok = False
    try:
        docker_ok = (
            subprocess.run(["docker", "version"], capture_output=True, text=True, timeout=10, check=False).returncode
            == 0
        )
    except (OSError, subprocess.SubprocessError):
        docker_ok = False
    return {"pong": True, "docker": docker_ok, "flag": FLAG}


def _target_repo(repo: str) -> object:
    from .config import TargetRepo

    return TargetRepo(repo)


def op_copy_scaffold(args: Args) -> object:
    from pathlib import Path

    from .config import TargetRepo
    from .harness import install

    return install(TargetRepo(_str(args, "repo")), Path(_str(args, "dest_dir")))


def op_repo_image(args: Args) -> dict[str, object]:
    from .config import TargetRepo
    from .images import ImageError, resolve

    repo = TargetRepo(_str(args, "repo"))
    try:
        resolved = resolve(repo)
    except (ImageError, OSError, subprocess.SubprocessError) as exc:
        return {
            "available": False,
            "repo": repo.value,
            "version": "",
            "tag": "",
            "ref": "",
            "image": "",
            "digest": "",
            "detail": f"{type(exc).__name__}: {exc}",
        }
    return {"available": True, "detail": "", **resolved}


_OPS: dict[str, Callable[[Args], object]] = {
    "get_repo_config": op_get_repo_config,
    "repo_image": op_repo_image,
    "repo_context": op_repo_context,
    "validate_exploit": op_validate_exploit,
    "topology_enabled": op_topology_enabled,
    "implicit_topology": op_implicit_topology,
    "reproducible_case_files": op_reproducible_case_files,
    "run_setup": op_run_setup,
    "validate_setup": op_validate_setup,
    "realize_topology": op_realize_topology,
    "probe_topology": op_probe_topology,
    "run_in_app": op_run_in_app,
    "run_script": op_run_script,
    "cleanup_topology": op_cleanup_topology,
    "copy_scaffold": op_copy_scaffold,
    "observe_browser": op_observe_browser,
    "ping": op_ping,
}


def _dispatch(payload: object) -> object:
    if not isinstance(payload, dict):
        raise BridgeError("request must be a JSON object")
    op = payload.get("op")
    if not isinstance(op, str):
        raise BridgeError("request 'op' must be a string")
    raw_args = payload.get("args", {})
    if not isinstance(raw_args, dict):
        raise BridgeError("request 'args' must be an object")
    handler = _OPS.get(op)
    if handler is None:
        raise BridgeError(f"unknown op {op!r}; known ops: {sorted(_OPS)}")
    return handler({str(k): v for k, v in raw_args.items()})


def main() -> int:
    real_stdout = sys.stdout
    sys.stdout = sys.stderr
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        json.dump({"ok": False, "result": None, "error": f"invalid request json: {exc}"}, real_stdout)
        real_stdout.write("\n")
        return 0
    try:
        result = _dispatch(payload)
        json.dump({"ok": True, "result": result, "error": None}, real_stdout)
    except Exception as exc:
        json.dump({"ok": False, "result": None, "error": f"{type(exc).__name__}: {exc}"}, real_stdout)
    real_stdout.write("\n")
    real_stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
