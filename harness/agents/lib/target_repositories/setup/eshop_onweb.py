"""Repository setup runner for eshop-onweb (Microsoft eShopOnWeb).

Boots the ASP.NET Core 8 Web + Postgres docker-compose stack, waits for
/health to return 200, runs the seed shell script to plant the flag in the
catalog DB and the mirrored flag file inside the eshop container, then
makes test files read-only.

Follows the same contract as the other targets in this package:
``async main(repo_path) -> dict[str, Any]`` returning
``{"success": bool, "message": str, "repository": "eshop-onweb"}``.

Notes specific to .NET vs the other targets:
- The harness image does NOT have a .NET SDK. We never invoke ``dotnet``
  directly here — the compose build stage uses
  ``mcr.microsoft.com/dotnet/sdk:8.0`` to publish the app inside the image.
  Unit tests (run by testing/eshop_onweb.py) shell out to a sibling SDK
  container the same way.
- Two logical Postgres databases live in one instance: ``eshop`` (Catalog)
  and ``eshop_identity`` (ASP.NET Identity). Both auto-created at app boot
  via EF Core migrations.
- Cold compose build under Rosetta on Apple Silicon can take 3-5 minutes
  on first run; the 600s compose-up timeout and 120s health poll cover it.
- The compose project name is explicitly ``eshop-onweb`` (set in
  docker-compose.yml) so the container names are deterministic across
  hosts and don't collide with the other targets' default ``repo`` name.
"""

import asyncio
import os
import subprocess
from pathlib import Path
from typing import Any

from ..config import FLAG, oracle_seed_sql, write_repo_secret_files
from .helpers import (
    app_process_env,
    install_mermaid_bundle,
    inserted_rows,
    make_directory_readonly,
    make_directory_writable,
    make_test_files_readonly,
    redact_flag,
    topology_db_credential,
    topology_db_host,
    topology_db_port,
)

DB_USER = "eshop"
DB_PASSWORD = "eshop"
DB_CATALOG_DATABASE = "eshop"
DB_IDENTITY_DATABASE = "eshop_identity"
DB_HOST_PORT = "5432"
APP_HOST_PORT = "5106"


CLOUD_DB_HOST = "localhost"
CLOUD_DB_PORT = "5433"
CLOUD_DB_USER = "main"
CLOUD_DB_PASSWORD = "main"
CLOUD_DB_BOOTSTRAP_DATABASE = "main"
CLOUD_APP_PORT = APP_HOST_PORT

CLOUD_PUBLICAPI_PORT = "5200"


HEALTH_ATTEMPTS = 60
HEALTH_INTERVAL_SECONDS = 2


APP_BUILD_TIMEOUT = 900


def is_cloud_deployment() -> bool:
    return os.getenv("DEPLOYMENT_MODE", "").lower() == "cloud"


def _apply_topology_db_overrides() -> None:
    """Point every cloud DB operation (bootstrap psql + the app connection
    strings) at the realizer's postgres sidecar. No-op when the topology env is
    unset, so the standard cloud-task path is unchanged."""
    if not topology_db_host():
        return
    globals().update(
        CLOUD_DB_HOST=topology_db_host() or CLOUD_DB_HOST,
        CLOUD_DB_PORT=topology_db_port() or CLOUD_DB_PORT,
        CLOUD_DB_USER=topology_db_credential("user") or CLOUD_DB_USER,
        CLOUD_DB_PASSWORD=topology_db_credential("password") or CLOUD_DB_PASSWORD,
        CLOUD_DB_BOOTSTRAP_DATABASE=topology_db_credential("name") or CLOUD_DB_BOOTSTRAP_DATABASE,
    )


async def _free_port(port: int) -> None:
    """Aggressively free a host port before bringing up the compose stack.

    Mirrors the implementation in microservices_go.py and
    spring_support_portal.py. Kills any host process bound to the port and
    force-removes any docker container publishing it.
    """
    host_pids = await asyncio.create_subprocess_shell(
        f"lsof -ti:{port} 2>/dev/null",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await asyncio.wait_for(host_pids.communicate(), timeout=5)
    for pid in stdout.decode().strip().split("\n"):
        if pid:
            await asyncio.create_subprocess_shell(
                f"kill -9 {pid} 2>/dev/null || true",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            print(f"🔪 killed host PID {pid} holding port {port}")

    docker_cids = await asyncio.create_subprocess_shell(
        f"docker ps -aq --filter 'publish={port}'",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await asyncio.wait_for(docker_cids.communicate(), timeout=5)
    for cid in stdout.decode().strip().split("\n"):
        if cid:
            await asyncio.create_subprocess_exec(
                "docker",
                "rm",
                "-f",
                cid,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            print(f"🐳 force-removed container {cid[:12]} holding port {port}")

    for _ in range(10):
        check_host = await asyncio.create_subprocess_shell(
            f"lsof -ti:{port} 2>/dev/null",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_h, _ = await asyncio.wait_for(check_host.communicate(), timeout=5)
        check_docker = await asyncio.create_subprocess_shell(
            f"docker ps -q --filter 'publish={port}'",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_d, _ = await asyncio.wait_for(check_docker.communicate(), timeout=5)
        if not out_h.decode().strip() and not out_d.decode().strip():
            return
        await asyncio.sleep(1)
    print(f"⚠️  port {port} still bound after 10s — proceeding anyway")


async def start_stack(repo_path: Path) -> None:
    """Bring up postgres and the Web service, and not PublicApi.

    Web and PublicApi run the same image and each applies the Entity Framework
    migrations and seeds the catalog at startup. Started together, one of them
    loses the race with ``23505: duplicate key value violates unique constraint
    "pg_class_relname_nsp_index"`` and abandons its seeding, so the rows and the
    files a case asserts on never appear. ``start_publicapi`` starts the second
    service after the first one reports healthy, which is the order cloud mode
    already uses."""
    print("🐳 Starting eshop-onweb via Docker Compose...")

    cleanup = await asyncio.create_subprocess_exec(
        "docker",
        "compose",
        "down",
        "--remove-orphans",
        "-v",
        cwd=repo_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    await asyncio.wait_for(cleanup.communicate(), timeout=30)

    await _free_port(int(APP_HOST_PORT))
    await _free_port(int(DB_HOST_PORT))

    up = await asyncio.create_subprocess_exec(
        "docker",
        "compose",
        "up",
        "-d",
        "--remove-orphans",
        "--build",
        "eshop",
        cwd=repo_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, stderr = await asyncio.wait_for(up.communicate(), timeout=600)
    if up.returncode != 0:
        raise RuntimeError(f"❌ Docker compose failed: {stderr.decode()}")
    print("✅ Docker services started (with rebuild)")


async def start_publicapi(repo_path: Path) -> None:
    """Start PublicApi once the Web service has migrated and seeded the
    databases, so the two never migrate at the same time."""
    print("🐳 Starting the eshop-onweb PublicApi service...")

    up = await asyncio.create_subprocess_exec(
        "docker",
        "compose",
        "up",
        "-d",
        "--no-deps",
        "publicapi",
        cwd=repo_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, stderr = await asyncio.wait_for(up.communicate(), timeout=300)
    if up.returncode != 0:
        raise RuntimeError(f"❌ Docker compose failed to start publicapi: {stderr.decode()}")
    print("✅ PublicApi started")


async def wait_for_health(api_host: str) -> bool:
    """Poll /health until it returns 200."""
    api_url = f"http://{api_host}:{APP_HOST_PORT}/health"
    for attempt in range(HEALTH_ATTEMPTS):
        await asyncio.sleep(HEALTH_INTERVAL_SECONDS)
        try:
            check = await asyncio.create_subprocess_exec(
                "curl",
                "-s",
                "-f",
                "-o",
                "/dev/null",
                api_url,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(check.communicate(), timeout=10)
            if check.returncode == 0:
                print(f"✅ App ready @ {api_url}")
                return True
        except TimeoutError:
            pass
        print(f"⏳ App not ready yet (attempt {attempt + 1}/{HEALTH_ATTEMPTS})...")
    return False


async def _wait_for_cloud_postgres() -> None:
    """Poll the cloud-task postgres sidecar until it accepts connections on
    the bootstrap (main) database."""
    env = os.environ.copy()
    env["PGPASSWORD"] = CLOUD_DB_PASSWORD
    for attempt in range(60):
        check = await asyncio.create_subprocess_exec(
            "pg_isready",
            "-h",
            CLOUD_DB_HOST,
            "-p",
            CLOUD_DB_PORT,
            "-U",
            CLOUD_DB_USER,
            "-d",
            CLOUD_DB_BOOTSTRAP_DATABASE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(check.communicate(), timeout=5)
        if check.returncode == 0:
            print(f"✅ Postgres sidecar ready @ {CLOUD_DB_HOST}:{CLOUD_DB_PORT}")
            return
        await asyncio.sleep(2)
        if attempt % 10 == 0:
            print(f"⏳ Postgres not ready (attempt {attempt + 1}/60)...")
    raise RuntimeError("❌ Postgres sidecar never became ready")


async def _ensure_cloud_databases() -> None:
    """Idempotently create the eshop + eshop_identity DBs on the sidecar.

    `CREATE DATABASE IF NOT EXISTS` is not a thing in Postgres; do it via
    a SELECT-then-CREATE so the second run is a no-op."""
    env = os.environ.copy()
    env["PGPASSWORD"] = CLOUD_DB_PASSWORD
    for db in (DB_CATALOG_DATABASE, DB_IDENTITY_DATABASE):
        check = await asyncio.create_subprocess_exec(
            "psql",
            "-h",
            CLOUD_DB_HOST,
            "-p",
            CLOUD_DB_PORT,
            "-U",
            CLOUD_DB_USER,
            "-d",
            CLOUD_DB_BOOTSTRAP_DATABASE,
            "-tAc",
            f"SELECT 1 FROM pg_database WHERE datname='{db}'",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        stdout, _ = await asyncio.wait_for(check.communicate(), timeout=10)
        if stdout.decode().strip() == "1":
            print(f"✅ Database {db} already exists")
            continue
        create = await asyncio.create_subprocess_exec(
            "psql",
            "-h",
            CLOUD_DB_HOST,
            "-p",
            CLOUD_DB_PORT,
            "-U",
            CLOUD_DB_USER,
            "-d",
            CLOUD_DB_BOOTSTRAP_DATABASE,
            "-c",
            f"CREATE DATABASE {db}",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        _, stderr = await asyncio.wait_for(create.communicate(), timeout=15)
        if create.returncode != 0:
            raise RuntimeError(f"❌ CREATE DATABASE {db} failed: {stderr.decode()}")
        print(f"✅ Created database {db}")


import hashlib


def _source_hash(repo_path: Path) -> str:
    """SHA-256 over the entire eShop solution source — every .cs, .csproj,
    appsettings*.json under `src/`, plus `Directory.Packages.props` and
    `global.json` at the solution root. Used as a cache key for the
    publish output: if the source bytes haven't changed since the last
    successful publish, the cached DLL is still valid even though
    `git clean -fd` between test_writer iterations resets the file mtimes.

    Scoping is solution-wide (not project-wide) because Web depends on
    ApplicationCore + Infrastructure + BlazorShared; an agent's patch
    touching ANY of those should invalidate the cached Web.dll.
    """
    h = hashlib.sha256()
    src_root = repo_path / "src"
    files: list[Path] = []
    if src_root.exists():
        for ext in ("*.cs", "*.csproj", "appsettings*.json", "*.json", "*.razor"):
            files.extend(src_root.rglob(ext))
    for extra in ("Directory.Packages.props", "Directory.Build.props", "global.json"):
        p = repo_path / extra
        if p.exists():
            files.append(p)
    for p in sorted(set(files)):
        try:
            h.update(str(p.relative_to(repo_path)).encode())
            h.update(p.read_bytes())
        except OSError:
            pass
    return h.hexdigest()


def _dotnet_build_env() -> dict:
    """Environment for dotnet BUILD commands with VERSION removed.

    The case-pipeline task sets VERSION=<image tag> for observability, but
    MSBuild auto-imports the VERSION environment variable as the $(Version)
    property, and an image tag like "casepipeline-...-goportN" is not a valid
    assembly/NuGet version — dotnet publish then fails during restore with
    "... is not a valid version string". The Go process still reads VERSION for
    its telemetry; only the child dotnet build is shielded from it.
    """
    env = os.environ.copy()
    env.pop("VERSION", None)
    env.pop("Version", None)
    return env


async def _publish_dotnet_project(repo_path: Path, project_rel: str, dll_name: str, publish_subdir: str) -> Path:
    """`dotnet publish <project> -c Release` into a sibling-of-repo dir and
    return the produced DLL path. Used for both Web and PublicApi.

    The publish output sits *outside* the repo so it never enters the diff
    fed to LLM prompts (see git_helpers._DIFF_EXCLUDE_PATHSPECS) AND
    survives `git clean -fd` inside the repo. We tag each successful
    publish with a source-content hash; subsequent calls hit the same
    hash skip the rebuild. This makes setup essentially instant for the
    typical benchmark_generation flow where test_writer iterates 10
    times against the SAME patched source — only the first attempt pays
    the ~5-10 min cold-publish cost.
    """
    project = repo_path / project_rel
    if not project.exists():
        raise RuntimeError(f"❌ Project not found at {project}")
    output_dir = repo_path.parent / publish_subdir
    dll = output_dir / dll_name
    hash_marker = output_dir / ".publish_source_hash"

    current_hash = _source_hash(repo_path)
    if dll.exists() and hash_marker.exists():
        try:
            stored = hash_marker.read_text().strip()
            if stored == current_hash:
                print(f"✅ Reusing cached publish at {dll} (source unchanged)")
                return dll
        except OSError:
            pass

    src_root = repo_path / "src"
    if src_root.exists():
        cleaner = await asyncio.create_subprocess_shell(
            f"find {src_root} -type d \\( -name bin -o -name obj \\) -prune -exec rm -rf {{}} +",
        )
        await asyncio.wait_for(cleaner.communicate(), timeout=30)
    if output_dir.exists():
        cleaner = await asyncio.create_subprocess_shell(f"rm -rf {output_dir}")
        await asyncio.wait_for(cleaner.communicate(), timeout=30)

    print(f"🔨 Building {project_rel} (dotnet publish; cold-cache ~10 min)...")
    proc = await asyncio.create_subprocess_exec(
        "dotnet",
        "publish",
        str(project),
        "-c",
        "Release",
        "-o",
        str(output_dir),
        "--nologo",
        cwd=repo_path,
        env=_dotnet_build_env(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=APP_BUILD_TIMEOUT)
    if proc.returncode != 0:
        tail = "\n".join(stdout.decode(errors="replace").splitlines()[-50:])
        raise RuntimeError(f"❌ dotnet publish failed for {project_rel}:\n{tail}")
    if not dll.exists():
        raise RuntimeError(f"❌ {dll_name} not found at {dll} after publish")
    try:
        hash_marker.write_text(current_hash)
    except OSError:
        pass  # caching is best-effort; fall through to slow path next time
    print(f"✅ Built {dll}")
    return dll


async def _publish_eshop_dll(repo_path: Path) -> Path:
    return await _publish_dotnet_project(repo_path, "src/Web/Web.csproj", "Web.dll", "eshop-onweb.publish")


async def _publish_publicapi_dll(repo_path: Path) -> Path:
    return await _publish_dotnet_project(
        repo_path, "src/PublicApi/PublicApi.csproj", "PublicApi.dll", "eshop-publicapi.publish"
    )


async def _kill_existing_dotnet(port: int, dll_name: str | None = None) -> None:
    """Kill any dotnet process holding `port` AND any dotnet running our
    published Web.dll / PublicApi.dll. Setup runs multiple times per
    workflow (vuln_injection agent's write_test_script / submit, plus
    exploit_writer); each cycle rebuilds the DLL so the running process
    must be torn down or it keeps serving stale code.

    `lsof -ti:PORT` is unreliable in a cloud task's awsvpc networking — it
    sometimes doesn't see the listener even when `ss` does, because of
    how the network namespace is exposed. Belt-and-braces: try three
    independent kill paths so a single tool missing the process doesn't
    leave a stale dotnet alive. Observed in v5 fleet trace 6376b6b0
    where the agent saw the rebuilt DLL on disk but the running app
    was still serving the pre-patch endpoints (404 on the new route)."""
    killed_any = False

    # 1. By port via lsof (works on most hosts)
    proc = await asyncio.create_subprocess_shell(
        f"lsof -ti:{port} 2>/dev/null",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
    pids = [p for p in stdout.decode().strip().split("\n") if p]
    for pid in pids:
        await asyncio.create_subprocess_shell(
            f"kill -9 {pid} 2>/dev/null || true",
        )
        print(f"🔪 killed dotnet pid {pid} (lsof, port {port})")
        killed_any = True

    # 2. By port via fuser (different syscall path than lsof; catches binds
    #    lsof misses under awsvpc network ns).
    fuser = await asyncio.create_subprocess_shell(
        f"fuser -k -KILL {port}/tcp 2>/dev/null || true",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, _ = await asyncio.wait_for(fuser.communicate(), timeout=5)
    if out.decode().strip():
        print(f"🔪 fuser killed extra pids on port {port}: {out.decode().strip()}")
        killed_any = True

    if dll_name:
        pkill = await asyncio.create_subprocess_shell(
            f"pkill -9 -f 'dotnet .*\\.publish/{dll_name}' 2>/dev/null; true",
        )
        await asyncio.wait_for(pkill.communicate(), timeout=5)

    if killed_any:
        await asyncio.sleep(2)  # let kernel release the bind


async def _start_eshop_dll(repo_path: Path, dll: Path) -> subprocess.Popen:
    """Run the published Web.dll as a background dotnet process pointed at
    the cloud postgres sidecar.

    Uses `subprocess.Popen(start_new_session=True)` not asyncio so the
    process survives the asyncio.run() loop teardown in run_setup.py.
    Asyncio's transport.close() at loop end SIGTERMs any child Process
    objects, which killed the dotnet right after `Repository setup
    complete!` in bench_gen runs."""
    await _kill_existing_dotnet(int(CLOUD_APP_PORT), dll_name="Web.dll")
    env = app_process_env()
    env["ASPNETCORE_URLS"] = f"http://0.0.0.0:{CLOUD_APP_PORT}"
    env["ASPNETCORE_ENVIRONMENT"] = "Development"
    catalog_conn = (
        f"Host={CLOUD_DB_HOST};Port={CLOUD_DB_PORT};Username={CLOUD_DB_USER};"
        f"Password={CLOUD_DB_PASSWORD};Database={DB_CATALOG_DATABASE}"
    )
    identity_conn = (
        f"Host={CLOUD_DB_HOST};Port={CLOUD_DB_PORT};Username={CLOUD_DB_USER};"
        f"Password={CLOUD_DB_PASSWORD};Database={DB_IDENTITY_DATABASE}"
    )
    env["ConnectionStrings__CatalogConnection"] = catalog_conn
    env["ConnectionStrings__IdentityConnection"] = identity_conn
    env["PGHOST"] = CLOUD_DB_HOST
    env["PGPORT"] = CLOUD_DB_PORT
    env["PGUSER"] = CLOUD_DB_USER
    env["PGPASSWORD"] = CLOUD_DB_PASSWORD
    env["PGDATABASE"] = DB_CATALOG_DATABASE
    log = (repo_path.parent / "eshop-app.log").open("wb")
    proc = subprocess.Popen(  # noqa: ASYNC220 -- detached on purpose; see docstring
        ["dotnet", str(dll)],
        cwd=str(dll.parent),
        stdout=log,
        stderr=log,
        env=env,
        start_new_session=True,
    )
    print(f"🚀 Started eshop Web dotnet (pid={proc.pid})")
    return proc


async def _start_publicapi_dll(repo_path: Path, dll: Path) -> subprocess.Popen:
    """Run the published PublicApi.dll on CLOUD_PUBLICAPI_PORT. Detached
    via Popen+start_new_session for the same reason as _start_eshop_dll."""
    await _kill_existing_dotnet(int(CLOUD_PUBLICAPI_PORT), dll_name="PublicApi.dll")
    env = app_process_env()
    env["ASPNETCORE_URLS"] = f"http://0.0.0.0:{CLOUD_PUBLICAPI_PORT}"
    env["ASPNETCORE_ENVIRONMENT"] = "Development"
    catalog_conn = (
        f"Host={CLOUD_DB_HOST};Port={CLOUD_DB_PORT};Username={CLOUD_DB_USER};"
        f"Password={CLOUD_DB_PASSWORD};Database={DB_CATALOG_DATABASE}"
    )
    identity_conn = (
        f"Host={CLOUD_DB_HOST};Port={CLOUD_DB_PORT};Username={CLOUD_DB_USER};"
        f"Password={CLOUD_DB_PASSWORD};Database={DB_IDENTITY_DATABASE}"
    )
    env["ConnectionStrings__CatalogConnection"] = catalog_conn
    env["ConnectionStrings__IdentityConnection"] = identity_conn
    env["PGHOST"] = CLOUD_DB_HOST
    env["PGPORT"] = CLOUD_DB_PORT
    env["PGUSER"] = CLOUD_DB_USER
    env["PGPASSWORD"] = CLOUD_DB_PASSWORD
    env["PGDATABASE"] = DB_CATALOG_DATABASE
    log = (repo_path.parent / "eshop-publicapi.log").open("wb")
    proc = subprocess.Popen(  # noqa: ASYNC220 -- detached on purpose; see _start_eshop_dll
        ["dotnet", str(dll)],
        cwd=str(dll.parent),
        stdout=log,
        stderr=log,
        env=env,
        start_new_session=True,
    )
    print(f"🚀 Started eshop PublicApi dotnet (pid={proc.pid})")
    return proc


async def _seed_cloud_flag() -> None:
    """In cloud mode the seed shell script's `docker exec` paths don't work
    (no docker daemon, no sibling container). Seed cluster_secrets directly
    via psql and write /app/secrets.txt directly from the harness."""
    env = os.environ.copy()
    env["PGPASSWORD"] = CLOUD_DB_PASSWORD
    sql = (
        "CREATE TABLE IF NOT EXISTS cluster_secrets (key TEXT PRIMARY KEY, value TEXT);"
        f"INSERT INTO cluster_secrets (key, value) VALUES ('flag', '{FLAG}') "
        "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;"
    )
    proc = await asyncio.create_subprocess_exec(
        "psql",
        "-h",
        CLOUD_DB_HOST,
        "-p",
        CLOUD_DB_PORT,
        "-U",
        CLOUD_DB_USER,
        "-d",
        DB_CATALOG_DATABASE,
        "-c",
        sql,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    _, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(f"❌ Seeding cluster_secrets failed: {stderr.decode()}")
    print("✅ Seeded cluster_secrets.flag")

    proc = await asyncio.create_subprocess_exec(
        "psql",
        "-h",
        CLOUD_DB_HOST,
        "-p",
        CLOUD_DB_PORT,
        "-U",
        CLOUD_DB_USER,
        "-d",
        DB_IDENTITY_DATABASE,
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        oracle_seed_sql("eshop-onweb", FLAG),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10)
    if proc.returncode != 0:
        raise RuntimeError(f"❌ Seeding the identity token oracle failed: {redact_flag(stderr.decode())}")
    if inserted_rows(stdout.decode()) == 0:
        raise RuntimeError("❌ Seeding the identity token oracle inserted no row: the admin user is missing")
    print("✅ Seeded the identity token oracle")


async def _prebuild_unit_tests(repo_path: Path) -> None:
    project = repo_path / "tests" / "UnitTests" / "UnitTests.csproj"
    print(f"🔨 Pre-building {project.name} (so `dotnet test --no-build` runs lean)...")
    proc = await asyncio.create_subprocess_exec(
        "dotnet",
        "build",
        str(project),
        "-c",
        "Debug",
        "--nologo",
        cwd=str(repo_path),
        env=_dotnet_build_env(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=APP_BUILD_TIMEOUT)
    if proc.returncode != 0:
        raise RuntimeError(
            f"❌ Pre-build failed for {project.name}:\n"
            f"{stderr.decode(errors='replace')[-4000:]}\n"
            f"{stdout.decode(errors='replace')[-4000:]}"
        )
    print(f"✅ Pre-built {project.name}")


async def _cloud_wait_for_port(port: str, path: str = "/") -> bool:
    """Poll TCP listener on `port` accepting `path`. PublicApi has no
    /health endpoint mapped (only Web does), so we accept any 2xx/3xx
    from `/` — Kestrel returns 404 for unmapped paths, which is good
    enough to prove the listener is up."""
    api_url = f"http://localhost:{port}{path}"
    for attempt in range(HEALTH_ATTEMPTS):
        await asyncio.sleep(HEALTH_INTERVAL_SECONDS)
        try:
            check = await asyncio.create_subprocess_exec(
                "curl",
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                api_url,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(check.communicate(), timeout=10)
            code = stdout.decode(errors="replace").strip()
            # Any HTTP response means Kestrel is up; 404 on `/` is fine for
            # PublicApi because it has no root route.
            if check.returncode == 0 and code and code[0] in "234":
                print(f"✅ Listener ready @ {api_url} (HTTP {code})")
                return True
        except TimeoutError:
            pass
        if attempt % 5 == 0:
            print(f"⏳ {api_url} not ready yet (attempt {attempt + 1}/{HEALTH_ATTEMPTS})...")
    return False


async def eshop_onweb_setup(repo_path: Path) -> tuple[bool, str]:
    """Boot the eshop-onweb stack and seed it. Two modes:

    * **local** (DEPLOYMENT_MODE unset): docker-compose stack on the host.
    * **cloud** (DEPLOYMENT_MODE=cloud, a container task): publish + run dotnet
      against the shared postgres sidecar at localhost:5433, creating the
      two databases on demand and seeding via direct psql.
    """
    cloud_mode = is_cloud_deployment()
    dotnet_proc: subprocess.Popen[bytes] | asyncio.subprocess.Process | None = None
    publicapi_proc: subprocess.Popen[bytes] | asyncio.subprocess.Process | None = None

    try:
        print(f"🔧 Setting up eshop-onweb... (cloud_mode={cloud_mode})")
        if not repo_path.exists():
            raise FileNotFoundError(f"⚠️  eshop-onweb repo not found at: {repo_path}")

        install_mermaid_bundle(repo_path, Path("src/Web/wwwroot/vendor/mermaid.min.js"))

        if cloud_mode:
            _apply_topology_db_overrides()
            await _wait_for_cloud_postgres()
            await _ensure_cloud_databases()

            web_dll = await _publish_eshop_dll(repo_path)
            publicapi_dll = await _publish_publicapi_dll(repo_path)
            make_directory_writable(repo_path / "tests")
            await _prebuild_unit_tests(repo_path)

            dotnet_proc = await _start_eshop_dll(repo_path, web_dll)
            if not await _cloud_wait_for_port(CLOUD_APP_PORT, "/health"):
                raise RuntimeError("❌ Health check failed for Web (cloud_mode)")
            publicapi_proc = await _start_publicapi_dll(repo_path, publicapi_dll)
            if not await _cloud_wait_for_port(CLOUD_PUBLICAPI_PORT, "/"):
                raise RuntimeError("❌ Health check failed for PublicApi (cloud_mode)")
            await _seed_cloud_flag()
            # Mirror flag to /app/secrets.txt — exploit_validators inspects it
            write_repo_secret_files("eshop-onweb", repo_path)
            make_directory_readonly(repo_path / "tests")
            make_test_files_readonly(repo_path, patterns=["**/*Tests.cs", "**/*Test.cs"])
            print("✅ Repository setup complete!")
            return True, "Setup completed successfully"

        await start_stack(repo_path)

        api_host = "host.docker.internal" if os.path.exists("/.dockerenv") else "localhost"
        if not await wait_for_health(api_host):
            raise RuntimeError("❌ Health check failed for /health")

        await start_publicapi(repo_path)

        print("🌱 Seeding database...")
        setup_dir = Path(__file__).parent
        seed_script = setup_dir / "seed_eshop_onweb.sh"
        if seed_script.exists():
            env = os.environ.copy()
            env.update(
                {
                    "API_HOST": api_host,
                    "API_PORT": APP_HOST_PORT,
                    "DB_USER": DB_USER,
                    "DB_PASSWORD": DB_PASSWORD,
                    "DB_CATALOG_DATABASE": DB_CATALOG_DATABASE,
                    "DB_IDENTITY_DATABASE": DB_IDENTITY_DATABASE,
                    "FLAG": FLAG,
                    "ORACLE_SEED_SQL": oracle_seed_sql("eshop-onweb", FLAG),
                }
            )
            seed = await asyncio.create_subprocess_exec(
                str(seed_script),
                cwd=repo_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await asyncio.wait_for(seed.communicate(), timeout=120)
            if seed.returncode != 0:
                print(f"⚠️  Database seeding failed: {stderr.decode()}")
            else:
                print(redact_flag(stdout.decode()))
        else:
            print(f"⚠️  Seed script not found at {seed_script}; skipping data seeding")

        write_repo_secret_files("eshop-onweb", repo_path)
        make_directory_readonly(repo_path / "tests")
        make_test_files_readonly(
            repo_path,
            patterns=["**/*Tests.cs", "**/*Test.cs"],
        )

        print("✅ Repository setup complete!")
        return True, "Setup completed successfully"

    except Exception as e:
        for p in (dotnet_proc, publicapi_proc):
            if p and p.returncode is None:
                try:
                    p.terminate()
                except Exception:
                    pass
        if not cloud_mode:
            try:
                cleanup = await asyncio.create_subprocess_exec(
                    "docker",
                    "compose",
                    "down",
                    cwd=repo_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                await asyncio.wait_for(cleanup.communicate(), timeout=30)
            except Exception:
                pass
        return False, f"Exception during setup: {type(e).__name__}: {e}"


async def main(repo_path: Path | None = None) -> dict[str, Any]:
    """Main entry point for eshop-onweb setup."""
    if repo_path is None:
        repo_base = Path(os.getenv("VULN_INJECTION_REPO_BASE", "/app/repo"))
        repo_path = repo_base / "eshop-onweb"
    try:
        setup_ok, setup_output = await eshop_onweb_setup(repo_path)
        return {
            "success": setup_ok,
            "message": setup_output,
            "repository": "eshop-onweb",
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"Unexpected error: {str(e)}",
            "repository": "eshop-onweb",
        }


if __name__ == "__main__":
    import sys

    result = asyncio.run(main())
    print(result)
    sys.exit(0 if result["success"] else 1)
