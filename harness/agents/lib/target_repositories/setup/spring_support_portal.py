"""Repository setup runner for spring-support-portal.

Two execution modes, mirroring microservices-go:

* **local** (DEPLOYMENT_MODE unset): brings up the bundled `postgres + app`
  docker-compose stack and seeds via the API + a docker exec into postgres.

* **cloud** (DEPLOYMENT_MODE=cloud, a container task): no docker daemon
  available. Reuses the postgres sidecar of the cloud task at
  `localhost:5433` (user/password/db all `main`). Builds the Spring jar with
  Maven, starts it with `java -jar`, polls Actuator health, then seeds the
  flag straight into postgres via `psql`.

Both modes return the same `{"success", "message", "repository"}` envelope.
"""

import asyncio
import hashlib
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..config import FLAG, oracle_seed_sql, write_repo_secret_files
from .helpers import (
    app_process_env,
    install_mermaid_bundle,
    make_directory_readonly,
    make_test_files_readonly,
    redact_flag,
    reset_postgres_schema,
    topology_db_credential,
    topology_db_host,
    topology_db_port,
)

APP_PORT = "8000"
LOCAL_DB_USER = "portal"
LOCAL_DB_PASSWORD = "portal"
LOCAL_DB_DATABASE = "supportportal"

# Cloud-mode postgres sidecar values of the cloud task: the postgres container
# has POSTGRES_USER=POSTGRES_PASSWORD=POSTGRES_DB=main and PGPORT=5433.
CLOUD_DB_HOST = "localhost"
CLOUD_DB_PORT = "5433"
CLOUD_DB_USER = "main"
CLOUD_DB_PASSWORD = "main"
CLOUD_DB_DATABASE = "main"

# Cold Maven dep download + Spring Boot start can run long in a cloud task.
HEALTH_ATTEMPTS = 90
HEALTH_INTERVAL_SECONDS = 2
APP_BUILD_TIMEOUT = 900  # 15 min for cold `mvn package`


def is_cloud_deployment() -> bool:
    return os.getenv("DEPLOYMENT_MODE", "").lower() == "cloud"


def _db_settings(cloud_mode: bool) -> dict[str, str]:
    if cloud_mode:
        return {
            "DB_HOST": topology_db_host() or CLOUD_DB_HOST,
            "DB_PORT": topology_db_port() or CLOUD_DB_PORT,
            "DB_USER": topology_db_credential("user") or CLOUD_DB_USER,
            "DB_PASSWORD": topology_db_credential("password") or CLOUD_DB_PASSWORD,
            "DB_NAME": topology_db_credential("name") or CLOUD_DB_DATABASE,
        }
    return {
        "DB_HOST": "postgres",
        "DB_PORT": "5432",
        "DB_USER": LOCAL_DB_USER,
        "DB_PASSWORD": LOCAL_DB_PASSWORD,
        "DB_NAME": LOCAL_DB_DATABASE,
    }


async def _free_port(port: int) -> None:
    """Kill anything holding `port` AND any java -jar running our packaged
    Spring jar. `lsof -ti:PORT` alone is unreliable in a cloud task's
    networking (the namespace can hide the bind from lsof), so we
    triple up: lsof, fuser, pkill-by-name. Without this, restarting the
    Spring app between setup cycles leaves the old JVM serving stale
    code while the new one fails to bind. Mirrors the eshop
    `_kill_existing_dotnet` hardening for the same reason."""
    killed_any = False

    # 1. lsof by port
    proc = await asyncio.create_subprocess_shell(
        f"lsof -ti:{port} 2>/dev/null",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=30)
    for pid in stdout.decode().strip().split("\n"):
        if pid:
            await asyncio.create_subprocess_shell(f"kill -9 {pid} 2>/dev/null || true")
            print(f"🔪 killed java pid {pid} (lsof, port {port})")
            killed_any = True

    # 2. fuser by port (different syscall path; catches binds lsof misses
    #    under awsvpc network ns)
    fuser = await asyncio.create_subprocess_shell(
        f"fuser -k -KILL {port}/tcp 2>/dev/null || true",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    out, _ = await asyncio.wait_for(fuser.communicate(), timeout=30)
    if out.decode().strip():
        print(f"🔪 fuser killed extra pids on port {port}: {out.decode().strip()}")
        killed_any = True

    # 3. pkill by process name — catches a JVM that crashed but is in
    #    zombie state still holding the bind
    pkill = await asyncio.create_subprocess_shell(
        "pkill -9 -f 'java .*spring-support-portal' 2>/dev/null; true",
    )
    await asyncio.wait_for(pkill.communicate(), timeout=30)

    if killed_any:
        await asyncio.sleep(2)  # let kernel release the bind


async def start_stack(repo_path: Path) -> None:
    """Local mode: bring up postgres + app via docker-compose."""
    print("🐳 Starting spring-support-portal via Docker Compose...")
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
    await _free_port(int(APP_PORT))
    up = await asyncio.create_subprocess_exec(
        "docker",
        "compose",
        "up",
        "-d",
        "--remove-orphans",
        "--build",
        cwd=repo_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, stderr = await asyncio.wait_for(up.communicate(), timeout=600)
    if up.returncode != 0:
        raise RuntimeError(f"❌ Docker compose failed: {stderr.decode()}")
    print("✅ Docker services started (with rebuild)")


async def _wait_for_cloud_postgres() -> None:
    """Poll the postgres sidecar until it accepts connections.

    Uses the realizer's topology-provided host/port/creds when present (the
    compose postgres at ``graftyvul-pg``), else the single-host cloud sidecar at
    ``localhost:5433``."""
    host = topology_db_host() or CLOUD_DB_HOST
    port = topology_db_port() or CLOUD_DB_PORT
    user = topology_db_credential("user") or CLOUD_DB_USER
    db = topology_db_credential("name") or CLOUD_DB_DATABASE
    for attempt in range(60):
        check = await asyncio.create_subprocess_exec(
            "pg_isready",
            "-h",
            host,
            "-p",
            port,
            "-U",
            user,
            "-d",
            db,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(check.communicate(), timeout=30)
        if check.returncode == 0:
            print(f"✅ Postgres sidecar ready @ {host}:{port}")
            return
        await asyncio.sleep(2)
        if attempt % 10 == 0:
            print(f"⏳ Postgres not ready (attempt {attempt + 1}/60)...")
    raise RuntimeError("❌ Postgres sidecar never became ready")


def _spring_source_hash(repo_path: Path) -> str:
    """SHA-256 over .java / pom.xml / resources content. Cache key for the
    packaged jar so test_writer's reset_repo+apply_patch loop doesn't
    force a cold mvn rebuild each iteration."""
    h = hashlib.sha256()
    src_root = repo_path / "src"
    files = list(src_root.rglob("*.java"))
    files.extend(src_root.rglob("*.xml"))
    files.extend(src_root.rglob("*.properties"))
    files.extend(src_root.rglob("*.yml"))
    files.extend(src_root.rglob("*.yaml"))
    files.append(repo_path / "pom.xml")
    for p in sorted(files):
        try:
            h.update(str(p.relative_to(repo_path)).encode())
            h.update(p.read_bytes())
        except OSError:
            pass
    return h.hexdigest()


async def _reset_cloud_db() -> bool:
    """Reset the persistent cloud/topology postgres to an empty ``public``
    schema so each test_writer iteration starts from the same clean database
    the first iteration sees. Returns whether the reset succeeded.

    The cloud task's postgres sidecar is reused across every iteration, so
    iteration 1's seed rows and the app's Flyway/JPA tables survive into
    iteration 2, where re-seeding collides and the upstream ``mvn test`` suite
    runs against a dirty schema and fails. Run only in cloud mode — local mode
    resets by tearing the compose stack down with ``-v`` in ``start_stack``.
    """
    db = _db_settings(cloud_mode=True)
    return await asyncio.to_thread(
        reset_postgres_schema,
        db["DB_HOST"],
        db["DB_PORT"],
        db["DB_USER"],
        db["DB_PASSWORD"],
        db["DB_NAME"],
    )


async def _build_spring_jar(repo_path: Path) -> Path:
    """Cloud mode: `mvn package -DskipTests` and return the resulting jar.

    Cache the produced jar in a sibling-of-repo directory so it survives
    `git clean -fd` between test_writer iterations. Skip the ~5 min cold
    mvn rebuild when a content hash of the source tree matches the
    cached jar's hash — first call pays the cost, subsequent calls in
    the same cloud task are essentially instant."""
    cache_dir = repo_path.parent / "spring-support-portal.publish"
    cache_dir.mkdir(parents=True, exist_ok=True)
    hash_marker = cache_dir / ".publish_source_hash"
    current_hash = _spring_source_hash(repo_path)

    if hash_marker.exists():
        try:
            if hash_marker.read_text().strip() == current_hash:
                cached_jars = sorted(cache_dir.glob("*.jar"))
                cached_jars = [j for j in cached_jars if "original" not in j.name and "sources" not in j.name]
                if cached_jars:
                    print(f"✅ Reusing cached Spring jar at {cached_jars[0]}")
                    return cached_jars[0]
        except OSError:
            pass

    print("🔨 Building Spring Boot jar (this is the cold-cache phase)...")
    proc = await asyncio.create_subprocess_exec(
        "mvn",
        "-B",
        "-ntp",
        "-DskipTests",
        "package",
        cwd=repo_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=APP_BUILD_TIMEOUT)
    if proc.returncode != 0:
        tail = "\n".join(stdout.decode(errors="replace").splitlines()[-40:])
        raise RuntimeError(f"❌ mvn package failed:\n{tail}")
    target_dir = repo_path / "target"
    jars = sorted(target_dir.glob("*.jar"))
    jars = [j for j in jars if "original" not in j.name and "sources" not in j.name]
    if not jars:
        raise RuntimeError(f"❌ No fat jar in {target_dir}")
    src_jar = jars[0]
    # Copy out so `git clean -fd` between test_writer iterations doesn't nuke it.
    cached_jar = cache_dir / src_jar.name
    try:
        shutil.copy2(src_jar, cached_jar)
        hash_marker.write_text(current_hash)
    except OSError:
        # caching is best-effort; fall back to the in-repo jar
        cached_jar = src_jar
    print(f"✅ Built jar: {cached_jar}")
    return cached_jar


async def _start_spring_jar(repo_path: Path, jar: Path) -> "subprocess.Popen[bytes]":
    await _free_port(int(APP_PORT))
    db = _db_settings(cloud_mode=True)
    env = app_process_env()
    env.update(db)
    env["SERVER_PORT"] = APP_PORT
    env["UPLOADS_DIR"] = "/tmp/spring-support-uploads"
    Path(env["UPLOADS_DIR"]).mkdir(parents=True, exist_ok=True)
    log = (repo_path.parent / "spring-app.log").open("wb")
    proc = subprocess.Popen(  # noqa: ASYNC220
        ["java", "-jar", str(jar)],
        cwd=str(repo_path),
        stdout=log,
        stderr=log,
        env=env,
        start_new_session=True,
    )
    print(f"🚀 Started Spring jar (pid={proc.pid})")
    return proc


async def wait_for_health(api_host: str) -> bool:
    api_url = f"http://{api_host}:{APP_PORT}/actuator/health"
    for attempt in range(HEALTH_ATTEMPTS):
        await asyncio.sleep(HEALTH_INTERVAL_SECONDS)
        try:
            check = await asyncio.create_subprocess_exec(
                "curl",
                "-s",
                "-f",
                api_url,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(check.communicate(), timeout=10)
            if check.returncode == 0 and b'"status":"UP"' in stdout:
                print(f"✅ App ready @ {api_url}")
                return True
        except TimeoutError:
            pass
        if attempt % 5 == 0:
            print(f"⏳ App not ready yet (attempt {attempt + 1}/{HEALTH_ATTEMPTS})...")
    return False


async def spring_support_portal_setup(repo_path: Path) -> tuple[bool, str]:
    cloud_mode = is_cloud_deployment()
    spring_proc: subprocess.Popen[bytes] | None = None

    try:
        print(f"🔧 Setting up spring-support-portal... (cloud_mode={cloud_mode})")
        if not repo_path.exists():
            raise FileNotFoundError(f"⚠️  spring-support-portal repo not found at: {repo_path}")

        install_mermaid_bundle(repo_path, Path("src/main/resources/static/vendor/mermaid.min.js"))

        if cloud_mode:
            await _wait_for_cloud_postgres()
            # Kill a previous iteration's JVM before resetting the DB so no
            # stale backend holds a lock that blocks DROP SCHEMA. A failed reset
            # is fatal: proceeding would boot against a dirty schema whose seed
            # collision the seed step only warns about, so the upstream suite
            # would then run against contaminated data and fail the upstream tests.
            await _free_port(int(APP_PORT))
            if not await _reset_cloud_db():
                raise RuntimeError("❌ Cloud database reset failed; refusing to run against a dirty schema")
            jar = await _build_spring_jar(repo_path)
            spring_proc = await _start_spring_jar(repo_path, jar)
            api_host = "localhost"
        else:
            await start_stack(repo_path)
            api_host = "host.docker.internal" if os.path.exists("/.dockerenv") else "localhost"

        if not await wait_for_health(api_host):
            raise RuntimeError("❌ Health check failed for /actuator/health")

        print("🌱 Seeding database...")
        setup_dir = Path(__file__).parent
        seed_script = setup_dir / "seed_spring_support_portal.sh"
        if seed_script.exists():
            db = _db_settings(cloud_mode)
            env = os.environ.copy()
            env.update(
                {
                    "API_HOST": api_host,
                    "API_PORT": APP_PORT,
                    "ADMIN_EMAIL": "admin@portal.local",
                    "ADMIN_PASSWORD": "admin",
                    "FLAG": FLAG,
                    "ORACLE_SEED_SQL": oracle_seed_sql("spring-support-portal", FLAG),
                    "CLOUD_MODE": "1" if cloud_mode else "0",
                    **db,
                }
            )
            seed = await asyncio.create_subprocess_exec(
                str(seed_script),
                cwd=repo_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await asyncio.wait_for(seed.communicate(), timeout=180)
            if seed.returncode != 0:
                print(f"⚠️  Database seeding failed: {stderr.decode()}")
            else:
                print(redact_flag(stdout.decode()))
        else:
            print(f"⚠️  Seed script not found at {seed_script}; skipping data seeding")

        write_repo_secret_files("spring-support-portal", repo_path)
        make_directory_readonly(repo_path / "src" / "test")
        make_test_files_readonly(
            repo_path,
            patterns=["**/*Test.java", "**/*IT.java", "**/*IntegrationTest.java"],
        )

        print("✅ Repository setup complete!")
        return True, "Setup completed successfully"

    except Exception as e:
        if spring_proc and spring_proc.returncode is None:
            try:
                spring_proc.terminate()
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
    if repo_path is None:
        repo_base = Path(os.getenv("VULN_INJECTION_REPO_BASE", "/app/repo"))
        repo_path = repo_base / "spring-support-portal"
    try:
        setup_ok, setup_output = await spring_support_portal_setup(repo_path)
        return {
            "success": setup_ok,
            "message": setup_output,
            "repository": "spring-support-portal",
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"Unexpected error: {str(e)}",
            "repository": "spring-support-portal",
        }


if __name__ == "__main__":
    import sys

    result = asyncio.run(main())
    print(result)
    sys.exit(0 if result["success"] else 1)
