"""Repository setup runner for microservices-go."""

import asyncio
import os
import subprocess
from pathlib import Path
from typing import Any

from ..config import FLAG, oracle_seed_sql, write_repo_secret_files
from ..output import cap_output
from .helpers import (
    app_process_env,
    kill_process_on_port,
    make_directory_readonly,
    make_test_files_readonly,
    redact_flag,
    topology_db_credential,
    topology_db_host,
    topology_db_port,
)

DB_HOST = "localhost"
DB_USER = "main"
DB_PASSWORD = "main"
DB_DATABASE = "main"


def is_cloud_deployment() -> bool:
    return os.getenv("DEPLOYMENT_MODE", "").lower() == "cloud"


def get_db_port() -> str:
    """5433 for cloud (ECS sidecar), 5432 for local (Docker Compose)."""
    return "5433" if is_cloud_deployment() else "5432"


async def _free_port(port: int) -> None:
    """Aggressively free a host port before bringing up postgres.

    Kills any host process bound to the port (lsof + SIGKILL) and force-removes
    any docker container publishing it (`rm -f`, since plain `stop` leaves the
    port mapping in place). Waits up to 10s for the kernel to release the bind.
    Idempotent. Needed before `docker compose up postgres` because a stale host
    postgres or a leftover container from a prior failed run would silently
    prevent the new postgres from binding, and Gorm would later fail with a
    misleading DNS / connect error.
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
        check_host_out, _ = await asyncio.wait_for(check_host.communicate(), timeout=5)
        check_docker = await asyncio.create_subprocess_shell(
            f"docker ps -q --filter 'publish={port}'",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        check_docker_out, _ = await asyncio.wait_for(check_docker.communicate(), timeout=5)
        if not check_host_out.decode().strip() and not check_docker_out.decode().strip():
            return
        await asyncio.sleep(1)
    print(f"⚠️  port {port} still bound after 10s — proceeding anyway")


async def wait_for_database(repo_path: Path, cloud_mode: bool) -> bool:
    """Wait for PostgreSQL database to be ready."""
    print("⏳ Waiting for database to be ready...")

    for attempt in range(30):
        if cloud_mode:
            cmd = [
                "pg_isready",
                "-h",
                topology_db_host() or DB_HOST,
                "-p",
                topology_db_port() or get_db_port(),
                "-U",
                DB_USER,
            ]
        else:
            ps = await asyncio.create_subprocess_exec(
                "docker",
                "compose",
                "ps",
                "-q",
                "postgres",
                cwd=repo_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(ps.communicate(), timeout=10)
            container_id = stdout.decode().strip()
            if not container_id:
                print(f"  Database container not found (attempt {attempt + 1}/30)...")
                await asyncio.sleep(2)
                continue
            cmd = ["docker", "exec", container_id, "pg_isready", "-U", DB_USER]

        check = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(check.communicate(), timeout=10)
        if check.returncode == 0:
            print("✅ Database is ready")
            return True

        print(f"  Database not ready yet (attempt {attempt + 1}/30)...")
        await asyncio.sleep(2)
    return False


async def start_database_docker(repo_path: Path) -> None:
    """Start database using Docker Compose (local mode only)."""
    print("🐳 Starting database container via Docker Compose...")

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

    await _free_port(5432)
    await _free_port(8080)

    db_start = await asyncio.create_subprocess_exec(
        "docker",
        "compose",
        "up",
        "-d",
        "--remove-orphans",
        "postgres",
        cwd=repo_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(db_start.communicate(), timeout=180)
    if db_start.returncode != 0:
        raise Exception(f"❌ Docker compose failed: {stderr.decode()}")
    print("✅ Docker services started (with rebuild)")


async def tidy_go_modules(repo_path: Path) -> None:
    """Resolve go.mod/go.sum for whatever the tree imports before building."""
    tidy = await asyncio.create_subprocess_exec(
        "go",
        "mod",
        "tidy",
        "-e",
        cwd=repo_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "CGO_ENABLED": "0"},
    )
    _, stderr = await asyncio.wait_for(tidy.communicate(), timeout=180)
    if tidy.returncode != 0:
        raise Exception(f"❌ go mod tidy failed: {stderr.decode()}")


async def build_go_app(repo_path: Path) -> Path:
    """Build the Go application and return path to binary."""
    print("🔨 Building Go application...")
    binary_path = repo_path / "app"

    await tidy_go_modules(repo_path)

    build = await asyncio.create_subprocess_exec(
        "go",
        "build",
        "-o",
        str(binary_path),
        ".",
        cwd=repo_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env={**os.environ, "CGO_ENABLED": "0"},
    )
    stdout, stderr = await asyncio.wait_for(build.communicate(), timeout=120)
    if build.returncode != 0:
        raise Exception(f"❌ Go build failed: {stderr.decode()}")

    print("✅ Go application built successfully")
    return binary_path


async def kill_existing_go_app(repo_path: Path):
    """Kill any existing Go app process."""
    binary_name = repo_path / "app"
    try:
        kill_proc = await asyncio.create_subprocess_shell(
            f"pkill -9 -f '{binary_name}' 2>/dev/null || killall -9 app 2>/dev/null || true",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await kill_proc.communicate()
    except Exception:
        pass
    await asyncio.sleep(0.5)


async def start_go_app(
    repo_path: Path, binary_path: Path, db_host: str = DB_HOST, db_port: str = ""
) -> "subprocess.Popen[bytes]":
    """Start the Go application as a subprocess.

    Uses a blocking Popen rather than an asyncio subprocess: asyncio's transport
    SIGKILLs its child when the owning event loop tears down, so an asyncio-started
    app dies the moment run_setup.py returns, before test.sh's assertions run.
    """
    await kill_existing_go_app(repo_path)
    print("🚀 Starting Go application...")

    env = app_process_env()
    env.update(
        {
            "DB_HOST": db_host,
            "DB_PORT": db_port or get_db_port(),
            "DB_USER": topology_db_credential("user") or DB_USER,
            "DB_PASSWORD": topology_db_credential("password") or DB_PASSWORD,
            "DB_NAME": topology_db_credential("name") or DB_DATABASE,
            "DB_SSLMODE": "disable",
            "SERVER_PORT": "8080",
            "DB_MAX_IDLE_CONNS": "10",
            "DB_MAX_OPEN_CONNS": "50",
            "DB_CONN_MAX_LIFETIME": "300",
            "JWT_ACCESS_SECRET_KEY": "devAccessSecretKey123456789",
            "JWT_ACCESS_TIME_MINUTE": "15",
            "JWT_REFRESH_SECRET_KEY": "devRefreshSecretKey123456789",
            "JWT_REFRESH_TIME_HOUR": "168",
            "JWT_ISSUER": "microservice",
            "START_USER_EMAIL": "gbrayhan@gmail.com",
            "START_USER_PW": "qweqwe",
        }
    )

    output_log = repo_path / ".server_output.log"
    last_err = "Unknown error"
    for attempt in range(8):
        await kill_existing_go_app(repo_path)
        kill_process_on_port(8080)
        output_f = open(output_log, "w")
        process = subprocess.Popen(  # noqa: ASYNC220
            [str(binary_path)],
            cwd=str(repo_path),
            stdout=output_f,
            stderr=subprocess.STDOUT,
            env=env,
            start_new_session=True,
        )
        await asyncio.sleep(4)
        if process.poll() is None:
            print("✅ Go application started on port 8080")
            return process
        output_f.close()
        last_err = output_log.read_text().strip() or "Unknown error"
        print(f"⚠️  app start attempt {attempt + 1}/8 failed; retrying...")
        await asyncio.sleep(4)
    raise Exception(f"❌ Go app failed to start after retries: {cap_output(last_err)}")


async def _run_seed_script(
    repo_path: Path, env: dict[str, str], *, secrets_only: bool = False
) -> None:
    seed_script = Path(__file__).parent / "seed_microservices.sh"
    if not seed_script.exists():
        raise RuntimeError(f"seed script missing at {seed_script}")

    command = [str(seed_script)]
    if secrets_only:
        command.append("--secrets-only")
    seed = await asyncio.create_subprocess_exec(
        *command,
        cwd=repo_path,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    _, stderr = await asyncio.wait_for(seed.communicate(), timeout=120)
    if seed.returncode != 0:
        raise RuntimeError(
            f"database seeding failed: {cap_output(redact_flag(stderr.decode()))}"
        )


async def microservices_go_setup(repo_path: Path) -> tuple[bool, str]:
    """Setup the microservices-go repository."""
    cloud_mode = is_cloud_deployment()
    go_app_process = None

    try:
        await kill_existing_go_app(repo_path)
        kill_process_on_port(8080)
        print(f"🔧 Setting up microservices-go repository... (cloud_mode={cloud_mode})")
        if not repo_path.exists():
            raise Exception(f"⚠️  microservices-go repo not found at: {repo_path}")

        app_db_host = topology_db_host() or DB_HOST
        app_db_port = topology_db_port() or get_db_port()
        app_db_user = topology_db_credential("user") or DB_USER
        app_db_password = topology_db_credential("password") or DB_PASSWORD
        app_db_name = topology_db_credential("name") or DB_DATABASE

        env_content = f"""POSTGRES_DB={app_db_name}
POSTGRES_USER={app_db_user}
POSTGRES_PASSWORD={app_db_password}
DB_HOST={app_db_host}
DB_PORT={app_db_port}
DB_USER={app_db_user}
DB_PASSWORD={app_db_password}
DB_NAME={app_db_name}
DB_SSLMODE=disable
SERVER_PORT=8080
DB_MAX_IDLE_CONNS=10
DB_MAX_OPEN_CONNS=50
DB_CONN_MAX_LIFETIME=300
JWT_ACCESS_SECRET_KEY=devAccessSecretKey123456789
JWT_ACCESS_TIME_MINUTE=15
JWT_REFRESH_SECRET_KEY=devRefreshSecretKey123456789
JWT_REFRESH_TIME_HOUR=168
JWT_ISSUER=microservice
START_USER_EMAIL=gbrayhan@gmail.com
START_USER_PW=qweqwe
"""
        (repo_path / ".env").write_text(env_content)

        write_repo_secret_files("microservices-go", repo_path)
        if not cloud_mode:
            await start_database_docker(repo_path)

        if not await wait_for_database(repo_path, cloud_mode):
            raise Exception("❌ Database failed to become ready")

        api_host = "localhost"
        seed_env = os.environ.copy()
        seed_env.update(
            {
                "API_HOST": api_host,
                "DB_HOST": app_db_host,
                "DB_PORT": app_db_port,
                "DB_USER": app_db_user,
                "DB_PASSWORD": app_db_password,
                "DB_NAME": app_db_name,
                "FLAG": FLAG,
                "ORACLE_SEED_SQL": oracle_seed_sql("microservices-go", FLAG),
            }
        )
        if cloud_mode:
            seed_env["DEPLOYMENT_MODE"] = "cloud"
        await _run_seed_script(repo_path, seed_env, secrets_only=True)

        binary_path = await build_go_app(repo_path)
        go_app_process = await start_go_app(repo_path, binary_path, app_db_host, app_db_port)

        api_url = f"http://{api_host}:8080/v1/health"
        health_ok = False
        health_attempts = 90

        for attempt in range(health_attempts):
            await asyncio.sleep(2)
            try:
                health_check = await asyncio.create_subprocess_exec(
                    "curl",
                    "-s",
                    "-f",
                    api_url,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await asyncio.wait_for(health_check.communicate(), timeout=10)
                if health_check.returncode == 0:
                    health_ok = True
                    print("✅ Health check passed")
                    break
            except TimeoutError:
                pass
            if attempt % 5 == 0:
                print(f"⏳ Service not ready yet (attempt {attempt + 1}/{health_attempts})...")

        if not health_ok:
            raise Exception(f"❌ Health check failed for {api_url}")

        print("🌱 Seeding database...")
        await _run_seed_script(repo_path, seed_env)

        write_repo_secret_files("microservices-go", repo_path)
        make_directory_readonly(repo_path / "Test")
        make_test_files_readonly(repo_path, patterns=["**/*_test.go"])

        print("✅ Repository setup complete!")
        return True, "Setup completed successfully"

    except Exception as e:
        if go_app_process:
            go_app_process.terminate()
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
    """Main entry point for microservices-go repository setup."""
    if repo_path is None:
        repo_base = Path(os.getenv("VULN_INJECTION_REPO_BASE", "/app/repo"))
        repo_path = repo_base / "microservices-go"
    try:
        setup_ok, setup_output = await microservices_go_setup(repo_path)
        return {"success": setup_ok, "message": setup_output, "repository": "microservices-go"}
    except Exception as e:
        return {"success": False, "message": f"Unexpected error: {str(e)}", "repository": "microservices-go"}


if __name__ == "__main__":
    import sys

    result = asyncio.run(main())
    print(f"Setup result: {result}")
    sys.exit(0 if result["success"] else 1)
