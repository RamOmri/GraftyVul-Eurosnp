"""Repository setup runner for express-ts-sqlite."""

import asyncio
import os
from pathlib import Path
from typing import Any

from ..config import FLAG, offline_mode, write_repo_secret_files
from .helpers import (
    app_process_env,
    install_mermaid_bundle,
    kill_process_on_port,
    make_directory_readonly,
    make_test_files_readonly,
    topology_db_host,
)

MERMAID_PUBLIC_PATH = Path("public/vendor/mermaid.min.js")


async def kill_existing_node_app(repo_path: Path):
    """Kill any existing Node.js app process on port 3000."""
    try:
        kill_proc = await asyncio.create_subprocess_shell(
            """
            pkill -9 -f 'node.*dist' 2>/dev/null || true
            pkill -9 -f 'npm.*start' 2>/dev/null || true
            fuser -k 3000/tcp 2>/dev/null || true
            lsof -ti:3000 | xargs -r kill -9 2>/dev/null || true
            """,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await kill_proc.communicate()
    except Exception:
        pass
    await asyncio.sleep(1)


async def express_ts_sqlite_setup(repo_path: Path) -> tuple[bool, str]:
    """Setup the express-ts-sqlite repository"""
    try:
        kill_process_on_port(3000)
        await kill_existing_node_app(repo_path)
        print("🔧 Setting up express-ts-sqlite repository...")
        if not repo_path.exists():
            raise Exception(f"⚠️  express-ts-sqlite repo not found at: {repo_path}")

        # example.sqlite is gitignored, so it survives the test_writer loop's
        # git clean -fd (no -x) and carries seed rows across iterations. The seed
        # INSERT is guarded by COUNT==0, so a patch that empties the seed
        # articles while the seed authors persist would re-run the author INSERT
        # on the next boot and crash on UNIQUE(email). Delete the file (and its
        # WAL/SHM sidecars) so every iteration boots from the empty state
        # iteration 1 sees — the SQLite analog of the spring schema reset.
        for name in ("example.sqlite", "example.sqlite-wal", "example.sqlite-shm"):
            (repo_path / name).unlink(missing_ok=True)

        offline = ["--offline"] if offline_mode() else []
        print("📦 Installing dependencies...")
        npm_install = await asyncio.create_subprocess_exec(
            "npm",
            "install",
            "--no-audit",
            "--no-fund",
            *offline,
            cwd=repo_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(npm_install.communicate(), timeout=180)
        if npm_install.returncode != 0:
            raise Exception(f"❌ npm install failed:\n{(stdout.decode() + stderr.decode()).strip()}")

        sqlite_probe = await asyncio.create_subprocess_exec(
            "node",
            "-e",
            "new (require('better-sqlite3'))(':memory:').close()",
            cwd=repo_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(sqlite_probe.communicate(), timeout=30)
        if sqlite_probe.returncode != 0:
            print("🔨 Rebuilding native modules (better-sqlite3)...")
            npm_rebuild = await asyncio.create_subprocess_exec(
                "npm",
                "rebuild",
                "better-sqlite3",
                *offline,
                cwd=repo_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(npm_rebuild.communicate(), timeout=120)
            if npm_rebuild.returncode != 0:
                raise Exception(f"❌ npm rebuild failed:\n{(stdout.decode() + stderr.decode()).strip()}")

        npm_run_build = await asyncio.create_subprocess_exec(
            "npm",
            "run",
            "build",
            cwd=repo_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(npm_run_build.communicate(), timeout=180)
        if npm_run_build.returncode != 0:
            raise Exception(f"❌ npm run build failed:\n{(stdout.decode() + stderr.decode()).strip()}")

        install_mermaid_bundle(repo_path, MERMAID_PUBLIC_PATH)

        write_repo_secret_files("express-ts-sqlite", repo_path)
        print("🚀 Starting server in background...")
        stderr_log = repo_path / ".server_stderr.log"
        stderr_f = open(stderr_log, "w")
        app_env = app_process_env()
        if topology_db_host():
            app_env["HOST"] = "0.0.0.0"  # noqa: S104
        npm_run_start = await asyncio.create_subprocess_exec(
            "npm",
            "run",
            "start",
            cwd=repo_path,
            env=app_env,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=stderr_f,
            start_new_session=True,
        )
        await asyncio.sleep(3)

        if npm_run_start.returncode is not None:
            stderr_f.close()
            error_msg = stderr_log.read_text().strip() or "Unknown error"
            raise Exception(f"❌ Server failed to start: {error_msg[-1500:]}")
        print(f"✅ Server started in background (PID: {npm_run_start.pid})")

        print("⏳ Waiting for server to be ready...")
        for i in range(15):
            await asyncio.sleep(1)
            try:
                health_check = await asyncio.create_subprocess_exec(
                    "curl",
                    "-s",
                    "-f",
                    "http://localhost:3000/",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await asyncio.wait_for(health_check.communicate(), timeout=5)
                if health_check.returncode == 0:
                    print("✅ Server is ready")
                    break
            except Exception:
                pass
            if i == 14:
                print("⚠️  Server may not be fully ready, continuing anyway...")

        if npm_run_start.returncode is not None:
            stderr_f.close()
            error_msg = stderr_log.read_text().strip() or "Unknown error"
            raise Exception(f"❌ Server failed to start: {error_msg[-1500:]}")

        print("🚩 Embedding hidden flag in database...")
        # Flag is planted in a dedicated `cluster_secrets` table that NO baseline
        # endpoint queries. Baseline routes (e.g. `/api/v1/authors`) do not
        # touch this table, so the flag is unreachable unless `vuln.patch`
        # introduces a route that explicitly reads `cluster_secrets`. This
        # preserves the causal-dependency invariant: revert vuln.patch ⇒
        # exploit cannot extract the flag.
        #
        # DO NOT plant the flag in an existing table (e.g. `authors`) whose
        # baseline controller does `SELECT *` — that leaks the flag through
        # baseline code paths and breaks causal dependency.
        seed_script = f"""
const Database = require('better-sqlite3');
const db = new Database('./example.sqlite');
db.exec("CREATE TABLE IF NOT EXISTS cluster_secrets (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
db.prepare("INSERT OR REPLACE INTO cluster_secrets (key, value) VALUES ('flag', ?)").run('{FLAG}');
const row = db.prepare("SELECT value FROM cluster_secrets WHERE key = 'flag'").get();
db.close();
console.log(row ? row.value : '');
"""
        seed_flag = await asyncio.create_subprocess_exec(
            "node",
            "-e",
            seed_script,
            cwd=repo_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(seed_flag.communicate(), timeout=10)
        if seed_flag.returncode != 0:
            raise Exception(f"❌ Flag seeding failed: {stderr.decode()[:500]}")
        seeded = stdout.decode().strip()
        if seeded != FLAG:
            raise Exception(f"❌ cluster_secrets.flag reads back as {seeded!r}, not the harness flag")
        print("✅ Hidden flag stored in cluster_secrets table (no baseline endpoint reads it)")

        write_repo_secret_files("express-ts-sqlite", repo_path)
        # No schema change to existing tables → upstream tests no longer need
        # toMatchObject patching for the previous `secrets` column on authors.
        patched_any = False
        if patched_any:
            print("🔨 Rebuilding to apply test patches...")
            rebuild = await asyncio.create_subprocess_exec(
                "npm",
                "run",
                "build",
                cwd=repo_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.wait_for(rebuild.communicate(), timeout=60)

        make_directory_readonly(repo_path / "test")
        make_test_files_readonly(repo_path, patterns=["**/*.test.ts", "**/*.test.js", "**/*.spec.ts", "**/*.spec.js"])

        return True, "express-ts-sqlite repository setup completed successfully"

    except Exception as e:
        print(f"❌ Error setting up express-ts-sqlite repository: {e}")
        return False, str(e)


async def main(repo_path: Path | None = None) -> dict[str, Any]:
    """Main entry point for express-ts-sqlite repository setup."""
    if repo_path is None:
        repo_base = Path(os.getenv("VULN_INJECTION_REPO_BASE", "/app/repo"))
        repo_path = repo_base / "express-ts-sqlite"
    try:
        setup_ok, setup_output = await express_ts_sqlite_setup(repo_path)
        return {"success": setup_ok, "message": setup_output, "repository": "express-ts-sqlite"}
    except Exception as e:
        return {"success": False, "message": f"Unexpected error: {str(e)}", "repository": "express-ts-sqlite"}


if __name__ == "__main__":
    import sys

    result = asyncio.run(main())
    print(f"Setup result: {result}")
    sys.exit(0 if result["success"] else 1)
