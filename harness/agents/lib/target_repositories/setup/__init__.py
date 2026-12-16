"""Setup runner for target repositories."""

import os
import shutil
from collections.abc import Callable
from pathlib import Path

from ..config import TargetRepo
from ..harness import stamp
from .eshop_onweb import main as eshop_onweb
from .express_ts_sqlite import main as express_ts_sqlite
from .fastapi_realworld_example_app import main as fastapi_realworld_example_app
from .huginn import main as huginn
from .microservices_go import main as microservices_go
from .spring_support_portal import main as spring_support_portal

_SETUP_MAP: dict[TargetRepo, Callable] = {
    TargetRepo.FASTAPI: fastapi_realworld_example_app,
    TargetRepo.GO_MICROSERVICES: microservices_go,
    TargetRepo.EXPRESS_TS: express_ts_sqlite,
    TargetRepo.SPRING_SUPPORT_PORTAL: spring_support_portal,
    TargetRepo.ESHOP_ONWEB: eshop_onweb,
    TargetRepo.HUGINN: huginn,
}

_SETUP_SCRIPT_NAMES: dict[TargetRepo, str] = {
    TargetRepo.FASTAPI: "fastapi_realworld_example_app.py",
    TargetRepo.GO_MICROSERVICES: "microservices_go.py",
    TargetRepo.EXPRESS_TS: "express_ts_sqlite.py",
    TargetRepo.SPRING_SUPPORT_PORTAL: "spring_support_portal.py",
    TargetRepo.ESHOP_ONWEB: "eshop_onweb.py",
    TargetRepo.HUGINN: "huginn.py",
}

_SEED_SCRIPT_NAMES: dict[TargetRepo, str] = {
    TargetRepo.GO_MICROSERVICES: "seed_microservices.sh",
    TargetRepo.SPRING_SUPPORT_PORTAL: "seed_spring_support_portal.sh",
    TargetRepo.ESHOP_ONWEB: "seed_eshop_onweb.sh",
}


def get_repo_setup(repo: TargetRepo) -> Callable:
    """Returns the setup function for a given target repository."""
    if repo not in _SETUP_MAP:
        raise ValueError(f"No setup function found for {repo.value}")
    return _SETUP_MAP[repo]


def copy_setup_scripts(target_repo: TargetRepo, dest_dir: Path) -> bool:
    """
    Copy the setup script and helpers to a destination directory.

    Copies the repo-specific setup script as 'setup.py' and the helpers.py file,
    modifying imports to work as standalone scripts.

    Args:
        target_repo: The target repository enum
        dest_dir: Destination directory to copy scripts to

    Returns:
        True if successful, False otherwise.
    """
    setup_script_name = _SETUP_SCRIPT_NAMES.get(target_repo)
    if not setup_script_name:
        print(f"⚠️ No setup script mapping for {target_repo}")
        return False

    # Find the setup scripts directory (same directory as this file)
    setup_dir = Path(__file__).parent

    source_script = setup_dir / setup_script_name
    helpers_script = setup_dir / "helpers.py"

    if not source_script.exists():
        print(f"⚠️ Setup script not found: {source_script}")
        return False

    # Copy helpers.py first
    if helpers_script.exists():
        shutil.copy2(helpers_script, dest_dir / "helpers.py")
        print(f"📋 Copied helpers.py to {dest_dir}")

    # Copy and modify the setup script to use local import
    setup_content = source_script.read_text()
    # Rewrite relative imports so the script works standalone in the test case
    # dir (no package context). Mirror copy_setup_runner.
    setup_content = setup_content.replace("from .helpers import", "from helpers import")
    setup_content = setup_content.replace("from ..config import", "from config import")

    dest_script = dest_dir / "setup.py"
    dest_script.write_text(stamp(setup_content))
    os.chmod(dest_script, 0o755)
    print(f"📋 Copied {setup_script_name} as setup.py to {dest_dir}")

    seed_name = _SEED_SCRIPT_NAMES.get(target_repo)
    if seed_name:
        shutil.copy2(setup_dir / seed_name, dest_dir / seed_name)
        os.chmod(dest_dir / seed_name, 0o755)
        print(f"📋 Copied {seed_name} to {dest_dir}")

    return True


def copy_setup_runner(dest_dir: Path) -> bool:
    """Copy run_setup.py (runner that takes target_repo and runs setup) into dest_dir.

    Rewrites relative imports so the script works when run from dest_dir:
    - from ..config import TargetRepo -> from config import TargetRepo
    - from ..setup import get_repo_setup -> local stub that imports the copied setup.py
    """
    setup_dir = Path(__file__).parent
    source = setup_dir / "run_setup.py"
    if not source.exists():
        return False
    config_source = setup_dir.parent / "config.py"
    dest_dir = Path(dest_dir)
    if config_source.exists():
        (dest_dir / "config.py").write_text(stamp(config_source.read_text()))
        print(f"📋 Copied config.py to {dest_dir}")

    content = source.read_text()
    content = content.replace("from ..config import TargetRepo", "from config import TargetRepo")
    content = content.replace(
        "from ..setup import get_repo_setup",
        "def get_repo_setup(repo):\n    import setup\n    return setup.main\n",
    )
    dest = dest_dir / "run_setup.py"
    dest.write_text(content + "\n")
    os.chmod(dest, 0o755)
    print(f"📋 Copied run_setup.py to {dest_dir}")
    return True
