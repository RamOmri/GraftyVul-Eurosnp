"""Test runner for target repositories."""

import os
import re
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

_TEST_MAP: dict[TargetRepo, Callable] = {
    TargetRepo.FASTAPI: fastapi_realworld_example_app,
    TargetRepo.GO_MICROSERVICES: microservices_go,
    TargetRepo.EXPRESS_TS: express_ts_sqlite,
    TargetRepo.SPRING_SUPPORT_PORTAL: spring_support_portal,
    TargetRepo.ESHOP_ONWEB: eshop_onweb,
    TargetRepo.HUGINN: huginn,
}

_TEST_SCRIPT_NAMES: dict[TargetRepo, str] = {
    TargetRepo.FASTAPI: "fastapi_realworld_example_app.py",
    TargetRepo.GO_MICROSERVICES: "microservices_go.py",
    TargetRepo.EXPRESS_TS: "express_ts_sqlite.py",
    TargetRepo.SPRING_SUPPORT_PORTAL: "spring_support_portal.py",
    TargetRepo.ESHOP_ONWEB: "eshop_onweb.py",
    TargetRepo.HUGINN: "huginn.py",
}


def get_test_function(repo: TargetRepo | str) -> Callable:
    """Returns the test function for a given target repository."""
    # Support both TargetRepo enum and string for backwards compatibility
    if isinstance(repo, str):
        repo_map = {
            "fastapi-realworld-example-app": TargetRepo.FASTAPI,
            "microservices-go": TargetRepo.GO_MICROSERVICES,
            "express-ts-sqlite": TargetRepo.EXPRESS_TS,
            "spring-support-portal": TargetRepo.SPRING_SUPPORT_PORTAL,
            "eshop-onweb": TargetRepo.ESHOP_ONWEB,
            "huginn": TargetRepo.HUGINN,
        }
        if repo not in repo_map:
            raise ValueError(f"No test function found for {repo}")
        repo = repo_map[repo]

    if repo not in _TEST_MAP:
        raise ValueError(f"No test function found for {repo.value}")
    return _TEST_MAP[repo]


def copy_test_scripts(target_repo: TargetRepo, dest_dir: Path) -> bool:
    """Copy the per-repo test runner script as 'testing.py' into dest_dir."""
    name = _TEST_SCRIPT_NAMES.get(target_repo)
    if not name:
        return False
    source = Path(__file__).parent / name
    if not source.exists():
        return False
    # Rewrite relative imports so the runner works standalone in the test-case
    # dir (no package context). The copied setup module is staged as top-level
    # `setup.py`, so `from ..setup.<repo> import X` becomes `from setup import X`
    # (mirrors copy_setup_scripts / copy_test_runner). The shared output cap is
    # staged as top-level `output.py` below, so `from ..output import X` becomes
    # `from output import X`; without this rewrite the flat testing.py raises
    # "attempted relative import with no known parent package".
    content = re.sub(r"from \.\.setup\.\w+ import ", "from setup import ", source.read_text())
    content = content.replace("from ..output import ", "from output import ")
    dest = Path(dest_dir) / "testing.py"
    dest.write_text(stamp(content))
    os.chmod(dest, 0o755)  # noqa: S103  -- staged scaffold must be executable

    # output.py is stdlib-only with no relative imports of its own, so a flat copy resolves.
    staged = Path(dest_dir) / "output.py"
    staged.write_text((Path(__file__).parent.parent / "output.py").read_text())
    os.chmod(staged, 0o755)  # noqa: S103  -- staged scaffold must be executable
    return True


def copy_test_runner(dest_dir: Path) -> bool:
    """Copy run_tests.py runner into dest_dir, rewriting relative imports so it
    works standalone (mirrors copy_setup_runner)."""
    source = Path(__file__).parent / "run_tests.py"
    if not source.exists():
        return False
    content = source.read_text()
    content = content.replace("from ..config import TargetRepo", "from config import TargetRepo")
    content = content.replace(
        "from . import get_test_function",
        "def get_test_function(repo):\n    import testing\n    return testing.main\n",
    )
    dest = Path(dest_dir) / "run_tests.py"
    dest.write_text(content + "\n")
    os.chmod(dest, 0o755)  # noqa: S103  -- staged scaffold must be executable
    return True
