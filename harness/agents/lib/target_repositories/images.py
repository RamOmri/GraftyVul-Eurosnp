"""Name, build and find the per-target-repository images on this host.

Each image holds one target program from ``target-programs/<repo>/repo`` and the
harness files that ``image_files.txt`` lists. ``harness/Dockerfile.targetrepo``
builds it with the artefact root as the build context, and the build loads it
into the local Docker store. The image tag holds a content hash of the build
inputs, so a changed input gives a new tag. Nothing is pushed to a registry.

Usage, from the ``harness/`` folder:
``python -m agents.lib.target_repositories.images build --repo huginn``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from .config import TargetRepo

LOCAL_REPOSITORY = "graftyvul-target"
REPOS_DIR_ENV = "GRAFTYVUL_TARGET_PROGRAMS_DIR"

TAG_PREFIX = "targetrepo"
VERSION_LENGTH = 12

LABEL_TARGET_REPO = "org.graftyvul.target-repo"
LABEL_IMAGE_VERSION = "org.graftyvul.image-version"
LABEL_REPO_SOURCE = "org.graftyvul.repo-source-sha256"

TARGET_PROGRAMS_DIR = "target-programs"
DOCKERFILE_NAME = "Dockerfile.targetrepo"
DEPENDENCY_FILES = ("pyproject.toml", "uv.lock")
IMAGE_FILES_NAME = "image_files.txt"

_PACKAGE_DIR = Path(__file__).parent
_HARNESS_ROOT = _PACKAGE_DIR.parents[2]
_ARTEFACT_ROOT = _HARNESS_ROOT.parent


class ImageError(RuntimeError):
    pass


class ImageNotBuilt(ImageError):
    """The local Docker store holds no image for the target repository."""


def repos_dir() -> Path:
    configured = os.environ.get(REPOS_DIR_ENV, "").strip()
    if configured:
        return Path(configured)
    return _ARTEFACT_ROOT / TARGET_PROGRAMS_DIR


def repo_source_dir(repo: TargetRepo) -> Path:
    return repos_dir() / repo.value / "repo"


def dockerfile_path() -> Path:
    path = _HARNESS_ROOT / DOCKERFILE_NAME
    if not path.is_file():
        raise ImageError(f"cannot locate {path}; it is a hashed input and must be readable")
    return path


def in_git_work_tree(root: Path) -> bool:
    """Report whether git can list the files under ``root``."""
    if not root.is_dir():
        return False
    try:
        proc = _run(["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"], timeout=60)
    except OSError:
        return False
    return proc.stdout.strip() == "true"


def tracked_files(root: Path) -> list[Path]:
    """List the git-tracked files under ``root``.

    Inside a git work tree the file set comes from the git index rather than
    from a directory walk: a walk also picks up build output, ``__pycache__``
    and anything else the working copy happens to hold."""
    listing = _run(["git", "-C", str(root), "ls-files", "-z"], timeout=120)
    if listing.returncode != 0:
        raise ImageError(f"cannot list the git-tracked files under {root}: {listing.stderr.strip()[-400:]}")

    paths = sorted(root / name for name in listing.stdout.split("\0") if name)
    missing = [str(p) for p in paths if not p.is_file()]
    if missing:
        raise ImageError(f"hashed input is tracked by git but not readable: {', '.join(missing[:5])}")
    return paths


def walked_files(root: Path) -> list[Path]:
    """List the files under ``root`` by a directory walk, without Python bytecode.

    The walk lists the files outside a git work tree, such as an unpacked
    artefact archive."""
    return sorted(
        p
        for p in root.rglob("*")
        if p.is_file() and p.suffix not in (".pyc", ".pyo") and "__pycache__" not in p.parts
    )


def listed_files(root: Path) -> list[Path]:
    return tracked_files(root) if in_git_work_tree(root) else walked_files(root)


def image_files() -> list[str]:
    """The harness files the image copies, relative to the ``harness/`` folder.

    ``Dockerfile.targetrepo`` copies exactly the paths ``IMAGE_FILES_NAME``
    lists, so the image hash and the image contents read the same list."""
    return (_PACKAGE_DIR / IMAGE_FILES_NAME).read_text().split()


def scaffold_inputs() -> list[tuple[str, Path]]:
    """List the harness files the image bakes in, each with its hash label: the
    ``image_files`` paths relative to ``harness/``, plus ``pyproject.toml`` and
    ``uv.lock`` at the artefact root, which pin the venv the image installs."""
    labelled = [
        *((name, _HARNESS_ROOT / name) for name in image_files()),
        *((name, _ARTEFACT_ROOT / name) for name in DEPENDENCY_FILES),
    ]
    missing = [str(p) for _, p in labelled if not p.is_file()]
    if missing:
        raise ImageError(f"hashed input is missing: {', '.join(missing[:5])}")
    return labelled


def source_inputs(repo: TargetRepo) -> list[Path]:
    root = repo_source_dir(repo)
    if not root.is_dir():
        raise ImageError(f"target program {repo.value} is not at {root}")
    return listed_files(root)


def image_inputs(repo: TargetRepo) -> list[tuple[str, Path]]:
    labelled = scaffold_inputs()
    labelled.append((DOCKERFILE_NAME, dockerfile_path()))
    root = repo_source_dir(repo)
    labelled.extend((f"repo/{p.relative_to(root).as_posix()}", p) for p in source_inputs(repo))
    return sorted(labelled, key=lambda item: item[0])


def _digest(entries: list[tuple[str, Path]]) -> str:
    digest = hashlib.sha256()
    for label, path in entries:
        digest.update(label.encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def repo_source_sha256(repo: TargetRepo) -> str:
    root = repo_source_dir(repo)
    return _digest(
        sorted(
            ((p.relative_to(root).as_posix(), p) for p in source_inputs(repo)),
            key=lambda item: item[0],
        )
    )


def image_version(repo: TargetRepo) -> str:
    """The content hash of the build inputs of ``repo``'s image."""
    return _digest(image_inputs(repo))[:VERSION_LENGTH]


def image_tag(repo: TargetRepo) -> str:
    return f"{TAG_PREFIX}-{repo.value}-{image_version(repo)}"


def image_ref(repo: TargetRepo) -> str:
    return f"{LOCAL_REPOSITORY}:{image_tag(repo)}"


def _run(cmd: list[str], timeout: int = 900) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def _local_image_id(ref: str) -> str:
    """The image id of ``ref`` in the local Docker store, or "" when Docker does not hold it."""
    try:
        proc = _run(["docker", "image", "inspect", "--format", "{{.Id}}", ref], timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    return proc.stdout.strip() if proc.returncode == 0 else ""


def local_image(repo: TargetRepo) -> str:
    """The reference of ``repo``'s image when the local Docker store holds it, else ""."""
    try:
        ref = image_ref(repo)
    except (ImageError, OSError, subprocess.SubprocessError):
        return ""
    return ref if _local_image_id(ref) else ""


def resolve(repo: TargetRepo) -> dict[str, str]:
    """Describe ``repo``'s image in the local Docker store, or raise ImageNotBuilt."""
    ref = image_ref(repo)
    image_id = _local_image_id(ref)
    if not image_id:
        raise ImageNotBuilt(
            f"{ref} is not in the local Docker store; build it with "
            f"'python -m agents.lib.target_repositories.images build --repo {repo.value}'"
        )
    return {
        "repo": repo.value,
        "version": image_version(repo),
        "tag": image_tag(repo),
        "ref": ref,
        "image": ref,
        "digest": image_id,
    }


def build(repo: TargetRepo) -> dict[str, object]:
    """Build ``repo``'s image from ``Dockerfile.targetrepo`` and load it into the local Docker store."""
    version = image_version(repo)
    tag = image_tag(repo)
    ref = image_ref(repo)
    cmd = [
        "docker",
        "buildx",
        "build",
        "--target",
        repo.value,
        "--build-arg",
        f"TARGETREPO_VERSION={version}",
        "--build-arg",
        f"TARGETREPO_SOURCE_SHA256={repo_source_sha256(repo)}",
        "--file",
        str(dockerfile_path()),
        "-t",
        ref,
        "--load",
        str(_ARTEFACT_ROOT),
    ]
    proc = _run(cmd, timeout=5400)
    if proc.returncode != 0:
        raise ImageError(f"building {tag} failed: {proc.stderr[-2000:]}")
    return {"repo": repo.value, "tag": tag, "ref": ref, "version": version}


def _repos(selected: str | None) -> list[TargetRepo]:
    if not selected:
        return list(TargetRepo)
    return [TargetRepo(name) for name in selected.split(",")]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="target-repo-images",
        description="Name, find or build the per-target-repository images in the local Docker store.",
    )
    parser.add_argument("action", choices=["version", "tag", "ref", "resolve", "build"])
    parser.add_argument(
        "--repo", default=None, help="comma-separated target repositories; all six when left out"
    )
    args = parser.parse_args(argv)

    out: list[object] = []
    try:
        for repo in _repos(args.repo):
            if args.action == "version":
                out.append({"repo": repo.value, "version": image_version(repo)})
            elif args.action == "tag":
                out.append({"repo": repo.value, "tag": image_tag(repo)})
            elif args.action == "ref":
                out.append({"repo": repo.value, "ref": image_ref(repo)})
            elif args.action == "resolve":
                out.append(resolve(repo))
            else:
                out.append(build(repo))
    except ImageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
