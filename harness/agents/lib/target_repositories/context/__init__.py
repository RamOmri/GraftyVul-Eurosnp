"""Repository context loading utilities."""

import json
from pathlib import Path
from typing import Any

from ..config import TargetRepo

_CONTEXT_DIR = Path(__file__).parent

_CONTEXT_FILES: dict[TargetRepo, str] = {
    TargetRepo.FASTAPI: "fastapi-realworld-example-app.json",
    TargetRepo.GO_MICROSERVICES: "microservices-go.json",
    TargetRepo.EXPRESS_TS: "express-ts-sqlite-context.json",
    TargetRepo.SPRING_SUPPORT_PORTAL: "spring-support-portal.json",
    TargetRepo.ESHOP_ONWEB: "eshop-onweb.json",
    TargetRepo.HUGINN: "huginn.json",
}


def load_repo_context(repo: TargetRepo) -> dict[str, Any]:
    """Load the repository context JSON for a given target repository."""
    if repo not in _CONTEXT_FILES:
        raise ValueError(f"No context file found for {repo.value}")

    context_file = _CONTEXT_DIR / _CONTEXT_FILES[repo]
    if not context_file.exists():
        raise FileNotFoundError(f"Context file not found: {context_file}")

    return json.loads(context_file.read_text())
