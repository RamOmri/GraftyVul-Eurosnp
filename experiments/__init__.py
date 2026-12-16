"""Ablation and model experiments over the vuln injection pipeline."""

TARGET_REPOS: tuple[str, ...] = (
    "eshop-onweb",
    "express-ts-sqlite",
    "fastapi-realworld-example-app",
    "huginn",
    "microservices-go",
    "spring-support-portal",
)
"""TARGET_REPOS names each application that a run grafts into, as the GraftyVul pipeline's --target-repo and a folder of target-programs."""
