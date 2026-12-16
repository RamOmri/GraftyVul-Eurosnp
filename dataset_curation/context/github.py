from __future__ import annotations

import hashlib
import http.client
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

API = "https://api.github.com"
RAW = "https://raw.githubusercontent.com"
TIMEOUT = 60

MAX_FILE_BYTES = 512 * 1024

FETCH_ERRORS = (
    http.client.HTTPException,
    urllib.error.URLError,
    OSError,
    RuntimeError,
    KeyError,
    IndexError,
    json.JSONDecodeError,
)


def commit(cache_dir: Path, slug: str, sha: str) -> dict:
    return json.loads(get(cache_dir, f"{API}/repos/{slug}/commits/{sha}"))


def comparison(cache_dir: Path, slug: str, base: str, head: str) -> dict:
    return json.loads(get(cache_dir, f"{API}/repos/{slug}/compare/{base}...{head}"))


def tree(cache_dir: Path, slug: str, sha: str) -> list[str]:
    payload = json.loads(
        get(cache_dir, f"{API}/repos/{slug}/git/trees/{sha}?recursive=1")
    )
    return sorted(
        entry["path"]
        for entry in payload.get("tree") or []
        if entry.get("type") == "blob" and 0 < entry.get("size", 0) <= MAX_FILE_BYTES
    )


def read_file(cache_dir: Path, slug: str, sha: str, path: str) -> str:
    return get(cache_dir, f"{RAW}/{slug}/{sha}/{path}").decode(
        "utf-8", errors="replace"
    )


def changed_files(payload: dict, keep) -> list[str]:
    return [
        entry["filename"]
        for entry in payload.get("files") or []
        if entry.get("status") != "removed" and keep(entry["filename"])
    ]


def patch_of(payload: dict, paths: list[str]) -> str:
    wanted = set(paths)
    hunks = [
        f"{entry['filename']}\n{entry['patch']}"
        for entry in payload.get("files") or []
        if entry.get("filename") in wanted and entry.get("patch")
    ]
    return "\n\n".join(hunks)


def get(cache_dir: Path, url: str) -> bytes:
    cached = cache_dir / hashlib.sha256(url.encode()).hexdigest()
    if cached.exists():
        return cached.read_bytes()

    body = read_url(url)
    cache_dir.mkdir(parents=True, exist_ok=True)
    cached.write_bytes(body)
    return body


def read_url(url: str) -> bytes:
    headers = {
        "User-Agent": "dataset-curation",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read()
