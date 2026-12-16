from __future__ import annotations

import json
from pathlib import Path

MAX_BLOCK_CHARS = 20000
MAX_TOTAL_CHARS = 120000


def load(contexts_dir: Path, sample_id: str) -> dict:
    path = contexts_dir / f"{sample_id}.json"
    try:
        return json.loads(path.read_text())
    except OSError as error:
        raise RuntimeError(f"no code context for {sample_id}: {error}") from error
    except json.JSONDecodeError as error:
        raise RuntimeError(f"{path} is not valid JSON: {error}") from error


def sample_ids(contexts_dir: Path) -> list[str]:
    return sorted(path.stem for path in contexts_dir.glob("*.json"))


def format_sample(doc: dict) -> str:
    parts = []

    narrative = without_title(doc.get("summary") or "")
    if narrative:
        parts.append(
            "## What the feature does, and the patch that repairs it\n\n" + narrative
        )

    flow = (doc.get("data_flow") or "").strip()
    if flow:
        parts.append("## The data flow to the dangerous operation\n\n" + flow)

    clone = doc.get("repo_clone_info") or {}
    sink = f"{clone.get('file_path', '')}:{clone.get('start_line', '')}"
    if sink.strip(":"):
        parts.append("## The dangerous operation sits at\n\n" + sink)

    for block in doc.get("code_blocks") or []:
        body = (block.get("code_text") or "")[:MAX_BLOCK_CHARS]
        parts.append(f"## The file {block.get('file_path', '')}\n\n{body}")

    return "\n\n".join(parts)[:MAX_TOTAL_CHARS]


def without_title(summary: str) -> str:
    lines = summary.split("\n")
    return "\n".join(lines[1:]).strip() if len(lines) > 1 else summary.strip()
