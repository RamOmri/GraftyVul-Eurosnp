from __future__ import annotations

import json
from pathlib import Path

from . import llm
from .prompts import TASKS, build_all_prompt

OUTPUT_DIR_NAME = "semantic-embeddings"
ATTEMPTS = 3


def describe(
    feature: str,
    model: str = llm.MODEL,
    ask=llm.ask,
    build=build_all_prompt,
    tasks: tuple[str, ...] = tuple(TASKS),
) -> dict[str, list[str]]:
    """The sentences per task that the model gives for the prompt build makes of feature."""
    prompt = build(feature)
    for attempt in range(1, ATTEMPTS + 1):
        try:
            payload = parse_payload(ask(prompt, model))
            return {task: parse_description(task, payload.get(task)) for task in tasks}
        except RuntimeError:
            if attempt == ATTEMPTS:
                raise
    raise AssertionError("unreachable")


def parse_payload(answer: str) -> dict:
    start = answer.find("{")
    end = answer.rfind("}")
    if start < 0 or end <= start:
        raise RuntimeError("the answer holds no JSON object")

    try:
        payload = json.loads(answer[start : end + 1])
    except json.JSONDecodeError as error:
        raise RuntimeError(f"the answer is not valid JSON: {error}") from error

    if not isinstance(payload, dict):
        raise RuntimeError("the answer is not a JSON object")
    return payload


def parse_description(task: str, described: object) -> list[str]:
    if isinstance(described, dict):
        described = described.get("description")
    if not isinstance(described, list):
        raise RuntimeError(f"the answer names no sentence list for {task}")

    sentences = [item.strip() for item in described if isinstance(item, str)]
    sentences = [sentence for sentence in sentences if sentence]
    if not sentences:
        raise RuntimeError(f"the {task} answer holds no sentence")
    return sentences


def write(root: Path, sample_id: str, described: dict[str, list[str]]) -> list[Path]:
    directory = sample_dir(root, sample_id)
    directory.mkdir(parents=True, exist_ok=True)

    written = []
    for task, sentences in described.items():
        path = directory / f"{task}.txt"
        path.write_text("\n".join(sentences) + "\n")
        written.append(path)
    return written


def sample_dir(root: Path, sample_id: str) -> Path:
    name = sample_id.strip()
    if not name or name != Path(name).name or name in {".", ".."}:
        raise RuntimeError(f"{sample_id!r} is not a usable sample id")
    return root / name
