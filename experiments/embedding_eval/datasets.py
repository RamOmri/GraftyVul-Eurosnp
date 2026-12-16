"""The items of the four datasets, and the rule that marks a pair of items as related."""

from __future__ import annotations

import json
from pathlib import Path, PurePath

from semantic_embedding.clones import UNSAFE

PROJECT_DIR = Path(__file__).resolve().parents[2]
DATA = PROJECT_DIR / "data"
SEMANTIC = DATA / "semantic-embeddings"
MAX_CODE_CHARS = 16000
BCB_LABEL_FILES = ("train.txt", "valid.txt", "test.txt")


def cwe_items(dataset: str) -> list[dict]:
    """cwe_items returns the code contexts of a CWE dataset, each with its CWE, code and summary."""
    items = []
    for context_file in sorted((DATA / "code-contexts").glob(f"{dataset}-*.json")):
        context = json.loads(context_file.read_text())

        folder = SEMANTIC / "summaries" / context_file.stem
        vulnerability = (folder / "vulnerability.txt").read_text().strip()
        mechanism = (folder / "mechanism.txt").read_text().strip()

        items.append(
            {
                "id": context_file.stem,
                "cwe": context["cwe"],
                "code": context_code(context),
                "summary": vulnerability + "\n" + mechanism,
                "embedding_files": {
                    "code": folder / "embeddings.code.json",
                    "summary": folder / "embeddings.vulnerability-mechanism.json",
                },
            }
        )
    return items


def context_code(context: dict) -> str:
    """context_code returns the code blocks of a code context joined by a blank line, cut at MAX_CODE_CHARS."""
    code_parts = []
    for block in context["code_blocks"]:
        code_parts.append(block.get("code_text") or "")
    return "\n\n".join(code_parts)[:MAX_CODE_CHARS]


def clone_items(dataset: str) -> list[dict]:
    """clone_items returns each distinct fragment of the clone pairs, with its language, code and summary."""
    clones_file = DATA / "datasets" / dataset / "clones.json"
    fragments = {}
    for pair in json.loads(clones_file.read_text())["clones"]:
        pair_folder = SEMANTIC / "clones" / dataset / UNSAFE.sub("_", pair["id"])
        for side, fragment in zip(("first", "second"), pair["pair"], strict=True):
            folder = pair_folder / side
            fragments[fragment["id"]] = {
                "id": fragment["id"],
                "language": fragment["language"],
                "code": fragment["function"][:MAX_CODE_CHARS],
                "summary": (folder / "feature.txt").read_text().strip(),
                "embedding_files": {
                    "code": folder / "embeddings.code.json",
                    "summary": folder / "embeddings.feature.json",
                },
            }
    return sorted(fragments.values(), key=lambda item: item["id"])


def scored_pairs(dataset: str, items: list[dict]) -> list[tuple[int, int, bool]]:
    """scored_pairs returns (first index, second index, related) for every pair of items that gets a score."""
    labels = {}
    if dataset == "bcb":
        labels = bcb_labels()

    pairs = []
    for first in range(len(items)):
        for second in range(first + 1, len(items)):
            related = is_related(dataset, items[first], items[second], labels)
            if related is not None:
                pairs.append((first, second, related))
    return pairs


def is_related(dataset: str, first: dict, second: dict, bcb_labels: dict[frozenset[str], bool]) -> bool | None:
    """is_related returns whether two items are related, or None for a pair that gets no score.

    A BCB pair gets a score only when a CodeXGLUE label file lists it, and a CLCDSA pair only across two languages.
    """
    if dataset == "bcb":
        return bcb_labels.get(frozenset((first["id"], second["id"])))
    if dataset == "clcdsa":
        if first["language"] == second["language"]:
            return None
        return PurePath(first["id"]).parent == PurePath(second["id"]).parent
    return first["cwe"] == second["cwe"]


def bcb_labels() -> dict[frozenset[str], bool]:
    """bcb_labels returns each pair of BCB function ids in a CodeXGLUE label file, and whether its label is clone."""
    labels = {}
    for file_name in BCB_LABEL_FILES:
        label_file = DATA / "datasets" / "bcb" / "codexglue" / file_name
        for line in label_file.read_text().splitlines():
            first, second, label = line.split()
            labels[frozenset((first, second))] = label == "1"
    return labels
