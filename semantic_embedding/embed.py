"""Embed every summary's descriptors as one text and save the vectors beside it.

Each summary directory under the root that holds the three descriptor files gets
an embeddings file holding the joined text, its hash and one vector per method:
TF-IDF fitted on every summary found, and three embedding models reached through
OpenRouter. --descriptors picks which descriptors are joined: all three, the
feature alone, or the vulnerability and the mechanism. Each choice has its own
file. A model vector is reused while the text and the model stay the same.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

from llm.openrouter import api_key

from .prompts import TASKS

PROJECT_DIR = Path(__file__).resolve().parents[1]
DEFAULT_ROOT = PROJECT_DIR / "data" / "semantic-embeddings"
FILE_NAME = "embeddings.json"
COST_LOG = "embedding-costs.jsonl"

ALL = "all"
DESCRIPTORS = {
    ALL: tuple(TASKS),
    "feature": ("feature",),
    "mechanism": ("mechanism",),
    "vulnerability": ("vulnerability",),
    "vulnerability-mechanism": ("vulnerability", "mechanism"),
}

TFIDF = "tfidf"
MODELS = {
    "cohere": "cohere/embed-5-pro",
    "titan": "amazon/titan-embed-text-v2",
    "qwen": "qwen/qwen3-embedding-8b",
}
METHODS = (TFIDF, *MODELS)

OPENROUTER_URL = "https://openrouter.ai/api/v1/embeddings"
BATCH = 32
TIMEOUT = 120
ATTEMPTS = 3
RETRY_SECONDS = 5
TOKEN = re.compile(r"(?u)\b\w\w+\b")


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)

    directories = summary_dirs(Path(arguments.root))
    if not directories:
        print(f"embed: no summary under {arguments.root}", file=sys.stderr)
        return 1

    tasks = DESCRIPTORS[arguments.descriptors]
    name = file_name(arguments.descriptors)
    records = [
        record_for(directory / name, combined(directory, tasks), arguments.force)
        for directory in directories
    ]
    print(
        f"embedding the {arguments.descriptors} descriptors of {len(records)} "
        f"summaries under {arguments.root} into {name}"
    )

    for vector, record in zip(
        tfidf([r["text"] for r in records]), records, strict=True
    ):
        record["embeddings"][TFIDF] = {
            "model": f"{TFIDF} fitted on {len(records)} summaries",
            "vector": vector,
        }
    save(directories, records, name)

    total = 0.0
    for method, model in MODELS.items():
        try:
            fetched, billed = embed_missing(method, model, records)
        except (OSError, RuntimeError, urllib.error.URLError) as error:
            print(f"{method} failed: {error}", file=sys.stderr)
            return 1
        save(directories, records, name)
        log_cost(
            Path(arguments.root), arguments.descriptors, method, model, fetched, billed
        )
        total += billed
        print(
            f"{method} ({model}): {fetched} embedded, {len(records) - fetched} reused, "
            f"${billed:.4f} billed"
        )

    print(f"OpenRouter billed ${total:.4f} for this run")
    return 0


def log_cost(
    root: Path, descriptors: str, method: str, model: str, texts: int, billed: float
) -> None:
    """Append what OpenRouter billed for one model in this run to root/embedding-costs.jsonl."""
    if not texts:
        return
    line = {
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "descriptors": descriptors,
        "method": method,
        "model": model,
        "texts": texts,
        "billed_usd": round(billed, 6),
    }
    with (root / COST_LOG).open("a") as out:
        out.write(json.dumps(line) + "\n")


def summary_dirs(root: Path) -> list[Path]:
    """Every directory under root that holds all three descriptor files."""
    return sorted(
        path.parent
        for path in root.rglob(f"{next(iter(TASKS))}.txt")
        if all((path.parent / f"{task}.txt").is_file() for task in TASKS)
    )


def file_name(descriptors: str) -> str:
    """embeddings.json for all three descriptors, embeddings.<choice>.json otherwise."""
    if descriptors not in DESCRIPTORS:
        raise RuntimeError(
            f"no descriptor choice {descriptors!r}: the choices are {', '.join(DESCRIPTORS)}"
        )
    return FILE_NAME if descriptors == ALL else f"embeddings.{descriptors}.json"


def combined(directory: Path, tasks: tuple[str, ...] = DESCRIPTORS[ALL]) -> str:
    """The chosen descriptors joined in task order, one sentence per line."""
    return "\n".join((directory / f"{task}.txt").read_text().strip() for task in tasks)


def record_for(path: Path, text: str, force: bool) -> dict:
    digest = hashlib.sha256(text.encode()).hexdigest()
    saved = {} if force else read_saved(path)
    kept = saved.get("embeddings") if saved.get("text_sha256") == digest else None
    return {"text": text, "text_sha256": digest, "embeddings": dict(kept or {})}


def read_saved(path: Path) -> dict:
    try:
        saved = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return {}
    return saved if isinstance(saved, dict) else {}


def save(directories: list[Path], records: list[dict], name: str = FILE_NAME) -> None:
    for directory, record in zip(directories, records, strict=True):
        (directory / name).write_text(json.dumps(record) + "\n")


def tfidf(texts: list[str]) -> list[dict[str, float]]:
    """L2 normalised TF-IDF vectors with raw term counts and smoothed IDF.

    The settings match scikit-learn's TfidfVectorizer defaults: lower case, tokens
    of two or more word characters, idf = ln((1 + n) / (1 + df)) + 1.
    """
    counts = [Counter(TOKEN.findall(text.lower())) for text in texts]
    document_frequency = Counter(term for count in counts for term in count)
    total = len(counts)
    idf = {
        term: math.log((1 + total) / (1 + frequency)) + 1
        for term, frequency in document_frequency.items()
    }

    vectors = []
    for count in counts:
        weights = {term: tally * idf[term] for term, tally in count.items()}
        norm = math.sqrt(sum(weight * weight for weight in weights.values())) or 1.0
        vectors.append(
            {term: weight / norm for term, weight in sorted(weights.items())}
        )
    return vectors


def embed_missing(method: str, model: str, records: list[dict]) -> tuple[int, float]:
    """Fill in the method's vector on every record that lacks one for this model.

    Returns how many records were embedded and the USD OpenRouter billed for them.
    """
    missing = [
        record
        for record in records
        if (record["embeddings"].get(method) or {}).get("model") != model
    ]
    billed = 0.0
    for start in range(0, len(missing), BATCH):
        batch = missing[start : start + BATCH]
        vectors, cost = embed_texts(model, [record["text"] for record in batch])
        billed += cost
        for record, vector in zip(batch, vectors, strict=True):
            record["embeddings"][method] = {"model": model, "vector": vector}
    return len(missing), billed


def embed_texts(model: str, texts: list[str]) -> tuple[list[list[float]], float]:
    """The model's vector for each text, in the order given, and the USD OpenRouter billed for them."""
    request = urllib.request.Request(
        OPENROUTER_URL,
        data=json.dumps({"model": model, "input": texts}).encode(),
        headers={
            "Authorization": f"Bearer {api_key()}",
            "Content-Type": "application/json",
        },
    )
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                payload = json.load(response)

            rows = payload.get("data") if isinstance(payload, dict) else None
            if not isinstance(rows, list) or len(rows) != len(texts):
                raise RuntimeError(
                    f"{model} answered {len(rows or [])} embeddings for {len(texts)} texts: "
                    f"{json.dumps(payload)[:300]}"
                )
            by_index = {row.get("index"): row.get("embedding") for row in rows}
            if sorted(by_index, key=str) != sorted(range(len(texts)), key=str):
                raise RuntimeError(
                    f"{model} answered indices {sorted(by_index, key=str)}"
                )
            cost = float((payload.get("usage") or {}).get("cost") or 0)
            return [by_index[index] for index in range(len(texts))], cost
        except (OSError, RuntimeError, ValueError) as error:
            if attempt == ATTEMPTS:
                raise RuntimeError(
                    f"{model} failed {ATTEMPTS} times: {error}"
                ) from error
            time.sleep(RETRY_SECONDS * attempt)
    raise AssertionError("unreachable")


def cosine(left: dict | list, right: dict | list) -> float:
    """Cosine similarity of two dense vectors, or of two sparse term weight maps."""
    if isinstance(left, dict) and isinstance(right, dict):
        dot = sum(weight * right.get(term, 0.0) for term, weight in left.items())
        sizes = [math.sqrt(sum(w * w for w in side.values())) for side in (left, right)]
    elif isinstance(left, list) and isinstance(right, list):
        dot = sum(a * b for a, b in zip(left, right, strict=True))
        sizes = [math.sqrt(sum(v * v for v in side)) for side in (left, right)]
    else:
        raise TypeError("cosine needs two term weight maps or two lists")
    return dot / (sizes[0] * sizes[1]) if sizes[0] and sizes[1] else 0.0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="semantic-embedding-embed",
        description="Embed the combined descriptors of every summary under a root",
    )
    parser.add_argument(
        "--root",
        default=str(DEFAULT_ROOT),
        help="searched for summary directories; TF-IDF is fitted on all of them",
    )
    parser.add_argument(
        "--descriptors",
        choices=list(DESCRIPTORS),
        default=ALL,
        help="which descriptors to join and embed; each choice is saved to its own file",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="embed every summary again instead of reusing saved vectors",
    )
    return parser


if __name__ == "__main__":
    raise SystemExit(main())
