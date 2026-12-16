"""How close each ablation arm's samples stay to their source finding.

For every accepted sample, the cosine similarity between the embedding of its
summary and the embedding of its source code context's summary, averaged per arm
and per embedding method. Both summaries come from the same summariser. Two
reference points sit beside the average: the similarity to the other ablation
code contexts, which is the level a sample reaches by chance, and the average over
only the (code context, target repo) pairs that every compared arm accepted.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

from experiments.launch import ABLATIONS, PROJECT_DIR
from experiments import ablations
from semantic_embedding.embed import ALL, DESCRIPTORS, METHODS, cosine, file_name

SEMANTIC = PROJECT_DIR / "data" / "semantic-embeddings"


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    name = file_name(arguments.descriptors)
    output = Path(arguments.output or output_path(arguments.descriptors))
    arms = arguments.arm or sorted(
        path.parent.name for path in ABLATIONS.glob("*/executions.jsonl")
    )

    sources = {
        context: vectors(SEMANTIC / "summaries" / context, name)
        for context in ablations.inputs()["contexts"]
    }
    missing_sources = sorted(context for context, found in sources.items() if not found)
    if missing_sources:
        print(f"no embedded summary for {', '.join(missing_sources)}", file=sys.stderr)
        return 1

    samples = {
        arm: embedded_samples(SEMANTIC / "ablations" / arm, arm, name) for arm in arms
    }
    shared = set.intersection(
        *({s["pair"] for s in found} for found in samples.values())
    )

    report = {
        "descriptors": arguments.descriptors,
        "shared_pairs": len(shared),
        "arms": {
            arm: {method: compare(found, sources, method, shared) for method in METHODS}
            for arm, found in samples.items()
        },
    }
    output.write_text(json.dumps(report, indent=2) + "\n")

    print_table(report)
    print(f"report: {output}")
    return 0


def output_path(descriptors: str) -> Path:
    suffix = "" if descriptors == ALL else f".{descriptors}"
    return ABLATIONS / f"semantic-similarity{suffix}.json"


def embedded_samples(directory: Path, arm: str, name: str) -> list[dict]:
    """The arm's accepted samples that have an embedded summary."""
    found, missing = [], []
    for row in accepted(arm):
        embedded = vectors(directory / row["execution_name"], name)
        if embedded:
            found.append(
                {
                    "context": row["code_context"],
                    "pair": (row["code_context"], row["target_repo"]),
                    "vectors": embedded,
                }
            )
        else:
            missing.append(row["execution_name"])
    if missing:
        print(
            f"{arm}: {len(missing)} accepted samples have no embedded summary",
            file=sys.stderr,
        )
    return found


def accepted(arm: str) -> list[dict]:
    path = ABLATIONS / arm / "executions.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    return [row for row in rows if row.get("accepted") and not row.get("superseded")]


def vectors(directory: Path, name: str) -> dict:
    path = directory / name
    if not path.is_file():
        return {}
    embeddings = json.loads(path.read_text()).get("embeddings") or {}
    return {method: entry["vector"] for method, entry in embeddings.items()}


def compare(found: list[dict], sources: dict, method: str, shared: set) -> dict:
    to_source = [
        cosine(s["vectors"][method], sources[s["context"]][method]) for s in found
    ]
    to_others = [
        statistics.fmean(
            cosine(s["vectors"][method], sources[other][method])
            for other in sources
            if other != s["context"]
        )
        for s in found
    ]
    on_shared = [
        score for s, score in zip(found, to_source, strict=True) if s["pair"] in shared
    ]
    return {
        "samples": len(found),
        "mean_to_source": rounded(statistics.fmean, to_source),
        "stdev_to_source": rounded(statistics.pstdev, to_source),
        "mean_to_other_sources": rounded(statistics.fmean, to_others),
        "shared_samples": len(on_shared),
        "mean_to_source_on_shared": rounded(statistics.fmean, on_shared),
    }


def rounded(statistic, scores: list[float]) -> float | None:
    """The statistic of scores to 4 places, or None when scores is empty, because an empty set has no mean or spread."""
    return round(statistic(scores), 4) if scores else None


def cell(value: float | None, width: int) -> str:
    """value to 4 places, right-aligned in width, or a dash for a statistic that has no value."""
    return f"{'-':>{width}}" if value is None else f"{value:>{width}.4f}"


def print_table(report: dict) -> None:
    print(
        f"{'method':8} {'arm':26} {'n':>3} {'to source':>10} {'stdev':>7} "
        f"{'to others':>10} {'shared n':>9} {'shared':>8}"
    )
    for method in METHODS:
        for arm, scores in report["arms"].items():
            row = scores[method]
            print(
                f"{method:8} {arm:26} {row['samples']:>3} {cell(row['mean_to_source'], 10)} "
                f"{cell(row['stdev_to_source'], 7)} {cell(row['mean_to_other_sources'], 10)} "
                f"{row['shared_samples']:>9} {cell(row['mean_to_source_on_shared'], 8)}"
            )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="experiments.ablations.similarity")
    parser.add_argument(
        "--arm", action="append", help="an arm to compare; every arm when left out"
    )
    parser.add_argument(
        "--descriptors",
        choices=list(DESCRIPTORS),
        default=ALL,
        help="which embedded descriptors to compare, as chosen in semantic_embedding.embed",
    )
    parser.add_argument(
        "--output",
        default="",
        help="the report path; semantic-similarity[.<descriptors>].json under data/ablations by default",
    )
    return parser


if __name__ == "__main__":
    raise SystemExit(main())
