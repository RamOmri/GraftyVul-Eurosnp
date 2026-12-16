"""Write the cosine similarity of each scored pair of one dataset, for one embedding method.

Usage: python3 -m experiments.semantic_embeddings.pair_similarities --dataset <name> --method tfidf|cohere|titan|qwen

The datasets are graftyvul and the four of experiments.embedding_eval: pyvul, osv, bcb and clcdsa.
Each item is embedded twice: from its raw code and from its summary.
A GraftyVul pair is one sample of the main run with one source finding. It is related when the finding is
the source of the sample, as in the paper's Figure 4 and Table V.
A BCB pair is a pair of items that a CodeXGLUE label file lists, related when its label is clone.
A model vector that no file holds comes from OpenRouter, through experiments.embedding_eval.run.embed.
data/semantic-embeddings/pair-similarities/<dataset>.<method>.json.gz holds, per input, the AUC and the
similarity of each related pair and of each unrelated pair. It is gzip JSON with a gzip mtime of 0.
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from typing import NamedTuple

from experiments.embedding_eval.datasets import (
    MAX_CODE_CHARS,
    SEMANTIC,
    clone_items,
    context_code,
    cwe_items,
    scored_pairs,
)
from experiments.embedding_eval.run import EXPERIMENTS, INPUTS, auc, embed, pair_scores
from experiments.launch import CONTEXTS, MAIN
from experiments.metadata import METADATA, is_sample, stored_rows
from experiments.semantic_embeddings import GRAFTYVUL, PAIR_SIMILARITIES
from semantic_embedding.embed import ALL, DESCRIPTORS, FILE_NAME, METHODS, combined
from semantic_embedding.runs import PATCH


class Grafts(NamedTuple):
    """Grafts holds the samples of the main run and their source findings, as items of experiments.embedding_eval.

    A sample has the key "finding", which names its source finding.
    """

    samples: list[dict]
    findings: list[dict]


def main(argv: list[str] | None = None) -> int:
    """main writes the pair similarities of one dataset and method, and prints the AUC of each input."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dataset", required=True, choices=[GRAFTYVUL, *EXPERIMENTS["cwe"], *EXPERIMENTS["clones"]])
    parser.add_argument("--method", required=True, choices=METHODS)
    args = parser.parse_args(argv)

    if args.dataset == GRAFTYVUL:
        grafts = graftyvul_items()
        items = grafts.samples + grafts.findings
        pairs = graftyvul_pairs(grafts)
    elif args.dataset in EXPERIMENTS["cwe"]:
        items = cwe_items(args.dataset)
        pairs = scored_pairs(args.dataset, items)
    else:
        items = clone_items(args.dataset)
        pairs = scored_pairs(args.dataset, items)

    inputs = {}
    for input_name in INPUTS:
        vectors = embed(args.method, items, input_name)
        related_similarities, unrelated_similarities = pair_scores(vectors, pairs)
        inputs[input_name] = {
            "auc": round(auc(related_similarities, unrelated_similarities), 4),
            "related": related_similarities,
            "unrelated": unrelated_similarities,
        }
        print(
            f"{args.dataset} {args.method} {input_name}: AUC {inputs[input_name]['auc']} on "
            f"{len(related_similarities)} related and {len(unrelated_similarities)} unrelated pairs",
            flush=True,
        )

    content = {"dataset": args.dataset, "method": args.method, "items": len(items), "inputs": inputs}
    PAIR_SIMILARITIES.mkdir(exist_ok=True)
    result_file = PAIR_SIMILARITIES / f"{args.dataset}.{args.method}.json.gz"
    unfinished = result_file.with_name(result_file.name + ".part")
    unfinished.write_bytes(gzip.compress((json.dumps(content) + "\n").encode(), mtime=0))
    unfinished.replace(result_file)
    print(f"similarities: {result_file}")
    return 0


def graftyvul_items() -> Grafts:
    """graftyvul_items returns each sample of the main run and each source finding, with its code and its summary.

    The code of a sample is its vuln.patch, and the code of a finding is its code context. Both are cut at
    MAX_CODE_CHARS. Each summary holds all three descriptors, so its vectors are in the embeddings.json of
    semantic_embedding.embed.
    """
    rows = stored_rows(MAIN)
    samples = []
    for metadata_file in sorted(MAIN.glob(f"*/{METADATA}")):
        if not is_sample(json.loads(metadata_file.read_text())):
            continue
        name = metadata_file.parent.name
        patch = (metadata_file.parent / PATCH).read_text(encoding="utf-8")
        folder = SEMANTIC / "main" / name
        samples.append(
            {
                "id": name,
                "finding": rows[name]["code_context"],
                "code": patch[:MAX_CODE_CHARS],
                "summary": combined(folder, DESCRIPTORS[ALL]),
                "embedding_files": {"code": folder / "embeddings.code.json", "summary": folder / FILE_NAME},
            }
        )

    findings = []
    for name in sorted({sample["finding"] for sample in samples}):
        context = json.loads((CONTEXTS / f"{name}.json").read_text())
        folder = SEMANTIC / "summaries" / name
        findings.append(
            {
                "id": name,
                "code": context_code(context),
                "summary": combined(folder, DESCRIPTORS[ALL]),
                "embedding_files": {"code": folder / "embeddings.code.json", "summary": folder / FILE_NAME},
            }
        )
    return Grafts(samples, findings)


def graftyvul_pairs(grafts: Grafts) -> list[tuple[int, int, bool]]:
    """graftyvul_pairs returns (sample index, finding index, related) for each sample and each finding.

    The findings follow the samples in the item list. A pair is related when the finding is the sample's source.
    """
    pairs = []
    for sample_index, sample in enumerate(grafts.samples):
        for finding_index, finding in enumerate(grafts.findings):
            item_index = len(grafts.samples) + finding_index
            related = sample["finding"] == finding["id"]
            pairs.append((sample_index, item_index, related))
    return pairs


if __name__ == "__main__":
    sys.exit(main())
