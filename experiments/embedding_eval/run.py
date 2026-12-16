"""Measures how well TF-IDF and three OpenRouter embedding models separate related code from unrelated code.

Each item is embedded twice: from its raw code and from its summary.
Two items are related when they have the same CWE, or when they are clones.
The AUC is the chance that a random related pair has a higher cosine similarity than a random unrelated pair.
"""

from __future__ import annotations

import json

import numpy as np
import pandas as pd

from semantic_embedding.embed import ALL, METHODS, MODELS, TFIDF, cosine, embed_missing, log_cost, record_for, tfidf

from .datasets import DATA, SEMANTIC, clone_items, cwe_items, scored_pairs

EXPERIMENTS = {"cwe": ("pyvul", "osv"), "clones": ("bcb", "clcdsa")}
INPUTS = ("code", "summary")
RESULTS_FILE = DATA / "embedding-eval" / "results.json"


def main() -> None:
    """main scores every method on both inputs of every dataset and writes the rows to results.json."""
    results = []
    for experiment, datasets in EXPERIMENTS.items():
        for dataset in datasets:
            if experiment == "cwe":
                items = cwe_items(dataset)
            else:
                items = clone_items(dataset)
            pairs = scored_pairs(dataset, items)

            for method in METHODS:
                for input_name in INPUTS:
                    row = {
                        "experiment": experiment,
                        "dataset": dataset,
                        "method": method,
                        "input": input_name,
                        "items": len(items),
                    }
                    row.update(score(embed(method, items, input_name), pairs))
                    results.append(row)

    RESULTS_FILE.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_FILE.write_text(json.dumps(results, indent=2) + "\n")


def embed(method: str, items: list[dict], input_name: str) -> list:
    """embed returns one vector per item: TF-IDF fitted on these items, or a model vector.

    A model vector comes from the item's embedding file when the file holds it for the same text and model.
    OpenRouter embeds the other texts in batches. Their files get the new vectors, and the cost log of
    SEMANTIC gets the billed cost under the descriptor name of the embedding file.
    """
    texts = [item[input_name] for item in items]
    if method == TFIDF:
        return tfidf(texts)

    model = MODELS[method]
    paths = [item["embedding_files"][input_name] for item in items]
    records = [record_for(path, text, False) for path, text in zip(paths, texts, strict=True)]
    changed = [(record["embeddings"].get(method) or {}).get("model") != model for record in records]
    fetched, billed = embed_missing(method, model, records)
    if not fetched:
        return [record["embeddings"][method]["vector"] for record in records]

    for path, record, is_changed in zip(paths, records, changed, strict=True):
        if is_changed:
            path.write_text(json.dumps(record) + "\n")
    descriptors = paths[0].name.removeprefix("embeddings.").removesuffix("json").removesuffix(".") or ALL
    log_cost(SEMANTIC, descriptors, method, model, fetched, billed)
    print(f"{input_name}: {method} embedded {fetched} texts, ${billed:.6f} billed", flush=True)
    return [record["embeddings"][method]["vector"] for record in records]


def pair_scores(vectors: list, pairs: list[tuple[int, int, bool]]) -> tuple[list[float], list[float]]:
    """pair_scores returns the cosine similarity of each related pair, and of each unrelated pair.

    A sparse TF-IDF vector goes through cosine. Dense model vectors go through one matrix product.
    """
    firsts = [first for first, _, _ in pairs]
    seconds = [second for _, second, _ in pairs]
    related = np.array([is_related for _, _, is_related in pairs], dtype=bool)

    if isinstance(vectors[0], dict):
        similarities = np.array([cosine(vectors[first], vectors[second]) for first, second in zip(firsts, seconds)])
    else:
        matrix = np.array(vectors, dtype=float)
        matrix /= np.linalg.norm(matrix, axis=1, keepdims=True)
        similarities = (matrix @ matrix.T)[firsts, seconds]
    return similarities[related].tolist(), similarities[~related].tolist()


def score(vectors: list, pairs: list[tuple[int, int, bool]]) -> dict:
    """score returns the related and unrelated pair counts and the AUC of their cosine similarities."""
    related_scores, unrelated_scores = pair_scores(vectors, pairs)
    return {
        "related_pairs": len(related_scores),
        "unrelated_pairs": len(unrelated_scores),
        "auc": round(auc(related_scores, unrelated_scores), 4),
    }


def auc(related_scores: list[float], unrelated_scores: list[float]) -> float:
    """auc returns the chance that a related score is above an unrelated score, with a tie counted as one half.

    It is the Mann-Whitney U of the related scores over the product of the two counts, from average ranks.
    """
    ranks = pd.Series([*related_scores, *unrelated_scores]).rank(method="average")
    related_rank_sum = ranks.iloc[: len(related_scores)].sum()
    wins = related_rank_sum - len(related_scores) * (len(related_scores) + 1) / 2
    return float(wins / (len(related_scores) * len(unrelated_scores)))


if __name__ == "__main__":
    main()
