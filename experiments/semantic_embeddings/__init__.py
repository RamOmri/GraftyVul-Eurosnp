"""Semantic embeddings: the data of the paper's cosine similarity histograms."""

from experiments.embedding_eval.datasets import SEMANTIC

GRAFTYVUL = "graftyvul"
"""GRAFTYVUL is the dataset name of the main-run samples."""

PAIR_SIMILARITIES = SEMANTIC / "pair-similarities"
"""PAIR_SIMILARITIES holds one gzip <dataset>.<method>.json.gz per run of pair_similarities."""
