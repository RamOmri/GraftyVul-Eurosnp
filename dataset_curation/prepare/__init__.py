from __future__ import annotations

import importlib
from collections.abc import Callable
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
DATASETS_DIR = PROJECT_DIR / "data" / "datasets"

DATASETS = {
    "vjbench": "a Java benchmark of real vulnerabilities, the companion to Vul4J",
    "secodeplt": "a benchmark of insecure coding tasks with tests, from Virtue AI",
    "lava-m": "the LAVA synthetic bug corpus, four coreutils programs",
    "juliet": "the NIST Juliet test suite of synthetic flawed programs",
    "cve-genie": "reproduced CVE environments built by an automated pipeline",
    "osv": "the Open Source Vulnerabilities database, one record per advisory",
    "pyvul": "a Python vulnerability dataset of fix commits",
    "cvefixes": "CVE fix commits mined across many projects, with code metrics",
    "arvo": "the Atlas of Reproducible Vulnerabilities, reproducible OSS-Fuzz cases",
    "diversevul": "a large C and C++ dataset of vulnerable functions",
    "crossvul": "a cross language dataset of vulnerability fixing commits",
    "vgx": "machine generated vulnerable samples for training detectors",
    "clcdsa": "cross language clone pairs of Java, Python and C# contest solutions",
    "bcb": "BigCloneBench Java clone pairs, as released in CodeXGLUE",
}


def target_for(name: str) -> Path:
    return DATASETS_DIR / name


def prepare_for(name: str) -> Callable[..., int]:
    if name not in DATASETS:
        raise RuntimeError(
            f"no dataset {name!r}: the datasets are {', '.join(sorted(DATASETS))}"
        )

    try:
        module = importlib.import_module(f"{__name__}.{module_name(name)}")
    except ModuleNotFoundError as error:
        raise RuntimeError(f"{name} has no preparation script yet: {error}") from error

    prepare = getattr(module, "prepare", None)
    if not callable(prepare):
        raise RuntimeError(f"{name} has a script with no prepare function")
    return prepare


def module_name(name: str) -> str:
    return name.replace("-", "_")
