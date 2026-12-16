from __future__ import annotations

import argparse
import csv
import re
from pathlib import Path

from . import curate, joern

NAME = "vul4j"

DEFAULT_CSV = Path(__file__).resolve().parents[1] / "data" / "vul4j" / "vul4j_dataset.csv"

LANGUAGE = joern.JAVA
EXTENSIONS = (".java",)

COMMIT_PATTERN = re.compile(r"github\.com/([^/]+/[^/]+)/commit/([0-9a-f]{7,40})")
COMPARE_PATTERN = re.compile(
    r"github\.com/([^/]+/[^/]+)/compare/([0-9a-f]{7,40})\.{2,3}([0-9a-f]{7,40})"
)
CWE_PATTERN = re.compile(r"^CWE-\d+$")

ASSIGNED_CWES = {
    "vul4j-3": "CWE-611",
    "vul4j-4": "CWE-611",
    "vul4j-5": "CWE-22",
    "vul4j-9": "CWE-502",
    "vul4j-17": "CWE-20",
    "vul4j-19": "CWE-863",
    "vul4j-20": "CWE-400",
    "vul4j-31": "CWE-20",
    "vul4j-32": "CWE-915",
    "vul4j-46": "CWE-611",
    "vul4j-63": "CWE-248",
    "vul4j-70": "CWE-400",
    "vul4j-71": "CWE-444",
}

SPOTBUGS_CWES = (
    ("XSS_REQUEST_PARAMETER_TO_SERVLET_WRITER", "CWE-79"),
    ("NP_NULL_PARAM_DEREF_NONVIRTUAL", "CWE-476"),
    ("NP_NULL_PARAM_DEREF", "CWE-476"),
    ("NP_NULL_ON_SOME_PATH_EXCEPTION", "CWE-476"),
    ("NP_NULL_ON_SOME_PATH", "CWE-476"),
    ("NP_LOAD_OF_KNOWN_NULL_VALUE", "CWE-476"),
    ("UWF_FIELD_NOT_INITIALIZED_IN_CONSTRUCTOR", "CWE-457"),
    ("EI_EXPOSE_REP2", "CWE-374"),
    ("EI_EXPOSE_REP", "CWE-375"),
    ("MS_EXPOSE_REP", "CWE-375"),
    ("MS_MUTABLE_COLLECTION_PKGPROTECT", "CWE-607"),
    ("MS_MUTABLE_COLLECTION", "CWE-607"),
    ("MS_MUTABLE_ARRAY", "CWE-607"),
    ("MS_SHOULD_BE_FINAL", "CWE-500"),
    ("ST_WRITE_TO_STATIC_FROM_INSTANCE_METHOD", "CWE-567"),
    ("URF_UNREAD_PUBLIC_OR_PROTECTED_FIELD", "CWE-563"),
    ("NM_FIELD_NAMING_CONVENTION", "CWE-1099"),
)


def run(args: argparse.Namespace) -> int:
    return curate.run(samples(Path(args.csv)), args)


def samples(csv_path: Path) -> list[curate.Sample]:
    return [sample(row) for row in read_rows(csv_path)]


def read_rows(csv_path: Path) -> list[dict[str, str]]:
    with csv_path.open(newline="") as handle:
        return [
            row for row in csv.DictReader(handle) if (row.get("vul_id") or "").strip()
        ]


def sample(row: dict[str, str]) -> curate.Sample:
    slug, fix_commit, base = patch_target(row)
    return curate.Sample(
        sample_id=sample_id(row),
        source=NAME,
        slug=slug,
        fix_commit=fix_commit,
        base_commit=base,
        cwe=cwe(row),
        cve=(row.get("cve_id") or "").strip(),
        title=title(row),
        heading=cwe_name(row) or cwe(row) or row["vul_id"].strip(),
        proof_tests=row.get("failing_tests") or "",
        language=LANGUAGE,
        extensions=EXTENSIONS,
        trim=trim,
    )


def sample_id(row: dict[str, str]) -> str:
    return row["vul_id"].strip().lower()


def patch_target(row: dict[str, str]) -> tuple[str, str, str]:
    url = row.get("human_patch") or ""

    match = COMMIT_PATTERN.search(url)
    if match:
        return match.group(1), match.group(2), ""

    match = COMPARE_PATTERN.search(url)
    if match:
        return match.group(1), match.group(3), match.group(2)

    raise RuntimeError(f"{url} names neither a GitHub commit nor a comparison")


def cwe(row: dict[str, str]) -> str:
    indexed = (row.get("cwe_id") or "").strip().upper()
    if CWE_PATTERN.match(indexed):
        return indexed

    assigned = ASSIGNED_CWES.get(sample_id(row), "")
    return assigned or spotbugs_cwe(row.get("warning") or "")


def spotbugs_cwe(warning: str) -> str:
    reported = {
        entry.split("@")[0].strip() for entry in warning.split(",") if entry.strip()
    }
    for bug_type, identifier in SPOTBUGS_CWES:
        if bug_type in reported:
            return identifier
    return ""


def cwe_name(row: dict[str, str]) -> str:
    name = (row.get("cwe_name") or "").strip()
    return "" if name.lower() == "not mapping" else name


def title(row: dict[str, str]) -> str:
    parts = ((row.get("cve_id") or "").strip(), cwe_name(row))
    named = [part for part in parts if part]
    return ", ".join(named) or row["vul_id"].strip()


def trim(body: str) -> tuple[str, dict[int, int]]:
    kept = []
    moved = {}
    reached_code = False
    inside_comment = False

    for number, line in enumerate(body.split("\n"), 1):
        text = line.strip()
        if not reached_code:
            if inside_comment:
                inside_comment = not text.endswith("*/")
                continue
            if text.startswith("/*"):
                inside_comment = not text.endswith("*/")
                continue
            if not text or text.startswith("//"):
                continue
            reached_code = True
        if text.startswith("import "):
            continue
        if not text and kept and not kept[-1].strip():
            continue

        kept.append(line)
        moved[number] = len(kept)

    return "\n".join(kept), moved
