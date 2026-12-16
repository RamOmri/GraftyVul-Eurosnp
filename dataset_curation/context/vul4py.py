from __future__ import annotations

import argparse
import re
from pathlib import Path

from . import curate, joern

NAME = "vul4py"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "vul4py"

LANGUAGE = joern.PYTHON
EXTENSIONS = (".py",)

SLUG_PATTERN = re.compile(r"github\.com/([^/]+/[^/.]+)")
IMPORT_PATTERN = re.compile(r"^(import|from)\s")
DOCSTRING_MARKS = ('"""', "'''")

CWES = {
    "cve-2017-16615": "CWE-502",
    "cve-2017-16618": "CWE-502",
    "cve-2018-7753": "CWE-20",
    "cve-2019-1010017": "CWE-91",
    "cve-2019-10800": "CWE-88",
    "cve-2020-6802": "CWE-79",
    "cve-2021-23980": "CWE-79",
    "cve-2021-28363": "CWE-295",
    "cve-2021-32839": "CWE-400",
    "cve-2022-24065": "CWE-78",
    "cve-2022-24439": "CWE-20",
    "cve-2022-2888": "CWE-613",
    "cve-2022-29217": "CWE-327",
    "cve-2022-3102": "CWE-347",
    "cve-2023-23934": "CWE-20",
    "cve-2023-25577": "CWE-770",
    "cve-2023-26145": "CWE-78",
    "cve-2023-26302": "CWE-173",
    "cve-2023-29483": "CWE-292",
    "cve-2023-30608": "CWE-1333",
    "cve-2023-32303": "CWE-732",
    "cve-2023-32309": "CWE-22",
    "cve-2023-32681": "CWE-200",
    "cve-2023-34457": "CWE-20",
    "cve-2023-36830": "CWE-74",
    "cve-2023-37271": "CWE-913",
    "cve-2023-41039": "CWE-74",
    "cve-2023-41040": "CWE-22",
    "cve-2023-46446": "CWE-639",
    "cve-2023-47163": "CWE-674",
    "cve-2023-6681": "CWE-400",
    "cve-2024-22190": "CWE-426",
    "cve-2024-22195": "CWE-79",
    "cve-2024-27454": "CWE-674",
    "cve-2024-28102": "CWE-770",
    "cve-2024-29033": "CWE-285",
    "cve-2024-32977": "CWE-290",
    "cve-2024-34061": "CWE-79",
    "cve-2024-34064": "CWE-79",
    "cve-2024-34078": "CWE-79",
    "cve-2024-35195": "CWE-670",
    "cve-2024-37891": "CWE-669",
    "cve-2024-42353": "CWE-601",
    "cve-2024-4340": "CWE-674",
    "cve-2024-47164": "CWE-22",
    "cve-2024-47532": "CWE-200",
    "cve-2024-47874": "CWE-770",
    "cve-2024-4941": "CWE-22",
    "cve-2024-49768": "CWE-367",
    "cve-2024-51998": "CWE-22",
    "cve-2024-52303": "CWE-772",
    "cve-2024-52804": "CWE-400",
    "cve-2024-53848": "CWE-349",
    "cve-2024-53861": "CWE-697",
    "cve-2024-53865": "CWE-312",
    "cve-2024-53981": "CWE-770",
    "cve-2024-55655": "CWE-20",
    "cve-2024-56201": "CWE-150",
    "cve-2024-56326": "CWE-693",
    "cve-2024-6844": "CWE-346",
    "cve-2024-6866": "CWE-178",
    "cve-2024-9701": "CWE-502",
    "cve-2025-10157": "CWE-693",
    "cve-2025-1716": "CWE-184",
    "cve-2025-1944": "CWE-345",
    "cve-2025-22153": "CWE-843",
    "cve-2025-24359": "CWE-134",
    "cve-2025-27516": "CWE-1336",
    "cve-2025-43859": "CWE-444",
    "cve-2025-46656": "CWE-1284",
    "cve-2025-47287": "CWE-770",
    "cve-2025-48383": "CWE-402",
    "cve-2025-48994": "CWE-303",
    "cve-2025-50181": "CWE-601",
    "cve-2025-5120": "CWE-94",
    "cve-2025-53365": "CWE-248",
    "cve-2025-53366": "CWE-248",
    "cve-2025-54121": "CWE-770",
    "cve-2025-54413": "CWE-351",
    "cve-2025-54886": "CWE-502",
    "cve-2025-57804": "CWE-93",
    "cve-2025-58180": "CWE-78",
    "cve-2025-58367": "CWE-915",
    "cve-2025-58438": "CWE-22",
    "cve-2025-59420": "CWE-345",
    "cve-2025-59940": "CWE-20",
    "cve-2025-6176": "CWE-400",
    "cve-2025-61765": "CWE-502",
    "cve-2025-61920": "CWE-20",
    "cve-2025-62708": "CWE-409",
    "cve-2025-62727": "CWE-407",
    "cve-2025-62800": "CWE-79",
    "ghsa-3gf5-cxq9-w223": "CWE-502",
    "ghsa-3vg9-h568-4w9m": "CWE-502",
    "ghsa-4r9r-ch6f-vxmx": "CWE-345",
    "ghsa-753j-mpmx-qq6g": "CWE-444",
    "ghsa-9gvj-pp9x-gcfr": "CWE-502",
    "ghsa-hfmc-7525-mj55": "CWE-345",
    "ghsa-vhmj-5q9r-mm9g": "CWE-924",
    "ghsa-w235-7p84-xx57": "CWE-93",
}


def run(args: argparse.Namespace) -> int:
    index = Path(args.vul4py) / "dataset" / "vul4py.csv"
    return curate.run(samples(index), args)


def samples(index: Path) -> list[curate.Sample]:
    return [sample(row) for row in read_rows(index)]


def read_rows(index: Path) -> list[dict[str, str]]:
    import csv

    with index.open(newline="") as handle:
        return [
            row for row in csv.DictReader(handle) if (row.get("vuln_id") or "").strip()
        ]


def sample(row: dict[str, str]) -> curate.Sample:
    return curate.Sample(
        sample_id=sample_id(row),
        source=NAME,
        slug=repository(row),
        fix_commit=row["fix_commit"].strip(),
        cwe=cwe(row),
        cve=identifier_of(row),
        title=identifier_of(row),
        heading=cwe(row) or identifier_of(row),
        language=LANGUAGE,
        extensions=EXTENSIONS,
        trim=trim,
    )


def sample_id(row: dict[str, str]) -> str:
    return row["vuln_id"].strip().lower()


def identifier_of(row: dict[str, str]) -> str:
    return row["vuln_id"].strip().upper()


def repository(row: dict[str, str]) -> str:
    match = SLUG_PATTERN.search(row.get("repo_url") or "")
    if not match:
        raise RuntimeError(f"{row.get('repo_url')} names no GitHub repository")
    return match.group(1)


def cwe(row: dict[str, str]) -> str:
    return CWES.get(sample_id(row), "")


def trim(body: str) -> tuple[str, dict[int, int]]:
    kept = []
    moved = {}
    reached_code = False
    docstring = ""

    for number, line in enumerate(body.split("\n"), 1):
        text = line.strip()
        if not reached_code:
            if docstring:
                if text.endswith(docstring) and text != docstring[:1]:
                    docstring = ""
                continue
            if text.startswith(DOCSTRING_MARKS):
                mark = text[:3]
                if not (len(text) > 5 and text.endswith(mark)):
                    docstring = mark
                continue
            if not text or text.startswith("#"):
                continue
            reached_code = True
        if not line[:1].isspace() and IMPORT_PATTERN.match(line):
            continue
        if not text and (not kept or not kept[-1].strip()):
            continue

        kept.append(line)
        moved[number] = len(kept)

    return "\n".join(kept), moved
