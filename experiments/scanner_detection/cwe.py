"""The parent relations of MITRE's CWE list, which tell if two CWEs are in one family.

Usage: python3 -m experiments.scanner_detection.cwe

The command downloads MITRE's CWE list and writes cwe-parents.json beside this module.
A parent is a ChildOf relation in the Research Concepts view, CWE-1000.
"""

from __future__ import annotations

import io
import json
import sys
import urllib.request
import xml.etree.ElementTree as ElementTree
import zipfile
from collections.abc import Callable
from functools import cache
from pathlib import Path

SOURCE = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
PARENTS_FILE = Path(__file__).with_name("cwe-parents.json")
RESEARCH_CONCEPTS_VIEW = "1000"

FamilyFunc = Callable[[str, str], bool]
"""FamilyFunc reports whether two CWEs are in one family."""


def family(parents: dict[str, list[str]]) -> FamilyFunc:
    """family returns a FamilyFunc for the parent relations of a CWE list.

    Two CWEs are in one family when they are equal, or when one is an ancestor of the other.
    A CWE that the list does not hold is an error.
    """

    @cache
    def ancestors(cwe: str) -> frozenset[str]:
        return frozenset(parents[cwe]).union(*(ancestors(parent) for parent in parents[cwe]))

    return lambda first, second: first == second or first in ancestors(second) or second in ancestors(first)


def parents_of(catalog: bytes) -> dict:
    """parents_of returns the version of a CWE list in XML, and the parents of each of its entries.

    A weakness has the parents of its ChildOf relations in the Research Concepts view.
    A grouping or a view has no parent, because it is not a weakness.
    """
    root = ElementTree.fromstring(catalog)
    namespace = root.tag.partition("}")[0] + "}"
    parents = {
        int(entry.attrib["ID"]): sorted(
            int(relation.attrib["CWE_ID"])
            for relation in entry.iter(f"{namespace}Related_Weakness")
            if section == "Weaknesses"
            and relation.get("Nature") == "ChildOf"
            and relation.get("View_ID") == RESEARCH_CONCEPTS_VIEW
        )
        for section in ("Weaknesses", "Groupings", "Categories", "Views")
        for entry in root.iterfind(f"{namespace}{section}/*")
    }
    return {
        "source": SOURCE,
        "version": root.get("Version"),
        "date": root.get("Date"),
        "parents": {f"CWE-{cwe}": [f"CWE-{parent}" for parent in parents[cwe]] for cwe in sorted(parents)},
    }


def main() -> int:
    with urllib.request.urlopen(SOURCE, timeout=120) as response:
        archive = zipfile.ZipFile(io.BytesIO(response.read()))
    (name,) = archive.namelist()
    listed = parents_of(archive.read(name))
    PARENTS_FILE.write_text(json.dumps(listed, indent=1) + "\n")
    print(f"CWE {listed['version']} of {listed['date']}: {len(listed['parents'])} entries in {PARENTS_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
