from __future__ import annotations

import argparse
import difflib
import json
import re
import shutil
from pathlib import Path

from ..prepare import juliet as suite
from ..prepare import sampling
from . import curate, joern

NAME = "juliet"

DEFAULT_DATASET = Path(__file__).resolve().parents[2] / "data" / "datasets" / "juliet"

ROOTS = "roots"
SOURCE = "src"
JAVA_SUPPORT = "support"
WHOLE_SUITE_HARNESS = ("main.cpp", "main_linux.cpp", "testcases.h")

LANGUAGE_OF = {".c": joern.C, ".cpp": joern.C, ".java": joern.JAVA}
EXTENSIONS_OF = {joern.C: (".c", ".cpp"), joern.JAVA: (".java",)}

MARKER = "FLAW"
MARKER_OF_ANOTHER_DEFECT = "INCIDENTAL FLAW"
OPENS_A_BLOCK = ("if", "else", "for", "while", "do", "switch", "try", "{")

DEFINITION = re.compile(
    r"^\s*[\w:*&<>\[\]]+(?:[\s*&]+[\w:*&<>\[\]]+)*[\s*&]+"
    r"(?P<name>\w*(?:bad|good)\w*)\s*\([^()]*\)"
)


def run(args: argparse.Namespace) -> int:
    return curate.run(samples(DEFAULT_DATASET), args)


def samples(dataset: Path) -> list[curate.Sample]:
    chosen = selected(dataset)

    found = []
    for name in suite.SUITES:
        for path in sorted((dataset / name).rglob("*")):
            language = LANGUAGE_OF.get(path.suffix)
            if not language or suite.SUPPORT in path.parts:
                continue
            if f"{name}:{suite.base_name(path.name)}" not in chosen:
                continue

            made = sample(dataset, name, path, language)
            if made:
                found.append(made)
    return found


def selected(dataset: Path) -> set[str]:
    document = json.loads((dataset / sampling.SELECTION_FILE).read_text())
    return set(document["selected"])


def sample(
    dataset: Path, suite_name: str, path: Path, language: str
) -> curate.Sample | None:
    lines = path.read_text(errors="replace").splitlines()
    diff = patch(lines)
    if not diff:
        return None

    case = path.stem
    cwe = suite.cwe_in(str(path))
    return curate.Sample(
        sample_id=f"{NAME}-{case.lower()}",
        source=NAME,
        slug=f"{NAME}/{case}",
        fix_commit="",
        cwe=cwe,
        title=f"{cwe} {case}",
        heading=f"{cwe} {case}",
        language=language,
        extensions=EXTENSIONS_OF[language],
        root=staged(dataset, suite_name, path, language),
        patch_files=((f"{SOURCE}/{path.name}", diff),),
        sink_hint=(f"{SOURCE}/{path.name}", dangerous_line(lines)),
    )


def patch(lines: list[str]) -> str:
    bad, good = pair(lines)
    if not bad or not good:
        return ""

    before = lines[bad[1] : bad[2]]
    after = lines[good[1] : good[2]]
    rows = [
        row
        for row in difflib.unified_diff(
            before, after, n=max(len(before), len(after)), lineterm=""
        )
        if not row.startswith(("---", "+++", "@@"))
    ]
    if not any(row.startswith(("-", "+")) for row in rows):
        return ""

    start = bad[1] + 1
    header = f"@@ -{start},{len(before)} +{start},{len(after)} @@"
    return "\n".join([header, *rows])


def variant(name: str) -> bool:
    return "good" in name and name != "good" and not name.endswith("_good")


def pair(
    lines: list[str],
) -> tuple[tuple[str, int, int] | None, tuple[str, int, int] | None]:
    found = functions(lines)
    return (
        next((entry for entry in found if "bad" in entry[0]), None),
        next((entry for entry in found if variant(entry[0])), None),
    )


def dangerous_line(lines: list[str]) -> int:
    bad, _ = pair(lines)
    if not bad:
        return 0

    marked = [
        number
        for number in range(bad[1], bad[2])
        if MARKER in lines[number] and MARKER_OF_ANOTHER_DEFECT not in lines[number]
    ]
    if not marked:
        return 0

    number = statement(lines, marked[-1], bad[2])
    while number and opens_a_block(lines[number]):
        number = statement(lines, number, bad[2])
    return number + 1 if number else 0


def statement(lines: list[str], after: int, end: int) -> int:
    for number in range(after + 1, end):
        text = lines[number].strip()
        if not text or text in ("{", "}") or text.startswith(("/", "#")):
            continue
        if text.startswith("*") and not text.endswith(";"):
            continue
        return number
    return 0


def opens_a_block(line: str) -> bool:
    words = line.replace("(", " ").split()
    return bool(words) and words[0] in OPENS_A_BLOCK


def functions(lines: list[str]) -> list[tuple[str, int, int]]:
    found = []
    number = 0
    while number < len(lines):
        match = defines(lines[number])
        end = closing(lines, number) if match else 0
        if match and end:
            found.append((match.group("name"), number, end))
            number = end
            continue
        number += 1
    return found


def defines(line: str) -> re.Match | None:
    text = line.strip()
    if text.startswith(("*", "/", "#")) or text.endswith(";"):
        return None
    return DEFINITION.match(line)


def closing(lines: list[str], start: int) -> int:
    depth = 0
    opened = False
    for number in range(start, len(lines)):
        depth += lines[number].count("{") - lines[number].count("}")
        opened = opened or "{" in lines[number]
        if opened and depth <= 0:
            return number + 1
    return 0


def staged(dataset: Path, suite_name: str, path: Path, language: str) -> Path:
    root = dataset / ROOTS / path.stem
    source = root / SOURCE
    if (source / path.name).exists():
        return root

    support = source / JAVA_SUPPORT if language == joern.JAVA else source
    support.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, source / path.name)
    for helper in helpers(dataset, suite_name):
        shutil.copy2(helper, support / helper.name)
    return root


def helpers(dataset: Path, suite_name: str) -> list[Path]:
    return [
        path
        for path in sorted((dataset / suite_name).rglob(f"{suite.SUPPORT}/*"))
        if path.is_file() and path.name not in WHOLE_SUITE_HARNESS
    ]
