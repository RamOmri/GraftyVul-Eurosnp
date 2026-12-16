"""The scanners of the experiment. Each one scans a folder and gives its findings from its SARIF output."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlsplit

CWE_TAG = re.compile(r"cwe-0*(\d+)", re.I)
SARIF = "results.sarif"


@dataclass(frozen=True)
class Finding:
    """One result of a scanner: its rule, the CWEs of that rule, and the lines of a file that it reports."""

    rule: str
    cwes: tuple[str, ...]
    file: str
    first_line: int
    last_line: int


@dataclass(frozen=True)
class Scan:
    """The findings of one scan, and the version of the scanner."""

    scanner_version: str
    findings: tuple[Finding, ...]


ScanFunc = Callable[[Path], Scan]
"""ScanFunc scans the application in a folder."""

CommandsFunc = Callable[[Path], list[list[str]]]
"""CommandsFunc returns the commands of one scan. The last one writes SARIF in the folder it gets."""


def sarif_scanner(commands: CommandsFunc) -> ScanFunc:
    """sarif_scanner returns a ScanFunc that runs commands in the application folder and reads their SARIF file."""

    def scan(tree: Path) -> Scan:
        with tempfile.TemporaryDirectory(prefix="scan-") as scratch:
            for command in commands(Path(scratch)):
                subprocess.run(command, cwd=tree, check=True, capture_output=True, text=True)
            return sarif_scan(json.loads((Path(scratch) / SARIF).read_text()), tree)

    return scan


def semgrep(rules: str) -> ScanFunc:
    """semgrep returns a ScanFunc that runs the Semgrep rules on each file of a folder. It sends no metrics."""
    return sarif_scanner(
        lambda scratch: [
            ["semgrep", "scan", "--config", rules, "--metrics=off", "--no-git-ignore", "--quiet", "--sarif",
             "--output", str(scratch / SARIF), "."],
        ]
    )  # fmt: skip


def codeql(language: str, suite: str) -> ScanFunc:
    """codeql returns a ScanFunc that makes a CodeQL database of a folder and runs a query suite of language on it.

    It builds a Go application, because CodeQL reads Go only from a build. It reads each other language with no build.
    The suite comes from the query packs of the CodeQL bundle, so codeql must be the command of a bundle.
    """
    return sarif_scanner(
        lambda scratch: [
            ["codeql", "database", "create", str(scratch / "database"), f"--language={language}", "--source-root=.",
             f"--build-mode={'autobuild' if language == 'go' else 'none'}"],
            ["codeql", "database", "analyze", str(scratch / "database"),
             f"codeql/{language}-queries:codeql-suites/{language}-{suite}.qls", "--format=sarif-latest",
             f"--output={scratch / SARIF}"],
        ]
    )  # fmt: skip


def sarif_scan(log: dict, tree: Path) -> Scan:
    """sarif_scan returns the findings of a SARIF log with one run, with each file path relative to tree.

    The CWEs of a finding are the CWEs in the tags of its rule. A rule with no CWE tag gives no CWE.
    """
    (run,) = log["runs"]
    tool = run["tool"]
    cwes = {
        rule["id"]: tuple(
            f"CWE-{number}"
            for number in sorted({int(number) for tag in rule.get("properties", {}).get("tags", []) for number in CWE_TAG.findall(tag)})
        )
        for component in (tool["driver"], *tool.get("extensions", []))
        for rule in component.get("rules", [])
    }  # fmt: skip

    findings = []
    for result in run["results"]:
        for location in result["locations"]:
            place = location["physicalLocation"]
            file = unquote(urlsplit(place["artifactLocation"]["uri"]).path)
            region = place["region"]
            findings.append(
                Finding(
                    rule=result["ruleId"],
                    cwes=cwes[result["ruleId"]],
                    file=(
                        str(Path(file).resolve().relative_to(tree.resolve()))
                        if os.path.isabs(file)
                        else os.path.normpath(file)
                    ),
                    first_line=region["startLine"],
                    last_line=region.get("endLine", region["startLine"]),
                )
            )
    return Scan(scanner_version=tool["driver"]["semanticVersion"], findings=tuple(findings))
