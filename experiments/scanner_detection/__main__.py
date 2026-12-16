"""Run a security scanner on each sample of the main run, and record if it detects the sample's vulnerability.

Usage: python3 -m experiments.scanner_detection --scanner semgrep|codeql [--sample <ID>]... [--workers <n>]

One scan copies the clean application of the sample's target repo, applies vuln.patch and runs the scanner on the copy.
A sample is detected when a finding is on a line that vuln.patch adds, in a file that is not a test file.
The count also gives the detected samples where such a finding has the intended CWE, or a CWE of its family.
data/scanner/<scanner>/<sample>.json holds the findings of one sample, and it is the record that the sample was
evaluated. A run scans only the samples of data/main with no file.
A run stops before the first scan when the scanner on PATH is not the version that SCANNERS pins.
"""

from __future__ import annotations

import argparse
import json
import operator
import re
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import NamedTuple

from experiments.launch import MAIN, PROJECT_DIR
from experiments.metadata import METADATA, is_sample
from experiments.scanner_detection.cwe import PARENTS_FILE, family
from experiments.scanner_detection.scanners import ScanFunc, codeql, semgrep
from patches.testfiles import is_test_file
from patches.tree import patched_application

TARGET_REPOS = PROJECT_DIR / "target-programs"
RESULTS = PROJECT_DIR / "data" / "scanner"
CWE = re.compile(r"(?i:CWE-)?(\d+)")
SEMGREP_RULES = "p/default"
CODEQL_SUITE = "security-extended"
CODEQL_LANGUAGES = {
    "eshop-onweb": "csharp",
    "express-ts-sqlite": "javascript",
    "fastapi-realworld-example-app": "python",
    "huginn": "ruby",
    "microservices-go": "go",
    "spring-support-portal": "java",
}


class Scanner(NamedTuple):
    """Scanner is one scanner of the experiment: its rules, its pinned version, and its ScanFunc for a target repo.

    version_command prints the version of the scanner on PATH.
    """

    rules: str
    version: str
    version_command: list[str]
    scan_for: Callable[[str], ScanFunc]


SCANNERS = {
    "semgrep": Scanner(
        rules=SEMGREP_RULES,
        version="1.187.0",
        version_command=["semgrep", "--version"],
        scan_for=lambda target_repo: semgrep(SEMGREP_RULES),
    ),
    "codeql": Scanner(
        rules=CODEQL_SUITE,
        version="2.27.6",
        version_command=["codeql", "version", "--format=terse"],
        scan_for=lambda target_repo: codeql(CODEQL_LANGUAGES[target_repo], CODEQL_SUITE),
    ),
}


def evaluation(folder: Path, record: dict, scanner: str) -> dict:
    """evaluation scans the patched application of one sample and returns the content of the sample's file.

    modified_lines holds the lines that vuln.patch adds to each file that is not a test file.
    A finding is on a modified line when its line range holds one of them.
    """
    chosen_scanner = SCANNERS[scanner]
    with patched_application(TARGET_REPOS / record["target_repo"] / "repo", folder / "vuln.patch") as patched:
        scan = chosen_scanner.scan_for(record["target_repo"])(patched.tree)

    modified_lines = {file: lines for file, lines in sorted(patched.added_lines.items()) if not is_test_file(file)}
    return {
        "sample": folder.name,
        "target_repo": record["target_repo"],
        "cwe": f"CWE-{int(CWE.fullmatch(record['cwe']).group(1))}",
        "scanner": scanner,
        "scanner_version": scan.scanner_version,
        "rules": chosen_scanner.rules,
        "modified_lines": {file: sorted(lines) for file, lines in modified_lines.items()},
        "findings": [
            asdict(finding)
            | {
                "in_test_file": is_test_file(finding.file),
                "on_modified_line": not modified_lines.get(finding.file, frozenset()).isdisjoint(
                    range(finding.first_line, finding.last_line + 1)
                ),
            }
            for finding in scan.findings
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scanner", required=True, choices=sorted(SCANNERS))
    parser.add_argument("--sample", action="append", default=[], help="scan only this sample of the main run")
    parser.add_argument("--workers", type=int, default=1, help="the number of scans that run at one time")
    args = parser.parse_args(argv)

    scanner = SCANNERS[args.scanner]
    version_run = subprocess.run(scanner.version_command, check=True, capture_output=True, text=True)
    installed_version = version_run.stdout.strip()
    if installed_version != scanner.version:
        parser.error(f"{args.scanner} {installed_version} is on PATH, and the experiment pins {scanner.version}")

    samples = {
        path.parent.name: (path.parent, record)
        for path in sorted(MAIN.glob(f"*/{METADATA}"))
        if is_sample(record := json.loads(path.read_text()))
    }
    unknown = sorted(set(args.sample) - set(samples))
    if unknown:
        parser.error(f"not a sample of the main run: {', '.join(unknown)}")

    results = RESULTS / args.scanner
    results.mkdir(parents=True, exist_ok=True)
    pending = [name for name in args.sample or samples if not (results / f"{name}.json").is_file()]

    def evaluate(name: str) -> str:
        try:
            content = evaluation(*samples[name], args.scanner)
        except (subprocess.CalledProcessError, OSError, KeyError, ValueError, AttributeError) as error:
            return f"{name}: {error}\n{getattr(error, 'stderr', None) or ''}".rstrip()

        unfinished = results / f"{name}.json.part"
        unfinished.write_text(json.dumps(content, indent=2) + "\n")
        unfinished.replace(results / f"{name}.json")
        print(f"{name}: {len(content['findings'])} findings", flush=True)
        return ""

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        errors = [error for error in pool.map(evaluate, pending) if error]
    for error in errors:
        print(error, file=sys.stderr)

    evaluated = [json.loads(path.read_text()) for name in samples if (path := results / f"{name}.json").is_file()]
    detected = [content for content in evaluated if any(finding["on_modified_line"] for finding in content["findings"])]
    intended_cwe, cwe_of_family = (
        sum(
            any(
                finding["on_modified_line"] and any(matches(content["cwe"], cwe) for cwe in finding["cwes"])
                for finding in content["findings"]
            )
            for content in detected
        )
        for matches in (operator.eq, family(json.loads(PARENTS_FILE.read_text())["parents"]))
    )
    print(
        f"{args.scanner}: detected {len(detected)} of {len(evaluated)} evaluated samples; "
        f"{intended_cwe} with the intended CWE, {cwe_of_family} with a CWE of its family; "
        f"{len(samples) - len(evaluated)} samples of the main run have no file"
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
