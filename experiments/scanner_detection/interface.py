"""Build the page that shows the scanner verdicts of a random sample of the main run.

Usage: python3 -m experiments.scanner_detection.interface [--count 50] [--seed 20261126]

The page is interface/index.html beside this module, and it needs no network. For each sample it shows the
sample's CWE, the verdict of each scanner with the CWEs that it reported, vuln.patch with the lines of each
finding marked, and exploit.sh. The build puts the data of the samples in the script tag of the page.
The samples are the first --count names of one shuffle with the seed, so a larger count keeps the same start.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from pathlib import Path

from experiments.launch import MAIN, PROJECT_DIR
from experiments.scanner_detection.cwe import PARENTS_FILE, FamilyFunc, family
from patches.diff import patch_files
from patches.testfiles import is_test_file

RESULTS = PROJECT_DIR / "data" / "scanner"
PAGE = Path(__file__).with_name("interface") / "index.html"
DATA_TAG = re.compile(r'(<script type="application/json" id="samples">).*?(</script>)', re.S)
SCANNERS = ("semgrep", "codeql")


def sample_page(folder: Path, evaluations: list[dict], in_family: FamilyFunc) -> dict:
    """sample_page returns what the page shows for one sample, from the sample folder and its scanner files.

    A finding is listed when it is on a modified line. Its match is "exact" for the intended CWE,
    "family" for a CWE of the intended CWE's family, and "other" for each other finding.
    """
    intended = evaluations[0]["cwe"]
    files = patch_files((folder / "vuln.patch").read_text(errors="replace"))
    return {
        "sample": folder.name,
        "target_repo": evaluations[0]["target_repo"],
        "cwe": intended,
        "scanners": [
            {
                "name": evaluation["scanner"],
                "version": evaluation["scanner_version"],
                "rules": evaluation["rules"],
                "findings": [
                    {key: finding[key] for key in ("rule", "cwes", "file", "first_line", "last_line")}
                    | {
                        "match": "exact"
                        if intended in finding["cwes"]
                        else "family"
                        if any(in_family(intended, cwe) for cwe in finding["cwes"])
                        else "other"
                    }
                    for finding in evaluation["findings"]
                    if finding["on_modified_line"]
                ],
                "findings_in_test_files": sum(finding["in_test_file"] for finding in evaluation["findings"]),
                "findings_in_all": len(evaluation["findings"]),
            }
            for evaluation in evaluations
        ],
        "files": [{**file, "test_file": is_test_file(file["path"])} for file in files],
        "exploit": (folder / "exploit.sh").read_text(errors="replace"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--count", type=int, default=50)
    parser.add_argument("--seed", type=int, default=20261126)
    args = parser.parse_args(argv)

    scanned = sorted(
        folder.name
        for folder in MAIN.iterdir()
        if all((RESULTS / scanner / f"{folder.name}.json").is_file() for scanner in SCANNERS)
    )
    if args.count > len(scanned):
        parser.error(f"--count {args.count} is more than the {len(scanned)} samples that each scanner has a file for")

    in_family = family(json.loads(PARENTS_FILE.read_text())["parents"])
    pages = [
        sample_page(
            MAIN / name,
            [json.loads((RESULTS / scanner / f"{name}.json").read_text()) for scanner in SCANNERS],
            in_family,
        )
        for name in random.Random(args.seed).sample(scanned, len(scanned))[: args.count]
    ]

    data = json.dumps({"seed": args.seed, "samples": pages}, separators=(",", ":")).replace("<", "\\u003c")
    page, filled = DATA_TAG.subn(lambda tag: tag.group(1) + data + tag.group(2), PAGE.read_text())
    if filled != 1:
        raise ValueError(f"{PAGE} has no script tag with the id samples")
    PAGE.write_text(page)
    print(f"{len(pages)} samples of {len(scanned)} in {PAGE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
