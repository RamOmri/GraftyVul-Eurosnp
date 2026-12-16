from __future__ import annotations

import re
import subprocess
import zipfile
from pathlib import Path

from . import sampling

NAME = "juliet"
DOWNLOADS = "https://samate.nist.gov/SARD/downloads/test-suites"
SUITES = {
    "c-cplusplus": (
        f"{DOWNLOADS}/2017-10-01-juliet-test-suite-for-c-cplusplus-v1-3.zip",
        152957342,
    ),
    "java": (
        f"{DOWNLOADS}/2017-10-01-juliet-test-suite-for-java-v1-3.zip",
        76798417,
    ),
}
SUPPORT = "testcasesupport"
CWE_PATTERN = re.compile(r"^CWE(\d+)_")
VARIANT_PATTERN = re.compile(r"^(.*_\d+)[a-z]$")


def prepare(
    target: str,
    cap: int = sampling.CAP,
    take_all: bool = False,
    allow_large: bool = False,
) -> int:
    destination = Path(target)

    if prepared(destination):
        print(
            f"The Juliet test suite is already at {destination}, nothing was fetched."
        )
        return 0

    for suite, (url, size) in SUITES.items():
        print(f"The Juliet {suite} suite is {megabytes(size)} at {url}.")

    if take_all and not allow_large:
        print("Keeping every test case extracts more than a gigabyte of source.")
        print("Pass allow_large=True to prepare if that is what you want.")
        return 1

    destination.mkdir(parents=True, exist_ok=True)
    archives = {}
    for suite, (url, size) in SUITES.items():
        archive = destination / Path(url).name
        if archive.exists() and archive.stat().st_size == size:
            print(f"{archive} is already here, so it was not fetched again.")
        else:
            download(url, archive)
        archives[suite] = archive

    cases, members, support = read_cases(archives)
    print("A test case here is one group of files that share a base name.")
    print(f"The two archives hold {len(cases)} test cases across {strata(cases)} CWEs.")

    kept = cases if take_all else sampling.select(cases, cwe_of, identifier, cap)
    extract(archives, kept, members, support, destination)

    path = sampling.record(destination, kept, cwe_of, identifier)
    print(sampling.report(kept, cwe_of))
    print(f"The chosen test case identifiers are in {path}.")
    return 0


def prepared(destination: Path) -> bool:
    if not (destination / sampling.SELECTION_FILE).exists():
        return False
    return all((destination / suite).is_dir() for suite in SUITES)


def megabytes(size: int) -> str:
    return f"about {size / 1024 / 1024:.0f} MiB"


def download(url: str, archive: Path) -> None:
    print(f"Fetching {url} into {archive}.")
    command = ["curl", "-fL", "--retry", "2", "--max-time", "1800", "-o"]
    result = subprocess.run([*command, str(archive), url], check=False)
    if result.returncode != 0:
        archive.unlink(missing_ok=True)
        raise RuntimeError(f"curl failed with status {result.returncode} for {url}")


def read_cases(
    archives: dict[str, Path],
) -> tuple[
    list[tuple[str, str]], dict[str, list[tuple[str, str]]], list[tuple[str, str]]
]:
    cases: dict[str, str] = {}
    members: dict[str, list[tuple[str, str]]] = {}
    support: list[tuple[str, str]] = []

    for suite, archive in archives.items():
        with zipfile.ZipFile(archive) as handle:
            for name in handle.namelist():
                if name.endswith("/"):
                    continue
                if SUPPORT in name:
                    support.append((suite, name))
                    continue
                cwe = cwe_in(name)
                if not cwe:
                    continue
                case = f"{suite}:{base_name(name)}"
                cases[case] = cwe
                members.setdefault(case, []).append((suite, name))

    if not cases:
        raise RuntimeError("the Juliet archives hold no CWE test case directories")
    return sorted(cases.items()), members, support


def cwe_in(name: str) -> str:
    for part in Path(name).parts:
        match = CWE_PATTERN.match(part)
        if match:
            return f"CWE-{match.group(1)}"
    return ""


def base_name(name: str) -> str:
    stem = Path(name).stem
    match = VARIANT_PATTERN.match(stem)
    return match.group(1) if match else stem


def extract(
    archives: dict[str, Path],
    kept: list[tuple[str, str]],
    members: dict[str, list[tuple[str, str]]],
    support: list[tuple[str, str]],
    destination: Path,
) -> None:
    wanted: dict[str, list[str]] = {suite: [] for suite in archives}
    for case, _ in kept:
        for suite, name in members[case]:
            wanted[suite].append(name)
    for suite, name in support:
        wanted[suite].append(name)

    for suite, archive in archives.items():
        into = destination / suite
        with zipfile.ZipFile(archive) as handle:
            for name in wanted[suite]:
                handle.extract(name, into)
        print(f"{len(wanted[suite])} files were extracted into {into}.")


def identifier(case: tuple[str, str]) -> str:
    return case[0]


def cwe_of(case: tuple[str, str]) -> str:
    return case[1]


def strata(cases: list[tuple[str, str]]) -> int:
    return len(sampling.counts(cases, cwe_of))
