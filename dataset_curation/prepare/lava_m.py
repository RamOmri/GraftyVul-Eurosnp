from __future__ import annotations

import subprocess
import tarfile
from pathlib import Path

from . import sampling

NAME = "lava-m"
ARCHIVE = "lava_corpus.tar.xz"
UPSTREAM = "https://panda.moyix.net/~moyix/lava_corpus.tar.xz"
ARCHIVED_COPY = (
    "http://web.archive.org/web/20231204053233id_/"
    "https://panda.moyix.net/~moyix/lava_corpus.tar.xz"
)
SOURCES = (UPSTREAM, ARCHIVED_COPY)
MEMBER_PREFIX = "lava_corpus/LAVA-M/"
CORPUS_DIRECTORY = Path("lava_corpus") / "LAVA-M"
PROGRAMS = ("base64", "md5sum", "uniq", "who")
BUG_LIST = "validated_bugs"
DOWNLOAD_SIZE = "about 101 MiB"


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    destination = Path(target)
    corpus = destination / CORPUS_DIRECTORY
    archive = destination / ARCHIVE

    if bug_lists(corpus) and (destination / sampling.SELECTION_FILE).exists():
        print(f"LAVA-M is already at {corpus}, so nothing was fetched.")
        return 0

    destination.mkdir(parents=True, exist_ok=True)
    print(f"The LAVA corpus archive is {DOWNLOAD_SIZE}.")

    if not archive.exists() and not download(archive):
        say_what_a_person_must_do()
        return 1

    print(f"Extracting the four LAVA-M programs from {archive} into {destination}.")
    extract(archive, destination)

    lists = bug_lists(corpus)
    if not lists:
        print(f"{archive} held no {MEMBER_PREFIX} programs, so nothing was extracted.")
        return 1

    bugs = read_bugs(lists)
    found = ", ".join(f"{name} {len(ids)}" for name, ids in sorted(lists.items()))
    print(f"{corpus} holds {len(bugs)} validated injected bugs: {found}.")
    print("LAVA-M records no CWE for a bug, every injected bug being a memory fault.")
    print("The sample is therefore stratified by nothing, in identifier order.")

    kept = bugs if take_all else sampling.select(bugs, cwe_of, identifier, cap)
    path = sampling.record(destination, kept, cwe_of, identifier)
    print(sampling.report(kept, cwe_of))
    print(f"The chosen bug identifiers are in {path}.")
    return 0


def download(archive: Path) -> bool:
    for url in SOURCES:
        print(f"Fetching {url} into {archive}.")
        command = [
            "curl",
            "-fL",
            "--retry",
            "2",
            "--connect-timeout",
            "15",
            "--max-time",
            "900",
            "-o",
        ]
        result = subprocess.run([*command, str(archive), url], check=False)
        if result.returncode == 0:
            return True
        print(f"curl failed with status {result.returncode} for {url}.")
        archive.unlink(missing_ok=True)
    return False


def say_what_a_person_must_do() -> None:
    print("Neither source served the archive, so a person must find a copy.")
    print(f"The authors' host is {UPSTREAM}, which is refusing connections.")
    print(f"The Internet Archive copy is {ARCHIVED_COPY}, which also failed here.")
    print("Ask the LAVA authors for the corpus, or rebuild it with the LAVA tool")
    print("at https://github.com/panda-re/lava, which needs a person to build it.")


def extract(archive: Path, destination: Path) -> None:
    with tarfile.open(archive, "r:xz") as handle:
        wanted = [
            member
            for member in handle.getmembers()
            if member.name.startswith(MEMBER_PREFIX)
        ]
        handle.extractall(destination, members=wanted, filter="data")


def bug_lists(corpus: Path) -> dict[str, list[str]]:
    found = {}
    for program in PROGRAMS:
        path = corpus / program / BUG_LIST
        if path.exists():
            ids = [
                line.strip() for line in path.read_text().split("\n") if line.strip()
            ]
            if ids:
                found[program] = ids
    return found


def read_bugs(lists: dict[str, list[str]]) -> list[tuple[str, str]]:
    return [(program, bug) for program in sorted(lists) for bug in lists[program]]


def identifier(bug: tuple[str, str]) -> str:
    program, number = bug
    return f"{program}-{number.zfill(6)}"


def cwe_of(bug: tuple[str, str]) -> str:
    return ""
