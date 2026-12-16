from __future__ import annotations

import subprocess
import zipfile
from pathlib import Path

from . import sampling

NAME = "crossvul"

RECORD = "https://zenodo.org/api/records/4734050/files/dataset.zip/content"
ARCHIVE = "dataset.zip"
ARCHIVE_BYTES = 367000512

ROOT = "dataset_final_sorted/"
SAMPLES = "samples"
VULNERABLE = "bad_"
PATCHED = "good_"


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    root = Path(target)
    archive = root / ARCHIVE

    if archive.exists():
        print(f"CrossVul is already at {archive}, so nothing was fetched.")
    else:
        print(f"The CrossVul archive is {size(ARCHIVE_BYTES)}.")
        if download(RECORD, archive):
            return 1

    with zipfile.ZipFile(archive) as opened:
        names = vulnerable_files(opened.namelist())
        if not names:
            print(
                f"{archive} holds no {ROOT}*/{VULNERABLE}* file, so its layout has changed."
            )
            return 1

        print(
            f"{archive} holds {len(names)} vulnerable files, each a {VULNERABLE}file "
            f"under a CWE directory, so the CWE of a sample is its directory name."
        )

        kept = names if take_all else sampling.select(names, cwe_of, identifier, cap)
        written = sampling.record(root, kept, cwe_of, identifier)
        print(f"{sampling.report(kept, cwe_of)}, named in {written}.")

        taken = extract(opened, kept, root / SAMPLES)

    print(
        f"Extracted {taken} files, each vulnerable file and its patched twin, into {root / SAMPLES}."
    )
    return 0


def vulnerable_files(names: list[str]) -> list[str]:
    return [
        name
        for name in names
        if name.startswith(ROOT)
        and name.rsplit("/", 1)[-1].startswith(VULNERABLE)
        and name.count("/") == 3
    ]


def cwe_of(name: str) -> str:
    return name[len(ROOT) :].split("/")[0]


def identifier(name: str) -> str:
    return name[len(ROOT) :]


def extract(opened: zipfile.ZipFile, kept: list[str], into: Path) -> int:
    held = set(opened.namelist())
    taken = 0
    for name in kept:
        for member in (name, patched(name)):
            if member in held:
                opened.extract(member, path=into)
                taken += 1
    return taken


def patched(name: str) -> str:
    directory, _, leaf = name.rpartition("/")
    return f"{directory}/{PATCHED}{leaf[len(VULNERABLE) :]}"


def download(url: str, path: Path) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")

    if subprocess.run(
        ["curl", "-fL", "--retry", "3", "--output", str(partial), url]
    ).returncode:
        print(f"curl could not download {url}, so {path} was not written.")
        return 1

    partial.replace(path)
    print(f"Wrote {path}.")
    return 0


def size(count: int) -> str:
    if count >= 1 << 30:
        return f"{count / (1 << 30):.1f} GiB"
    return f"{count / (1 << 20):.0f} MiB"
