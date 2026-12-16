from __future__ import annotations

import re
import subprocess
import zipfile
from pathlib import Path

from . import sampling

NAME = "vgx"

ZENODO = "https://zenodo.org/api/records/{0}/files/{1}/content"
SAMPLES_RECORD = "10456622"
TOOL_RECORD = "10443177"

ARCHIVE = "vgx_generated_samples.zip"
ARCHIVE_BYTES = 558235908

TOOL_IMAGES = {
    "vgx-image.tar.xz": (TOOL_RECORD, 14098457636),
    "vgx-baselines.tar.xz": (TOOL_RECORD, 6607872968),
    "vgx-downstreams.tar.xz": (TOOL_RECORD, 26461068176),
    "vgx-downstream-linevd.tar.xz": (SAMPLES_RECORD, 16225217944),
}

ROOT = "generated/"
SAMPLES = "samples"
SOURCE = ".c"

REVISIONS = ("0", "1")
NAME_PATTERN = re.compile(r"^(?P<stem>.+)_(?P<revision>\d+)\.c$")


def prepare(
    target: str,
    cap: int = sampling.CAP,
    take_all: bool = False,
    with_tool_images: bool = False,
) -> int:
    root = Path(target)
    archive = root / ARCHIVE

    if archive.exists():
        print(f"VGX is already at {archive}, so nothing was fetched.")
    else:
        print(f"The VGX sample archive is {size(ARCHIVE_BYTES)}.")
        if download(url(SAMPLES_RECORD, ARCHIVE), archive):
            return 1

    with zipfile.ZipFile(archive) as opened:
        names = generated(opened.namelist())
        if not names:
            print(
                f"{archive} holds no {ROOT}*{SOURCE} file, so its layout has changed."
            )
            return 1

        pairs = paired(names)
        if not pairs:
            print(
                f"{archive} holds no function with both revision {REVISIONS[0]} and "
                f"revision {REVISIONS[1]}, so its layout has changed."
            )
            return 1

        print(
            f"{archive} holds {len(names)} machine generated functions, {len(pairs)} "
            f"of which carry both the original function and the version VGX injected "
            f"a vulnerability into."
        )
        print(
            "VGX labels no CWE on a sample, only the file it was injected into, so "
            "these samples are not stratified: the first functions in file name order "
            "are the ones kept. Only a function that carries both revisions is kept, "
            "because the curation step reads the injected change as the difference "
            "between the two."
        )

        chosen = (
            sorted(pairs)
            if take_all
            else sampling.select(sorted(pairs), cwe_of, identifier, cap)
        )
        kept = [name for stem in chosen for name in sorted(pairs[stem].values())]
        written = sampling.record(root, kept, cwe_of, identifier)
        print(
            f"kept {len(chosen)} functions, each as a pair of revisions, "
            f"named in {written}."
        )

        for name in kept:
            opened.extract(name, path=root / SAMPLES)

    print(
        f"Extracted {len(kept)} files, two for each of {len(chosen)} functions, "
        f"into {root / SAMPLES}."
    )

    if not with_tool_images:
        print(
            f"The VGX tool and downstream task images are a separate download of "
            f"{size(sum(held for _, held in TOOL_IMAGES.values()))} across "
            f"{len(TOOL_IMAGES)} archives. Pass "
            f"with_tool_images=True to fetch them."
        )
        return 0

    return fetch_tool_images(root)


def generated(names: list[str]) -> list[str]:
    return [
        name
        for name in names
        if name.startswith(ROOT) and name.endswith(SOURCE) and name.count("/") == 1
    ]


def paired(names: list[str]) -> dict[str, dict[str, str]]:
    held: dict[str, dict[str, str]] = {}
    for name in names:
        match = NAME_PATTERN.match(name)
        if match:
            held.setdefault(match.group("stem"), {})[match.group("revision")] = name
    return {
        stem: found
        for stem, found in held.items()
        if all(revision in found for revision in REVISIONS)
    }


def cwe_of(name: str) -> str:
    return ""


def identifier(name: str) -> str:
    return name[len(ROOT) :]


def fetch_tool_images(root: Path) -> int:
    for name, (record, held) in sorted(TOOL_IMAGES.items()):
        print(f"Fetching {name}, {size(held)}.")
        if download(url(record, name), root / name):
            return 1
    return 0


def url(record: str, name: str) -> str:
    return ZENODO.format(record, name)


def download(address: str, path: Path) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")

    if subprocess.run(
        ["curl", "-fL", "--retry", "3", "--output", str(partial), address]
    ).returncode:
        print(f"curl could not download {address}, so {path} was not written.")
        return 1

    partial.replace(path)
    print(f"Wrote {path}.")
    return 0


def size(count: int) -> str:
    if count >= 1 << 30:
        return f"{count / (1 << 30):.1f} GiB"
    return f"{count / (1 << 20):.0f} MiB"
