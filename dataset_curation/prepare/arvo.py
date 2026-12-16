from __future__ import annotations

import contextlib
import sqlite3
import subprocess
from pathlib import Path

from . import sampling

NAME = "arvo"

RELEASE = "https://github.com/n132/ARVO-Meta/releases/download/v3.0.0/arvo.db"
DATABASE = "arvo.db"
DATABASE_BYTES = 162656256

IMAGE = "n132/arvo"
IMAGE_BYTES = 3679792528

QUERY = """
    SELECT localId, project, language, fuzz_engine, sanitizer, crash_type,
           severity, patch_url, fix_commit
    FROM arvo
    WHERE reproduced = 1
    ORDER BY localId
"""


def prepare(
    target: str,
    cap: int = sampling.CAP,
    take_all: bool = False,
    with_images: bool = False,
) -> int:
    root = Path(target)
    database = root / DATABASE

    if database.exists():
        print(f"ARVO is already at {database}, so nothing was fetched.")
    else:
        print(f"The ARVO metadata database is {size(DATABASE_BYTES)}.")
        if download(RELEASE, database):
            return 1

    rows = records(database)
    if not rows:
        print(
            f"{database} holds no reproduced vulnerability, so there is nothing to keep."
        )
        return 1

    print(f"{database} holds {len(rows)} reproduced vulnerabilities.")
    print(
        "ARVO records no CWE for a sample, only the OSS-Fuzz crash type, so these "
        "samples are not stratified: the first ones in issue identifier order are "
        "the ones kept."
    )

    kept = rows if take_all else sampling.select(rows, cwe_of, identifier, cap)
    written = sampling.record(root, kept, cwe_of, identifier)
    print(f"{sampling.report(kept, cwe_of)}, named in {written}.")

    if not with_images:
        print(
            f"The reproducible container images are a separate download of about "
            f"{size(IMAGE_BYTES)} each, two for every vulnerability, from Docker Hub "
            f"{IMAGE}. Pass with_images=True to pull the ones for the kept samples."
        )
        return 0

    return pull(kept)


def records(database: Path) -> list[dict]:
    with contextlib.closing(
        sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    ) as connection:
        connection.row_factory = sqlite3.Row
        return [dict(row) for row in connection.execute(QUERY)]


def cwe_of(row: dict) -> str:
    return ""


def identifier(row: dict) -> str:
    return str(row["localId"])


def pull(kept: list[dict]) -> int:
    tags = [
        f"{IMAGE}:{row['localId']}-{version}"
        for row in kept
        for version in ("vul", "fix")
    ]
    print(f"Pulling {len(tags)} images, which will take tens of gigabytes of disk.")

    failed = [tag for tag in tags if subprocess.run(["docker", "pull", tag]).returncode]
    if failed:
        print(
            f"docker could not pull {len(failed)} of {len(tags)} images, such as {failed[0]}."
        )
        return 1

    print(f"docker pulled all {len(tags)} images for the kept vulnerabilities.")
    return 0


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
