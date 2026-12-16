from __future__ import annotations

import json
import shutil
import urllib.request
import zipfile
from pathlib import Path

from . import sampling

NAME = "osv"
ECOSYSTEM = "PyPI"
EXPORT_URL = f"https://osv-vulnerabilities.storage.googleapis.com/{ECOSYSTEM}/all.zip"
ECOSYSTEM_LIST_URL = "https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt"
ARCHIVE = f"{ECOSYSTEM}-all.zip"
RECORDS = "records"
INDEX = "index.json"
TIMEOUT = 120


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    root = Path(target)
    index = root / INDEX

    if index.exists():
        print(
            f"OSV is already prepared: {index} indexes the advisories kept in "
            f"{root / RECORDS}, so nothing was fetched."
        )
        return 0

    root.mkdir(parents=True, exist_ok=True)
    archive = root / ARCHIVE
    if not archive.exists() and not download(EXPORT_URL, archive):
        return 1

    rows = read_index(archive)
    if not rows:
        print(f"{archive} holds no OSV records, so delete it and run this again.")
        return 1

    print(
        f"OSV publishes one zip export per ecosystem, listed at {ECOSYSTEM_LIST_URL}, "
        f"and this script takes the {ECOSYSTEM} one because the rest of this project "
        f"works on Python samples."
    )
    print(
        f"{archive} is {archive.stat().st_size} bytes of zipped JSON and holds "
        f"{len(rows)} advisories, each carrying the "
        f"severity OSV keeps in database_specific."
    )

    with_cwe = [row for row in rows if row["cwe"]]
    print(
        f"{len(with_cwe)} of the {len(rows)} advisories name a CWE in "
        f"database_specific.cwe_ids, and the other {len(rows) - len(with_cwe)} name "
        f"none, most of those being malicious package reports, so the sample is "
        f"stratified over the {len(with_cwe)} advisories that carry a CWE."
    )

    if take_all:
        kept = sorted(rows, key=identifier)
        print(f"all {len(kept)} advisories were kept because take_all was asked for.")
    else:
        kept = sampling.select(with_cwe, cwe_of, identifier, cap)
        print(sampling.report(kept, cwe_of))

    written = extract(archive, kept, root / RECORDS)
    index.write_text(json.dumps(kept, indent=2, sort_keys=True) + "\n")
    selection = sampling.record(root, kept, cwe_of, identifier)
    print(
        f"wrote {written} advisory records to {root / RECORDS}, indexed them in "
        f"{index} and listed the chosen identifiers in {selection}."
    )
    return 0


def download(url: str, destination: Path) -> bool:
    print(f"fetching {url} into {destination}.")
    try:
        with (
            urllib.request.urlopen(url, timeout=TIMEOUT) as response,
            destination.open("wb") as handle,
        ):
            shutil.copyfileobj(response, handle)
    except OSError as error:
        destination.unlink(missing_ok=True)
        print(f"{url} could not be fetched: {error}")
        return False
    return True


def read_index(archive: Path) -> list[dict]:
    rows = []
    with zipfile.ZipFile(archive) as bundle:
        for member in sorted(bundle.namelist()):
            if not member.endswith(".json"):
                continue
            rows.append(row_for(json.loads(bundle.read(member)), member))
    return rows


def row_for(record: dict, member: str) -> dict:
    specific = record.get("database_specific") or {}
    return {
        "id": record.get("id") or member[: -len(".json")],
        "cwe": next(iter(specific.get("cwe_ids") or []), ""),
        "severity": specific.get("severity") or "",
        "aliases": record.get("aliases") or [],
        "modified": record.get("modified") or "",
        "member": member,
    }


def extract(archive: Path, rows: list[dict], into: Path) -> int:
    into.mkdir(parents=True, exist_ok=True)
    written = 0

    with zipfile.ZipFile(archive) as bundle:
        for row in rows:
            member = row["member"]
            if member != Path(member).name or member.startswith("."):
                print(f"the archive member {member} is not a plain file name, skipped.")
                continue
            (into / member).write_bytes(bundle.read(member))
            written += 1

    return written


def identifier(row: dict) -> str:
    return row["id"]


def cwe_of(row: dict) -> str:
    return row["cwe"]
