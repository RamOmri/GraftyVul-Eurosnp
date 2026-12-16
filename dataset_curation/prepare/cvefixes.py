from __future__ import annotations

import csv
import gzip
import io
import json
import re
import struct
import tarfile
import urllib.request
import zlib
from collections.abc import Iterator
from pathlib import Path

from . import sampling

NAME = "cvefixes"
VERSION = "v1.0.8"
ZENODO_RECORD = "https://zenodo.org/records/13118970"
ARCHIVE = f"CVEfixes_{VERSION}.zip"
ARCHIVE_URL = f"{ZENODO_RECORD}/files/{ARCHIVE}?download=1"
ARCHIVE_BYTES = 12708711268
DUMP = f"CVEfixes_{VERSION}/Data/CVEfixes_{VERSION}.sql.gz"
DUMP_HEADER = 1485686
FEEDS = f"CVEfixes_{VERSION}/Data/nvdcve-1.1-2024-07-23.tgz"
FEEDS_HEADER = 12638926238
MINING = "https://github.com/secureIT-project/CVEfixes"
TABLE = "fixes"
INDEX = "index.json"
TIMEOUT = 120
CHUNK = 1 << 20
NULL = "NULL"

INSERT = re.compile(rb"INSERT INTO\s+[\"'`\[]?fixes[\"'`\]]?\s+VALUES\((.*)\);\s*$")
CVE_ID = re.compile(rb'"CVE_data_meta"\s*:\s*\{\s*"ID"\s*:\s*"(CVE-[0-9A-Za-z.-]+)"')
WEAKNESS = re.compile(rb'"value"\s*:\s*"(CWE-\d+)"')


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    root = Path(target)
    index = root / INDEX

    if index.exists():
        print(
            f"CVEfixes is already prepared: {index} holds the chosen fix commits, so "
            f"nothing was fetched."
        )
        return 0

    print(
        f"the Zenodo record {ZENODO_RECORD} ships one archive, {ARCHIVE}, of "
        f"{ARCHIVE_BYTES} bytes; it holds the text dump {DUMP} and "
        f"not a prebuilt database, so this script reads the dump over HTTP with range "
        f"requests and keeps neither the archive nor a database on disk."
    )

    rows = read_fixes()
    if not rows:
        print(
            f"the {TABLE} table in {DUMP} served no rows, so either the record changed "
            f"or the range request failed; nothing was written."
        )
        return 1

    weaknesses = read_cwes()
    for row in rows:
        row["cwe"] = weaknesses.get(row["cve"], "")

    named = sum(1 for row in rows if row["cwe"])
    print(
        f"the dump holds {len(rows)} vulnerability fixing commits across "
        f"{len({row['repo_url'] for row in rows})} repositories and "
        f"{len({row['cve'] for row in rows})} CVEs."
    )
    print(
        f"the CWE of each commit comes from {FEEDS}, the NVD feeds the record ships "
        f"beside the dump and the mining code at {MINING} builds its cwe_classification "
        f"table from; the dump writes that table after its file and method diffs, which "
        f"no range request can reach without the whole 12.7 GB."
    )
    print(
        f"the feeds name a CWE number for {named} commits, and the {sampling.UNKNOWN} "
        f"stratum takes the other {len(rows) - named}, classified only as "
        f"NVD-CWE-noinfo or NVD-CWE-Other."
    )

    if take_all:
        kept = sorted(rows, key=identifier)
        print(f"all {len(kept)} fix commits were kept because take_all was asked for.")
    else:
        kept = sampling.select(rows, cwe_of, identifier, cap)
        print(sampling.report(kept, cwe_of))

    root.mkdir(parents=True, exist_ok=True)
    index.write_text(json.dumps(kept, indent=2, sort_keys=True) + "\n")
    selection = sampling.record(root, kept, cwe_of, identifier)
    print(
        f"wrote {len(kept)} fix commits to {index} and listed the chosen identifiers "
        f"in {selection}."
    )
    return 0


class Stream(io.RawIOBase):
    def __init__(self, chunks: Iterator[bytes]) -> None:
        self.chunks = chunks
        self.held = b""

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        while not self.held:
            self.held = next(self.chunks, b"")
            if not self.held:
                return 0

        taken = min(len(buffer), len(self.held))
        buffer[:taken] = self.held[:taken]
        self.held = self.held[taken:]
        return taken


def inflated(offset: int) -> Iterator[bytes]:
    request = urllib.request.Request(ARCHIVE_URL, headers={"Range": f"bytes={offset}-"})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        header = response.read(30)
        if header[:4] != b"PK\x03\x04":
            raise RuntimeError(
                f"{ARCHIVE_URL} holds no zip entry at byte {offset}, so the record is "
                f"not the one this script knows"
            )
        name_length, extra_length = struct.unpack("<HH", header[26:30])
        response.read(name_length + extra_length)

        unzip = zlib.decompressobj(-zlib.MAX_WBITS)
        while True:
            chunk = response.read(CHUNK)
            if not chunk:
                return
            plain = unzip.decompress(chunk)
            if plain:
                yield plain


def reader(offset: int) -> io.BufferedReader:
    return io.BufferedReader(Stream(inflated(offset)))


def read_fixes() -> list[dict]:
    rows = []
    with gzip.GzipFile(fileobj=reader(DUMP_HEADER)) as dump:
        for line in dump:
            if line.startswith(b"INSERT INTO"):
                found = INSERT.match(line)
                if found:
                    rows.append(row_for(found.group(1)))
            elif rows and line.startswith(b"CREATE TABLE"):
                break
    return rows


def row_for(body: bytes) -> dict:
    fields = next(
        csv.reader(
            [body.decode("utf-8", "replace")], quotechar="'", skipinitialspace=True
        )
    )
    cve, commit, repository = (fields + ["", "", ""])[:3]
    return {
        "cve": cve,
        "hash": commit,
        "repo_url": "" if repository == NULL else repository,
        "cwe": "",
    }


def read_cwes() -> dict[str, str]:
    found = {}
    with tarfile.open(fileobj=reader(FEEDS_HEADER), mode="r|gz") as feeds:
        for member in feeds:
            if not member.name.endswith(".json"):
                continue
            found.update(weaknesses(feeds.extractfile(member).read()))
    return found


def weaknesses(body: bytes) -> dict[str, str]:
    found = {}
    marks = [
        (match.start(), match.group(1).decode()) for match in CVE_ID.finditer(body)
    ]
    for place, (start, cve) in enumerate(marks):
        end = marks[place + 1][0] if place + 1 < len(marks) else len(body)
        named = sorted(
            match.group(1).decode() for match in WEAKNESS.finditer(body, start, end)
        )
        if named:
            found[cve] = named[0]
    return found


def identifier(row: dict) -> str:
    return f"{row['cve']}@{row['hash']}"


def cwe_of(row: dict) -> str:
    return row["cwe"]
