from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from . import sampling

NAME = "secodeplt"
DATASET = "Virtue-AI-HUB/SecCodePLT"
DATASET_PAGE = "https://huggingface.co/datasets/Virtue-AI-HUB/SecCodePLT"
TOKEN_PAGE = "https://huggingface.co/settings/tokens"
ROWS_API = "https://datasets-server.huggingface.co/rows"
CONFIG = "default"
SPLIT = "insecure_coding"
SAMPLES_FILE = "insecure_coding.jsonl"
TOKEN_VARIABLES = ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN", "HUGGINGFACE_TOKEN")
PAGE_SIZE = 100
TIMEOUT = 60
DOWNLOAD_SIZE = "about 561 KiB"


class Gated(RuntimeError):
    pass


def prepare(target: str, cap: int = sampling.CAP, take_all: bool = False) -> int:
    destination = Path(target)
    samples = destination / SAMPLES_FILE

    if samples.exists():
        print(f"SecCodePLT is already at {samples}, so nothing was fetched.")
        return 0

    token = first_token()
    if not token:
        print(f"No Hugging Face token is set in {' or '.join(TOKEN_VARIABLES)}.")
        say_what_a_person_must_do()
        return 1

    print(f"SecCodePLT comes from the Hugging Face dataset {DATASET}, {DOWNLOAD_SIZE}.")
    try:
        rows = read_rows(token)
    except Gated:
        print(f"The token that is set does not reach {DATASET}.")
        say_what_a_person_must_do()
        return 1

    destination.mkdir(parents=True, exist_ok=True)
    samples.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))
    print(f"{len(rows)} insecure coding tasks were written to {samples}.")

    kept = rows if take_all else sampling.select(rows, cwe_of, identifier, cap)
    path = sampling.record(destination, kept, cwe_of, identifier)
    print(sampling.report(kept, cwe_of))
    print(f"The chosen task identifiers are in {path}.")
    return 0


def say_what_a_person_must_do() -> None:
    print(f"{DATASET} is gated, so a person must open the gate before any fetch.")
    print(f"First, sign in to Hugging Face and open {DATASET_PAGE}.")
    print("Second, accept the conditions there, which share your account details.")
    print(f"Third, make a read token at {TOKEN_PAGE}.")
    print(f"Fourth, export that token as {TOKEN_VARIABLES[0]} and run this again.")


def first_token() -> str:
    for variable in TOKEN_VARIABLES:
        token = (os.environ.get(variable) or "").strip()
        if token:
            return token
    return ""


def read_rows(token: str) -> list[dict]:
    page = fetch(0, token)
    total = int(page.get("num_rows_total") or 0)
    rows = [item["row"] for item in page["rows"]]

    while rows and len(rows) < total:
        page = fetch(len(rows), token)
        found = [item["row"] for item in page["rows"]]
        if not found:
            break
        rows.extend(found)

    if not rows:
        raise RuntimeError(f"{ROWS_API} returned no rows for {DATASET}")
    return rows


def fetch(offset: int, token: str) -> dict:
    query = urllib.parse.urlencode(
        {
            "dataset": DATASET,
            "config": CONFIG,
            "split": SPLIT,
            "offset": offset,
            "length": PAGE_SIZE,
        }
    )
    request = urllib.request.Request(
        f"{ROWS_API}?{query}", headers={"Authorization": f"Bearer {token}"}
    )

    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            raise Gated(f"{DATASET} refused the token") from error
        raise RuntimeError(
            f"{ROWS_API} answered {error.code} {error.reason} for {DATASET}"
        ) from error
    except urllib.error.URLError as error:
        raise RuntimeError(
            f"{ROWS_API} could not be reached: {error.reason}"
        ) from error


def identifier(row: dict) -> str:
    return str(row.get("id") or "").strip()


def cwe_of(row: dict) -> str:
    number = str(row.get("CWE_ID") or "").strip()
    if not number:
        return ""
    return number if number.upper().startswith("CWE-") else f"CWE-{number}"
