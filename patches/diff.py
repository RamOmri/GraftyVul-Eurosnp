"""The text of a git patch: its file sections, its hunks and the lines that it adds."""

from __future__ import annotations

import re

FILE_SECTION = re.compile(r"^diff --git a/.* b/(.*)$", re.M)
"""FILE_SECTION matches the header of a file section and holds the path of the file after the patch."""

HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", re.M)
"""HUNK matches a hunk header and holds the old line count, the first new line and the new line count."""


def file_sections(patch: str) -> list[tuple[str, str]]:
    """file_sections returns the patch split at each file header, as (path, section) pairs in patch order.

    A patch with no file header is one section with the path "".
    """
    headers = list(FILE_SECTION.finditer(patch))
    if not headers:
        return [("", patch)]

    ends = [header.start() for header in headers[1:]] + [len(patch)]
    return [
        (header.group(1), patch[header.start() : end])
        for header, end in zip(headers, ends, strict=True)
    ]


def patch_files(patch: str) -> list[dict]:
    """patch_files returns the files of a patch, each with its hunks and the lines of each hunk.

    A line is its kind ("+", "-" or " "), its number in the file after the
    patch, and its text. A removed line has no number.
    """
    files: list[dict] = []
    old_lines = new_lines = number = 0
    for text in patch.split("\n"):
        if old_lines > 0 or new_lines > 0:
            kind = text[0] if text[:1] in ("+", "-", "\\") else " "
            if kind == "\\":
                continue
            files[-1]["hunks"][-1]["lines"].append([kind, None if kind == "-" else number, text[1:]])
            number += kind != "-"
            old_lines -= kind != "+"
            new_lines -= kind != "-"
        elif header := FILE_SECTION.match(text):
            files.append({"path": header.group(1), "hunks": []})
        elif hunk := HUNK.match(text):
            old_lines, number, new_lines = (int(count) if count else 1 for count in hunk.groups())
            files[-1]["hunks"].append({"header": text, "lines": []})
    return files


def added_lines(patch: str) -> dict[str, frozenset[int]]:
    """added_lines returns the line numbers that patch adds to each file.

    A number is a line of the file after the patch. A file with no added line is left out.
    """
    added = {}
    for file in patch_files(patch):
        numbers = frozenset(
            number
            for hunk in file["hunks"]
            for kind, number, _ in hunk["lines"]
            if kind == "+"
        )
        if numbers:
            added[file["path"]] = numbers
    return added
