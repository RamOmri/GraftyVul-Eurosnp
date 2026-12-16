from __future__ import annotations

import re

from .. import llm

HUNK_PATTERN = re.compile(r"^@@ -(\d+)", re.MULTILINE)
ANSWER_PATTERN = re.compile(r"([^\s:]+):(\d+)")

PROMPT = """You find the line a vulnerability sits on.

You are given the patch that repairs one real vulnerability. Each file in the
patch starts with its path, then hunks. A hunk header has the form
@@ -<old start>,<old count> +<new start>,<new count> @@. The numbers after the
minus sign are line numbers in the vulnerable revision, before the repair.

Name the one line in the vulnerable revision where the dangerous operation
happens. That is the line the patch guards, replaces or removes. It is not the
line of the guard the patch adds, because that line does not exist yet in the
vulnerable revision.

Use the old line numbers. Write one line of text in the form
<file path>:<line number>, copying the path exactly from the patch. Write
nothing else.

{patch}
"""


def locate(patch: str, paths: list[str], model: str, log) -> dict:
    fallback = first_changed_line(patch, paths)
    if not patch or not paths:
        return fallback

    try:
        answer = llm.ask(PROMPT.format(patch=patch), model)
    except llm.ASK_ERRORS as error:
        log(f"{model} named no sink line: {error}")
        return fallback
    return parse(answer, paths) or fallback


def parse(answer: str, paths: list[str]) -> dict:
    offered = set(paths)
    for path, number in ANSWER_PATTERN.findall(answer):
        if path in offered and int(number) > 0:
            return {"file_path": path, "line": int(number)}
    return {}


def first_changed_line(patch: str, paths: list[str]) -> dict:
    for block in patch.split("\n\n"):
        path = block.split("\n", 1)[0].strip()
        if path not in set(paths):
            continue
        found = HUNK_PATTERN.search(block)
        if found:
            return {"file_path": path, "line": int(found.group(1))}
    return {"file_path": paths[0] if paths else "", "line": 1}
