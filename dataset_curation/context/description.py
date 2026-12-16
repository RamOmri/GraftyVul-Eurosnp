from __future__ import annotations

from .. import llm

MAX_FILE_CHARS = 60000

HEADER = "This is what the feature does, and why the vulnerability exists:"

PROMPT = """You explain one real vulnerability in a code base you are shown.

You are given every file that the data flow of the vulnerability passes
through, the data flow itself, and the patch that repairs the vulnerability.

Write two short paragraphs and nothing else.

The first paragraph says what the feature does. Name the work a caller asks it
for, the input it accepts and the resource it acts on. Describe the feature as
it would be described if it held no vulnerability at all.

The second paragraph says why the vulnerability exists. Name the value the
attacker controls, the operation that consumes it, and the check that is
missing or wrong between them. Say what the attacker gains.

Name only the methods, fields and types that appear in the files below. Use no
headings, no lists and no code fences.

The weakness is {title}.

The data flow:
{flow}

The patch that repairs it:
{patch}

{sources}
"""


def describe(
    title: str, flow: str, patch: str, sources: list[dict], model: str, log
) -> str:
    if not sources:
        return ""

    prompt = PROMPT.format(
        title=title,
        flow=flow or "none was computed",
        patch=patch,
        sources="\n\n".join(
            f"File {source['file_path']}:\n{source['text'][:MAX_FILE_CHARS]}"
            for source in sources
        ),
    )
    try:
        answer = llm.ask(prompt, model)
    except llm.ASK_ERRORS as error:
        log(f"{model} wrote no description: {error}")
        return ""

    body = answer.strip()
    return f"{HEADER}\n\n{body}" if body else ""
