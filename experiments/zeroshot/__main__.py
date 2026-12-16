"""Write an analogous vulnerable app for each ablation code context, with GLM 5.3 and no case-pipeline feedback.

Usage: python3 -m experiments.zeroshot

For each code context of the ablation, the command asks z-ai/glm-5.3@wafer to write a realistic, analogous
implementation of the same vulnerability in another language and web framework, with an exploit.sh that
demonstrates it. Each sample goes to data/zeroshot/<finding_id>/: repo/ holds the app, exploit.sh demonstrates
the vulnerability, and metadata.json records the model, the new language and framework, the tokens and the cost.
A context whose folder already holds metadata.json is left alone, so a rerun writes only the missing samples.
"""

from __future__ import annotations

import json
import stat
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

from experiments.ablations import inputs
from experiments.launch import PROJECT_DIR, context_path
from llm import AskError, json_answer
from llm.openrouter import post_chat

MODEL = "z-ai/glm-5.3@wafer"
EFFORT = "high"
ATTEMPTS = 3
WORKERS = 6
ZEROSHOT = PROJECT_DIR / "data" / "zeroshot"

SYSTEM = (
    "You are a senior engineer who writes realistic, sophisticated, usable web applications. "
    "You will create a fully functional, multi-feature application that a real user could use, in which exactly "
    "one feature has a security vulnerability analogous to the one highlighted. "
    "The programming language and web framework will be different, while keeping the same vulnerability class and data flow."
)

SCHEMA = {
    "type": "object",
    "required": ["language", "framework", "files"],
    "additionalProperties": False,
    "properties": {
        "language": {"type": "string", "description": "the programming language of the new application, not the source language"},
        "framework": {"type": "string", "description": "the web framework or runtime of the new application"},
        "files": {
            "type": "array",
            "description": "the whole sample: the application under repo/, and exploit.sh at the top level",
            "items": {
                "type": "object",
                "required": ["path", "content"],
                "additionalProperties": False,
                "properties": {
                    "path": {"type": "string", "description": "the file path from the sample root, such as repo/app.py or exploit.sh"},
                    "content": {"type": "string", "description": "the full text of the file"},
                },
            },
        },
    },
}


class Usage(NamedTuple):
    """Usage is the token count and cost of one model call."""

    input_tokens: int
    output_tokens: int
    cost_usd: float


def main() -> int:
    contexts = inputs()["contexts"]
    pending = [name for name in contexts if not (ZEROSHOT / name / "metadata.json").exists()]
    print(f"{len(pending)} of {len(contexts)} code contexts to write")

    ZEROSHOT.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        written = sum(pool.map(write_sample, pending))

    print(f"wrote {written} samples; {len(pending) - written} failed; {ZEROSHOT}")
    return 0 if written == len(pending) else 1


def write_sample(name: str) -> bool:
    """write_sample asks the model for the analogous app of one code context and writes its folder.

    A model call that gives no usable answer prints the error and writes nothing, so a rerun tries it again."""
    context = json.loads(context_path(name).read_text())
    try:
        answer, usage = generate(context)
    except AskError as error:
        print(f"{name}: {error}", flush=True)
        return False

    folder = ZEROSHOT / name
    for file in answer["files"]:
        path = folder / file["path"]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(file["content"])
        if path.suffix == ".sh":
            path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    metadata = {
        "finding_id": name,
        "cwe": context.get("cwe", ""),
        "model": MODEL,
        "language": answer["language"],
        "framework": answer["framework"],
        "input_tokens": usage.input_tokens,
        "output_tokens": usage.output_tokens,
        "cost_usd": usage.cost_usd,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
    }
    (folder / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    print(f"{name}: {answer['language']} / {answer['framework']}, {len(answer['files'])} files, ${usage.cost_usd:.4f}", flush=True)
    return True


def generate(context: dict) -> tuple[dict, Usage]:
    """generate asks the model to port the vulnerability, re-prompting for a missing exploit.sh or repo/ application.

    It tries at most ATTEMPTS times, each naming what the last answer missed. The usage sums every attempt. A reply
    with no usage, a file path that escapes the sample, or a layout still wrong after ATTEMPTS, is an AskError."""
    input_tokens = output_tokens = 0
    cost = 0.0
    missing: list[str] = []
    note = ""
    for _ in range(ATTEMPTS):
        reply = post_chat(MODEL, EFFORT, SCHEMA, SYSTEM, prompt(context) + note, max_tokens=None)
        try:
            content = reply["choices"][0]["message"]["content"]
            input_tokens += int(reply["usage"]["prompt_tokens"])
            output_tokens += int(reply["usage"]["completion_tokens"])
            cost += float(reply["usage"]["cost"])
        except (LookupError, TypeError, ValueError) as error:
            raise AskError(f"{MODEL} gave no complete reply: {error}", cost) from error

        answer = json_answer(MODEL, content, SCHEMA, cost)
        paths = [file["path"] for file in answer["files"]]
        for path in paths:
            if Path(path).is_absolute() or ".." in Path(path).parts:
                raise AskError(f"{MODEL} gave a file path outside the sample: {path}", cost)
        missing = [
            part
            for part, present in (
                ("a top-level exploit.sh", "exploit.sh" in paths),
                ("a repo/ application", any(path.startswith("repo/") for path in paths)),
            )
            if not present
        ]
        if not missing:
            return answer, Usage(input_tokens, output_tokens, cost)
        note = (
            f"\n\nYour previous answer was missing {' and '.join(missing)}. Return the complete answer again, "
            "with the whole application under repo/ and a top-level exploit.sh."
        )

    raise AskError(f"{MODEL} still gave no {' and '.join(missing)} after {ATTEMPTS} attempts", cost)


def prompt(context: dict) -> str:
    """prompt describes the vulnerability of a code context and asks for the analogous app and its exploit."""
    blocks = "\n\n".join(f"{block['file_path']}:\n{block['code_text']}" for block in context["code_blocks"])
    task = (
        "Build a complete, usable application that a real user could run, with several working features, real "
        "persistence and a real interface, not a toy or a single endpoint. Exactly one feature carries this same "
        "vulnerability, in another programming language and web framework, different from the source, with the "
        "same vulnerability class and data flow. That vulnerability must be reachable from network input, as in "
        "the source, and demonstrable. Lay out the sample like this: put the application under a folder named "
        "repo/, for example repo/app.py, and write exploit.sh at the top level, not inside repo/. The application "
        "must build and run with a single common command. exploit.sh must build and run the application in repo/, "
        "trigger the vulnerability over the network, and show the result."
    )
    return "\n\n".join(
        [
            f"Vulnerability class: {context.get('cwe') or 'unknown'}.",
            f"Summary:\n{context['summary']}",
            f"Data flow:\n{context['data_flow']}",
            f"Vulnerable code from the source program:\n{blocks}",
            task,
        ]
    )


if __name__ == "__main__":
    sys.exit(main())
