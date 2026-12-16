"""Let a model fix one vulnerability by editing a copy of the repository, and take its edits as a diff."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TextIO

import anthropic
from anthropic import beta_tool

from llm.claude import USD_PER_MTOK as CLAUDE_USD_PER_MTOK
from llm.claude import client as claude_client
from llm.fireworks import client as fireworks_client
from llm.openrouter import messages_client as openrouter_client
from llm.openrouter import route as openrouter_route

GLM = "accounts/fireworks/models/glm-5p3"
GLM_WAFER = "z-ai/glm-5.3@wafer"
CLAUDE_MODELS = ("claude-haiku-5-5", "claude-sonnet-5-5")
USD_PER_MTOK = {model: CLAUDE_USD_PER_MTOK[model] for model in CLAUDE_MODELS} | {GLM: (1.40, 4.40)}
OPENROUTER_MODELS = (GLM_WAFER,)
"""OPENROUTER_MODELS holds the models that run through OpenRouter, each as name@provider. OpenRouter bills each reply."""
MODELS = (*USD_PER_MTOK, *OPENROUTER_MODELS)
PRECISION = {GLM: "fp8", GLM_WAFER: "fp4"}
"""PRECISION holds the served precision of each model whose provider documents it."""
FOLDERS = {GLM_WAFER: "glm-5p3"}
"""FOLDERS names the patches folder of each model that completes the runs of another model's folder."""

MAX_TURNS = 40
MAX_NUDGES = 2
MAX_TOOL_OUTPUT = 20_000
BASE_COMMIT = [
    "-c", "user.name=repair-models",
    "-c", "user.email=repair-models@localhost",
    "-c", "commit.gpgsign=false",
    "commit", "-qm", "base", "--no-verify",
]  # fmt: skip

SYSTEM = """You fix security vulnerabilities in source code.
You get a vulnerability report and tools over a copy of the vulnerable repository.
Read the code you need, then edit the files to remove the vulnerability and keep the existing behaviour.
You must change at least one file. When the fix is complete, stop."""

NO_CHANGE = (
    "No file has changed yet. Edit the files to fix the vulnerability, then stop."
)


@dataclass(frozen=True)
class Attempt:
    """One run of the model on one vulnerability."""

    model: str
    patch: str | None
    stop_reason: str | None
    turns: int
    input_tokens: int
    output_tokens: int
    cost_usd: float
    nudges: int
    tool_errors: dict[str, int]
    last_text: str


def client_for(model: str) -> anthropic.Anthropic:
    """The client that serves model: Fireworks for GLM, OpenRouter for OPENROUTER_MODELS, and Anthropic for each other model.

    A model that is not in MODELS is an error, so no other GLM 5.3
    route or precision runs.
    """
    if model not in MODELS:
        raise ValueError(f"no price for the model {model}")
    if model == GLM:
        return fireworks_client()
    if model in OPENROUTER_MODELS:
        return openrouter_client()
    return claude_client()


@contextmanager
def working_copy(repo: Path) -> Generator[Path]:
    """working_copy gives a throwaway copy of repo, without its .git, with all files in one base commit.

    git diff in the copy then shows the edits made after the base commit. The
    copy keeps ignored files, and git stores the file bytes without conversion.
    """
    with tempfile.TemporaryDirectory(prefix="repair-") as scratch:
        copy = Path(scratch) / "repo"
        shutil.copytree(repo, copy, symlinks=True, ignore=shutil.ignore_patterns(".git"))

        def git(*arguments: str) -> None:
            command = ["git", "-c", "core.hooksPath=/dev/null", *arguments]
            subprocess.run(command, cwd=copy, check=True, capture_output=True)

        git("init", "-q")
        attributes = copy / ".git" / "info" / "attributes"
        attributes.parent.mkdir(exist_ok=True)
        attributes.write_text("* -text -eol -filter -ident -working-tree-encoding\n")
        git("add", "-A", "--force")
        git(*BASE_COMMIT)
        yield copy


def repo_tools(root: Path) -> list:
    """Tools that read and edit the files under root.

    The tools never show .git, because a repository's history can hold the real fix.
    """
    root = root.resolve()

    def inside(path: str) -> Path:
        target = (root / path).resolve()
        if not target.is_relative_to(root) or ".git" in target.relative_to(root).parts:
            raise ValueError(f"{path} is outside the repository files")
        return target

    def list_files(path: str = ".") -> str:
        """List a directory of the repository. Directory names end with /.

        Args:
            path: Directory relative to the repository root.
        """
        return "\n".join(
            sorted(
                f"{entry.name}/" if entry.is_dir() else entry.name
                for entry in inside(path).iterdir()
                if entry.name != ".git"
            )
        )

    def read_file(path: str, start_line: int = 1, end_line: int = 400) -> str:
        """Read lines of a file of the repository, with line numbers.

        Args:
            path: File relative to the repository root.
            start_line: First line to read, from 1.
            end_line: Last line to read.
        """
        lines = inside(path).read_text(errors="replace").splitlines()
        numbered = "\n".join(
            f"{number}: {line}"
            for number, line in enumerate(lines[start_line - 1 : end_line], start_line)
        )
        return numbered[:MAX_TOOL_OUTPUT] or "no lines in that range"

    def search(pattern: str, path: str = ".") -> str:
        """Search files of the repository for an extended regular expression, as grep -rn does.

        Args:
            pattern: Extended regular expression.
            path: File or directory relative to the repository root.
        """
        found = subprocess.run(
            ["grep", "-rnIE", "--exclude-dir=.git", "--", pattern, str(inside(path))],
            capture_output=True,
            text=True,
            errors="replace",
        )
        return found.stdout.replace(f"{root}/", "")[:MAX_TOOL_OUTPUT] or "no match"

    def edit_file(path: str, old_text: str, new_text: str) -> str:
        """Replace one exact piece of text in a file of the repository.

        Args:
            path: File relative to the repository root.
            old_text: Text to replace. It must occur exactly once in the file.
            new_text: Text to put in its place.
        """
        target = inside(path)
        text = target.read_text(errors="surrogateescape")
        count = text.count(old_text)
        if count != 1:
            raise ValueError(
                f"old_text occurs {count} times in {path}; it must occur exactly once"
            )
        target.write_text(text.replace(old_text, new_text), errors="surrogateescape")
        return f"Edited {path}."

    def write_file(path: str, content: str) -> str:
        """Create a file of the repository, or replace all of its content.

        Args:
            path: File relative to the repository root.
            content: The full new content of the file.
        """
        target = inside(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
        return f"Wrote {path}."

    return [
        beta_tool(tool)
        for tool in (list_files, read_file, search, edit_file, write_file)
    ]


def propose_patch_from_report(client: anthropic.Anthropic, report: str, repo: Path, model: str) -> Attempt:
    """propose_patch_from_report runs model once on a fresh copy of repo, and returns its edits as one git diff.

    A model that is not in MODELS is an error before the first request. An
    OpenRouter model goes only to its provider, and its cost is the sum that
    OpenRouter bills. A reply of it with no billed cost is an error.

    When the model stops with no file changed, it is told so, at most MAX_NUDGES times.
    A tool that raises returns the error to the model and counts in tool_errors.
    """
    if model not in MODELS:
        raise ValueError(f"no price for the model {model}")

    request = {"model": model}
    if model in OPENROUTER_MODELS:
        pinned = openrouter_route(model)
        request = {"model": pinned.model, "extra_body": {"provider": pinned.provider}}

    with working_copy(repo) as copy:
        tools = {tool.name: tool for tool in repo_tools(copy)}
        messages: list = [{"role": "user", "content": report}]
        replies: list = []
        tool_errors: dict[str, int] = {}
        nudges = 0

        while len(replies) < MAX_TURNS:
            reply = client.beta.messages.create(
                **request,
                max_tokens=16000,
                system=SYSTEM,
                tools=[tool.to_dict() for tool in tools.values()],
                messages=messages,
            )
            replies.append(reply)
            messages.append({"role": "assistant", "content": reply.content})

            calls = [block for block in reply.content if block.type == "tool_use"]
            if calls:
                results = []
                for call in calls:
                    try:
                        content, failed = str(tools[call.name].call(call.input)), False
                    except Exception as error:
                        content, failed = f"Error: {error}", True
                        tool_errors[call.name] = tool_errors.get(call.name, 0) + 1
                    results.append(
                        {
                            "type": "tool_result",
                            "tool_use_id": call.id,
                            "content": content,
                            "is_error": failed,
                        }
                    )
                messages.append({"role": "user", "content": results})
                continue

            changed = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=copy,
                check=True,
                capture_output=True,
                text=True,
                errors="replace",
            ).stdout
            if changed or reply.stop_reason == "refusal" or nudges == MAX_NUDGES:
                break
            nudges += 1
            messages.append({"role": "user", "content": NO_CHANGE})

        subprocess.run(["git", "add", "-A", "--force"], cwd=copy, check=True, capture_output=True)
        diff = ["git", "diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv"]
        diff_bytes = subprocess.run(diff, cwd=copy, check=True, capture_output=True).stdout
        patch = diff_bytes.decode("utf-8", errors="surrogateescape")

    input_tokens = sum(reply.usage.input_tokens for reply in replies)
    output_tokens = sum(reply.usage.output_tokens for reply in replies)
    if model in OPENROUTER_MODELS:
        cost_usd = sum(float(reply.usage.cost) for reply in replies)
    else:
        input_usd, output_usd = USD_PER_MTOK[model]
        cost_usd = (input_tokens * input_usd + output_tokens * output_usd) / 1e6

    return Attempt(
        model=model,
        patch=patch or None,
        stop_reason=replies[-1].stop_reason if replies else None,
        turns=len(replies),
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cost_usd=cost_usd,
        nudges=nudges,
        tool_errors=tool_errors,
        last_text=" ".join(
            block.text for block in replies[-1].content if block.type == "text"
        )[:2000]
        if replies
        else "",
    )


def record_attempt(rows: TextIO, folder: Path, run: int, attempt: Attempt) -> None:
    """record_attempt writes the patch of one attempt to folder, then appends its row to rows.

    The row holds the precision of the model when PRECISION has it.
    """
    patch_file = folder / f"{run}.patch"
    if attempt.patch:
        patch_file.write_text(attempt.patch, encoding="utf-8", errors="surrogateescape")
    else:
        patch_file.unlink(missing_ok=True)

    precision = {"precision": PRECISION[attempt.model]} if attempt.model in PRECISION else {}
    row = {
        "run": run,
        **asdict(attempt),
        "patch": bool(attempt.patch),
        **precision,
    }
    rows.write(json.dumps(row) + "\n")
    rows.flush()
    print(
        f"{folder.name} run {run}: {'patch' if attempt.patch else 'no patch'}, "
        f"{attempt.stop_reason}, ${attempt.cost_usd:.4f}",
        flush=True,
    )
