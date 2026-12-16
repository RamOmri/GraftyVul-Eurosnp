"""An Ask that runs a Claude model through the Claude Code command line, with no tools and no CLAUDE.md."""

from __future__ import annotations

import json
import subprocess
import tempfile

from . import Ask, AskError

TIMEOUT = 900


def claude_code(model: str, effort: str, schema: dict) -> Ask:
    """claude_code returns an Ask that runs `claude -p` once at model and effort, and returns its answer that fits schema.

    The call loads only local settings and runs in an empty folder, so no CLAUDE.md reaches the model. It has no
    tools. A timeout, an error or an answer with no structured output is an AskError.
    """

    def ask(system: str, prompt: str) -> tuple[dict, float]:
        flags = {
            "--model": model,
            "--effort": effort,
            "--tools": "",
            "--setting-sources": "local",
            "--system-prompt": system,
            "--output-format": "json",
            "--json-schema": json.dumps(schema),
        }
        command = ["claude", "-p", *(part for flag in flags.items() for part in flag)]
        with tempfile.TemporaryDirectory() as empty_folder:
            try:
                result = subprocess.run(command, input=prompt, capture_output=True, text=True, timeout=TIMEOUT, cwd=empty_folder)
            except subprocess.TimeoutExpired as error:
                raise AskError(f"{model} gave no answer in {TIMEOUT} seconds, cost unknown", 0.0) from error

        try:
            payload = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise AskError(f"{model} exited with {result.returncode}, cost unknown: {result.stderr[:300]}", 0.0) from error

        cost = float(payload.get("total_cost_usd") or 0.0)
        answer = payload.get("structured_output")
        if payload.get("is_error") or not isinstance(answer, dict):
            raise AskError(f"{model} gave no structured answer: {payload.get('subtype')}: {str(payload.get('result'))[:300]}", cost)
        return answer, cost

    return ask
