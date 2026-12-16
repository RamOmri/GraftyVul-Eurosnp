from __future__ import annotations

import json
import subprocess

MODEL = "claude-sonnet-5-5"
TIMEOUT = 300

ASK_ERRORS = (OSError, subprocess.SubprocessError, json.JSONDecodeError, RuntimeError)


def ask(prompt: str, model: str = MODEL) -> str:
    result = subprocess.run(
        ["claude", "-p", prompt, "--model", model, "--output-format", "json"],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        check=True,
    )

    payload = json.loads(result.stdout)
    answer = payload.get("result", "")
    if not isinstance(answer, str) or not answer.strip():
        raise RuntimeError(f"{model} returned no text")
    return answer
