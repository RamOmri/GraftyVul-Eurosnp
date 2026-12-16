"""Calls to language models, shared by the GraftyVul experiments.

claude reaches the Claude models through the Anthropic API. openrouter reaches
the open models through OpenRouter, each pinned to one provider, such as
z-ai/glm-5.3@wafer, the model of the main run. fireworks gives an Anthropic
client for the open models on Fireworks.

Each client reads its own key from the environment: ANTHROPIC_API_KEY,
OPENROUTER_API_KEY and FIREWORKS_API_KEY. A missing key is an error.
"""

import json
import time
from collections.abc import Callable

Ask = Callable[[str, str], tuple[dict, float]]
"""Ask sends a system text and a prompt to one model. It returns the JSON answer and the cost in USD."""

RETRY_SECONDS = 5
"""RETRY_SECONDS is the wait before the first retry. Each later retry waits RETRY_SECONDS longer."""


class AskError(RuntimeError):
    """AskError is a request to a model that gave no usable answer. A later try can give one.

    cost_usd is the known cost of the request, and 0 when the cost is not known.
    """

    def __init__(self, message: str, cost_usd: float) -> None:
        super().__init__(message)
        self.cost_usd = cost_usd


def json_answer(model: str, text: str, schema: dict, cost_usd: float) -> dict:
    """json_answer returns text as a JSON object with each key that schema requires.

    Any other text is an AskError with cost_usd.
    """
    try:
        answer = json.loads(text)
    except ValueError as error:
        raise AskError(f"{model} gave no JSON answer: {error}", cost_usd) from error

    if not isinstance(answer, dict):
        raise AskError(f"{model} gave a JSON answer that is not an object", cost_usd)
    missing_keys = [key for key in schema["required"] if key not in answer]
    if missing_keys:
        raise AskError(f"{model} gave an answer without {', '.join(missing_keys)}", cost_usd)
    return answer


def with_retry(ask: Ask, retries: int) -> Ask:
    """with_retry returns an Ask that calls ask again after an AskError, up to retries times.

    Each retry waits RETRY_SECONDS longer than the one before. The cost of the
    failed tries is added to the cost of the answer. After the last failed try,
    the AskError holds the cost of all tries. Other errors are not retried.
    """

    def ask_with_retry(system: str, prompt: str) -> tuple[dict, float]:
        failed_cost = 0.0
        for retry in range(1, retries + 1):
            try:
                answer, cost = ask(system, prompt)
                return answer, failed_cost + cost
            except AskError as error:
                failed_cost += error.cost_usd
                print(f"retry {retry} of {retries} after: {error}", flush=True)
            time.sleep(RETRY_SECONDS * retry)

        try:
            answer, cost = ask(system, prompt)
        except AskError as error:
            raise AskError(f"{error}, after {retries} retries", failed_cost + error.cost_usd) from error
        return answer, failed_cost + cost

    return ask_with_retry
