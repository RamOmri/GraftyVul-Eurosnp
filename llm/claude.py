"""The Claude models through the Anthropic API."""

from __future__ import annotations

import os
from functools import cache
from typing import TYPE_CHECKING

from . import Ask, AskError, json_answer

if TYPE_CHECKING:
    import anthropic

KEY = "ANTHROPIC_API_KEY"

USD_PER_MTOK = {
    "claude-haiku-5-5": (0.10, 0.50),
    "claude-sonnet-5-5": (2.00, 10.00),
    "claude-opus-5-5": (4.00, 20.00),
}
"""USD_PER_MTOK holds the input and output price of each Claude model that an experiment may call."""

TIMEOUT = 900
MAX_TOKENS = 16_000


@cache
def client() -> anthropic.Anthropic:
    """client returns the one Anthropic client of the process. The key is ANTHROPIC_API_KEY.

    An empty or unset key is a RuntimeError.
    """
    import anthropic

    key = os.environ.get(KEY, "").strip()
    if not key:
        raise RuntimeError(f"no Anthropic key: set {KEY}")
    return anthropic.Anthropic(api_key=key, timeout=TIMEOUT)


def claude(model: str, effort: str, schema: dict) -> Ask:
    """claude returns an Ask that sends one request to model at effort and returns the JSON answer that fits schema.

    A model with no price is an error. A model that cannot be reached is an
    AskError. So is an answer that the model did not end, or that does not fit
    schema. No fallback model answers in its place.

    The client sends each request once, so with_retry alone decides the
    retries. claude makes the client before the Ask runs, so asks in parallel
    threads share one client.
    """
    if model not in USD_PER_MTOK:
        raise ValueError(f"no price for the model {model}")
    input_usd_per_mtok, output_usd_per_mtok = USD_PER_MTOK[model]
    anthropic_client = client().with_options(max_retries=0)

    def ask(system: str, prompt: str) -> tuple[dict, float]:
        import anthropic

        try:
            reply = anthropic_client.messages.create(
                model=model,
                max_tokens=MAX_TOKENS,
                system=system,
                output_config={"effort": effort, "format": {"type": "json_schema", "schema": schema}},
                messages=[{"role": "user", "content": prompt}],
            )
        except (
            anthropic.APIConnectionError,
            anthropic.RateLimitError,
            anthropic.InternalServerError,
            anthropic.RequestTimeoutError,
            anthropic.ConflictError,
        ) as error:
            raise AskError(f"{model} could not be reached: {error}", 0.0) from error

        input_cost = reply.usage.input_tokens * input_usd_per_mtok / 1e6
        output_cost = reply.usage.output_tokens * output_usd_per_mtok / 1e6
        cost = input_cost + output_cost
        if reply.stop_reason != "end_turn":
            raise AskError(f"{model} stopped with {reply.stop_reason}", cost)
        text = "".join(block.text for block in reply.content if block.type == "text")
        return json_answer(model, text, schema, cost), cost

    return ask
