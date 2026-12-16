"""The model that the code context build asks, through the Anthropic API."""

from __future__ import annotations

from llm.claude import client

MODEL = "claude-sonnet-5-5"
MAX_TOKENS = 16000

ASK_ERRORS = (RuntimeError,)


def ask(prompt: str, model: str) -> str:
    """ask sends prompt to model through the Anthropic API and returns the text of the answer.

    A model that cannot be reached, and an answer that the model did not end itself, is a RuntimeError.
    Each other error of the SDK, such as refused access, is not an ASK_ERROR, so it stops the caller."""
    import anthropic

    try:
        reply = client().messages.create(
            model=model,
            max_tokens=MAX_TOKENS,
            thinking={"type": "adaptive"},
            messages=[{"role": "user", "content": prompt}],
        )
    except (anthropic.APIConnectionError, anthropic.RateLimitError, anthropic.InternalServerError) as error:
        raise RuntimeError(f"{model} could not be reached: {error}") from error

    if reply.stop_reason != "end_turn":
        raise RuntimeError(f"{model} stopped with {reply.stop_reason}")
    return "".join(block.text for block in reply.content if block.type == "text")
