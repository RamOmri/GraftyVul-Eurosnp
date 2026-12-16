"""The open models through OpenRouter, each pinned to one provider as the GraftyVul pipeline pins it."""

from __future__ import annotations

import http.client
import json
import os
import urllib.error
import urllib.request
from typing import TYPE_CHECKING, NamedTuple

from . import Ask, AskError, json_answer

if TYPE_CHECKING:
    import anthropic

URL = "https://openrouter.ai/api/v1/chat/completions"
MESSAGES_URL = "https://openrouter.ai/api"
KEY = "OPENROUTER_API_KEY"
MAX_TOKENS = 16_384
TIMEOUT = 600
RETRY_STATUS = frozenset({408, 409, 429})
"""RETRY_STATUS holds the HTTP status codes below 500 that a later try can pass, as the Anthropic SDK retries them."""


def api_key() -> str:
    """api_key returns the OpenRouter key from OPENROUTER_API_KEY. An empty or unset key is a RuntimeError."""
    key = os.environ.get(KEY, "").strip()
    if not key:
        raise RuntimeError(f"no OpenRouter key: set {KEY}")
    return key


class Route(NamedTuple):
    """Route is the OpenRouter name of a model and the provider body that lets only its provider serve it."""

    model: str
    provider: dict


def route(model: str) -> Route:
    """route splits model, a name with its provider after @ such as z-ai/glm-5.3@wafer, into its Route.

    The provider body allows no fallback, as the OpenRouter pin of the GraftyVul pipeline does. A model with no
    provider is an error.
    """
    model_name, separator, provider = model.rpartition("@")
    if not (separator and model_name and provider):
        raise ValueError(f"{model} names no provider after @")
    return Route(model_name, {"only": [provider], "allow_fallbacks": False, "require_parameters": True})


def messages_client() -> anthropic.Anthropic:
    """messages_client returns an Anthropic client that sends its requests to the OpenRouter Messages API with api_key."""
    import anthropic

    return anthropic.Anthropic(api_key=api_key(), base_url=MESSAGES_URL)


def post_chat(model: str, effort: str, schema: dict, system: str, prompt: str, max_tokens: int | None = MAX_TOKENS) -> dict:
    """post_chat sends one chat request to model at effort and temperature 0, and returns the OpenRouter reply.

    model is a name with its provider after @, such as z-ai/glm-5.3@wafer. Only that provider may serve it, as
    route gives. A max_tokens of None sends no cap, so the provider uses its own output maximum. A failed
    connection, an HTTP status of RETRY_STATUS or 500 and above, and an incomplete reply is an AskError. Each
    other status, such as 401 for a wrong key, is not.
    """
    pinned = route(model)

    body = {
        "model": pinned.model,
        "provider": pinned.provider,
        "temperature": 0,
        "reasoning": {"effort": effort},
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "answer", "strict": True, "schema": schema},
        },
        "usage": {"include": True},
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
    }
    if max_tokens is not None:
        body["max_tokens"] = max_tokens

    request = urllib.request.Request(
        URL,
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {api_key()}", "Content-Type": "application/json"},
    )

    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code < 500 and error.code not in RETRY_STATUS:
            raise
        raise AskError(f"{model} could not be reached: HTTP {error.code}", 0.0) from error
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise AskError(f"{model} gave no complete reply: {error}", 0.0) from error


def openrouter(model: str, effort: str, schema: dict) -> Ask:
    """openrouter returns an Ask that sends one chat request to model at effort and temperature 0.

    A provider that cannot keep to schema refuses the request. The cost is the one that OpenRouter bills.
    An incomplete reply and an answer that does not fit schema is an AskError, as for post_chat.
    A model with no provider is an error, as for route.
    """
    route(model)

    def ask(system: str, prompt: str) -> tuple[dict, float]:
        reply = post_chat(model, effort, schema, system, prompt)
        try:
            content = reply["choices"][0]["message"]["content"]
            cost = float(reply["usage"]["cost"])
        except (LookupError, TypeError, ValueError) as error:
            raise AskError(f"{model} gave no complete reply: {error}", 0.0) from error
        return json_answer(model, content, schema, cost), cost

    return ask
