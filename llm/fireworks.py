"""The open models on Fireworks, through its Anthropic-compatible Messages API."""

from __future__ import annotations

import os
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import anthropic

URL = "https://api.fireworks.ai/inference"
KEY = "FIREWORKS_API_KEY"


def client() -> anthropic.Anthropic:
    """client returns an Anthropic client that sends its requests to Fireworks.

    The key is FIREWORKS_API_KEY. An empty or unset key is a RuntimeError.
    """
    import anthropic

    key = os.environ.get(KEY, "").strip()
    if not key:
        raise RuntimeError(f"no Fireworks key: set {KEY}")
    return anthropic.Anthropic(api_key=key, base_url=URL)
