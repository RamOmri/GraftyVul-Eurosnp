"""Find code contexts whose vulnerability is LLM-related and record them in excluded_llm_cwes.json.

A context is excluded when its CWE is in the file's "cwes" map, its repository is in LLM_REPOS,
or its summary or data flow mentions LLM prompting. Run: python3 -m experiments.llm_exclusions
"""

from __future__ import annotations

import json
import re
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
CONTEXTS = PROJECT_DIR / "data" / "code-contexts"
EXCLUSIONS = Path(__file__).with_name("excluded_llm_cwes.json")

LLM_REPOS = {
    "ag2ai/ag2",
    "deepset-ai/haystack",
    "HKUDS/OpenHarness",
    "huggingface/smolagents",
    "imartinez/privategpt",
    "langroid/langroid",
    "MervinPraison/PraisonAI",
    "mindsdb/mindsdb",
    "modelcontextprotocol/python-sdk",
    "open-webui/open-webui",
    "run-llama/llama_index",
    "vllm-project/vllm",
}

LLM_TEXT = re.compile(
    r"prompt injection|\bllms?\b|large language model|langchain|openai|chatgpt|generative ai",
    re.IGNORECASE,
)


def reason(context: dict, cwes: dict[str, str]) -> str:
    cwe = context.get("cwe") or ""
    if cwe in cwes:
        return f"{cwe} is an AI/ML weakness"
    repo = (context.get("repo_clone_info") or {}).get("repository", "")
    if repo in LLM_REPOS:
        return f"{repo} is an LLM framework or app"
    text = f"{context.get('summary', '')} {context.get('data_flow', '')}"
    found = LLM_TEXT.search(text)
    if found:
        return f"summary or data flow mentions {found.group(0).lower()!r}"
    return ""


def main() -> int:
    exclusions = json.loads(EXCLUSIONS.read_text())
    cwes = exclusions["cwes"]

    samples = {}
    for path in sorted(CONTEXTS.glob("*.json")):
        why = reason(json.loads(path.read_text()), cwes)
        if why:
            samples[path.stem] = why

    exclusions["samples"] = samples
    EXCLUSIONS.write_text(json.dumps(exclusions, indent=2) + "\n")
    for name, why in samples.items():
        print(f"{name}: {why}")
    print(f"{len(samples)} samples excluded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
