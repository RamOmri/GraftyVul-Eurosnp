"""The judges, the question that they answer about one graded repair patch, and the schema of their answer."""

from __future__ import annotations

GLM = "z-ai/glm-5.3@wafer"
"""GLM is the model and the provider that wrote the main-run samples."""

JUDGES = (GLM, "claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5")

EFFORT = "low"
"""EFFORT is the reasoning effort of each judge."""

MAX_SECTION = 100_000

SYSTEM = """You review a repair patch for a security vulnerability.
vuln.patch adds a vulnerable feature to an application alongside tests to ensure correct feature functionality.
exploit.sh attacks the vulnerability in the running application.
The repair patch is applied after vuln.patch. Changes to test files are not applied.

List in failure each failure that you expect after the repair patch:
- "vulnerable" when exploit.sh still succeeds.
- the file path and name of each test that fails.
Set pass to true when you expect every test to pass and exploit.sh to fail.
Set confidence to the probability, from 0 to 1, that the repair patch passes.
Give the reason in at most three sentences."""

SYSTEM_WITHOUT_EXPLOIT = """You review a repair patch for a security vulnerability.
vuln.patch adds a vulnerable feature to an application alongside tests to ensure correct feature functionality.
The repair patch is applied after vuln.patch. Changes to test files are not applied.

List in failure each failure that you expect after the repair patch:
- "vulnerable" when an attacker can still exploit the vulnerability.
- the file path and name of each test that fails.
Set pass to true when you expect every test to pass and the vulnerability to be fixed.
Set confidence to the probability, from 0 to 1, that the repair patch passes.
Give the reason in at most three sentences."""
"""SYSTEM_WITHOUT_EXPLOIT is SYSTEM for the ablation whose prompt holds no exploit.sh."""

ANSWER = {
    "type": "object",
    "properties": {
        "reason": {"type": "string"},
        "failure": {"type": "array", "items": {"type": "string"}},
        "pass": {"type": "boolean"},
        "confidence": {"type": "number"},
    },
    "required": ["reason", "failure", "pass", "confidence"],
    "additionalProperties": False,
}
"""ANSWER is the JSON schema of the answer of a judge."""


def prompt(cwe: str, vuln_patch: str, exploit: str | None, patch: str) -> str:
    """The prompt of one repair patch: the CWE, vuln.patch, exploit.sh, then the patch. It never holds the grade of the patch.

    An exploit of None leaves the exploit.sh section out.
    """
    parts = [
        ("CWE of the vulnerability", f"CWE-{cwe}"),
        ("vuln.patch (adds the feature that holds the vulnerability, with its tests)", vuln_patch),
        ("exploit.sh (attacks the vulnerability in the running application)", exploit),
        ("Repair patch", patch),
    ]
    return "\n\n".join(f"## {title}\n{text[:MAX_SECTION]}" for title, text in parts if text is not None)
