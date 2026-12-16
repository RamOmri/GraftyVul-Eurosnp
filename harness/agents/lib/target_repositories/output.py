"""Bounding for tool output that an agent has to read.

A test suite can emit tens of thousands of lines, and the agent only ever sees
what fits its context. Keeping a head and a tail matters because the two ends
carry different things: a runner puts its diagnosis first, and the failing
assertions land last. A tail-only cut keeps the stack traces and drops the
sentence that says which tests regressed.
"""

_OUTPUT_CAP_HEAD = 2048
_OUTPUT_CAP_TAIL = 6144


def cap_output(
    text: str,
    head: int = _OUTPUT_CAP_HEAD,
    tail: int = _OUTPUT_CAP_TAIL,
) -> str:
    """Keep the first ``head`` and last ``tail`` characters, noting what was cut."""
    if len(text) <= head + tail + 200:
        return text
    omitted = len(text) - head - tail
    return (
        text[:head]
        + f"\n\n... [{omitted} bytes omitted to keep tool output under context budget] ...\n\n"
        + text[-tail:]
    )


def uncollected_tests(missing: list[str]) -> str:
    """Return the rejection text that names each accepted feature test the suite did not run and pass."""
    return (
        "Accepted feature tests were not collected by the test command, or did not run and pass: "
        + ", ".join(missing)
        + ". A skipped test does not count. The accepted test files are read-only. If a file sits where the test"
        " command does not collect it, only the test writer can move it."
    )
