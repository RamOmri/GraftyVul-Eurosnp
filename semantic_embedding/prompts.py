from __future__ import annotations

SENTENCES = 3

BASE = """You are going to describe one software vulnerability for a semantic index.

Inspect the vulnerable feature provided. You must produce a structured summary according to the instructions.
Your summary must be agnostic to: language, framework, context
and anything else which is unique to this specific code base. The summary must be cross-applicable
to any other context an analogous sample may be identified. Name no identifier, path or
product from the sample, and use generalisable language instead.

Name no vulnerability, no CWE and no weakness category. A reader must not be able to
recover the name of this vulnerability from your summary. Describe the behaviour the
name stands for instead.

Write exactly {sentences} sentences structured according to the provided instructions.
Write one sentence for each characteristic the instructions list, in the order listed.

Reply with only this JSON object and nothing else, holding {sentences} sentences:

{{"description": ["<sentence>", "<sentence>", "<sentence>"]}}

## The task

{task}

## The vulnerable feature

{feature}"""

IMPACTS = (
    "reads data directly, writes data directly, discloses data indirectly, "
    "removes a resource, or interrupts the service"
)

FEATURE_CHARACTERISTICS = (
    "Capture three characteristics, one per sentence.\n"
    "1. What the feature does for a caller, and why it exists.\n"
    "2. The input it accepts, and the conditions which must hold before and after it "
    "runs.\n"
    "3. The resource it acts on, and what it creates, changes or destroys."
)

TASKS = {
    "vulnerability": (
        "Describe the vulnerability. Capture three characteristics, one per sentence.\n"
        "1. The behaviour the code performs, and the kind of resource it uses.\n"
        f"2. Describe what the attacker gains incorporating one of these: {IMPACTS}.\n"
        "3. The place the attack must come from, and the protection it overcomes."
    ),
    "mechanism": (
        "Describe the mechanism that makes the weakness reachable. Capture three "
        "characteristics, one per sentence.\n"
        "1. The improper input the operation receives, and why the program treats it as "
        "trustworthy.\n"
        "2. The operation that consumes that input, and the resource that operation "
        "acts on.\n"
        "3. The failure that follows, and the check which should stand between the "
        "input and that operation."
    ),
    "feature": (
        "Describe the feature the vulnerable code belongs to, but do not describe the vulnerability."
        + FEATURE_CHARACTERISTICS
    ),
}

CODE_FEATURE_TASK = (
    "Describe the feature the code belongs to. " + FEATURE_CHARACTERISTICS
)

CODE_FEATURE = """You are going to describe one code fragment for a semantic index.

Inspect the code fragment provided. You must produce a structured summary according to the instructions.
Your summary must be agnostic to: language, framework, context
and anything else which is unique to this specific code base. The summary must be cross-applicable
to any other context an analogous fragment may be identified. Name no identifier, path or
product from the fragment, and use generalisable language instead.

Write exactly {sentences} sentences structured according to the provided instructions.
Write one sentence for each characteristic the instructions list, in the order listed.

Reply with only this JSON object and nothing else, holding {sentences} sentences:

{{"feature": ["<sentence>", "<sentence>", "<sentence>"]}}

## The task

{task}

## The code fragment

{feature}"""


COMBINED = """You are going to describe one software vulnerability for a semantic index.

Inspect the vulnerable feature provided. You must produce three structured summaries
according to the instructions. Every summary must be agnostic to: language, framework,
context and anything else which is unique to this specific code base. A summary must be
cross-applicable to any other context an analogous sample may be identified. Name no
identifier, path or product from the sample, and use generalisable language instead.

Name no vulnerability, no CWE and no weakness category. A reader must not be able to
recover the name of this vulnerability from your summaries. Describe the behaviour the
name stands for instead.

Write exactly {sentences} sentences for each of the three tasks. Write one sentence for
each characteristic a task lists, in the order listed.

Reply with only this JSON object and nothing else, where every list holds {sentences} sentences:

{shape}

{tasks}

## The vulnerable feature

{feature}"""


def build_all_prompt(feature: str) -> str:
    if not feature.strip():
        raise RuntimeError("the vulnerability feature is empty")

    shape = "{" + ", ".join(f'"{task}": ["<sentence>"]' for task in TASKS) + "}"
    tasks = "\n\n".join(
        f"## The task called {task}\n\n{text}" for task, text in TASKS.items()
    )
    return COMBINED.format(
        sentences=SENTENCES, shape=shape, tasks=tasks, feature=feature.strip()
    )


def build_code_feature_prompt(code: str) -> str:
    """The feature task alone over one code fragment, with no mention of a vulnerability."""
    if not code.strip():
        raise RuntimeError("the code fragment is empty")

    return CODE_FEATURE.format(
        sentences=SENTENCES, task=CODE_FEATURE_TASK, feature=code.strip()
    )


def build_prompt(task: str, feature: str) -> str:
    if task not in TASKS:
        raise RuntimeError(f"no task {task!r}: the tasks are {', '.join(TASKS)}")
    if not feature.strip():
        raise RuntimeError("the vulnerability feature is empty")

    return BASE.format(sentences=SENTENCES, task=TASKS[task], feature=feature.strip())
