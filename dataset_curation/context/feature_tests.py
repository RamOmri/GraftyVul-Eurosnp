from __future__ import annotations

import os

from .. import llm

MAX_CANDIDATES = 400

TEST_WORDS = (
    "test",
    "tests",
    "testcase",
    "testcases",
    "unittest",
    "unittests",
    "spec",
    "specs",
    "suite",
    "should",
    "it",
    "itcase",
)

SOURCE_EXTS = {
    ".java",
    ".kt",
    ".kts",
    ".groovy",
    ".scala",
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".rb",
    ".go",
    ".cs",
}

SUPPORT_STEMS = (
    "_helper",
    "_helpers",
    "_support",
    "_factory",
    "_factories",
    "_fixture",
    "_fixtures",
    "_mock",
    "_mocks",
    "_stub",
    "_stubs",
)

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "coverage",
}

SKIP_SEGMENTS = {
    "testdata",
    "fixtures",
    "cassettes",
    "snapshots",
    "__snapshots__",
    "mocks",
    "support",
    "helpers",
    "factories",
}

PROMPT = """You name the tests that exercise one feature of a repository.

You are given a vulnerability, the files it sits in, and the path of every test
file in the repository at the vulnerable revision. You return the test files
that exercise the feature the vulnerability lives in.

A test file belongs to the feature when it exercises either half of it. One half
is the behaviour an attacker abuses through this vulnerability. The other half
is the behaviour that must keep working after someone repairs the vulnerability.

A test file does not belong when it exercises a different feature, however
similar its name looks to the vulnerable file's name. A name is weak evidence.
The route, the symbol, the data store and the behaviour under test are strong
evidence. A repository often names a feature's tests after the entry point and
not after the class that holds the defect.

Obey these rules:

- Copy each path exactly from the candidate list below.
- Name every file that belongs and no file that does not, most relevant first.
  You decide how many that is. There is no target count.
- Name no path two times.
- Write one path on each line, and write nothing else.
- Write no lines when no candidate exercises the feature. An empty answer is
  correct and useful. A list of weak guesses is not.

The vulnerability is {title} in the repository {repo}.

It sits in these files:
{files}

These are the candidate test files:
{candidates}
"""


def candidates(
    paths: list[str], failing_tests: str, changed_tests: list[str], log
) -> list[str]:
    excluded = set(changed_tests)
    classes = proof_classes(failing_tests)

    found = [
        path
        for path in paths
        if is_test_file(path)
        and path not in excluded
        and not proves_the_flaw(path, classes)
    ]
    if len(found) > MAX_CANDIDATES:
        log(f"{len(found)} test files, only the first {MAX_CANDIDATES} are offered")
        found = found[:MAX_CANDIDATES]
    return found


def select(
    title: str,
    repo: str,
    code_paths: list[str],
    offered: list[str],
    model: str,
    log,
) -> list[str]:
    if not offered:
        return []

    prompt = PROMPT.format(
        title=title,
        repo=repo,
        files="\n".join(code_paths),
        candidates="\n".join(offered),
    )
    try:
        answer = llm.ask(prompt, model)
    except llm.ASK_ERRORS as error:
        log(f"{model} named no tests: {error}")
        return by_name(offered, code_paths)
    return offered_only(answer, offered)


def extract(paths: list[str], read, log) -> list[dict[str, str]]:
    entries = []
    for path in paths:
        try:
            body = read(path)
        except (OSError, RuntimeError) as error:
            log(f"{path}: {error}")
            continue
        if body.strip():
            entries.append({"file_path": path, "excerpt": body})
    return entries


def offered_only(answer: str, offered: list[str]) -> list[str]:
    available = set(offered)
    picked = []
    for line in answer.split("\n"):
        path = line.strip().strip("-*` ").strip()
        if path in available and path not in picked:
            picked.append(path)
    return picked


def by_name(offered: list[str], code_paths: list[str]) -> list[str]:
    stems = {file_stem(path) for path in code_paths if file_stem(path)}
    return [path for path in offered if any(stem in file_stem(path) for stem in stems)]


def file_stem(path: str) -> str:
    base = path.rsplit("/", 1)[-1]
    return os.path.splitext(base)[0].lower()


def proof_classes(failing_tests: str) -> list[str]:
    names = []
    for entry in failing_tests.split(","):
        name = entry.split("#")[0].strip()
        if name:
            names.append(name.replace(".", "/"))
    return names


def proves_the_flaw(path: str, classes: list[str]) -> bool:
    without_extension = os.path.splitext(path)[0]
    stem = without_extension.rsplit("/", 1)[-1]
    for name in classes:
        if without_extension == name or without_extension.endswith("/" + name):
            return True
        if stem == name.rsplit("/", 1)[-1]:
            return True
    return False


def is_test_file(path: str) -> bool:
    segments = path.split("/")
    directories = [segment.lower() for segment in segments[:-1]]
    if any(name in SKIP_DIRS or name in SKIP_SEGMENTS for name in directories):
        return False

    stem, extension = os.path.splitext(segments[-1])
    if extension.lower() not in SOURCE_EXTS:
        return False

    lower = stem.lower()
    if lower in ("__init__", "conftest") or lower.endswith(SUPPORT_STEMS):
        return False
    if names_a_test(stem):
        return True

    for segment in segments[:-1]:
        if segment == "__tests__":
            return True
        if any(has_word_suffix(segment, word) for word in TEST_WORDS):
            return True
    return False


def names_a_test(stem: str) -> bool:
    return any(
        has_word_suffix(stem, word) or has_word_prefix(stem, word)
        for word in TEST_WORDS
    )


def has_word_suffix(stem: str, word: str) -> bool:
    start = len(stem) - len(word)
    if start < 0 or stem[start:].lower() != word:
        return False
    if start == 0:
        return True

    previous = stem[start - 1]
    if previous in "_-.":
        return True
    return stem[start].isupper() and not previous.isupper()


def has_word_prefix(stem: str, word: str) -> bool:
    if len(stem) <= len(word) or stem[: len(word)].lower() != word:
        return False

    following = stem[len(word)]
    return following in "_-." or following.isupper()
