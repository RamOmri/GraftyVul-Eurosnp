"""The GraftyVul pipeline's rule of a test file."""

from __future__ import annotations

import re

TEST_WORDS = "testcases|testcase|unittests|unittest|tests|test|specs|spec|suite|should|itcase|it"
ENDS_WITH_TEST_WORD = re.compile(rf"(?:^|[_.\-]|(?<![A-Z])(?=[A-Z]))(?i:{TEST_WORDS})\Z")
STARTS_WITH_TEST_WORD = re.compile(rf"^(?i:{TEST_WORDS})(?:[_.\-]|[A-Z])")
ALWAYS_TEST_EXTENSIONS = frozenset({"feature", "bats", "t"})
TEST_SOURCE_EXTENSIONS = frozenset(
    "go py rb js jsx mjs cjs ts tsx java kt kts scala groovy cs fs vb php rs swift m mm c cc cpp cxx ex exs erl "
    "clj cljs cljc dart lua pl pm hs jl r sh bash zig tf".split()
)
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
DATA_FOLDERS = frozenset(
    {"testdata", "fixtures", "cassettes", "snapshots", "__snapshots__", "mocks", "support", "helpers", "factories"}
)


def is_test_file(path: str) -> bool:
    """is_test_file reports whether the GraftyVul pipeline names path a test file.

    It is the rule that the pipeline applies to the files of a sample.
    A test has a source extension and a test word in its name or in a folder name.
    A support file of a test suite, and a file in a data folder, is not a test.
    """
    *folders, name = path.split("/")
    stem, dot, extension = name.rpartition(".")
    if not dot:
        return False
    if extension.lower() in ALWAYS_TEST_EXTENSIONS:
        return True
    if extension.lower() not in TEST_SOURCE_EXTENSIONS:
        return False
    if stem.lower() in ("__init__", "conftest") or stem.lower().endswith(SUPPORT_STEMS):
        return False
    if ENDS_WITH_TEST_WORD.search(stem) or STARTS_WITH_TEST_WORD.match(stem):
        return True
    if any(folder.lower() in DATA_FOLDERS for folder in folders):
        return False
    return any(folder == "__tests__" or ENDS_WITH_TEST_WORD.search(folder) for folder in folders)
