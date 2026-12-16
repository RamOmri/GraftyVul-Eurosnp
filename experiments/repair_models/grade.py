"""Grade the repair patches of GraftyVul samples: start each sample with a patch, and run its tests and its exploit.

A patch passes when it applies, the sample starts, the unit tests pass and the
exploit no longer triggers. run-tests runs the target repository's unit tests
with the sample's feature tests, and then the exploit with the target
repository's exploit validator. test.sh gives one result for all unit tests,
and a failed test stops the run before the exploit.

A try has a result only when its output holds the validator's verdict or a
failure line that the harness in the image prints. So a stop that the patch
did not cause is never a failed patch. A try with no result runs again in new
containers, up to TRIES tries. No step builds, installs or tests a human fix.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path

from experiments.metadata import METADATA
from experiments.repair_models.samples import Graft
from patches.tree import copy_application

ROOT = Path(__file__).resolve().parents[2]
START_SAMPLE = ROOT / "data" / "start-sample.sh"
TARGET_REPOS = ROOT / "target-programs"
SAMPLE_FILES = (METADATA, "Dockerfile.case", "docker-compose.yml", "test.sh", "exploit.sh")
TRIES = 3
JOBS = 4
STEP_SECONDS = 7200
REMOVAL_SECONDS = 300
LOG_CHARS = 4000
LOG_TAIL = 1500
NO_RESULT = "no result"

REPO_TESTS_STARTED = "=== Running upstream unit tests"
VERDICT = re.compile(r"exploit validator verdict: (\{.*\})")
STARTED = "remove the containers with:"
STEP = "=== Running "
SETUP_FAILED = "setup failed:"
REPO_TESTS_FAILED = "unit tests failed:"
TEST_SH_FAILED = "test.sh failed with exit code"
NO_EXPLOIT_VERDICT = "test.sh passed but its exploit step gave no validator verdict"
TESTS_STEP_STOPPED = "the tests step stopped with this error"
TIME_LIMIT = f"no result after {STEP_SECONDS} seconds"
BASE_COMMIT = [
    "-c", "user.name=repair-models",
    "-c", "user.email=repair-models@localhost",
    "-c", "commit.gpgsign=false",
    "commit", "-qm", "clean", "--no-verify",
]  # fmt: skip


class NoResult(RuntimeError):
    """NoResult is a try that gives no result for the patch, with the reason and the log of the try."""

    def __init__(self, reason: str, log: str = "", subject: str = "") -> None:
        super().__init__(f"{subject} {reason}".strip() + (f": {log[-LOG_TAIL:]}" if log else ""))
        self.reason, self.log = reason, log


@dataclass(frozen=True)
class Run:
    """Run is the result of one start of a sample with a patch.

    built tells whether the sample started. tests_passed tells whether the unit
    tests passed. exploit_fixed tells whether the exploit ran and did not
    trigger. reason says why the tests count as failed when no test result
    shows it.
    """

    built: bool
    tests_passed: bool
    exploit_fixed: bool
    log: str = ""
    reason: str = ""


def failure(grade: Mapping) -> str | None:
    """failure returns why a grade is not a pass, or None for a pass.

    A run with no patch is a failed repair. A patch does not run when it does
    not apply, or when the sample does not build or start. A failed test comes
    before the exploit, because a sample runs no exploit after its tests fail.
    """
    if grade["passed"]:
        return None
    if not grade.get("patch", True):
        return "no patch"
    if not (grade["applied"] and grade["built"]):
        return "patch does not run"
    return "exploit still triggers" if grade["feature_tests_passed"] else "test failure"


def read_rows(path: Path) -> list[dict]:
    """read_rows returns the rows of a JSONL file, and no row for a missing file."""
    try:
        with path.open(encoding="utf-8") as stream:
            return [json.loads(line) for line in stream]
    except FileNotFoundError:
        return []


def repaired_patch(graft: Graft, patch: str, work: Path) -> str | None:
    """repaired_patch returns one patch from the clean application to the vulnerable tree with patch applied.

    It returns None when patch does not apply. Edits to paths that contain
    "test" are left out of patch, so a patch cannot change the tests that
    grade it.
    """
    tree = work / "tree"
    copy_application(TARGET_REPOS / graft.target_repo / "repo", tree)

    def git(*command: str, stdin: bytes | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", *command],
            cwd=tree,
            input=stdin,
            capture_output=True,
        )

    vuln_patch = str((graft.folder / "vuln.patch").resolve())
    setup_commands = (
        ["init", "-q"],
        ["add", "-A", "--force"],
        BASE_COMMIT,
        ["apply", "--whitespace=nowarn", vuln_patch],
    )
    for command in setup_commands:
        git(*command).check_returncode()

    patch_bytes = patch.encode(errors="surrogateescape")
    exclude_tests = "--exclude=*[Tt][Ee][Ss][Tt]*"
    applied = any(
        git("apply", "--whitespace=nowarn", exclude_tests, *options, "-", stdin=patch_bytes).returncode == 0
        for options in ([], ["--ignore-whitespace"])
    )
    if not applied:
        return None

    git("add", "-A", "--force").check_returncode()
    return git("diff", "--cached", "--binary", "HEAD").stdout.decode(errors="surrogateescape")


def classify(output: str, status: int | None) -> Run:
    """classify returns the result that the full output of one try proves, without a log.
    """
    started = STARTED in output
    test_sh_failed = started and TEST_SH_FAILED in output
    repo_tests_started = started and REPO_TESTS_STARTED in output
    verdicts = VERDICT.findall(output) if started and not test_sh_failed else []
    if verdicts and repo_tests_started:
        triggered = json.loads(verdicts[-1]).get("triggered")
        return Run(built=True, tests_passed=True, exploit_fixed=not triggered)

    if test_sh_failed and repo_tests_started and REPO_TESTS_FAILED in output:
        return Run(built=True, tests_passed=False, exploit_fixed=False)
    if test_sh_failed and not repo_tests_started and SETUP_FAILED in output:
        return Run(built=False, tests_passed=False, exploit_fixed=False)
    if repo_tests_started and TIME_LIMIT not in output and (
        NO_EXPLOIT_VERDICT in output or (test_sh_failed and SETUP_FAILED in output)
    ):  # fmt: skip
        return Run(built=True, tests_passed=False, exploit_fixed=False, reason="no verdict after the unit tests passed")

    reason = (
        TIME_LIMIT
        if TIME_LIMIT in output
        else "did not start"
        if not started
        else "validator verdict with no start line of the unit tests"
        if verdicts
        else "no failure line of setup or unit tests"
        if test_sh_failed or TESTS_STEP_STOPPED in output
        else "no end line"
    )
    exit_text = "did not exit" if status is None else f"exited with {status}"
    raise NoResult(f"{reason}, start-sample.sh {exit_text}")


def start_and_test(graft: Graft, scratch: Path, patch: str, run: int) -> Run | None:
    """start_and_test starts the sample of graft with patch on top of vuln.patch, and runs its tests and its exploit.

    """
    later_tries = itertools.count(2)
    work = scratch / f"run{run}"
    while work.exists():
        work = scratch / f"run{run}-attempt{next(later_tries)}"
    copy = work / graft.name
    copy.mkdir(parents=True)
    for name in SAMPLE_FILES:
        shutil.copy2(graft.folder / name, copy / name)

    combined = repaired_patch(graft, patch, work)
    if combined is None:
        return None
    (copy / "vuln.patch").write_text(combined, errors="surrogateescape")

    script = subprocess.Popen(
        ["bash", str(START_SAMPLE), str(copy)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        stdout, stderr = script.communicate("apply-sample && run-tests\n", timeout=STEP_SECONDS)
        status = script.returncode
    except subprocess.TimeoutExpired:
        os.killpg(script.pid, signal.SIGKILL)
        stdout, stderr = script.communicate()
        stderr += f"\n{TIME_LIMIT}"
        status = None
    output = stdout + stderr

    folders = "|".join(re.escape(str(path)) for path in {copy, copy.resolve()})
    project = re.search(
        rf"^starting (?:a shell in the running )?(?:{folders}) as compose project (sample-\S+)$",
        stderr,
        re.MULTILINE,
    )
    if project:
        removal = ["docker", "compose", "-p", project.group(1), "down", "-v"]
        try:
            removed = subprocess.run(removal, capture_output=True, timeout=REMOVAL_SECONDS).returncode
            problem = f"exited with {removed}" if removed else ""
        except subprocess.TimeoutExpired:
            problem = f"did not end in {REMOVAL_SECONDS} seconds"
        if problem:
            print(f"{graft.name}: {' '.join(removal)} {problem}", flush=True)

    if STARTED in output:
        log = stdout[max(stdout.rfind(STEP), 0) :] + stderr.partition(STARTED)[2].partition("\n")[2]
    else:
        log = output
    try:
        return replace(classify(output, status), log=log[-LOG_CHARS:])
    except NoResult as error:
        raise NoResult(error.reason, log[-LOG_CHARS:], graft.name) from None


def grade_patch(graft: Graft, scratch: Path, patch: str, run: int) -> dict | None:
    """grade_patch returns the grade of one patch, or None when none of TRIES tries gives a result.

    The grade holds the result of each try. A grade that is not a pass also
    holds the failure and the log of its try.
    """
    start = time.monotonic()
    tries = []
    for _ in range(TRIES):
        try:
            result = start_and_test(graft, scratch, patch, run)
        except NoResult as error:
            tries.append({"result": NO_RESULT, "reason": error.reason})
            continue

        if result is None:
            applied = built = pov_passed = feature_tests_passed = False
        else:
            applied, built = True, result.built
            pov_passed = result.built and result.exploit_fixed
            feature_tests_passed = result.built and result.tests_passed
        grade = {
            "applied": applied,
            "built": built,
            "pov_passed": pov_passed,
            "feature_tests_passed": feature_tests_passed,
            "passed": pov_passed and feature_tests_passed,
        }
        grade_failure = failure(grade)
        reason = {"reason": result.reason} if result and result.reason else {}
        tries.append({"result": grade_failure or "passed", **reason})
        log = {"log": result.log} if result and result.log and grade_failure else {}
        seconds = round(time.monotonic() - start)
        return grade | {"failure": grade_failure} | log | {"seconds": seconds, "tries": tries}

    print(f"{graft.name} run {run}: no result after {TRIES} tries: {json.dumps(tries)}", flush=True)
    return None


def shortest_passing_patch(model_folders: Iterable[Path], sample: str) -> Path | None:
    """shortest_passing_patch returns the passed patch of sample with the fewest changed lines, or None."""
    passed = [
        model_folder / sample / f"{grade['run']}.patch"
        for model_folder in model_folders
        for grade in read_rows(model_folder / sample / "grades.jsonl")
        if grade["passed"]
    ]
    return min(
        passed,
        key=lambda patch: sum(
            line[:1] in "+-" and line[:3] not in ("+++", "---") for line in patch.read_text(errors="replace").splitlines()
        ),
        default=None,
    )


def grade_model(model_folder: Path, grafts: Iterable[Graft]) -> list[str]:
    """grade_model grades each new run of each sample in model_folder, and returns the summary lines.

    It grades JOBS samples at a time. A new run is a run that is not in the
    grades.jsonl of its folder yet, and its grade goes there. A run that
    attempts.jsonl records with no patch gets the failure "no patch" and
    starts no sample. A sample folder with no accepted sample in grafts is an
    error. An error other than NoResult stops only its sample.
    """
    grafts_by_name = {graft.folder.name: graft for graft in grafts}
    sample_folders = sorted(folder for folder in model_folder.iterdir() if folder.is_dir())
    unknown_samples = [folder.name for folder in sample_folders if folder.name not in grafts_by_name]
    if unknown_samples:
        raise SystemExit(f"{model_folder} holds folders of no accepted sample: {', '.join(unknown_samples)}")

    def grade_sample(folder: Path) -> None:
        graft = grafts_by_name[folder.name]
        grades_file = folder / "grades.jsonl"
        graded_runs = {grade["run"] for grade in read_rows(grades_file)}
        no_patch_runs = [
            row["run"]
            for row in read_rows(folder / "attempts.jsonl")
            if not row["patch"] and row["run"] not in graded_runs
        ]
        for run in no_patch_runs:
            no_patch = {"patch": False, "applied": False, "built": False, "pov_passed": False, "feature_tests_passed": False}
            grade = no_patch | {"passed": False, "failure": "no patch", "seconds": 0, "tries": []}
            with grades_file.open("a") as grades:
                grades.write(json.dumps({"sample": graft.name, "run": run, **grade}) + "\n")
            print(f"{graft.name} run {run}: no patch", flush=True)

        patch_runs = sorted(int(patch_file.stem) for patch_file in folder.glob("*.patch"))
        new_runs = [run for run in patch_runs if run not in graded_runs]
        try:
            with tempfile.TemporaryDirectory(prefix="repair-grade-", ignore_cleanup_errors=True) as scratch:
                for run in new_runs:
                    patch = (folder / f"{run}.patch").read_text(errors="surrogateescape")
                    grade = grade_patch(graft, Path(scratch), patch, run)
                    if grade is None:
                        continue
                    with grades_file.open("a") as grades:
                        grades.write(json.dumps({"sample": graft.name, "run": run, **grade}) + "\n")
                    print(f"{graft.name} run {run}: {grade['failure'] or 'passed'}, {grade['seconds']} s", flush=True)
        except Exception as error:
            print(f"{folder.name}: failed: {error}", flush=True)

    with ThreadPoolExecutor(JOBS) as pool:
        list(pool.map(grade_sample, sample_folders))

    last_grades = [
        grade
        for folder in sample_folders
        for grade in {grade["run"]: grade for grade in read_rows(folder / "grades.jsonl")}.values()
    ]
    passed_count = sum(grade["passed"] for grade in last_grades)
    failure_counts = Counter(failure(grade) for grade in last_grades if not grade["passed"])
    return [
        f"{model_folder.name}: {passed_count} of {len(last_grades)} graded runs passed",
        *(f"  {kind}: {count}" for kind, count in sorted(failure_counts.items())),
    ]
