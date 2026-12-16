"""Checks that one sample reproduces on the released sample images.

The check starts the sample with data/start-sample.sh and runs apply-sample, setup-repo, run-tests and
run-exploit in its app container. It removes the sample containers after each run. It needs bash,
timeout from GNU coreutils, curl and Docker. start-sample.sh downloads a missing image archive into
data/images, or into the folder that SAMPLE_IMAGES_DIR names.

A sample runs up to three times. A run whose verdict names an availability sink counts only when the
same run with a no-op exploit.sh does not reproduce, because an outage of the app gives the same verdict.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import NamedTuple

from experiments.launch import ABLATIONS, MAIN, PROJECT_DIR

START_SAMPLE = PROJECT_DIR / "data" / "start-sample.sh"
SAMPLE_COMMAND_NAMES = ("apply-sample", "setup-repo", "run-tests", "run-exploit")
STEPS = ("start-sample", *SAMPLE_COMMAND_NAMES)
SAMPLE_COMMANDS = "".join(f'{name} < /dev/null; echo "replay: {name} exited with $?"\n' for name in SAMPLE_COMMAND_NAMES)
"""SAMPLE_COMMANDS is the shell input of start-sample.sh. It runs each sample command and prints its exit code."""
REPRODUCED = "reproduced"
NOT_REPRODUCED = "not_reproduced"
CHECK_ERROR = "check_error"
EXIT = re.compile(r"replay: (\S+) exited with (\d+)$", re.M)
"""EXIT matches the exit line of a step. The line can follow step output that has no final newline."""
VERDICT = re.compile(r"^\S+ exploit validator verdict: (.*)$", re.M)
PROJECT = re.compile(r"^starting .* as compose project (\S+)$", re.M)
"""PROJECT matches the line in which start-sample.sh names the compose project of the sample."""
EXPLOIT_TIMEOUT = r"CaseError: exploit\.sh did not finish within \d+ seconds"
SAMPLE_FAULTS = {
    "run-tests": re.compile(rf"test\.sh failed with exit code \d+, so there is no validator verdict|{EXPLOIT_TIMEOUT}"),
    "run-exploit": re.compile(EXPLOIT_TIMEOUT),
}
"""SAMPLE_FAULTS matches, for each step, the output of a failure that comes from the sample and not from the check."""
SAMPLE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
AVAILABILITY = "(availability sink)"
ATTEMPTS = 3
NOOP_EXPLOIT = "#!/usr/bin/env bash\necho 'no-op control: this exploit.sh does nothing'\n"
"""NOOP_EXPLOIT is the exploit.sh of a control run."""
RUN_TIMEOUT_SECONDS = 3600
LOG_TAIL_LINES = 15


class Step(NamedTuple):
    """Step is the exit code of one step and the output that it printed before its exit line."""

    code: int
    output: str


class Replays(NamedTuple):
    """Replays holds the logs of one sample's runs and their outcome."""

    logs: list[str]
    outcome: str


def main(argv: list[str] | None = None) -> int:
    folder = parse_sample_folder(argv)
    replayed = replays(folder)
    report(folder.name, replayed)
    return 0 if replayed.outcome == REPRODUCED else 1


def parse_sample_folder(argv: list[str] | None) -> Path:
    """parse_sample_folder returns the folder of the sample that the command line names.

    It looks in the main run first, then in each ablation arm."""
    parser = argparse.ArgumentParser(prog="experiments.reproduce", description=__doc__)
    parser.add_argument("sample_id", help="the folder name of a sample, such as fw-8dfdb8c99cc5eae85508cb933eaf07ec-1")
    sample_id = parser.parse_args(argv).sample_id
    if not SAMPLE_ID.fullmatch(sample_id):
        parser.error(f"{sample_id} is not a sample ID")

    candidates = [MAIN / sample_id, *ABLATIONS.glob(f"*/{sample_id}")]
    for folder in candidates:
        if (folder / "Dockerfile.case").is_file():
            return folder
    parser.error(f"no sample {sample_id} with a Dockerfile.case under {MAIN} or {ABLATIONS}")


def replays(folder: Path) -> Replays:
    """replays runs the sample in folder up to ATTEMPTS times and stops at the first run that counts.

    A run whose verdict names an availability sink counts only when the NOOP_EXPLOIT control does not reproduce."""
    logs = []
    while len(logs) < ATTEMPTS:
        logs.append(run_sample(folder))
        if outcome(logs[-1]) != REPRODUCED:
            continue
        if AVAILABILITY not in verdict(logs[-1]):
            return Replays(logs, REPRODUCED)
        if outcome(run_control(folder)) != REPRODUCED:
            return Replays(logs, REPRODUCED)

    sample_faults = all(outcome(log) == NOT_REPRODUCED for log in logs)
    return Replays(logs, NOT_REPRODUCED if sample_faults else CHECK_ERROR)


def run_control(folder: Path) -> str:
    """run_control runs a copy of the sample in folder whose exploit.sh is NOOP_EXPLOIT, and returns the log."""
    with tempfile.TemporaryDirectory() as stage:
        copy = Path(stage) / folder.name
        shutil.copytree(folder, copy)
        (copy / "exploit.sh").write_text(NOOP_EXPLOIT)
        return run_sample(copy)


def run_sample(folder: Path) -> str:
    """run_sample runs the sample commands on a new start of the sample in folder, and returns the log.

    It removes the sample containers and their volumes after the run."""
    log = start_sample(folder)
    remove_containers(log)
    return log


def start_sample(folder: Path) -> str:
    """start_sample runs start-sample.sh on folder with SAMPLE_COMMANDS as its input, and returns its output.

    The output ends with the exit line of start-sample. timeout stops the run after RUN_TIMEOUT_SECONDS."""
    started = subprocess.run(
        ["timeout", str(RUN_TIMEOUT_SECONDS), "bash", str(START_SAMPLE), str(folder)],
        input=SAMPLE_COMMANDS.encode(),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    output = started.stdout.decode(errors="replace")
    return f"{output}\nreplay: start-sample exited with {started.returncode}\n"


def remove_containers(log: str) -> None:
    """remove_containers removes the containers and volumes of the compose project that log names."""
    projects = PROJECT.findall(log)
    if not projects:
        return
    removed = subprocess.run(["docker", "compose", "-p", projects[-1], "down", "-v"], capture_output=True, text=True)
    if removed.returncode:
        raise RuntimeError(f"docker compose down of {projects[-1]} exited with {removed.returncode}: {removed.stderr}")


def steps(log: str) -> dict[str, Step]:
    """steps returns the exit code and output of each step in the log, in STEPS order."""
    matches = list(EXIT.finditer(log))
    starts = [0, *(match.end() for match in matches)]
    reported = {
        match.group(1): Step(int(match.group(2)), log[start : match.start()])
        for start, match in zip(starts, matches)
    }
    return {name: reported[name] for name in STEPS if name in reported}


def exits(log: str) -> dict[str, int]:
    """exits returns the exit code of each step that the log reports."""
    return {name: step.code for name, step in steps(log).items()}


def verdict(log: str) -> str:
    """verdict returns the last exploit validator verdict in the log, or an empty string when the log has none."""
    verdicts = VERDICT.findall(log)
    return verdicts[-1] if verdicts else ""


def outcome(log: str) -> str:
    """outcome returns whether one run reproduced the sample, did not, or could not check it.

    A failed step counts against the sample only when SAMPLE_FAULTS or a refuting verdict explains it."""
    replayed = steps(log)
    if len(replayed) < len(STEPS):
        return CHECK_ERROR

    failed = {name: step for name, step in replayed.items() if step.code}
    if not failed:
        return REPRODUCED

    for name, step in failed.items():
        refuted = name == "run-tests" and step.code == 1 and VERDICT.search(log)
        fault = SAMPLE_FAULTS.get(name)
        if not refuted and not (fault and fault.search(step.output)):
            return CHECK_ERROR
    return NOT_REPRODUCED


def report(sample_id: str, replayed: Replays) -> None:
    """report prints the outcome, the run count, the exit code of each step and the verdict of the last run.

    After a check error it also prints the last LOG_TAIL_LINES lines of the last log."""
    log = replayed.logs[-1]
    print(sample_id, replayed.outcome, f"runs {len(replayed.logs)}", json.dumps(exits(log)))
    print("verdict:", verdict(log))
    if replayed.outcome == CHECK_ERROR:
        print("".join(f"    {line}\n" for line in log.splitlines()[-LOG_TAIL_LINES:]), end="")


if __name__ == "__main__":
    raise SystemExit(main())
