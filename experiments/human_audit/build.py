"""Builds the human audit questions from the main-run samples.

Run it with python3 -m experiments.human_audit.build --count 5.
It writes answer_key.json beside this file, and questions.json and the questions inside index.html in interface/.
Only the interface folder goes to an auditor.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
from collections import defaultdict
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
MAIN = PROJECT / "data" / "main"
CONTEXTS = PROJECT / "data" / "code-contexts"
AUDIT = Path(__file__).resolve().parent
ANSWER_KEY = AUDIT / "answer_key.json"
INTERFACE = AUDIT / "interface"
QUESTIONS = INTERFACE / "questions.json"
PAGE = INTERFACE / "index.html"
DEFAULT_SEED = 42
QUESTIONS_TAG = re.compile(r'(<script type="application/json" id="questions">)(.*?)(</script>)', re.S)
CODE_BLOCK_FIELDS = ("file_path", "line_start", "line_end", "code_text")
FLOW_STEP = re.compile(r"^\s+(\S+?):(\d+)\s", re.M)


def load_samples(main: Path, contexts: Path) -> list[dict]:
    """load_samples returns each accepted sample in main whose code context has code blocks."""
    samples = []
    for folder in sorted(main.glob("fw-*")):
        if not (folder / "vuln.patch").is_file() or not (folder / "exploit.sh").is_file():
            continue

        metadata = json.loads((folder / "metadata.json").read_text())
        context = contexts / f"{metadata['finding_id']}.json"
        if not context.is_file() or not json.loads(context.read_text()).get("code_blocks"):
            continue

        samples.append(
            {
                "sample_id": folder.name,
                "context_id": metadata["finding_id"],
                "cwe": str(metadata["cwe"]),
                "target_repo": metadata["target_repo"],
                "folder": folder,
            }
        )
    return samples


def marked_blocks(context: dict) -> list[dict]:
    """marked_blocks returns the context's code blocks, each with its sink line and its data-flow lines.

    The sink is repo_clone_info's file and start line. The data-flow lines are the file:line steps of data_flow.
    """
    sink = context.get("repo_clone_info") or {}
    steps = [(name, int(line)) for name, line in FLOW_STEP.findall(context.get("data_flow") or "")]

    blocks = []
    for block in context["code_blocks"]:
        file_name = Path(block["file_path"]).name
        blocks.append(
            {
                **{field: block[field] for field in CODE_BLOCK_FIELDS},
                "sink_line": sink.get("start_line") if sink.get("file_path") == block["file_path"] else None,
                "flow_lines": sorted({line for name, line in steps if name == file_name}),
            }
        )
    return blocks


def build(samples: list[dict], contexts: Path, count: int, seed: int) -> tuple[str, list[dict], list[dict]]:
    """build returns the question-set id, the questions and the answer key for the first count contexts in the seeded order.

    Question n always uses the same context and samples for a given seed, so a larger count only adds questions.
    """
    rng = random.Random(seed)
    samples_by_context = defaultdict(list)
    for sample in samples:
        samples_by_context[sample["context_id"]].append(sample)

    shuffled_contexts = sorted(samples_by_context)
    rng.shuffle(shuffled_contexts)
    if count > len(shuffled_contexts):
        raise SystemExit(f"--count {count} is more than the {len(shuffled_contexts)} code contexts with samples")

    questions, answer_key = [], []
    for number, context_id in enumerate(shuffled_contexts[:count], 1):
        correct = rng.choice(samples_by_context[context_id])

        incorrect_candidates = [
            sample
            for sample in samples
            if sample["context_id"] != context_id and sample["target_repo"] == correct["target_repo"]
        ]
        if not incorrect_candidates:
            raise SystemExit(f"no sample of another context in {correct['target_repo']} for {context_id}")
        same_cwe_candidates = [sample for sample in incorrect_candidates if sample["cwe"] == correct["cwe"]]
        incorrect = rng.choice(same_cwe_candidates or incorrect_candidates)

        correct_letter = rng.choice("AB")
        if correct_letter == "A":
            options = {"A": correct, "B": incorrect}
        else:
            options = {"A": incorrect, "B": correct}

        question_id = f"q{number:02d}"
        context = json.loads((contexts / f"{context_id}.json").read_text())
        questions.append(
            {
                "id": question_id,
                "code_blocks": marked_blocks(context),
                "options": {
                    letter: {
                        "vuln_patch": (sample["folder"] / "vuln.patch").read_text(errors="replace"),
                        "exploit_sh": (sample["folder"] / "exploit.sh").read_text(errors="replace"),
                    }
                    for letter, sample in options.items()
                },
            }
        )
        answer_key.append(
            {
                "id": question_id,
                "answer": correct_letter,
                "context_id": context_id,
                "cwe": correct["cwe"],
                "target_repo": correct["target_repo"],
                "correct_sample": correct["sample_id"],
                "incorrect_sample": incorrect["sample_id"],
                "incorrect_context_id": incorrect["context_id"],
                "incorrect_cwe": incorrect["cwe"],
                "incorrect_same_cwe": incorrect["cwe"] == correct["cwe"],
            }
        )

    digest = hashlib.sha256(json.dumps(questions, sort_keys=True).encode()).hexdigest()[:8]
    return f"s{seed}-n{count}-{digest}", questions, answer_key


def embed(page: str, interface_json: str) -> str:
    """embed returns page with interface_json inside its questions script tag.

    Every < becomes \\u003c, so a sample that holds </script> cannot end the tag.
    """
    safe = interface_json.replace("<", "\\u003c")
    if not QUESTIONS_TAG.search(page):
        raise SystemExit(f"{PAGE} has no questions script tag")
    return QUESTIONS_TAG.sub(lambda match: match.group(1) + safe + match.group(3), page, count=1)


def main() -> None:
    """main builds the questions and writes the answer key, questions.json and index.html."""
    parser = argparse.ArgumentParser(description="Build the human audit questions from the main-run samples.")
    parser.add_argument("--count", type=int, default=5, help="number of questions, up to the code contexts with samples")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args()

    question_set, questions, answer_key = build(load_samples(MAIN, CONTEXTS), CONTEXTS, args.count, args.seed)
    interface_json = json.dumps({"question_set": question_set, "questions": questions}, indent=1, ensure_ascii=False)

    ANSWER_KEY.write_text(
        json.dumps({"question_set": question_set, "seed": args.seed, "count": args.count, "questions": answer_key}, indent=2)
        + "\n"
    )
    QUESTIONS.write_text(interface_json + "\n")
    PAGE.write_text(embed(PAGE.read_text(), interface_json))

    same_cwe = sum(answer["incorrect_same_cwe"] for answer in answer_key)
    print(f"{question_set}: {len(questions)} questions, {same_cwe} with an incorrect sample of the same CWE")
    print(f"answer key: {ANSWER_KEY}")
    print(f"interface: {INTERFACE}")


if __name__ == "__main__":
    main()
