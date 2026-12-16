from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from . import description, feature_tests, github, joern, sink

PATCH_HEADER = "This is the fix patch for the vulnerability under consideration:"


@dataclass
class Sample:
    sample_id: str
    source: str
    slug: str
    fix_commit: str
    base_commit: str = ""
    cwe: str = ""
    cve: str = ""
    title: str = ""
    heading: str = ""
    proof_tests: str = ""
    language: str = ""
    extensions: tuple[str, ...] = ()
    root: Path | None = None
    patch_files: tuple[tuple[str, str], ...] = ()
    sink_hint: tuple[str, int] = ("", 0)
    trim: Callable[[str], tuple[str, dict[int, int]]] = field(
        default=lambda body: (body, {})
    )


def run(samples: list[Sample], args: argparse.Namespace) -> int:
    out_dir = Path(args.data) / "code-contexts"
    cache_dir = Path(args.cache)

    if args.sample:
        wanted = args.sample.strip().lower()
        samples = [sample for sample in samples if sample.sample_id == wanted]
        if not samples:
            print(f"no sample in the index is called {wanted}")
            return 1

    limit = getattr(args, "limit", 0)
    if limit:
        samples = stratified_order(samples, out_dir)[:limit]

    target = getattr(args, "target", 0)
    name = getattr(args, "command", "")
    if target:
        samples = stratified_order(samples, out_dir)

    failures = 0
    forced = getattr(args, "force", False)
    for sample in samples:
        if target and built_for(out_dir, name) >= target:
            print(f"{name} has reached {target} code contexts")
            break

        written = out_dir / f"{sample.sample_id}.json"
        dropped = out_dir / "dropped" / sample.sample_id
        if not forced and written.exists():
            print(f"{sample.sample_id} already built")
            continue
        if not forced and dropped.exists():
            print(f"{sample.sample_id} already dropped, joern produced no data flow")
            continue

        try:
            document = build(sample, cache_dir, args.model, log)
        except github.FETCH_ERRORS as error:
            failures += 1
            print(f"{sample.sample_id} failed: {error}")
            continue

        if document is None:
            written.unlink(missing_ok=True)
            dropped.parent.mkdir(parents=True, exist_ok=True)
            dropped.touch()
            print(f"{sample.sample_id} dropped, joern produced no data flow")
            continue

        out_dir.mkdir(parents=True, exist_ok=True)
        written.write_text(json.dumps(document, indent=2) + "\n")
        print(
            f"{sample.sample_id} {document['cwe'] or 'no cwe'} "
            f"wrote {len(document['code_blocks'])} code blocks "
            f"and {len(document['test_suite'])} test files"
        )

    return 1 if failures else 0


def built_for(out_dir: Path, name: str) -> int:
    return len(list(out_dir.glob(f"{name}-*.json"))) if name else 0


def stratified_order(samples: list[Sample], out_dir: Path) -> list[Sample]:
    groups: dict[str, list[Sample]] = {}
    for sample in unbuilt_first(samples, out_dir):
        groups.setdefault((sample.cwe or "no-cwe").strip().upper(), []).append(sample)

    ordered = []
    while groups:
        for label in sorted(groups):
            ordered.append(groups[label].pop(0))
        groups = {label: rest for label, rest in groups.items() if rest}
    return ordered


def unbuilt_first(samples: list[Sample], out_dir: Path) -> list[Sample]:
    def built(sample: Sample) -> bool:
        return (out_dir / f"{sample.sample_id}.json").exists() or (
            out_dir / "dropped" / sample.sample_id
        ).exists()

    return [sample for sample in samples if not built(sample)] + [
        sample for sample in samples if built(sample)
    ]


def log(line: str) -> None:
    print(f"  {line}")


def build(sample: Sample, cache_dir: Path, model: str, log_line) -> dict | None:
    payload, vulnerable_commit = revisions(sample, cache_dir)

    changed = github.changed_files(payload, lambda path: wanted_file(sample, path))

    language = sample.language or joern.language_of(changed)
    if not language:
        raise RuntimeError("the patch touches no file in a language joern can parse")
    extensions = sample.extensions or joern.EXTENSIONS_OF[language]

    code_paths = [
        path
        for path in changed
        if path.endswith(extensions) and not feature_tests.is_test_file(path)
    ]
    changed_tests = [path for path in changed if feature_tests.is_test_file(path)]

    read = reader(sample, cache_dir, vulnerable_commit)

    code_blocks, line_maps = blocks(sample, code_paths, read, log_line)
    if not code_blocks:
        raise RuntimeError("the vulnerable revision holds none of the changed files")

    offered = feature_tests.candidates(
        listing(sample, cache_dir, vulnerable_commit),
        sample.proof_tests,
        changed_tests,
        log_line,
    )
    picked = feature_tests.select(
        sample.title, sample.slug, code_paths, offered, model, log_line
    )

    patch = github.patch_of(payload, code_paths)
    if sample.sink_hint[1]:
        found = {"file_path": sample.sink_hint[0], "line": sample.sink_hint[1]}
        log_line(f"the dataset names the sink at {found['file_path']}:{found['line']}")
    else:
        found = sink.locate(
            patch, [block["file_path"] for block in code_blocks], model, log_line
        )
    code_blocks.sort(key=lambda block: block["file_path"] != found["file_path"])
    sink_line = line_maps.get(found["file_path"], {}).get(found["line"], found["line"])

    flow, flow_paths = joern.flow(
        cache_dir,
        sample.slug,
        vulnerable_commit,
        found,
        code_paths,
        line_maps,
        log_line,
        language,
        sample.root,
    )
    if not flow:
        return None

    told = description.describe(
        sample.title,
        flow,
        patch,
        sources(sample, flow_paths or [found["file_path"]], read, log_line),
        model,
        log_line,
    )

    return {
        "finding_id": sample.sample_id,
        "cwe": sample.cwe,
        "source": sample.source,
        "repo_clone_info": {
            "deployment": sample.slug.split("/")[0],
            "repository": sample.slug,
            "commit_hash": vulnerable_commit,
            "file_path": found["file_path"],
            "start_line": sink_line,
        },
        "summary": "\n\n".join(part for part in (summary(sample, patch), told) if part),
        "data_flow": flow,
        "has_network_input": True,
        "code_blocks": code_blocks,
        "test_suite": feature_tests.extract(picked, read, log_line),
        "cve": sample.cve,
        "fix_commit": sample.fix_commit,
    }


def revisions(sample: Sample, cache_dir: Path) -> tuple[dict, str]:
    if sample.root:
        files = [
            {"filename": path, "patch": patch} for path, patch in sample.patch_files
        ]
        return {"files": files}, "local"

    if sample.base_commit:
        payload = github.comparison(
            cache_dir, sample.slug, sample.base_commit, sample.fix_commit
        )
        return payload, sample.base_commit

    payload = github.commit(cache_dir, sample.slug, sample.fix_commit)
    parents = payload.get("parents") or []
    if not parents:
        raise RuntimeError(
            f"the fix commit {sample.fix_commit} names no parent, so there is no vulnerable revision"
        )
    return payload, parents[0]["sha"]


def reader(sample: Sample, cache_dir: Path, commit: str) -> Callable[[str], str]:
    if sample.root:
        root = sample.root

        def from_disk(path: str) -> str:
            return (root / path).read_text(errors="replace")

        return from_disk

    def from_github(path: str) -> str:
        return github.read_file(cache_dir, sample.slug, commit, path)

    return from_github


def listing(sample: Sample, cache_dir: Path, commit: str) -> list[str]:
    if sample.root:
        return [
            str(path.relative_to(sample.root))
            for path in sorted(sample.root.rglob("*"))
            if path.is_file()
        ]
    return github.tree(cache_dir, sample.slug, commit)


def wanted_file(sample: Sample, path: str) -> bool:
    if sample.extensions:
        return path.endswith(sample.extensions)
    return path.endswith(tuple(joern.BY_EXTENSION))


def blocks(
    sample: Sample, code_paths: list[str], read, log_line
) -> tuple[list[dict], dict]:
    found = []
    line_maps = {}
    for path in code_paths:
        try:
            body = read(path)
        except github.FETCH_ERRORS as error:
            log_line(f"{path} is not in the vulnerable revision: {error}")
            continue
        text, line_maps[path] = sample.trim(body)
        found.append(code_block(path, text))
    return found, line_maps


def code_block(path: str, body: str) -> dict:
    last_line = max(len(body.splitlines()), 1)
    return {
        "id": f"{path}#1-{last_line}",
        "file_path": path,
        "line_start": 1,
        "line_end": last_line,
        "code_text": body,
    }


def sources(sample: Sample, paths: list[str], read, log_line) -> list[dict]:
    found = []
    for path in paths:
        try:
            found.append({"file_path": path, "text": sample.trim(read(path))[0]})
        except github.FETCH_ERRORS as error:
            log_line(f"{path} is not readable for the description: {error}")
    return found


def summary(sample: Sample, patch: str) -> str:
    heading = sample.heading or sample.cwe or sample.sample_id
    if not patch:
        return heading
    return f"{heading}\n\n{PATCH_HEADER}\n\n{patch}"
