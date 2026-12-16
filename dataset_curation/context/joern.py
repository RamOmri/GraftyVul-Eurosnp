from __future__ import annotations

import fcntl
import os
import random
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from contextlib import contextmanager
from pathlib import Path

CODELOAD = "https://codeload.github.com"
IMAGE = "ghcr.io/joernio/joern:nightly"

FETCH_TIMEOUT = 600
RUN_TIMEOUT = int(os.environ.get("GRAFTYVUL_JOERN_TIMEOUT") or 1200)

JAVA = "JAVASRC"
PYTHON = "PYTHONSRC"
C = "NEWC"
JS = "JSSRC"
PHP = "PHP"
GO = "GOLANG"
RUBY = "RUBYSRC"
CSHARP = "CSHARPSRC"
KOTLIN = "KOTLIN"
SWIFT = "SWIFTSRC"
RUST = "RUST"

BY_EXTENSION = {
    ".java": JAVA,
    ".py": PYTHON,
    ".c": C,
    ".h": C,
    ".cc": C,
    ".cpp": C,
    ".cxx": C,
    ".c++": C,
    ".hpp": C,
    ".hh": C,
    ".hxx": C,
    ".js": JS,
    ".jsx": JS,
    ".mjs": JS,
    ".cjs": JS,
    ".ts": JS,
    ".tsx": JS,
    ".php": PHP,
    ".phtml": PHP,
    ".go": GO,
    ".rb": RUBY,
    ".cs": CSHARP,
    ".kt": KOTLIN,
    ".kts": KOTLIN,
    ".swift": SWIFT,
    ".rs": RUST,
}

EXTENSIONS_OF = {
    language: tuple(
        extension for extension, named in BY_EXTENSION.items() if named == language
    )
    for language in set(BY_EXTENSION.values())
}

BOUNDED = (C, JS, PHP, GO, RUBY, CSHARP, KOTLIN, SWIFT, RUST)

MAX_CONTAINERS = 1
SLOT_WAIT = 1500
KEEP_CHECKOUTS = os.environ.get("GRAFTYVUL_KEEP_CHECKOUTS") == "1"
LOCK_PATH = Path(__file__).resolve().parents[2] / "cache" / "joern.lock"
MAX_FLOWS = 10
MAX_STEPS = 40
CACHE_VERSION = "v4"
SOURCE_ROOTS = ("src/main/java", "src/java", "src/main", "src")

RUN_ERRORS = (OSError, subprocess.SubprocessError, tarfile.TarError)

INPUT_CALLS = (
    "(?i)(recv|recvfrom|read|fread|fgets|gets|scanf|fscanf|sscanf|getenv|getline"
    "|readline|getparameter|getquerystring|getheader|getinputstream|input)"
)

SCRIPT = """@main def exec(input: String, file: String, line: Int, files: String, language: String) = {
  importCode(inputPath = input, projectName = "proj", language = language)

  val names = files.split(",").toList.filter(_.nonEmpty)
  val calls = cpg.call.where(_.file.name(".*" + file)).lineNumber(line).l
  val patched = cpg.method.filter(m => names.exists(n => m.filename.endsWith(n)))
  val sources = patched.parameter.l
  println("SOURCES " + sources.size)
  val fromParameters = calls.reachableByFlows(sources).l ++
    calls.argument.reachableByFlows(sources).l
  val flows = if (fromParameters.nonEmpty) fromParameters else {
    val reads = cpg.call.filter(c => names.exists(n => c.location.filename.endsWith(n))).name("INPUT_CALLS").l
    val seeds = reads ++ reads.argument.l
    println("INPUTS " + seeds.size)
    calls.reachableByFlows(seeds).l ++ calls.argument.reachableByFlows(seeds).l
  }
  flows.zipWithIndex.foreach { case (f, i) =>
    println("FLOW " + i)
    f.elements.foreach { e =>
      println("  " + e.location.filename + ":" + e.lineNumber.getOrElse(0) + "  " + e.code.replace("\\n", " "))
    }
  }
}
"""


def flow(
    cache_dir: Path,
    slug: str,
    commit: str,
    sink: dict,
    changed: list[str],
    moved: dict,
    log,
    language: str = JAVA,
    local: Path | None = None,
) -> tuple[str, list[str]]:
    root, prefix = source_root(sink["file_path"], language, tuple(changed))
    if not root:
        log(f"{sink['file_path']} is not under a source root, so joern was not run")
        return "", []

    inside = relative(sink["file_path"], prefix)
    if local:
        checkout = local
    else:
        try:
            checkout = unpack(cache_dir, slug, commit)
        except RUN_ERRORS as error:
            raise RuntimeError(
                f"the vulnerable revision would not unpack: {error}"
            ) from error

    stored = (
        cache_dir
        / f"joern-{CACHE_VERSION}"
        / f"{slug.replace('/', '_')}_{commit}_{inside.replace('/', '_')}_{sink['line']}{tag(language)}.txt"
    )
    try:
        if stored.exists():
            printed = stored.read_text()
        else:
            inside_all = [relative(path, prefix) for path in changed]
            printed = run(
                checkout / root, inside, sink["line"], inside_all, language, log
            )
            if "SOURCES " not in printed:
                raise RuntimeError(
                    "joern did not reach the query, so this sample is unanswered "
                    "rather than free of a data flow"
                )
            stored.parent.mkdir(parents=True, exist_ok=True)
            stored.write_text(printed)
    except RUN_ERRORS as error:
        raise RuntimeError(f"joern could not run: {error}") from error

    paths = parse(printed)
    if not paths:
        if not local:
            discard(cache_dir, slug, commit)
        log("joern reached the sink from no parameter, so the data flow is empty")
        return "", []

    shown = with_source(paths[:MAX_FLOWS], checkout / root, prefix, moved)
    if not local:
        discard(cache_dir, slug, commit)
    return render(shown, prefix), touched(paths, prefix)


def language_of(paths: list[str]) -> str:
    seen: dict[str, int] = {}
    for path in paths:
        extension = f".{path.rsplit('.', 1)[-1].lower()}" if "." in path else ""
        language = BY_EXTENSION.get(extension)
        if language:
            seen[language] = seen.get(language, 0) + 1
    if not seen:
        return ""
    return max(seen, key=lambda language: (seen[language], language == JAVA))


def tag(language: str) -> str:
    return "" if language == JAVA else f"_{language.lower()}"


def source_root(
    file_path: str, language: str = JAVA, changed: tuple[str, ...] = ()
) -> tuple[str, str]:
    if language in BOUNDED:
        shared = common_directory([file_path, *changed])
        return (shared or "."), (f"{shared}/" if shared else "")

    if language != JAVA:
        return ".", ""

    for root in SOURCE_ROOTS:
        marker = f"/{root}/"
        if file_path.startswith(f"{root}/"):
            return root, f"{root}/"
        if marker in file_path:
            head = file_path.split(marker, 1)[0]
            return f"{head}/{root}", f"{head}/{root}/"
    return "", ""


def common_directory(paths: list[str]) -> str:
    directories = [path.rsplit("/", 1)[0] for path in paths if "/" in path]
    if not directories or len(directories) < len(paths):
        return ""

    parts = directories[0].split("/")
    for directory in directories[1:]:
        other = directory.split("/")
        parts = [
            left for left, right in zip(parts, other, strict=False) if left == right
        ]
    return "/".join(parts)


def relative(file_path: str, prefix: str) -> str:
    return file_path[len(prefix) :] if file_path.startswith(prefix) else file_path


def discard(cache_dir: Path, slug: str, commit: str) -> None:
    if KEEP_CHECKOUTS:
        return

    stem = f"{slug.replace('/', '_')}_{commit}"
    shutil.rmtree(cache_dir / "src" / stem, ignore_errors=True)
    (cache_dir / "src" / f"{stem}.tar.gz").unlink(missing_ok=True)


def unpack(cache_dir: Path, slug: str, commit: str) -> Path:
    root = cache_dir / "src" / f"{slug.replace('/', '_')}_{commit}"
    if root.is_dir():
        return next(root.iterdir())

    archive = cache_dir / "src" / f"{slug.replace('/', '_')}_{commit}.tar.gz"
    archive.parent.mkdir(parents=True, exist_ok=True)
    if not archive.exists():
        request = urllib.request.Request(
            f"{CODELOAD}/{slug}/tar.gz/{commit}",
            headers={"User-Agent": "dataset-curation"},
        )
        with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as response:
            archive.write_bytes(response.read())

    root.mkdir(parents=True)
    with tarfile.open(archive) as tar:
        tar.extractall(root, filter="data")
    return next(root.iterdir())


def run(
    source: Path, file_path: str, line: int, changed: list[str], language: str, log
) -> str:
    with one_at_a_time(log):
        return run_now(source, file_path, line, changed, language, log)


@contextmanager
def one_at_a_time(log):
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_PATH.open("w") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log("another joern query holds the lock, so this one waits for it")
            fcntl.flock(handle, fcntl.LOCK_EX)

        wait_for_a_slot(log)
        try:
            yield
        finally:
            fcntl.flock(handle, fcntl.LOCK_UN)


def run_now(
    source: Path, file_path: str, line: int, changed: list[str], language: str, log
) -> str:
    work = Path(tempfile.mkdtemp(prefix="joern-", dir=workspace_root()))
    script = work / "flow.sc"
    script.write_text(SCRIPT.replace("INPUT_CALLS", INPUT_CALLS))

    container = f"graftyvul-joern-{os.getpid()}"
    command = [
        "docker",
        "run",
        "--rm",
        "--name",
        container,
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "-v",
        f"{source.resolve()}:/src:ro",
        "-v",
        f"{work.resolve()}:/out",
        "-w",
        "/out",
        IMAGE,
        "joern",
        "--script",
        "/out/flow.sc",
        "--param",
        "input=/src",
        "--param",
        f"file={file_path}",
        "--param",
        f"line={line}",
        "--param",
        f"files={','.join(changed)}",
        "--param",
        f"language={language}",
    ]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=RUN_TIMEOUT
        )
    except subprocess.TimeoutExpired:
        stop(container)
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)

    if result.returncode != 0:
        log(f"joern exited {result.returncode}: {result.stderr.strip()[-300:]}")
    return result.stdout


def workspace_root() -> Path:
    root = LOCK_PATH.parent / "work"
    root.mkdir(parents=True, exist_ok=True)
    return root


def stop(container: str) -> None:
    for action in ("kill", "rm"):
        try:
            subprocess.run(
                ["docker", action, container],
                capture_output=True,
                text=True,
                timeout=120,
            )
        except RUN_ERRORS:
            return


def wait_for_a_slot(log) -> None:
    told = False
    deadline = time.monotonic() + SLOT_WAIT
    while running() >= MAX_CONTAINERS:
        if time.monotonic() > deadline:
            log("a joern container nothing here owns is still up, so this one starts")
            return
        if not told:
            log(
                f"{MAX_CONTAINERS} joern queries are already running, so this one waits"
            )
            told = True
        time.sleep(30 + random.random() * 15)


def running() -> int:
    command = ["docker", "ps", "--quiet", "--filter", f"ancestor={IMAGE}"]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    except RUN_ERRORS:
        return 0
    return len([line for line in result.stdout.split("\n") if line.strip()])


def parse(printed: str) -> list[list[tuple[str, str, str]]]:
    flows = []
    for line in printed.split("\n"):
        if line.startswith("FLOW "):
            flows.append([])
            continue
        if not flows or not line.startswith("  "):
            continue
        head, _, code = line.strip().partition("  ")
        path, _, number = head.rpartition(":")
        if path and number.isdigit():
            flows[-1].append((path, number, code.strip()))

    seen = set()
    unique = []
    for steps in flows:
        key = tuple(steps)
        if steps and key not in seen:
            seen.add(key)
            unique.append(steps)
    unique.sort(key=len)
    return unique


def with_source(flows: list, root: Path, prefix: str, moved: dict) -> list:
    bodies = {}
    shifted = []
    for steps in flows:
        rows = []
        for path, line, _ in steps:
            if path not in bodies:
                bodies[path] = read_lines(root / path)
            body = bodies[path]
            number = int(line)
            text = body[number - 1].strip() if 0 < number <= len(body) else ""
            mapping = moved.get(f"{prefix}{path}") or {}
            rows.append((path, str(mapping.get(number, number)), text))
        shifted.append(rows)
    return shifted


def read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(errors="replace").split("\n")
    except OSError:
        return []


def render(flows: list[list[tuple[str, str, str]]], prefix: str) -> str:
    blocks = []
    for number, steps in enumerate(flows, 1):
        kept = collapse(steps)
        if not kept:
            continue
        shown, dropped = shorten(kept)

        width = max(len(f"{base(path)}:{line}") for path, line, _ in shown)
        lines = [
            f"Path {number}, {len(kept)} steps, from an input the caller controls to the dangerous operation.",
            "Files: "
            + ", ".join(prefix + name for name in sorted({p for p, _, _ in kept})),
        ]
        for index, (path, line, code) in enumerate(shown):
            if index == len(shown) - dropped_marker(dropped):
                lines.append(f"  ... {dropped} steps in the middle are left out ...")
            lines.append(f"  {base(path) + ':' + line:<{width}}  {code}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def shorten(steps: list) -> tuple[list, int]:
    if len(steps) <= MAX_STEPS:
        return steps, 0

    half = MAX_STEPS // 2
    return steps[:half] + steps[-half:], len(steps) - MAX_STEPS


def dropped_marker(dropped: int) -> int:
    return MAX_STEPS // 2 if dropped else -1


def collapse(steps: list[tuple[str, str, str]]) -> list[tuple[str, str, str]]:
    kept = []
    for step in steps:
        if not step[2]:
            continue
        if kept and kept[-1][:2] == step[:2]:
            continue
        kept.append(step)
    return kept


def base(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def touched(flows: list[list[tuple[str, str, str]]], prefix: str) -> list[str]:
    paths = []
    for steps in flows:
        for path, _, _ in steps:
            full = f"{prefix}{path}"
            if full not in paths:
                paths.append(full)
    return paths
