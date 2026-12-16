from __future__ import annotations

import json
from collections.abc import Callable, Sequence
from pathlib import Path

CAP = 50
DEPTH = 4
UNKNOWN = "no-cwe"
SELECTION_FILE = "selection.json"


def select(
    items: Sequence,
    cwe_of: Callable[..., str],
    identifier: Callable[..., str],
    cap: int = CAP,
) -> list:
    if len(items) <= cap:
        return sorted(items, key=identifier)

    groups = grouped(items, cwe_of)
    for label in groups:
        groups[label].sort(key=identifier)

    places = quotas({label: len(members) for label, members in groups.items()}, cap)
    chosen = []
    for label in sorted(groups):
        wanted = places.get(label, 0)
        if wanted:
            chosen.extend(groups[label][: wanted * DEPTH])
    return sorted(chosen, key=identifier)


def grouped(items: Sequence, cwe_of: Callable[..., str]) -> dict[str, list]:
    groups = {}
    for item in items:
        label = str(cwe_of(item) or "").strip().upper() or UNKNOWN
        groups.setdefault(label, []).append(item)
    return groups


def quotas(sizes: dict[str, int], cap: int) -> dict[str, int]:
    total = sum(sizes.values())
    if total <= cap:
        return dict(sizes)

    by_size = sorted(sizes, key=lambda label: (-sizes[label], label))
    if len(sizes) > cap:
        return {label: 1 for label in by_size[:cap]}

    places = {label: 1 for label in sizes}
    spare = sum(sizes[label] - 1 for label in sizes)
    left = cap - len(sizes)

    exact = {label: left * (sizes[label] - 1) / spare for label in sizes if spare}
    for label in sizes:
        places[label] += min(int(exact.get(label, 0)), sizes[label] - 1)

    by_remainder = sorted(
        exact,
        key=lambda label: (-(exact[label] - int(exact[label])), -sizes[label], label),
    )
    while sum(places.values()) < cap:
        moved = False
        for label in by_remainder:
            if sum(places.values()) >= cap:
                break
            if places[label] < sizes[label]:
                places[label] += 1
                moved = True
        if not moved:
            break

    return places


def counts(items: Sequence, cwe_of: Callable[..., str]) -> dict[str, int]:
    return {label: len(members) for label, members in grouped(items, cwe_of).items()}


def record(
    target: Path,
    items: Sequence,
    cwe_of: Callable[..., str],
    identifier: Callable[..., str],
) -> Path:
    target.mkdir(parents=True, exist_ok=True)
    path = target / SELECTION_FILE
    path.write_text(
        json.dumps(
            {
                "stratified_by": "cwe",
                "selected": [identifier(item) for item in items],
                "per_cwe": counts(items, cwe_of),
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    return path


def report(items: Sequence, cwe_of: Callable[..., str]) -> str:
    per = counts(items, cwe_of)
    shown = ", ".join(f"{label} {per[label]}" for label in sorted(per))
    return f"kept {len(items)} samples across {len(per)} CWEs: {shown}"
