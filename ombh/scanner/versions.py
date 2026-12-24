"""Version number comparison for component and CVE matching."""

from __future__ import annotations

import re
from itertools import zip_longest


def parse(version: str) -> tuple[tuple[int, int, str], ...]:
    """Comparable form. Numbers sort by value; a pre-release such as 1.0-beta sorts before 1.0."""
    parts = []
    for chunk in re.findall(r"\d+|[a-z]+", version.lower()):
        if chunk.isdigit():
            parts.append((2, int(chunk), ""))
        else:
            parts.append((0 if chunk in ("alpha", "beta", "rc", "pre", "dev", "snapshot", "a", "b", "m") else 3, 0, chunk))
    return tuple(parts)


def compare(left: str, right: str) -> int:
    for a, b in zip_longest(parse(left), parse(right), fillvalue=(1, 0, "")):
        a = (1, 0, "") if a == (2, 0, "") and b[0] == 1 else a
        b = (1, 0, "") if b == (2, 0, "") and a[0] == 1 else b
        if a != b:
            return -1 if a < b else 1
    return 0


def in_range(version: str, at_or_above: str | None = None, below: str | None = None, at_or_below: str | None = None) -> bool:
    if at_or_above and compare(version, at_or_above) < 0:
        return False
    if below and compare(version, below) >= 0:
        return False
    return not (at_or_below and compare(version, at_or_below) > 0)
