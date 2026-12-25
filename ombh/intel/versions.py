"""Comparing version numbers the way each package system does."""

from __future__ import annotations

import re

_BEFORE = {"dev": 0, "snapshot": 1, "alpha": 2, "a": 2, "beta": 3, "b": 3, "milestone": 4, "m": 4, "preview": 5, "pre": 5, "rc": 6, "cr": 6, "c": 6}
_RELEASE = {"final", "ga", "release"}
SEMVER = {"npm", "Go", "crates.io", "NuGet", "GitHub Actions", "Packagist"}


def _order(char: str) -> int:
    if char == "~":
        return -1
    return ord(char) if char.isalpha() else ord(char) + 256


def _dpkg_part(a: str, b: str) -> int:
    """The comparison from the Debian policy manual: text and numbers in turn, and ~ sorts before the end."""
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            left = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            right = _order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if left != right:
                return -1 if left < right else 1
            i += i < len(a) and not a[i].isdigit()
            j += j < len(b) and not b[j].isdigit()
        x = re.compile(r"\d*").match(a, i).group()  # type: ignore[union-attr]
        y = re.compile(r"\d*").match(b, j).group()  # type: ignore[union-attr]
        if int(x or 0) != int(y or 0):
            return -1 if int(x or 0) < int(y or 0) else 1
        i, j = i + len(x), j + len(y)
    return 0


def _dpkg(a: str, b: str) -> int:
    def split(version: str) -> tuple[int, str, str]:
        epoch, _, rest = version.partition(":") if ":" in version else ("0", "", version)
        upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "0")
        return int(epoch) if epoch.isdigit() else 0, upstream, revision

    left, right = split(a), split(b)
    if left[0] != right[0]:
        return -1 if left[0] < right[0] else 1
    return _dpkg_part(left[1], right[1]) or _dpkg_part(left[2], right[2])


def _tokens(text: str) -> tuple:
    """Numbers come after the end of a version, words such as rc before it, other words such as post in between."""
    out: list[tuple] = []
    for word in re.findall(r"\d+|[a-z]+", text.lower()):
        if word.isdigit():
            out.append((3, int(word)))
            continue
        while out and out[-1] == (3, 0):  # 1.0-rc1 and 1.0.0-rc1 are the same
            out.pop()
        if word in _RELEASE:
            continue
        out.append((0, _BEFORE[word]) if word in _BEFORE else (2, word))
    while out and out[-1] == (3, 0):
        out.pop()
    return (*out, (1, 0))


def _semver(text: str) -> tuple:
    text = text.strip().lstrip("vV=").split("+", 1)[0]
    main, _, before = text.partition("-")
    numbers = [int(n) for n in re.findall(r"\d+", main)[:6]]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    if not before and re.search(r"[a-z]", main, re.I):
        return _tokens(main)
    tail: tuple = (1, ())
    if before:
        tail = (0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"[.]", before.lower())))
    return (*((3, n) for n in numbers), tail)


def key(version: str, ecosystem: str) -> tuple:
    if ecosystem == "PyPI":
        epoch, _, rest = version.lower().lstrip("v").rpartition("!")
        return (int(epoch) if epoch.isdigit() else 0, *_tokens(rest.split("+", 1)[0]))
    if ecosystem in SEMVER:
        return _semver(version)
    return _tokens(version.lstrip("vV"))


def compare(a: str, b: str, ecosystem: str) -> int:
    """-1, 0 or 1."""
    if ecosystem.startswith(("Debian", "Ubuntu")):
        return _dpkg(a, b)
    left, right = key(a, ecosystem), key(b, ecosystem)
    return (left > right) - (left < right)


def known(version: str) -> bool:
    """Whether the text is a real version and not a range, an address or a variable."""
    return bool(re.fullmatch(r"[vV=]?(?:\d+[!:])?\d[\w.+~:-]*", version))
