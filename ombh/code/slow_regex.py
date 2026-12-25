"""Finds regular expressions that take for ever on a short, unlucky text (ReDoS).

The expression is taken apart and never run. Reported is the classic shape: a repeated group whose content can
match the same characters in more than one way, followed by something that can fail, such as ``(\\w+\\s?)*$``.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Any

try:
    from re import _constants as _c  # type: ignore[attr-defined]
    from re import _parser as _p  # type: ignore[attr-defined]
except ImportError:  # Python 3.10
    import sre_constants as _c  # type: ignore[no-redef]
    import sre_parse as _p  # type: ignore[no-redef]

_ALL = frozenset(map(chr, range(9, 127)))
_REPEATS = {_c.MAX_REPEAT, _c.MIN_REPEAT}
_LITERALS = {
    "python": re.compile(r"\bre\.(?:compile|match|search|fullmatch|sub|findall|split|finditer)\s*\(\s*[rRbBuU]{0,2}(\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')"),
    "javascript": re.compile(r"(?:[=(,:!&|?{};\[]|\breturn)\s*/((?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/[dgimsuvy]*(?=\s*[.,;)\]}\n]|$)|\bnew\s+RegExp\s*\(\s*(\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')", re.M),
    "php": re.compile(r"\bpreg_(?:match|match_all|replace|split)\s*\(\s*(\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')"),
    "java": re.compile(r"\b(?:Pattern\.(?:compile|matches)|\.matches|\.replaceAll|\.split)\s*\(\s*(\"(?:\\.|[^\"\\\n])*\")"),
    "ruby": re.compile(r"(?:=~|\.match\??\s*\(|\.gsub\s*\(|when)\s*/((?:\\.|[^/\\\n])+)/"),
    "csharp": re.compile(r"\b(?:new\s+Regex|Regex\.(?:IsMatch|Match|Replace))\s*\((?:[^,\"\n]*,)?\s*@?(\"(?:\\.|[^\"\\\n])*\")"),
}


def _chars(op: Any, arg: Any) -> frozenset[str]:
    """Which plain characters one item can match."""
    if op is _c.LITERAL:
        return frozenset(chr(arg))
    if op is _c.NOT_LITERAL:
        return _ALL - {chr(arg)}
    if op is _c.ANY:
        return _ALL
    if op is _c.IN:
        out: set[str] = set()
        negated = False
        for kind, value in arg:
            if kind is _c.NEGATE:
                negated = True
            elif kind is _c.LITERAL:
                out.add(chr(value))
            elif kind is _c.RANGE:
                out |= {chr(x) for x in range(max(value[0], 0), min(value[1], 0x2FF) + 1)}
            elif kind is _c.CATEGORY:
                name = str(value).rsplit("_", 1)[-1].lower()
                plain = {"digit": str.isdigit, "space": str.isspace, "word": lambda ch: ch.isalnum() or ch == "_"}.get(name)
                if plain:
                    out |= {ch for ch in _ALL if plain(ch) != ("NOT" in str(value))}
        return frozenset(_ALL - out if negated else out)
    return frozenset()


def _single(items: Any) -> list[tuple[frozenset[str], bool, bool]]:
    """(characters, may be empty, endless) for each item of a sequence, or an empty list when it is too complex."""
    out: list[tuple[frozenset[str], bool, bool]] = []
    for op, arg in items:
        if op in _REPEATS:
            low, high, inner = arg
            parts = _single(inner)
            if len(parts) != 1:
                return []
            out.append((parts[0][0], low == 0 or parts[0][1], high is _c.MAXREPEAT or high > 20 or parts[0][2]))
        elif op is _c.SUBPATTERN:
            parts = _single(arg[-1])
            if not parts:
                return []
            out += parts
        elif op is _c.BRANCH:
            sets = []
            for branch in arg[1]:
                parts = _single(branch)
                if len(parts) != 1:
                    return []
                sets.append(parts[0])
            out.append((frozenset().union(*(s[0] for s in sets)), any(s[1] for s in sets), any(s[2] for s in sets)))
        elif op is _c.AT:
            continue
        else:
            chars = _chars(op, arg)
            if not chars:
                return []
            out.append((chars, False, False))
    return out


def _ambiguous(inner: Any) -> bool:
    """Whether a text of one repeated character can be split between rounds of the group in several ways."""
    items = list(inner)
    if len(items) == 1 and items[0][0] is _c.SUBPATTERN:
        return _ambiguous(items[0][1][-1])
    if len(items) == 1 and items[0][0] is _c.BRANCH:
        branches = [_single(b) for b in items[0][1][1]]
        ones = [b[0] for b in branches if len(b) == 1]
        if any(endless and chars for chars, _, endless in ones):
            return True
        return any(a[0] & b[0] for i, a in enumerate(ones) for b in ones[i + 1 :])
    parts = _single(items)
    for chars, _, endless in parts:
        if endless and all(not (chars.isdisjoint(other)) or empty for other, empty, _ in parts):
            shared = chars
            for other, empty, _ in parts:
                if not empty:
                    shared = shared & other
            if shared:
                return True
    return False


def _walk(items: Any, more_follows: bool) -> bool:
    items = list(items)
    for i, (op, arg) in enumerate(items):
        follows = more_follows or i + 1 < len(items)
        if op in _REPEATS:
            _, high, inner = arg
            if (high is _c.MAXREPEAT or high > 20) and follows and _ambiguous(inner):
                return True
            if _walk(inner, True):
                return True
        elif op is _c.SUBPATTERN:
            if _walk(arg[-1], follows):
                return True
        elif op is _c.BRANCH:
            if any(_walk(branch, follows) for branch in arg[1]):
                return True
        elif op in (_c.ASSERT, _c.ASSERT_NOT) and _walk(arg[1], True):
            return True
    return False


@lru_cache(maxsize=2000)
def is_slow(pattern: str) -> bool:
    if len(pattern) > 2000 or not re.search(r"[+*}]\)?.*[+*}]", pattern):
        return False
    pattern = re.sub(r"\(\?<(?=[A-Za-z_])", "(?P<", pattern)
    pattern = re.sub(r"\\[pP]\{[^}]*\}", r"\\w", pattern).replace(r"\h", " ").replace(r"\z", r"\Z")
    try:
        return _walk(_p.parse(pattern), False)
    except (re.error, OverflowError, RecursionError, ValueError, KeyError, TypeError):
        return False


def find_slow(text: str, language: str) -> list[tuple[int, str]]:
    """(line, expression)"""
    finder = _LITERALS.get(language)
    out = []
    for match in finder.finditer(text) if finder else ():
        literal = next(g for g in match.groups() if g is not None)
        raw = literal
        if literal[:1] in "\"'" and literal[-1:] == literal[:1] and len(literal) > 1:
            raw = literal[1:-1]
            if language == "java" or (language == "javascript" and "RegExp" in match.group()) or (language == "csharp" and '@"' not in match.group()):
                raw = raw.replace("\\\\", "\\")
            if language == "php":
                raw = re.sub(r"^\s*([/#~@!%])(.*)\1[a-zA-Z]*$", r"\2", raw, flags=re.S)
        if is_slow(raw):
            out.append((text.count("\n", 0, match.start(match.lastindex or 0)) + 1, raw))
    return out
