"""Colors for people. Files, pipes and other programs get plain text."""

from __future__ import annotations

import os
import shutil
import sys

_CODES = {
    "critical": "1;97;41", "high": "1;91", "medium": "1;93", "low": "1;94", "info": "2",
    "proof": "1;92", "likely": "1;96", "hint": "1;93", "no": "2", "dim": "2", "bold": "1", "good": "1;92",
}


def colored() -> bool:
    """Whether the output is a terminal that shows colors. NO_COLOR and FORCE_COLOR decide first (https://no-color.org)."""
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not getattr(sys.stdout, "isatty", lambda: False)() or os.environ.get("TERM") == "dumb":
        return False
    return os.name != "nt" or bool(os.environ.get("WT_SESSION") or os.environ.get("TERM") or os.environ.get("ANSICON"))


def paint(text: str, kind: str) -> str:
    """``text`` in the color of a severity level or another kind. Unknown kinds stay plain."""
    code = _CODES.get(kind.lower())
    return f"\033[{code}m{text}\033[0m" if code and colored() else text


def shorten(text: str, room: int) -> str:
    """The first words of ``text`` that fit, with "..." when something is missing."""
    if len(text) <= room:
        return text
    cut = text[: max(1, room - 4)]
    return (cut.rsplit(" ", 1)[0] if " " in cut[room // 2:] else cut).rstrip(" ,;:(") + " ..."


def width() -> int:
    """Columns of the terminal. Files and pipes get long lines."""
    return shutil.get_terminal_size((160, 24)).columns


def level(severity: str) -> str:
    """The severity in brackets, always equally wide."""
    return f"[{paint(f'{severity.upper():8}', severity)}]"
