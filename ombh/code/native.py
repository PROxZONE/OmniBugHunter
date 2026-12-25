"""Memory mistakes in C and C++: use after free, double free, leaks, null pointers, fixed sizes and uninitialised values.

Works on one function at a time and only follows straight code: memory that is freed inside an ``if`` block is
forgotten at the end of that block. That misses some mistakes, but what is reported can be shown on two lines.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_FUNCTION = re.compile(r"^[A-Za-z_][\w\s*&:<>,~]*?\b([A-Za-z_]\w*)\s*\(([^;{}]*)\)\s*(?:const\s*|noexcept\s*|override\s*)*\{", re.M)
_FREE = re.compile(r"(?<![\w.>])(?:free|kfree|vfree|g_free|av_free|OPENSSL_free)\s*\(\s*([A-Za-z_]\w*(?:(?:->|\.)\w+)*)\s*\)|\bdelete\s*(?:\[\s*\])?\s*([A-Za-z_]\w*(?:(?:->|\.)\w+)*)\s*;")
_ALLOC = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^()]*\)\s*)?(malloc|calloc|realloc|strdup|strndup|kmalloc|kzalloc)\s*\(")
_JUMP = re.compile(r"^\s*(?:return|goto|break|continue|exit\s*\(|abort\s*\(|_exit\s*\(|throw)\b")
_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "else", "do", "catch"}


@dataclass(frozen=True)
class MemoryBug:
    kind: str
    line: int
    name: str
    text: str
    other_line: int = 0


KINDS = {
    # kind: (title, bug class, severity, CWE, fix, confidence)
    "use-after-free": ("Memory is used after it was freed", "memory.use_after_free", "high", "CWE-416", "Set the pointer to NULL after free and give every block one owner.", "likely"),
    "double-free": ("Memory is freed twice", "memory.double_free", "high", "CWE-415", "Set the pointer to NULL after free.", "likely"),
    "null-pointer": ("Result of a memory request is used without a check", "memory.null_pointer", "low", "CWE-476", "Check for NULL before using it.", "likely"),
    "too-long-read": ("More bytes are written than the buffer can hold", "memory.out_of_bounds_write", "critical", "CWE-787", "Use sizeof(buffer) as the size.", "likely"),
    "bad-index": ("Index is outside of the array", "memory.out_of_bounds_read", "high", "CWE-125", "Valid indexes go from 0 to size - 1.", "likely"),
    "uninitialised": ("Variable is used before it got a value", "memory.uninitialised", "medium", "CWE-457", "Give it a value when it is declared.", "likely"),
    "return-local": ("Address of a local variable is returned", "memory.dangling_pointer", "high", "CWE-562", "Return a copy, or let the caller provide the memory.", "likely"),
    "lost-realloc": ("Memory is lost when realloc fails", "resource.leak", "low", "CWE-401", "Put the result into a second variable first.", "likely"),
    "leak": ("Memory is not freed on an early return", "resource.leak", "low", "CWE-401", "Free it before every return, for example with one cleanup label.", "heuristic"),
}


def _body(text: str, opening: int) -> int:
    depth, i, quote = 0, opening, ""
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\":
                i += 1
            elif char == quote or char == "\n":
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if not depth:
                return i
        i += 1
    return len(text)


def _pieces(body: str, first_line: int) -> list[tuple[int, str, str]]:
    """(line, kind, text) where kind is 'open', 'close' or 'code'. Semicolons inside for (...) do not split."""
    out, start, depth, i, quote = [], 0, 0, 0, ""

    def add(end: int) -> None:
        piece = body[start:end]
        if piece.strip():
            offset = len(piece) - len(piece.lstrip())
            out.append((first_line + body.count("\n", 0, start + offset), "code", piece.strip()))

    while i < len(body):
        char = body[i]
        if quote:
            if char == "\\":
                i += 1
            elif char == quote or char == "\n":
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif depth <= 0 and char in ";{}":
            add(i + (char == ";"))
            if char != ";":
                out.append((first_line + body.count("\n", 0, i), "open" if char == "{" else "close", char))
            start, depth = i + 1, 0
        i += 1
    add(len(body))
    return out


def _word(name: str) -> str:
    return rf"(?<![\w.>]){re.escape(name)}(?![\w])"


def find_memory_bugs(text: str) -> list[MemoryBug]:
    """``text`` must already be without comments."""
    bugs: list[MemoryBug] = []
    position = 0
    while True:
        match = _FUNCTION.search(text, position)
        if not match:
            return bugs
        if match.group(1) in _KEYWORDS:
            position = match.end()
            continue
        opening = match.end() - 1
        end = _body(text, opening)
        bugs += _function(text[opening + 1 : end], text.count("\n", 0, opening) + 1)
        position = max(end, match.end())


def _function(body: str, first_line: int) -> list[MemoryBug]:
    bugs: list[MemoryBug] = []
    pieces = _pieces(body, first_line)
    freed: dict[str, tuple[int, int]] = {}  # name: (line, depth)
    unchecked: dict[str, int] = {}
    owned: dict[str, int] = {}
    empty: dict[str, int] = {}  # declared without a value
    arrays: dict[str, int] = {}
    local: set[str] = set()
    depth, reported = 0, set()

    def report(kind: str, line: int, name: str, piece: str, other: int = 0) -> None:
        if (kind, name) not in reported:
            reported.add((kind, name))
            bugs.append(MemoryBug(kind, line, name, piece[:300], other))

    for line, kind, piece in pieces:
        if kind == "open":
            depth += 1
            continue
        if kind == "close":
            depth -= 1
            freed = {n: v for n, v in freed.items() if v[1] <= depth}
            continue
        if re.match(r"^(?:\w+\s*:\s*(?!:)|case\b|default\b)", piece):
            freed.clear()  # a label can be reached from somewhere else
            unchecked.clear()
        quoted = re.sub(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", '""', piece)
        conditional = re.match(r"^(?:}\s*)?(?:else\s+)?(?:if|while|for|switch)\b|^else\b", quoted)

        # -- freed memory
        frees = {m.group(1) or m.group(2) for m in _FREE.finditer(quoted)}
        for name in list(freed):
            if not re.search(_word(name), quoted):
                continue
            if re.search(rf"{_word(name)}\s*=(?!=)|&\s*{re.escape(name)}\b", quoted) and not re.search(rf"=(?!=).*{_word(name)}\s*(?:->|\[)", quoted):
                freed.pop(name)
            elif name in frees:
                report("double-free", line, name, piece, freed[name][0])
            elif re.search(rf"{_word(name)}\s*(?:->|\[|\.\w)|\*\s*{re.escape(name)}\b|\w\s*\([^;]*{_word(name)}|\breturn\s+{re.escape(name)}\b", quoted) and not re.search(rf"\bsizeof\s*\(\s*\*?\s*{re.escape(name)}", quoted):
                report("use-after-free", line, name, piece, freed[name][0])
        for name in frees:
            guard = re.match(rf"^if\s*\(\s*{re.escape(name)}\s*(?:!=\s*(?:NULL|nullptr|0)\s*)?\)", quoted)
            if not conditional or guard:
                freed[name] = (line, depth)
            owned.pop(name, None)

        # -- requested memory
        for name in list(unchecked):
            if re.search(rf"(?:!\s*{re.escape(name)}\b|{_word(name)}\s*(?:==|!=)\s*(?:NULL|nullptr|0)|(?:NULL|nullptr)\s*[!=]=\s*{re.escape(name)}\b|\b(?:if|while|assert\w*|BUG_ON)\s*\([^;]*{_word(name)})", quoted):
                unchecked.pop(name)
            elif re.search(rf"{_word(name)}\s*(?:->|\[)|(?<![\w)\]]\s)\*\s*{re.escape(name)}\s*=|\b(?:mem\w+|str\w+|sprintf|snprintf)\s*\(\s*{re.escape(name)}\b", quoted):
                report("null-pointer", line, name, piece, unchecked.pop(name))
        request = _ALLOC.search(quoted)
        if request:
            name = request.group(1)
            if request.group(2) == "realloc" and re.search(rf"realloc\s*\(\s*{re.escape(name)}\s*,", quoted):
                report("lost-realloc", line, name, piece)
            if not conditional:
                unchecked[name] = line
                if name in local or re.match(rf"^[\w\s*]+\*\s*{re.escape(name)}\s*=", quoted):
                    owned[name] = line
        if owned and re.match(r"^return\b", quoted) and depth > 0:
            for name, where in owned.items():
                nearby = " ".join(p for at, k, p in pieces if where < at <= line and k == "code")
                if name in unchecked or re.search(_word(name), quoted) or re.search(rf"!\s*{re.escape(name)}\b|{_word(name)}\s*==\s*(?:NULL|nullptr|0)", " ".join(p for at, k, p in pieces if line - 2 <= at <= line and k == "code")):
                    continue
                if not re.search(rf"=(?!=)\s*(?:\([^()]*\)\s*)?{re.escape(name)}\b|\b(?!(?:mem\w+|str\w+|s?n?printf|fread|fgets|read|if|while|for|sizeof)\b)\w+\s*\([^;]*{_word(name)}", nearby):
                    report("leak", line, name, piece, where)

        # -- fixed sizes
        for name, size in re.findall(r"\b(?:unsigned\s+|signed\s+)?(?:char|int|short|long|uint8_t|int8_t|uint16_t|uint32_t|wchar_t|u8|BYTE)\s+(\w+)\s*\[\s*(\d+)\s*\]", quoted):
            arrays[name] = int(size)
            local.add(name)
            if re.match(r"^(?:char|uint8_t|int8_t|u8|BYTE|unsigned\s+char|signed\s+char)\b", quoted):
                arrays["#" + name] = int(size)  # one byte per element
        for name, size in ((n[1:], s) for n, s in arrays.items() if n.startswith("#")):
            long = re.search(rf"\b(?:fgets|gets_s)\s*\(\s*{re.escape(name)}\s*,\s*(\d+)|\b(?:read|recv)\s*\([^,()]+,\s*{re.escape(name)}\s*,\s*(\d+)|\b(?:memcpy|memmove|memset|strncpy|snprintf)\s*\(\s*{re.escape(name)}\s*,[^;]*?\b(\d+)\s*\)", quoted)
            number = re.search(rf"\bsnprintf\s*\(\s*{re.escape(name)}\s*,\s*(\d+)", quoted)
            found = int(number.group(1)) if number else int(next((g for g in long.groups() if g), 0)) if long and "snprintf" not in quoted else 0
            if found > size:
                report("too-long-read", line, name, piece)
        for name, size in arrays.items():
            index = None if name.startswith("#") else re.search(rf"{_word(name)}\s*\[\s*(\d+)\s*\]", quoted)
            if index and int(index.group(1)) >= size and not re.search(rf"\b(?:char|int|short|long|\w+_t|u8|BYTE)\s+{re.escape(name)}\s*\[", quoted) and not re.search(rf"&\s*{re.escape(name)}\s*\[", quoted):
                report("bad-index", line, name, piece)

        # -- values
        for name in list(empty):
            if not re.search(_word(name), quoted):
                continue
            used = re.match(rf"^(?:return|if|while)\b[^=&]*{_word(name)}(?!\s*=(?!=))", quoted) or re.search(rf"[=+\-*/<>,(]\s*{re.escape(name)}\s*(?:[+\-*/;<>),]|$)", quoted)
            if used and not re.search(rf"{_word(name)}\s*=(?!=)|&\s*{re.escape(name)}\b|>>\s*{re.escape(name)}\b|\bsizeof\b", quoted) and not re.search(rf"\b[A-Z_]{{3,}}\s*\([^;]*{_word(name)}", quoted):
                report("uninitialised", line, name, piece, empty[name])
            empty.pop(name, None)
        declared = re.match(r"^(?:unsigned\s+|signed\s+|const\s+)?(?:int|long|short|char|float|double|size_t|ssize_t|u?int\d+_t|bool)\s+((?:\w+\s*,\s*)*\w+)\s*;?$", quoted)
        if declared:
            for name in re.split(r"\s*,\s*", declared.group(1)):
                empty[name] = line
                local.add(name)
        for name in re.findall(r"^(?:static\s+)?(?:const\s+)?(?:struct\s+)?\w+\s+\*+\s*(\w+)", quoted):
            local.add(name)
        static = re.search(r"\bstatic\b", quoted)
        if static:
            for name in list(arrays):
                if re.search(_word(name.strip("#")), quoted):
                    arrays.pop(name)
        back = re.match(r"^return\s+(&\s*)?(\w+)\s*;?$", quoted)
        if back and ((back.group(1) and back.group(2) in local) or (not back.group(1) and back.group(2) in arrays)):
            report("return-local", line, back.group(2), piece)
    return bugs
