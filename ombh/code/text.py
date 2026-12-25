"""Reading source files: language by name, comments removed without moving any line, statements joined over line ends."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

LANGUAGES = {
    "python": (".py", ".pyw"), "javascript": (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"), "php": (".php", ".phtml", ".inc"), "java": (".java", ".kt", ".kts", ".scala", ".groovy"),
    "go": (".go",), "ruby": (".rb", ".erb", ".rake"), "csharp": (".cs", ".cshtml", ".razor"), "c": (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm"), "swift": (".swift",), "rust": (".rs",), "solidity": (".sol",),
    "sql": (".sql",), "shell": (".sh", ".bash"), "html": (".html", ".htm", ".jsp", ".ejs", ".hbs", ".twig"), "yaml": (".yml", ".yaml"), "terraform": (".tf", ".tfvars"), "json": (".json",), "xml": (".xml", ".plist", ".config"),
    "config": (".ini", ".cfg", ".conf", ".properties", ".env", ".toml"),
}
_BY_SUFFIX = {suffix: language for language, suffixes in LANGUAGES.items() for suffix in suffixes}
_SLASH = {"javascript", "java", "go", "csharp", "c", "swift", "rust", "php", "terraform", "solidity"}
_HASH = {"python", "ruby", "php", "yaml", "shell", "terraform", "config", "dockerfile"}


def language_of(path: str) -> str:
    pure = PurePosixPath(path)
    name = pure.name.lower()
    if name in ("dockerfile", "containerfile") or name.startswith("dockerfile.") or name.endswith(".dockerfile"):
        return "dockerfile"
    if name in (".npmrc", ".yarnrc", "pip.conf", ".env") or name.startswith(".env."):
        return "config"
    if name in ("nginx.conf", "httpd.conf", ".htaccess", "redis.conf", "pg_hba.conf", "sources.list") or name.endswith((".list", ".repo", ".cnf")):
        return "config"
    if re.fullmatch(r"(?:requirements|constraints)[\w.-]*\.(?:txt|in)|gemfile\.lock|go\.(?:mod|sum)|yarn\.lock", name):
        return "config"
    if name in ("gemfile", "rakefile"):
        return "ruby"
    return _BY_SUFFIX.get(pure.suffix.lower(), "")


def strip_comments(text: str, language: str) -> str:
    """The same text with comments replaced by spaces. Line numbers and text in quotes stay as they are."""
    return lex(text, language)[0]


def lex(text: str, language: str) -> tuple[str, list[tuple[int, int]]]:
    """(text without comments, start and end of every quoted text)"""
    spans: list[tuple[int, int]] = []
    return _without_comments(text, language, spans), spans


def _without_comments(text: str, language: str, spans: list[tuple[int, int]]) -> str:
    if language in ("html", "xml"):
        return re.sub(r"<!--.*?-->", lambda m: re.sub(r"[^\n]", " ", m.group()), text, flags=re.S)
    if language == "sql":
        return re.sub(r"--[^\n]*|/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group()), text, flags=re.S)
    slash, hashed = language in _SLASH, language in _HASH
    if not slash and not hashed:
        return text
    out: list[str] = []
    i, size = 0, len(text)
    while i < size:
        char = text[i]
        if language == "python" and text[i : i + 3] in ('"""', "'''"):
            end = text.find(text[i : i + 3], i + 3)
            end = size if end < 0 else end + 3
            spans.append((i, end))
            line = text[text.rfind("\n", 0, i) + 1 : i]
            whole = text[i:end]
            out.append(re.sub(r"[^\n]", " ", whole) if not line.strip() else whole)  # a text on its own is documentation
            i = end
            continue
        if char in "\"'" or (char == "`" and language in ("javascript", "go", "ruby", "php")):
            if char == "'" and language == "rust":
                out.append(char)
                i += 1
                continue
            end = i + 1
            while end < size and text[end] != char:
                if text[end] == "\\" and not (language == "go" and char == "`"):
                    end += 1
                elif text[end] == "\n" and char != "`" and language not in ("php", "ruby", "shell"):
                    break
                end += 1
            out.append(text[i : end + 1])
            spans.append((i, end + 1))
            i = end + 1
            continue
        if slash and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = size if end < 0 else end + 2
            out.append(re.sub(r"[^\n]", " ", text[i:end]))
            i = end
            continue
        if (slash and text.startswith("//", i) and (i == 0 or text[i - 1] != ":")) or (hashed and char == "#" and not (language in ("shell", "php", "yaml") and i and text[i - 1] not in " \t\n;") and not text.startswith("#[", i)):
            end = text.find("\n", i)
            end = size if end < 0 else end
            out.append(" " * (end - i))
            i = end
            continue
        if language == "javascript" and char == "/" and re.search(r"(?:^|[=(,:\[!&|?{};\n]|\breturn)\s*$", text[max(0, i - 12) : i]):
            literal = re.match(r"/(?![/*])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/[a-z]*", text[i : i + 2000])
            if literal:
                out.append(literal.group())
                spans.append((i, i + literal.end()))
                i += literal.end()
                continue
        out.append(char)
        i += 1
    return "".join(out)


_QUOTED = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`", re.S)


def without_strings(text: str) -> str:
    """Quoted text replaced by empty quotes."""
    return _QUOTED.sub(lambda m: m.group()[0] * 2, text)


_GOES_ON = re.compile(r"\s*(?:\.(?!\.)|\?\.|\+(?!\+)|&&|\|\||\?(?![>])|->|=(?![=>])|: )")


def statements(text: str, language: str) -> list[tuple[int, str]]:
    """(line number, statement). A statement that is open in brackets continues on the next lines."""
    out: list[tuple[int, str]] = []
    lines = text.split("\n")
    start, parts, depth = 0, [], 0
    for number, line in enumerate(lines, 1):
        if not parts:
            if not line.strip():
                continue
            start, depth = number, 0
        parts.append(line.strip() if parts else line.rstrip())
        if len(parts) > 1 and not parts[-1]:
            parts.pop()
        bare = without_strings(line)
        depth += bare.count("(") + bare.count("[") - bare.count(")") - bare.count("]")
        following = next((x for x in lines[number : number + 3] if x.strip()), "")
        dangling = re.search(r"(?:[+.,\\]|\|\||&&|(?<![=!<>])=)\s*$", bare) or (language == "javascript" and line.count("`") % 2) or (language not in ("python", "ruby", "shell") and _GOES_ON.match(following) and not re.search(r"[;{}]\s*$", bare))
        if (depth > 0 or dangling) and len(parts) < 40 and not (re.search(r"[{};]\s*$|=>\s*$", bare) and (language != "python" or bare.rstrip().endswith("}"))):
            continue
        out.append((start, _join(parts)))
        parts = []
    if parts:
        out.append((start, _join(parts)))
    return out


def _join(parts: list[str]) -> str:
    text = parts[0]
    for part in parts[1:]:
        text += part if part.startswith((".", "?.", "->")) or text.endswith(".") else " " + part
    return text


def arguments(text: str, opening: int) -> list[str]:
    """The arguments of the call whose ``(`` is at ``opening``."""
    out, depth, start, i, quote = [], 0, opening + 1, opening, ""
    while i < len(text):
        char = text[i]
        if quote:
            if char == "\\":
                i += 1
            elif char == quote:
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                break
        elif char == "," and depth == 1:
            out.append(text[start:i].strip())
            start = i + 1
        i += 1
    last = text[start:i].strip()
    return out + [last] if last else out
