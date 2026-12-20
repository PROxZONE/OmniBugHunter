"""Small zero-dependency text helpers shared by routing and duplicate clustering."""

from __future__ import annotations

import re

STOPWORDS = frozenset(
    {
        "a", "an", "the", "and", "or", "of", "to", "in", "on", "for", "with",
        "how", "do", "does", "i", "my", "is", "are", "be", "can", "should",
        "when", "what", "which", "using", "it", "this", "that", "about",
        "from", "by", "as", "at", "into", "need", "want", "help", "me",
        "please", "skill", "skills", "guidance",
    }
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def stem(token: str) -> str:
    if len(token) > 3 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 3 and token.endswith(("ses", "xes", "zes", "ches", "shes")):
        return token[:-2]
    if len(token) > 2 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def tokenize(text: str, *, keep_stopwords: bool = False) -> list[str]:
    tokens = _TOKEN_RE.findall(text.lower())
    out: list[str] = []
    for raw in tokens:
        if not keep_stopwords and raw in STOPWORDS:
            continue
        if len(raw) < 2:
            continue
        out.append(stem(raw))
    return out


def token_set(text: str) -> set[str]:
    return set(tokenize(text, keep_stopwords=True))
