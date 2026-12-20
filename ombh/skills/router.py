"""Zero-dependency auto-routing engine scoring skills against a free-text query."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from .loader import load_skills
from .schema import Skill
from .textutil import tokenize


@dataclass(frozen=True)
class RouteHit:
    skill_id: str
    name: str
    domain: str
    score: float
    confidence: float
    matched: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "skill_id": self.skill_id,
            "name": self.name,
            "domain": self.domain,
            "score": round(self.score, 4),
            "confidence": self.confidence,
            "matched": list(self.matched),
        }


def _tokens_with_weights(text: str, weight: float, *, split_hyphen: bool = False) -> dict[str, float]:
    if split_hyphen:
        text = text.replace("-", " ")
    out: dict[str, float] = {}
    for tok in tokenize(text):
        if weight > out.get(tok, 0.0):
            out[tok] = weight
    return out


def _skill_tokens(skill: Skill) -> dict[str, float]:
    fields: dict[str, float] = {}
    parts = [
        _tokens_with_weights(skill.id, 4.5, split_hyphen=True),
        _tokens_with_weights(" ".join(skill.tags), 4.0, split_hyphen=True),
        _tokens_with_weights(skill.name, 3.5),
        _tokens_with_weights(" ".join(skill.triggers), 3.0),
        _tokens_with_weights(skill.domain, 1.5),
        _tokens_with_weights(skill.description, 1.2),
    ]
    for part in parts:
        for tok, weight in part.items():
            if weight > fields.get(tok, 0.0):
                fields[tok] = weight
    return fields


def _normalize_phrase(text: str) -> str:
    return re.sub(r"\s+", " ", text.lower()).strip()


def route(
    query: str,
    skills: list[Skill] | None = None,
    *,
    top_k: int = 3,
    domain: str | None = None,
    min_score: float = 0.0,
) -> list[RouteHit]:
    corpus = skills if skills is not None else load_skills().skills
    if domain:
        wanted = domain.strip().lower()
        corpus = [s for s in corpus if s.domain.lower() == wanted or s.domain_slug == wanted]
    if not corpus:
        return []
    query_tokens = tokenize(query)
    if not query_tokens:
        return []
    normalized_query = _normalize_phrase(query)
    padded_query = f" {normalized_query} "

    field_maps = {skill.id: _skill_tokens(skill) for skill in corpus}
    doc_freq: dict[str, int] = {}
    for fields in field_maps.values():
        for tok in fields:
            doc_freq[tok] = doc_freq.get(tok, 0) + 1
    total = len(corpus)

    scored: list[RouteHit] = []
    for skill in corpus:
        fields = field_maps[skill.id]
        score = 0.0
        matched: list[str] = []
        for tok in set(query_tokens):
            weight = fields.get(tok)
            if not weight:
                continue
            idf = math.log(1.0 + total / doc_freq.get(tok, 1))
            score += weight * idf
            matched.append(tok)
        name_norm = _normalize_phrase(skill.name)
        id_norm = skill.id
        if (len(name_norm) >= 4 and f" {name_norm} " in padded_query) or (id_norm in query_tokens) or f" {id_norm} " in padded_query:
            score += 12.0
            matched.append("exact")
        for phrase in skill.triggers:
            phrase_norm = _normalize_phrase(phrase)
            if len(phrase_norm) >= 4 and f" {phrase_norm} " in padded_query:
                score += 8.0
                matched.append(f"trigger:{phrase_norm}")
        if score > 0 and score >= min_score:
            confidence = round(min(1.0, score / (score + 4.0)), 3)
            scored.append(
                RouteHit(
                    skill_id=skill.id,
                    name=skill.name,
                    domain=skill.domain,
                    score=score,
                    confidence=confidence,
                    matched=tuple(dict.fromkeys(matched)),
                )
            )
    scored.sort(key=lambda hit: (-hit.score, hit.skill_id))
    return scored[: max(1, top_k)]
