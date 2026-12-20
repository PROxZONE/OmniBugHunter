"""Versioned prompt files: markdown with simple front matter and {{variable}} placeholders."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")


@dataclass
class PromptTemplate:
    name: str
    version: str
    task: str
    body: str
    source: str

    def render(self, **variables: object) -> str:
        missing = []

        def repl(match: re.Match) -> str:
            key = match.group(1)
            if key not in variables:
                missing.append(key)
                return match.group(0)
            return str(variables[key])

        rendered = _VAR_RE.sub(repl, self.body)
        if missing:
            raise KeyError(f"prompt {self.name!r} missing variables: {sorted(set(missing))}")
        return rendered


def prompts_dir() -> Path:
    env = os.environ.get("OMBH_PROMPTS_DIR")
    if env:
        return Path(env)
    candidates = [
        Path(__file__).resolve().parent.parent / "prompts",
        Path.cwd() / "prompts",
        Path.cwd() / "ombh" / "prompts",
    ]
    for c in candidates:
        if c.is_dir():
            return c
    return candidates[0]


def load_prompt(name: str, directory: str | Path | None = None) -> PromptTemplate:
    base = Path(directory) if directory else prompts_dir()
    path = base / f"{name}.md"
    if not path.exists():
        raise FileNotFoundError(f"prompt file not found: {path}")
    text = path.read_text()
    meta: dict[str, str] = {}
    body = text
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
        if end is not None:
            for line in lines[1:end]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    meta[k.strip()] = v.strip()
            body = "\n".join(lines[end + 1 :]).strip()
    return PromptTemplate(
        name=meta.get("name", name),
        version=meta.get("version", "0"),
        task=meta.get("task", name),
        body=body,
        source=str(path),
    )


def load_playbook(name: str, directory: str | Path | None = None) -> PromptTemplate:
    base = Path(directory) if directory else prompts_dir()
    return load_prompt(f"playbooks/{name}", base)
