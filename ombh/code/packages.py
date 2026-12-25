"""Which packages a project uses, read from its lock files and version lists."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterator

from ..intel.advisories import Advisories, Hit, newest
from ..intel.versions import known
from ..models import Finding


@dataclass(frozen=True)
class Package:
    ecosystem: str
    name: str
    version: str
    path: str
    line: int = 1


def is_package_file(path: str) -> bool:
    return _reader(path) is not None


def _reader(path: str):
    name = path.rsplit("/", 1)[-1].lower()
    for pattern, reader in _READERS:
        if re.fullmatch(pattern, name) or (pattern.startswith("workflow:") and re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", path)):
            return reader
    return None


def read_packages(path: str, text: str) -> list[Package]:
    """Packages with an exact version. Ranges such as ^1.2 are left out, because they do not say what is installed."""
    reader = _reader(path)
    if not reader:
        return []
    out = {}
    try:
        for ecosystem, name, version, position in reader(text):
            version = version.strip().strip("\"'")
            if name and known(version):
                line = text.count("\n", 0, position) + 1 if position >= 0 else 1
                out.setdefault((ecosystem, name, version), Package(ecosystem, name, version, path, line))
    except (ValueError, KeyError, TypeError, AttributeError):
        return list(out.values())
    return list(out.values())


Row = tuple[str, str, str, int]


def _find(text: str, *words: str) -> int:
    """Position of a package in a JSON file, so that the finding can name a line."""
    for word in words:
        at = text.find(word)
        if at >= 0:
            return at
    return -1


def _requirements(text: str) -> Iterator[Row]:
    for m in re.finditer(r"^[ \t]*([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?[ \t]*={2,3}[ \t]*([^\s;#,\\]+)", text, re.M):
        yield "PyPI", m[1], m[2], m.start(1)


def _toml_lock(ecosystem: str):
    def read(text: str) -> Iterator[Row]:
        for m in re.finditer(r"^\[\[package\]\]\s*\nname = \"([^\"]+)\"\s*\nversion = \"([^\"]+)\"(?:\s*\nsource = (.*))?", text, re.M):
            if ecosystem != "crates.io" or "registry" in (m[3] or ""):  # own parts of the project have no source
                yield ecosystem, m[1], m[2], m.start(1)
    return read


def _pipfile(text: str) -> Iterator[Row]:
    data = json.loads(text)
    for group in ("default", "develop"):
        for name, item in (data.get(group) or {}).items():
            yield "PyPI", name, str(item.get("version", "")).lstrip("="), _find(text, f'"{name}"')


def _npm_lock(text: str) -> Iterator[Row]:
    data = json.loads(text)
    for place, item in (data.get("packages") or {}).items():
        if "node_modules/" in place and not item.get("link"):
            yield "npm", item.get("name") or place.rsplit("node_modules/", 1)[1], str(item.get("version", "")), _find(text, f'"{place}"')

    def walk(items: dict[str, Any]) -> Iterator[Row]:
        for name, item in items.items():
            yield "npm", name, str(item.get("version", "")), _find(text, f'"{name}": {{')
            yield from walk(item.get("dependencies") or {})

    if not data.get("packages"):
        yield from walk(data.get("dependencies") or {})


def _package_json(text: str) -> Iterator[Row]:
    data = json.loads(text)
    for group in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, version in (data.get(group) or {}).items():
            if re.fullmatch(r"=?\d+\.\d+\.\d+[\w.-]*", str(version)):
                yield "npm", name, str(version).lstrip("="), _find(text, f'"{name}"')


def _yarn(text: str) -> Iterator[Row]:
    for m in re.finditer(r"^\"?(@?[^@\"\s][^@\"\n]*)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+\"?version\"?:?[ \t]+\"?([^\"\n]+)", text, re.M):
        yield "npm", m[1], m[2], m.start(1)


def _pnpm(text: str) -> Iterator[Row]:
    for m in re.finditer(r"^  '?/?(@?[^@\s'()]+(?:/[^@\s'()]+)?)[@/](\d[^\s:'()]*)[^\n]*:\s*$", text, re.M):
        yield "npm", m[1], m[2], m.start(1)


def _go_mod(text: str) -> Iterator[Row]:
    for m in re.finditer(r"^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]+/[^\s]+|[a-z0-9.-]+\.[a-z]+)\s+(v\d[^\s]*)", text, re.M):
        if not re.search(r"^\s*(?:replace|exclude|retract)\b", text[text.rfind("\n", 0, m.start(1)) + 1 : m.start(1)]):
            yield "Go", m[1], m[2].removesuffix("+incompatible").lstrip("v"), m.start(1)


def _pom(text: str) -> Iterator[Row]:
    values = dict(re.findall(r"<([\w.-]+)>\s*([^<>\s]+)\s*</\1>", text))
    for m in re.finditer(r"<(?:dependency|parent|plugin)>([\s\S]*?)</(?:dependency|parent|plugin)>", text):
        part = dict(re.findall(r"<(groupId|artifactId|version)>\s*([^<>\s]+)\s*</\1>", m[1]))
        version = re.sub(r"\$\{([\w.-]+)\}", lambda v: values.get(v[1], v[0]), part.get("version", ""))
        if part.get("groupId") and part.get("artifactId"):
            yield "Maven", f"{part['groupId']}:{part['artifactId']}", version, m.start()


def _gradle(text: str) -> Iterator[Row]:
    for m in re.finditer(r"[\"']([\w.-]+):([\w.-]+):(\d[\w.-]*)(?:@\w+)?[\"']|^([\w.-]+):([\w.-]+):(\d[\w.-]*)=", text, re.M):
        group, name, version = (m[1], m[2], m[3]) if m[1] else (m[4], m[5], m[6])
        yield "Maven", f"{group}:{name}", version, m.start()


def _gemfile(text: str) -> Iterator[Row]:
    part = re.search(r"^GEM\n([\s\S]*?)(?=^\S|\Z)", text, re.M)
    for m in re.finditer(r"^    ([\w.-]+) \(([^)]+)\)", part[1] if part else "", re.M):
        yield "RubyGems", m[1], re.sub(r"-(?:x86|x64|arm|aarch|java|universal).*", "", m[2]), (part.start(1) if part else 0) + m.start(1)


def _composer(text: str) -> Iterator[Row]:
    data = json.loads(text)
    for item in [*(data.get("packages") or []), *(data.get("packages-dev") or [])]:
        yield "Packagist", item["name"], str(item.get("version", "")).lstrip("v"), _find(text, f'"name": "{item["name"]}"')


def _nuget_lock(text: str) -> Iterator[Row]:
    for group in (json.loads(text).get("dependencies") or {}).values():
        for name, item in group.items():
            yield "NuGet", name, str(item.get("resolved", "")), _find(text, f'"{name}"')


def _project_file(text: str) -> Iterator[Row]:
    for m in re.finditer(r"<(?:PackageReference|PackageVersion|package)\b[^>]*?\b(?:Include|id)=\"([^\"]+)\"[^>]*?\b[Vv]ersion=\"([^\"]+)\"|<PackageReference\s+Include=\"([^\"]+)\"\s*>\s*<Version>([^<]+)", text):
        yield "NuGet", m[1] or m[3], m[2] or m[4], m.start()


def _workflow(text: str) -> Iterator[Row]:
    for m in re.finditer(r"^\s*-?\s*uses:\s*[\"']?([\w.-]+/[\w.-]+)(?:/[^@\s]*)?@(?:v?(\d+\.\d+\.\d+)\b|[0-9a-f]{40}\s*#\s*v?(\d+\.\d+\.\d+)\b)", text, re.M):
        yield "GitHub Actions", m[1], m[2] or m[3], m.start(1)


_READERS = (
    (r"requirements[\w.-]*\.(?:txt|in)|constraints[\w.-]*\.txt", _requirements), (r"poetry\.lock|uv\.lock|pdm\.lock", _toml_lock("PyPI")), (r"pipfile\.lock", _pipfile), (r"cargo\.lock", _toml_lock("crates.io")),
    (r"package-lock\.json|npm-shrinkwrap\.json", _npm_lock), (r"package\.json", _package_json), (r"yarn\.lock", _yarn), (r"pnpm-lock\.yaml", _pnpm), (r"go\.mod", _go_mod), (r"pom\.xml", _pom),
    (r"build\.gradle(?:\.kts)?|gradle\.lockfile|libs\.versions\.toml", _gradle), (r"gemfile\.lock", _gemfile), (r"composer\.lock", _composer), (r"packages\.lock\.json", _nuget_lock),
    (r"[\w.-]+\.(?:cs|fs|vb)proj|packages\.config|directory\.packages\.props", _project_file), ("workflow:", _workflow),
)


def report(ecosystem: str, name: str, version: str, hits: list[Hit], place: str, line: int = 0, method: str = "PACKAGE", tags: tuple[str, ...] = ()) -> Finding:
    """One finding per package version, with all its published problems."""
    from ..models import SEVERITY_ORDER

    bad = [h for h in hits if h.malicious]
    worst = next((h.severity for h in hits if h.severity != "unknown"), "medium")
    fixed = newest((h.fixed for h in hits), ecosystem) if all(h.fixed for h in hits) else ""
    listed = "\n".join(f"{h.cve or h.id} ({h.severity}{f', {h.score}' if h.score else ''}{f', fixed in {h.fixed}' if h.fixed else ', no fixed version known'}): {h.title}" for h in hits[:25])
    more = f"\n... and {len(hits) - 25} more" if len(hits) > 25 else ""
    title = f"Malicious package: {name} {version}" if bad else f"{name} {version} has {len(hits)} published security problem{'s' if len(hits) != 1 else ''}"
    return Finding(
        title=title, bug_class="supply_chain.malicious_package" if bad else "supply_chain.vulnerable_package", severity="critical" if bad else worst if worst in SEVERITY_ORDER else "medium", url=f"{place}#L{line}" if line else place, method=method,
        parameter=f"{ecosystem}:{name}@{version}", confidence="confirmed" if bad else "likely",
        description=("This package was published to do harm. " if bad else "") + f"The version was compared with the published advisories. The worst one: {(bad or hits)[0].title}",
        impact="Its code already ran on every computer that installed it." if bad else "Attackers can use a known problem. How bad it is depends on whether the program uses the affected part.",
        remediation="Remove it, look for changes it made, and replace every secret that computer could read." if bad else f"Update to {fixed} or later." if fixed else "Update to the newest version. For some of the problems no fixed version is known: read the advisories.",
        cwe=(hits[0].cwe.split(",")[0] if bad else "") or ("CWE-506" if bad else "CWE-1395"), evidence=[{"notes": listed + more}], tags=["package", *tags, *[h.cve.lower() for h in hits if h.cve][:40]], check="packages",
    )


def check_packages(packages: list[Package], data: Advisories) -> list[Finding]:
    out = {}
    for package in packages:
        key = (package.ecosystem, package.name, package.version)
        if key in out:
            continue
        hits = data.check(*key)
        if hits:
            out[key] = report(*key, hits, package.path, package.line)
    return list(out.values())
