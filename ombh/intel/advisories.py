"""A local database of published security problems, and matching of installed packages against it.

``ombh intel update --advisories`` fills it from OSV (which holds the GitHub, PyPA, Go, RustSec, Debian, Ubuntu and
Alpine advisories and the list of malicious packages) and ``--nvd`` from the National Vulnerability Database.
Matching happens on this computer: the names of your packages are never sent anywhere.

Without a download, the bundled copy with critical advisories is used.
"""

from __future__ import annotations

import gzip
import json
import re
import sqlite3
import tempfile
import urllib.parse
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from functools import cmp_to_key, lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from ..models import cvss31_score
from . import BUNDLED, data_dir
from .versions import compare, known

OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
NVD_URL = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
LANGUAGES = ("PyPI", "npm", "Go", "Maven", "RubyGems", "crates.io", "Packagist", "NuGet", "GitHub Actions")
SEVERITIES = ("unknown", "low", "medium", "high", "critical")
MAX_RECORD = 60_000_000
MAX_AGE = 180  # days. A source without any newer entry is not looked after any more
CPE = "cpe"  # ecosystem name of products from the NVD
JENKINS_LTS = " (lts)"  # added to the product name
_SCHEMA = """
CREATE TABLE IF NOT EXISTS bugs (id TEXT PRIMARY KEY, aliases TEXT, title TEXT, severity TEXT, score REAL, cwe TEXT, source TEXT, published TEXT, malicious INTEGER);
CREATE TABLE IF NOT EXISTS affected (ecosystem TEXT, package TEXT, bug TEXT, introduced TEXT, after TEXT, fixed TEXT, last TEXT, versions TEXT);
CREATE INDEX IF NOT EXISTS affected_package ON affected (ecosystem, package);
CREATE INDEX IF NOT EXISTS affected_bug ON affected (bug);
CREATE TABLE IF NOT EXISTS sources (name TEXT PRIMARY KEY, updated TEXT, records INTEGER, newest TEXT);
"""


@dataclass
class Hit:
    """One published problem that a package version has."""

    id: str
    title: str
    severity: str
    aliases: list[str] = field(default_factory=list)
    score: float = 0.0
    cwe: str = ""
    fixed: str = ""  # first version without it, when known
    malicious: bool = False

    @property
    def cve(self) -> str:
        return next((a for a in (self.id, *self.aliases) if a.startswith("CVE-")), "")


@dataclass
class Row:
    """What is stored for one version range."""

    ecosystem: str
    package: str
    introduced: str = ""
    after: str = ""  # affected from the version after this one
    fixed: str = ""
    last: str = ""
    versions: str = ""


def path() -> Path:
    return data_dir() / "advisories.sqlite3"


def normal_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem in ("Packagist", "NuGet", "GitHub Actions", CPE) else name


# --- reading advisories ---------------------------------------------------------------


def _severity(record: dict[str, Any], affected: dict[str, Any]) -> tuple[str, float]:
    score = 0.0
    for item in [*record.get("severity", []), *affected.get("severity", [])]:
        if item.get("type") == "CVSS_V3":
            try:
                score = max(score, cvss31_score(str(item["score"]).replace("CVSS:3.0", "CVSS:3.1"))[0])
            except (ValueError, KeyError):
                continue
    word = str((record.get("database_specific") or {}).get("severity") or (affected.get("ecosystem_specific") or {}).get("ubuntu_priority") or (affected.get("ecosystem_specific") or {}).get("urgency") or "").lower()
    word = {"moderate": "medium", "negligible": "low", "unimportant": "low"}.get(word, word)
    if word in SEVERITIES:
        return word, score
    return level(score), score


def level(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "unknown"


def read_osv(record: dict[str, Any], ecosystem: str) -> tuple[tuple, list[Row]] | None:
    """The database rows of one OSV record, or None when it was taken back or is about something else."""
    if record.get("withdrawn"):
        return None
    rows, first = [], None
    for item in record.get("affected", []):
        package = item.get("package") or {}
        if package.get("ecosystem") != ecosystem or not package.get("name"):
            continue
        first = first or item
        name = normal_name(ecosystem, package["name"])
        ranges = [r for r in item.get("ranges", []) if r.get("type") in ("ECOSYSTEM", "SEMVER")]
        listed = item.get("versions") or []
        # GitHub names the last bad version here when there is no fixed one.
        limit = re.fullmatch(r"\s*(<=?)\s*([\w.+-]+)\s*", str((item.get("database_specific") or {}).get("last_known_affected_version_range", "")))
        for entry in ranges:
            current: Row | None = None
            for event in entry.get("events", []):
                if "introduced" in event:
                    current = Row(ecosystem, name, introduced="" if event["introduced"] == "0" else str(event["introduced"]))
                    rows.append(current)
                elif current and "fixed" in event:
                    current.fixed = str(event["fixed"])
                elif current and "last_affected" in event:
                    current.last = str(event["last_affected"])
            if current and limit and not current.fixed and not current.last:
                current.last, current.fixed = (limit[2], "") if limit[1] == "<=" else ("", limit[2])
        if not ranges and listed:
            rows.append(Row(ecosystem, name, versions="|" + "|".join(str(v) for v in listed) + "|"))
    if not rows or first is None:
        return None
    severity, score = _severity(record, first)
    malicious = record["id"].startswith("MAL-") or "malicious package" in str(record.get("summary", "")).lower() or "CWE-506" in ((record.get("database_specific") or {}).get("cwe_ids") or [])
    details = re.sub(r"[#*`>\s]+", " ", str(record.get("details") or "")).strip()
    title = str(record.get("summary") or details)[:240]
    aliases = [a for a in dict.fromkeys([*record.get("aliases", []), *(re.findall(r"CVE-\d{4}-\d{4,}", record["id"])), *(record.get("related", []) if ecosystem.startswith(("Debian", "Ubuntu")) else []), *(record.get("upstream", []))]) if a != record["id"]]
    cwe = ",".join((record.get("database_specific") or {}).get("cwe_ids") or [])
    return (record["id"], " ".join(aliases[:40]), title, "critical" if malicious else severity, score, cwe, ecosystem, str(record.get("published", ""))[:10], int(malicious)), rows


def read_nvd(entry: dict[str, Any], minimum: float) -> tuple[tuple, list[Row]] | None:
    """The database rows of one entry of an NVD 2.0 feed, or None when its score is below ``minimum``."""
    cve = entry.get("cve") or {}
    if cve.get("vulnStatus") == "Rejected":
        return None
    metrics = cve.get("metrics") or {}
    # Several organisations may score one entry. The highest counts, and the old version 2 only when there is no other.
    scores = [[float(m["cvssData"]["baseScore"]) for name in names for m in metrics.get(name, []) if (m.get("cvssData") or {}).get("baseScore") is not None] for names in (("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"), ("cvssMetricV2",))]
    score = max(scores[0] or scores[1] or [0.0])
    if score < minimum:
        return None
    rows = []
    for configuration in cve.get("configurations", []):
        for node in configuration.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = [p.replace("\\", "") for p in re.split(r"(?<!\\):", str(match.get("criteria", "")))]
                if not match.get("vulnerable") or len(parts) < 7:
                    continue
                version, part = parts[5], parts[6]
                name = f"{parts[3]}:{parts[4]}".lower() + (JENKINS_LTS if parts[4] == "jenkins" and "lts" in parts[9:10] else "")
                row = Row(CPE, name, introduced=match.get("versionStartIncluding", ""), after=match.get("versionStartExcluding", ""), fixed=match.get("versionEndExcluding", ""), last=match.get("versionEndIncluding", ""))
                if not (row.introduced or row.after or row.fixed or row.last):
                    if version in ("*", "-", ""):
                        continue  # says nothing about versions
                    if re.match(r"(?:alpha|beta|rc|milestone|dev|preview|snapshot|candidate|pre)", part):
                        version = f"{version}-{part}"  # the finished version is not meant
                    elif re.fullmatch(r"p\d+", part):
                        version = f"{version}|{version}{part}"
                    row.versions = f"|{version}|"
                rows.append(row)
    text = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    name = cve.get("cisaVulnerabilityName") or ""
    cwe = ",".join(dict.fromkeys(d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", []) if str(d.get("value", "")).startswith("CWE-")))
    return (cve["id"], "", (f"{name}: {text}" if name else text)[:240], level(score), score, cwe, "NVD", str(cve.get("published", ""))[:10], 0), rows


# --- filling the database -------------------------------------------------------------


def fetch(url: str, target: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "omnibughunter-intel"})
    with urllib.request.urlopen(request, timeout=120) as response, target.open("wb") as out:
        while chunk := response.read(1 << 20):
            out.write(chunk)


_LEVEL = "severity = CASE WHEN excluded.severity = 'unknown' THEN severity ELSE excluded.severity END, score = max(score, excluded.score)"
_MERGE = {True: _LEVEL, False: _LEVEL + ", aliases = excluded.aliases, title = excluded.title, cwe = excluded.cwe, malicious = max(malicious, excluded.malicious)"}


def _store(db: sqlite3.Connection, source: str, records: Iterable[tuple[tuple, list[Row]]], least: int, newest: Callable[[], str] = lambda: "") -> int:
    """Replace everything of one source in one step. Nothing changes when the download looks incomplete."""
    count = 0
    with db:
        if source.startswith("NVD"):
            db.execute("CREATE TEMP TABLE IF NOT EXISTS renewed (id TEXT PRIMARY KEY)")
            db.execute("DELETE FROM renewed")
        else:
            db.execute("DELETE FROM affected WHERE ecosystem = ?", (source,))
            db.execute("DELETE FROM bugs WHERE source = ? AND id NOT IN (SELECT bug FROM affected)", (source,))
        for bug, rows in records:
            if source.startswith("NVD"):
                db.execute("DELETE FROM affected WHERE bug = ? AND ecosystem = ?", (bug[0], CPE))
            # NVD never replaces the text of an advisory, and "unknown" never replaces a real level.
            db.execute("INSERT INTO bugs VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET " + _MERGE[source.startswith("NVD")], bug)
            db.executemany("INSERT INTO affected VALUES (?,?,?,?,?,?,?,?)", [(r.ecosystem, r.package, bug[0], r.introduced, r.after, r.fixed, r.last, r.versions) for r in {tuple(vars(r).values()): r for r in rows}.values()])
            count += 1
        if count < least:
            raise ValueError(f"the download for {source} looks incomplete ({count} records); the old data was kept")
        last = newest()
        if last and last < (datetime.now(timezone.utc) - timedelta(days=MAX_AGE)).strftime("%Y-%m-%d"):
            raise ValueError(f"the newest entry for {source} is from {last}. The source looks abandoned, and old data would hide new problems; nothing was changed")
        db.execute("INSERT OR REPLACE INTO sources VALUES (?,?,?,?)", (source, datetime.now(timezone.utc).strftime("%Y-%m-%d"), count, last))
    return count


class _Osv:
    """The records of one ecosystem in an OSV archive."""

    def __init__(self, archive: Path, ecosystem: str) -> None:
        self.archive, self.ecosystem, self.newest = archive, ecosystem, ""

    def __iter__(self) -> Iterator[tuple[tuple, list[Row]]]:
        # The archive of a Linux distribution holds all its releases. Most records are skipped without reading them as JSON.
        wanted = json.dumps(self.ecosystem).encode()
        with zipfile.ZipFile(self.archive) as bundle:
            for info in bundle.infolist():
                if not info.filename.endswith(".json") or info.file_size > MAX_RECORD:
                    continue
                try:
                    raw = bundle.read(info)
                    if wanted not in raw:
                        continue
                    record = json.loads(raw)
                    found = read_osv(record, self.ecosystem)
                except (ValueError, KeyError, TypeError, AttributeError, zlib.error):
                    continue  # one damaged record must not stop the rest
                self.newest = max(self.newest, str(record.get("modified", ""))[:10])
                if found:
                    yield found


def _nvd_records(archive: Path, minimum: float) -> Iterator[tuple[tuple, list[Row]]]:
    with gzip.open(archive, "rb") as handle:
        data = json.loads(handle.read())
    for entry in data.get("vulnerabilities", []):
        try:
            found = read_nvd(entry, minimum)
        except (KeyError, TypeError, ValueError, IndexError):
            continue
        if found:
            yield found


def connect(file: Path | None = None) -> sqlite3.Connection:
    file = file or path()
    file.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(file)
    db.executescript(_SCHEMA)
    return db


def update(
    ecosystems: Iterable[str] = (), years: Iterable[int] = (), *, minimum: float = 9.0, file: Path | None = None,
    download: Callable[[str, Path], None] = fetch, log: Callable[[str], None] = lambda _: None, least: int = 20,
) -> dict[str, int]:
    """Download and store. Returns the number of records per source."""
    done = {}
    db = connect(file)
    try:
        with tempfile.TemporaryDirectory(prefix="ombh-") as folder:
            target = Path(folder) / "data"
            for name in ecosystems:
                log(f"downloading advisories for {name}")
                # The files of single releases (Ubuntu:24.04:LTS) are no longer updated. The one of the whole distribution is.
                download(OSV_URL.format(urllib.parse.quote(name.split(":")[0])), target)
                records = _Osv(target, name)
                done[name] = _store(db, name, records, least, lambda records=records: records.newest)
                log(f"  {done[name]} stored")
            for year in years:
                log(f"downloading NVD entries of {year} with a score of at least {minimum}")
                download(NVD_URL.format(year), target)
                done[f"NVD {year}"] = _store(db, f"NVD {year}", _nvd_records(target, minimum), min(least, 1))
                log(f"  {done[f'NVD {year}']} stored")
    except (zipfile.BadZipFile, gzip.BadGzipFile, EOFError) as exc:
        raise ValueError(f"the download is damaged: {exc}") from exc
    finally:
        db.close()
    return done


# --- bundled copy -----------------------------------------------------------------------


@lru_cache(maxsize=1)
def bundled() -> dict[str, Any]:
    """Critical advisories that ship with the program: {"version", "bugs": {id: [...]}, "packages": {ecosystem: {name: [[id, introduced, fixed, last]]}}}"""
    try:
        with gzip.open(BUNDLED / "critical.json.gz", "rb") as handle:
            return json.loads(handle.read())
    except (OSError, ValueError):
        return {"version": "", "bugs": {}, "packages": {}}


def make_bundle(file: Path, target: Path) -> int:
    """Write the critical, not malicious advisories of a filled database into the bundled form."""
    db = sqlite3.connect(file)
    bugs: dict[str, list] = {}
    packages: dict[str, dict[str, list]] = {}
    marks = ",".join("?" * len(LANGUAGES))
    query = f"SELECT b.id, b.aliases, b.title, b.score, b.cwe, a.ecosystem, a.package, a.introduced, a.fixed, a.last FROM affected a JOIN bugs b ON b.id = a.bug WHERE b.severity = 'critical' AND b.malicious = 0 AND a.versions = '' AND b.id LIKE 'GHSA-%' AND a.ecosystem IN ({marks}) ORDER BY a.ecosystem, a.package, b.id, a.introduced"
    for ident, aliases, title, score, cwe, ecosystem, package, introduced, fixed, last in db.execute(query, LANGUAGES):
        bugs[ident] = [" ".join(a for a in aliases.split() if a.startswith("CVE-")), title[:140], score, cwe.split(",")[0]]
        packages.setdefault(ecosystem, {}).setdefault(package, []).append([ident, introduced, fixed, last])
    version = db.execute("SELECT max(updated) FROM sources").fetchone()[0]
    db.close()
    data = {"source": "https://osv.dev (GitHub Advisory Database)", "license": "CC-BY-4.0", "version": version, "bugs": dict(sorted(bugs.items())), "packages": packages}
    with target.open("wb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as out:
        out.write(json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode())
    return len(bugs)


# --- asking -------------------------------------------------------------------------------


def _inside(row: Row, version: str, ecosystem: str) -> bool:
    if row.versions:
        return f"|{version}|" in row.versions or f"|{version.lstrip('vV=')}|" in row.versions
    if not known(version):
        # A package that is malicious in every version needs no number.
        return False
    return not (
        (row.introduced and compare(version, row.introduced, ecosystem) < 0) or (row.after and compare(version, row.after, ecosystem) <= 0)
        or (row.fixed and compare(version, row.fixed, ecosystem) >= 0) or (row.last and compare(version, row.last, ecosystem) > 0)
    )


class Advisories:
    """Questions to the downloaded database, or to the bundled copy when nothing was downloaded."""

    def __init__(self, file: Path | None = None) -> None:
        file = file or path()
        self.db = sqlite3.connect(f"file:{urllib.parse.quote(str(file))}?mode=ro", uri=True) if file.exists() else None
        self.sources: dict[str, tuple[str, int, str]] = {}
        if self.db:
            try:
                self.sources = {name: (updated, records, last) for name, updated, records, last in self.db.execute("SELECT name, updated, records, newest FROM sources")}
            except sqlite3.Error:
                self.close()

    def close(self) -> None:
        if self.db:
            self.db.close()
        self.db = None

    def __enter__(self) -> "Advisories":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def covers(self, ecosystem: str) -> bool:
        return ecosystem in self.sources

    def age(self, ecosystem: str) -> str:
        """When the data was downloaded, with a warning when that is long ago."""
        updated = self.sources[ecosystem][0] if ecosystem in self.sources else ""
        old = updated and updated < (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
        return f"downloaded {updated}" + (", more than 30 days ago: update it, newer problems are missing" if old else "")

    def _rows(self, ecosystem: str, name: str) -> Iterator[tuple[Row, Hit]]:
        if self.db and (self.covers(ecosystem) or ecosystem == CPE):
            query = "SELECT a.introduced, a.after, a.fixed, a.last, a.versions, b.id, b.title, b.severity, b.aliases, b.score, b.cwe, b.malicious FROM affected a JOIN bugs b ON b.id = a.bug WHERE a.ecosystem = ? AND a.package = ?"
            for introduced, after, fixed, last, versions, ident, title, severity, aliases, score, cwe, malicious in self.db.execute(query, (ecosystem, name)):
                yield Row(ecosystem, name, introduced, after, fixed, last, versions), Hit(ident, title, severity, aliases.split(), score, cwe, fixed, bool(malicious))
            return
        data = bundled()
        for ident, introduced, fixed, last in data["packages"].get(ecosystem, {}).get(name, []):
            aliases, title, score, cwe = data["bugs"][ident]
            yield Row(ecosystem, name, introduced, "", fixed, last), Hit(ident, title, "critical", aliases.split(), score, cwe, fixed)

    def check(self, ecosystem: str, name: str, version: str) -> list[Hit]:
        """Every published problem of this version, the same problem under two names only once, worst first."""
        found: dict[str, Hit] = {}
        bulletins: dict[str, set[str]] = {}
        if ecosystem == CPE and name == "jenkins:jenkins" and version.count(".") == 2:
            name += JENKINS_LTS  # 2.303.3 is newer than the weekly 2.314 in what it repairs
        for row, hit in self._rows(ecosystem, normal_name(ecosystem, name)):
            every = hit.malicious and not (row.introduced or row.fixed or row.last or row.versions)
            if not every and not _inside(row, version, ecosystem):
                continue
            cves = {a for a in (hit.id, *hit.aliases) if a.startswith("CVE-")}
            key = hit.cve if len(cves) == 1 else hit.id
            bulletins[key] = cves
            old = found.get(key)
            if old is None or SEVERITIES.index(hit.severity) > SEVERITIES.index(old.severity):
                if old and not hit.fixed:
                    hit.fixed = old.fixed
                found[key] = hit
            elif hit.fixed and (not old.fixed or compare(hit.fixed, old.fixed, ecosystem) > 0):
                old.fixed = hit.fixed
        # A bulletin about several CVEs adds nothing when each of them is in the list already.
        found = {key: hit for key, hit in found.items() if len(bulletins[key]) < 2 or not bulletins[key] <= found.keys()}
        return sorted(found.values(), key=lambda h: (not h.malicious, -SEVERITIES.index(h.severity), -h.score, h.id))

    def search(self, text: str, limit: int = 50, severity: str = "") -> list[dict[str, Any]]:
        """Problems by CVE, name, package or words."""
        words = text.split()
        if self.db:
            where, values = [], []
            for word in words:
                where.append("(b.id LIKE ? OR b.aliases LIKE ? OR b.title LIKE ? OR b.id IN (SELECT bug FROM affected WHERE package = ?))")
                values += [f"%{word}%", f"%{word}%", f"%{word}%", word.lower()]
            if severity:
                where.append("b.severity = ?")
                values.append(severity)
            query = "SELECT b.id, b.aliases, b.title, b.severity, b.score, b.source, b.published FROM bugs b" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY b.score DESC, b.published DESC LIMIT ?"
            return [dict(zip(("id", "aliases", "title", "severity", "score", "source", "published"), row)) for row in self.db.execute(query, (*values, limit))]
        data = bundled()
        named: dict[str, set[str]] = {}
        for ecosystem, packages in data["packages"].items():
            for name, rows in packages.items():
                for row in rows:
                    named.setdefault(row[0], set()).add(f"{ecosystem}:{name}")
        out = []
        for ident, (aliases, title, score, _) in data["bugs"].items():
            if (not severity or severity == "critical") and all(w.lower() in f"{ident} {aliases} {title} {' '.join(named.get(ident, ()))}".lower() for w in words):
                out.append({"id": ident, "aliases": aliases, "title": title, "severity": "critical", "score": score, "source": "bundled", "published": ""})
                if len(out) >= limit:
                    break
        return out

    def status(self) -> dict[str, Any]:
        data = bundled()
        return {
            "bundled": {"version": data["version"], "critical_advisories": len(data["bugs"]), "packages": sum(len(p) for p in data["packages"].values())},
            "downloaded": {name: {"updated": updated, "records": records, **({"newest_entry": last} if last else {})} for name, (updated, records, last) in sorted(self.sources.items())},
            "total_records": self.db.execute("SELECT count(*) FROM bugs").fetchone()[0] if self.db else len(data["bugs"]),
        }


def newest(versions: Iterable[str], ecosystem: str) -> str:
    """The highest of several versions."""
    real = [v for v in versions if v]
    return max(real, key=cmp_to_key(lambda a, b: compare(a, b, ecosystem))) if real else ""
