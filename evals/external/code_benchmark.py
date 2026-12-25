"""Score the source code scanner ("ombh code") against an OWASP Benchmark (published ground truth).

The benchmark's files are only read, never run.
"""

import argparse
import collections
import csv
import json
import re
import sys
from pathlib import Path

# weakness numbers that count as a hit for a benchmark category
CWE = {
    "cmdi": {"CWE-78"}, "codeinj": {"CWE-94"}, "crypto": {"CWE-327"}, "deserialization": {"CWE-502"}, "hash": {"CWE-328", "CWE-916"}, "ldapi": {"CWE-90"},
    "pathtraver": {"CWE-22"}, "redirect": {"CWE-601"}, "securecookie": {"CWE-614", "CWE-1004"}, "sqli": {"CWE-89"}, "trustbound": {"CWE-501"},
    "weakrand": {"CWE-338", "CWE-337"}, "xpathi": {"CWE-643"}, "xss": {"CWE-79"}, "xxe": {"CWE-611", "CWE-776"},
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--benchmark", required=True, help="checkout of BenchmarkPython or BenchmarkJava")
    parser.add_argument("--engine", default=str(Path(__file__).resolve().parent.parent.parent), help="OmniBugHunter checkout to score")
    parser.add_argument("--sure", action="store_true", help="leave out findings marked as heuristic")
    parser.add_argument("--out", help="write the numbers as JSON")
    args = parser.parse_args()
    sys.path.insert(0, args.engine)
    from ombh.code import scan_code

    root = Path(args.benchmark)
    expected = sorted(root.glob("expectedresults-*.csv"))
    if not expected:
        print(f"no expectedresults-*.csv in {root}", file=sys.stderr)
        return 2
    source = root / "src/main/java" if (root / "src/main/java").is_dir() else root
    result = scan_code(str(source), tests=True)
    hits = collections.defaultdict(set)
    for f in result.findings:
        page = re.search(r"BenchmarkTest\d+", f.url)
        if page and not (args.sure and f.confidence == "heuristic"):
            hits[page.group()].add(f.cwe)
    table = collections.defaultdict(lambda: {"real": 0, "found": 0, "safe": 0, "false_alarms": 0})
    with expected[-1].open(encoding="utf-8", newline="") as rows:
        for row in csv.reader(rows):
            if len(row) < 3 or row[0].startswith("#"):
                continue
            real, hit = row[2].strip().lower() == "true", bool(hits[row[0]] & CWE.get(row[1], set()))
            for line in (table[row[1]], table["all"]):
                line["real" if real else "safe"] += 1
                line["found" if real else "false_alarms"] += hit
    print(f"{root.name}: {result.files} files in {result.elapsed_ms / 1000:.0f} s, list {expected[-1].name}")
    print(f"{'category':18}{'found':>14}{'false alarms':>18}")
    for name, t in sorted(table.items(), key=lambda item: (item[0] == "all", item[0])):
        print(f"{name:18}{t['found']:>5} of {t['real']:<5}{t['false_alarms']:>9} of {t['safe']:<5}")
    if args.out:
        Path(args.out).write_text(json.dumps(table, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
