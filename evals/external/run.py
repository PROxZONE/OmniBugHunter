#!/usr/bin/env python3
"""Score OmniBugHunter against vulnerable apps that other people wrote.

    python3 evals/external/run.py setup --dir ~/ombh-bench      # download the apps (once)
    sudo python3 evals/external/run.py owasp --dir ~/ombh-bench  # or: dsvw, vampi, all
    python3 evals/external/run.py code --dir ~/ombh-bench        # source code scanner, OWASP Benchmark for Python and Java

The apps are dangerous on purpose, so they run as the user "nobody" inside their own network and
mount namespace: they reach nothing but themselves. That needs Linux and root. ``--engine`` scores
another checkout, for example an older version. See docs/BENCHMARKS.md.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
# name: (repository, pinned commit, packages)
APPS = {
    "owasp": ("https://github.com/OWASP-Benchmark/BenchmarkPython", "f1291485808b66e20ddb6b01b10dc71b3df8c8ba", ["-r", "requirements.txt"]),
    "dsvw": ("https://github.com/stamparm/DSVW", "9ca3c9acf3defa0a6148d40e5f5cebeb5dcbb908", ["lxml==6.2.1"]),
    "vampi": (
        "https://github.com/erev0s/VAmPI",
        "9d79f9dc3cdab2ed27028d52586bf2368cff3aa6",
        [
            "connexion[swagger-ui]==2.14.2",
            "flask==2.2.2",
            "flask-sqlalchemy==3.0.3",
            "jsonschema==4.17.3",
            "sqlalchemy==2.0.40",
            "PyJWT==2.6.0",
            "markupsafe==2.1.2",
        ],
    ),
}
# for "code": read by the source code scanner, never started
SOURCES = {"owasp": APPS["owasp"][:2], "owasp-java": ("https://github.com/OWASP-Benchmark/BenchmarkJava", "86d670ff5ef683a73ba81926c7ba69412e77d364")}


def setup(folder: Path, names: list[str]) -> None:
    for name in names:
        url, commit, packages = APPS[name]
        app, venv = folder / name, folder / f"venv-{name}"
        if not app.exists():
            subprocess.run(["git", "clone", "--quiet", url, str(app)], check=True)
        subprocess.run(["git", "-C", str(app), "checkout", "--quiet", commit], check=True)
        if not venv.exists():
            subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
        subprocess.run([str(venv / "bin/python3"), "-m", "pip", "install", "--quiet", *packages], cwd=app, check=True)
        print(f"ready: {name} at {commit[:12]}")


def score(folder: Path, name: str, engine: Path, extra: list[str]) -> int:
    if not (folder / name).exists():
        print(f"{name} is not downloaded yet; run: python3 {Path(__file__).name} setup --dir {folder}", file=sys.stderr)
        return 2
    mounts = {folder / name: "target", folder / f"venv-{name}": "venv", engine: "engine", HERE: "bench"}
    command = [sys.executable, str(HERE / "sandbox.py"), "--out", str(folder / "results" / name)]
    for source, inside in mounts.items():
        command += ["--bind", f"{source}={inside}"]
    common = ["--python", "/mnt/venv/bin/python3", "--engine", "/mnt/engine", "--work", "/mnt/work", "--out", f"/mnt/out/{name}.json"]
    if name == "owasp":
        command += ["--", "python3", "/mnt/bench/owasp_benchmark.py", "--benchmark", "/mnt/target", *common, *extra]
    else:
        command += ["--", "python3", "/mnt/bench/apps.py", "--app", name, "--target", "/mnt/target", *common]
    return subprocess.call(command)


def code(folder: Path, engine: Path) -> int:
    """The source code scanner only reads files, so it needs neither root nor the sandbox."""
    results = []
    for name, (url, commit) in SOURCES.items():
        target = folder / name
        if not target.exists():
            subprocess.run(["git", "clone", "--quiet", url, str(target)], check=True)
            subprocess.run(["git", "-C", str(target), "checkout", "--quiet", commit], check=True)
        results.append(subprocess.call([sys.executable, str(HERE / "code_benchmark.py"), "--benchmark", str(target), "--engine", str(engine)]))
    return max(results)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=["setup", "all", "code", *APPS])
    parser.add_argument("--dir", required=True, help="folder for the downloaded apps and the results")
    parser.add_argument("--engine", default=str(REPO), help="OmniBugHunter checkout to score (default: this one)")
    args, extra = parser.parse_known_args()
    folder, engine = Path(args.dir).expanduser().resolve(), Path(args.engine).expanduser().resolve()
    if args.action == "code":
        return code(folder, engine)
    if args.action == "setup":
        setup(folder, list(APPS))
        return 0
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        print("the sandbox needs Linux and root (it drops to the user 'nobody' before any app starts)", file=sys.stderr)
        return 2
    return max(score(folder, name, engine, extra) for name in (list(APPS) if args.action == "all" else [args.action]))


if __name__ == "__main__":
    sys.exit(main())
