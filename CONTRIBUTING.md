# Contributing to OmniBugHunter

Thanks for helping improve OmniBugHunter. This project is for **authorized** security testing only; contributions must keep the scope guard and approval gates intact.

## Development setup

Requires Python 3.10+.

```bash
git clone https://github.com/PROxZONE/OmniBugHunter.git
cd OmniBugHunter
python3 -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
```

Optional LLM support: `pip install -e ".[llm]"`.

## Checks before opening a PR

```bash
python -m pytest -q
python -m unittest discover -s tests -t .
python evals/run_eval.py
python -m compileall -q ombh evals tests
```

All four must pass. The suite makes no network calls and needs no API keys.

## Guidelines

- Keep changes focused; one topic per pull request.
- Add or update tests for behavior changes.
- Keep deterministic checks deterministic and offline-testable.
- Never weaken the scope guard, authorization requirements, request limits or the tool approval gate.
- Do not add credential cracking, brute force, denial-of-service or destructive behavior.
- Update `README.md`, the page in `docs/` and `CHANGELOG.md` when behavior or CLI flags change. `tests/test_docs.py` checks the numbers, the links and the check table.
- A new check needs a planted flaw in a practice site and a fixed twin that stays quiet, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#add-a-check).
- Bundled data from other projects needs an entry in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Follow the existing code style: standard library only for the core package, type hints and `from __future__ import annotations`.

## Reporting bugs and requesting features

Use the issue templates. For security issues in OmniBugHunter itself, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

By contributing you agree your contributions are licensed under the MIT License (see `LICENSE`).
