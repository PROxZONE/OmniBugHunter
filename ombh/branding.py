"""The name that every report carries. Change it here and all report formats follow."""

from __future__ import annotations

from . import __version__

NAME = "OmniBugHunter"
MAKER = "PROxZONE"
URL = "https://github.com/PROxZONE/OmniBugHunter"
BRAND = f"{NAME} by {MAKER}"
TESTED = f"Tested with {BRAND}"

MARKDOWN = f"**Tested with [{BRAND}]({URL})** · version {__version__}"

# Added to JSON files. The older "tool" and "version" keys keep their meaning, so existing readers still work.
JSON = {"tested_with": BRAND, "tool_version": __version__, "tool_url": URL}

# Drawn inline, so the HTML report still loads nothing from the network.
LOGO = (
    '<svg width="34" height="40" viewBox="0 0 34 40" aria-hidden="true" focusable="false">'
    '<path d="M17 1 32 7v12c0 10-6 16-15 20C8 35 2 29 2 19V7z" fill="var(--accent)"/>'
    '<path d="M17 7 27 11v8c0 7-4 11-10 14z" fill="#fff" fill-opacity=".45"/>'
    '<path d="M17 7 7 11v8c0 7 4 11 10 14z" fill="#fff" fill-opacity=".8"/></svg>'
)
