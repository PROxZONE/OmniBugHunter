"""Colors appear only on a terminal, and never change the text."""

import io
import os
import re
import unittest
from contextlib import redirect_stdout
from unittest import mock

from ombh import term
from ombh.cli import main


class Terminal(io.StringIO):
    def isatty(self):
        return True


def output(stream, env, *args):
    with mock.patch.dict(os.environ, env), redirect_stdout(stream):
        for name in ("NO_COLOR", "FORCE_COLOR"):
            if name not in env:
                os.environ.pop(name, None)
        main(list(args))
    return stream.getvalue()


class ColorTests(unittest.TestCase):
    ARGS = ("bugs", "show", "heartbleed")

    def test_only_a_terminal_gets_colors(self):
        plain = output(io.StringIO(), {"TERM": "xterm"}, *self.ARGS)
        self.assertNotIn("\033", plain)
        colored = output(Terminal(), {"TERM": "xterm"}, *self.ARGS)
        self.assertIn("\033[1;92m", colored)
        self.assertEqual(re.sub(r"\033\[[\d;]*m", "", colored), plain)

    def test_environment_decides(self):
        self.assertNotIn("\033", output(Terminal(), {"TERM": "xterm", "NO_COLOR": "1", "FORCE_COLOR": "1"}, *self.ARGS))
        self.assertNotIn("\033", output(Terminal(), {"TERM": "dumb"}, *self.ARGS))
        self.assertIn("\033", output(io.StringIO(), {"FORCE_COLOR": "1"}, *self.ARGS))

    def test_long_text_ends_after_a_whole_word(self):
        self.assertEqual(term.shorten("one two", 7), "one two")
        self.assertEqual(term.shorten("a write out of bounds in doProlog() in lib/xmlparse.c", 45), "a write out of bounds in doProlog() in ...")
        self.assertEqual(term.shorten("x" * 50, 10), "xxxxxx ...")
        for room in range(5, 60):
            self.assertLessEqual(len(term.shorten("some words, and a_very_long_name_without_a_space here", room)), room)

    def test_unknown_kinds_stay_plain(self):
        with mock.patch.object(term, "colored", lambda: True):
            self.assertEqual(term.paint("x", "nothing"), "x")
            self.assertEqual(term.level("high"), "[\033[1;91mHIGH    \033[0m]")


if __name__ == "__main__":
    unittest.main()
