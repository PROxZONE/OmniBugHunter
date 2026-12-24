"""Tests never touch the real ~/.ombh folder."""

import atexit
import os
import shutil
import tempfile

if "OMBH_DATA" not in os.environ:
    os.environ["OMBH_DATA"] = tempfile.mkdtemp(prefix="ombh-tests-")
    atexit.register(shutil.rmtree, os.environ["OMBH_DATA"], ignore_errors=True)
