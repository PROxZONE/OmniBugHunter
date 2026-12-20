import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "scripts"


class LauncherTests(unittest.TestCase):
    def test_launcher_files_exist(self):
        for name in ("ombh.sh", "ombh.ps1", "ombh.cmd", "install.sh", "install.ps1"):
            self.assertTrue((SCRIPTS / name).is_file(), name)

    def test_shell_launchers_have_valid_syntax(self):
        if not shutil.which("sh"):
            self.skipTest("sh not available")
        for name in ("ombh.sh", "install.sh"):
            result = subprocess.run(["sh", "-n", str(SCRIPTS / name)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_shell_launcher_runs_module(self):
        if not shutil.which("sh"):
            self.skipTest("sh not available")
        result = subprocess.run(["sh", str(SCRIPTS / "ombh.sh"), "--version"], capture_output=True, text=True, cwd="/")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("omnibughunter", result.stdout.lower())

    def test_windows_launchers_reference_module(self):
        for name in ("ombh.ps1", "ombh.cmd", "install.ps1"):
            text = (SCRIPTS / name).read_text()
            self.assertIn("ombh", text.lower(), name)
        self.assertIn("-m ombh", (SCRIPTS / "ombh.ps1").read_text())
        self.assertIn("-m ombh", (SCRIPTS / "ombh.cmd").read_text())


if __name__ == "__main__":
    unittest.main()
