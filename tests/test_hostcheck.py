import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from ombh import cli
from ombh.hostcheck import HostCheck
from ombh.intel.advisories import update
from tests.test_advisories import archive, record

SAFE = {
    "etc/os-release": 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12"\n', "proc/sys/kernel/osrelease": "6.12.30-demo\n", "proc/cmdline": "root=/dev/sda1 ro\n", "proc/1/cgroup": "0::/init.scope\n",
    "proc/self/status": "CapEff:\t000001ffffffffff\nSeccomp:\t0\n", "sys/devices/system/cpu/vulnerabilities/meltdown": "Mitigation: PTI\n", "sys/devices/system/cpu/vulnerabilities/spectre_v2": "Mitigation: Retpolines; SMT vulnerable\n",
    "proc/sys/kernel/randomize_va_space": "2\n", "proc/sys/fs/protected_symlinks": "1\n", "etc/ssh/sshd_config": "# PermitRootLogin yes\nPasswordAuthentication no\nPermitRootLogin no\nMatch User backup\n  PasswordAuthentication yes\n",
    "etc/passwd": "root:x:0:0::/root:/bin/sh\nweb:x:1000:1000::/home/web:/bin/sh\n", "etc/shadow": "root:!:19000::::::\nweb:$6$x$y:19000::::::\n", "etc/sudoers": "root ALL=(ALL:ALL) NOPASSWD: ALL\n%sudo ALL=(ALL:ALL) ALL\n",
    "proc/net/tcp": "  sl  local_address rem_address   st\n   0: 0100007F:18EB 00000000:0000 0A\n   1: 00000000:01BB 00000000:0000 0A\n", "usr/bin/python3.12": "x", "etc/cron.d/job": "x",
}
OPEN = {
    "proc/sys/kernel/osrelease": "5.15.10-generic\n", "proc/cmdline": "root=/dev/sda1 mitigations=off\n", "sys/devices/system/cpu/vulnerabilities/meltdown": "Vulnerable\n", "sys/devices/system/cpu/vulnerabilities/mds": "Vulnerable: Clear CPU buffers attempted, no microcode\n",
    "proc/sys/kernel/randomize_va_space": "0\n", "proc/sys/fs/protected_symlinks": "0\n", "etc/ssh/sshd_config": "PermitRootLogin yes\nPermitEmptyPasswords yes\nCiphers aes256-gcm@openssh.com,aes128-cbc\n",
    "etc/passwd": "root:x:0:0::/root:/bin/sh\nhelper:x:0:0::/:/bin/sh\n", "etc/shadow": "root:!:19000::::::\nhelper::19000::::::\n", "etc/sudoers": "web ALL=(ALL) NOPASSWD: ALL\n",
    "proc/net/tcp": "  sl  local_address rem_address   st\n   0: 00000000:18EB 00000000:0000 0A\n",
}
VERSIONS = {"bash": "GNU bash, version 5.2.15(1)-release", "openssl": "OpenSSL 3.0.15 3 Sep 2024", "sudo": "Sudo version 1.9.13p3", "pkexec": "pkexec version 122", "ldd": "ldd (Debian GLIBC 2.41-1) 2.41", "xz": "xz (XZ Utils) 5.6.1\nliblzma 5.6.1", "ssh": "OpenSSH_9.9p1 Debian-1, OpenSSL 3.0.15"}


class HostTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "root"
        self.data = Path(folder.name) / "data"
        patch = mock.patch.dict(os.environ, {"OMBH_DATA": str(self.data)})
        patch.start()
        self.addCleanup(patch.stop)
        self.packages = ""
        self.versions = {**VERSIONS, "xz": "xz (XZ Utils) 5.4.1\nliblzma 5.4.1"}
        self.bash_is_old = False

    def _run(self, command, env=None):
        if command[0] == "dpkg-query":
            return self.packages if "Status" in " ".join(command) else ""
        if env and "OMBH_TEST" in env:
            return "ombh-shellshock\n" if self.bash_is_old else ""
        return self.versions.get(command[0], "")

    def _check(self, files, **options):
        for name, text in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
            path.chmod(0o640 if name.endswith("shadow") or name == "etc/sudoers" else 0o644)
        result = HostCheck(root=self.root, run=self._run, system=options.pop("system", "Linux"), uid=options.pop("uid", 0), **options).check()
        self.assertTrue(all(f.method in ("HOST", "PACKAGE") and f.evidence for f in result.findings))
        return {f.title: f for f in result.findings}, result

    def test_a_well_kept_computer_has_no_findings(self):
        found, result = self._check(SAFE)
        self.assertEqual(found, {})
        self.assertTrue(any("processor flaws were read" in n for n in result.notes))
        self.assertTrue(any("intel update --advisories 'Debian:12'" in n for n in result.notes), "it must say that not every package was compared")

    def test_a_neglected_computer(self):
        self.versions["xz"] = VERSIONS["xz"]
        self.versions["sudo"] = "Sudo version 1.8.31"
        self.bash_is_old = True
        found, _ = self._check({**SAFE, **OPEN})
        text = "\n".join(found)
        for expected in (
            "Meltdown", "ZombieLoad", "Protection against processor flaws", "Shellshock", "Dirty Pipe: kernel 5.15.10", "XZ Utils backdoor", "Baron Samedit", "Memory addresses", "Link tricks", "root can log in", "without a password",
            "old encryption", "More than one account", "Account without a password", "Full rights without a password", "Redis listens",
        ):
            self.assertIn(expected, text)
        self.assertNotIn("Dirty COW", text)
        self.assertEqual(next(f for t, f in found.items() if "Dirty Pipe" in t).confidence, "heuristic", "a distributor may have fixed it without a new number")

    def test_fixed_long_term_kernels(self):
        for kernel, old in (("5.15.25", False), ("5.15.24", True), ("5.10.102", False), ("5.10.101", True), ("5.7.1", False), ("6.1.0", False)):
            found, _ = self._check({**SAFE, "proc/sys/kernel/osrelease": kernel})
            self.assertEqual(any("Dirty Pipe" in t for t in found), old, kernel)

    def test_container_escape_conditions(self):
        base = {**SAFE, ".dockerenv": "", "proc/self/uid_map": "         0          0 4294967295\n"}
        found, result = self._check({**base, "var/run/docker.sock": "", "proc/self/mounts": "/dev/sda1 /host ext4 rw 0 0\n/dev/sda1 /etc/hosts ext4 rw 0 0\n", "var/run/secrets/kubernetes.io/serviceaccount/token": "secret-token-value"})
        text = "\n".join(found)
        for expected in ("Control socket", "privileged mode", "every system call", "real root", "Folders of the computer", "Cluster token"):
            self.assertIn(expected, text)
        self.assertNotIn("secret-token-value", json.dumps([f.to_dict() for f in result.findings]))

    def test_an_ordinary_container(self):
        found, _ = self._check({**SAFE, ".dockerenv": "", "proc/self/status": "CapEff:\t00000000a80425fb\nSeccomp:\t2\n", "proc/self/uid_map": "         0     100000      65536\n", "proc/self/mounts": "/dev/sda1 /etc/hosts ext4 rw 0 0\n"})
        self.assertEqual(found, {})

    def test_packages_are_compared_with_the_distribution(self):
        records = [
            record("DEBIAN-CVE-2099-1", "Debian:12", "openssh", [{"introduced": "0"}, {"fixed": "1:9.2p1-2+deb12u3"}], severity="", upstream=["CVE-2099-0001"]), record("DEBIAN-CVE-2099-2", "Debian:12", "openssh", [{"introduced": "0"}], severity="", upstream=["CVE-2099-0002"]),
            record("DEBIAN-CVE-2099-3", "Debian:12", "linux", [{"introduced": "0"}, {"fixed": "6.1.90-1"}], severity="", upstream=["CVE-2099-0003"]),
        ]
        update(["Debian:12"], download=lambda _, target: target.write_bytes(archive(records)), least=1)
        rows = ["ii \topenssh\t1:9.2p1-2+deb12u2\topenssh-server", "ii \topenssh\t1:9.2p1-2+deb12u2\topenssh-client", "ii \tlinux\t6.1.76-1\tlinux-libc-dev", "rc \topenssh\t1:8.0\told", "ii \tlinux-signed-amd64\t6.1.76+1\tlinux-image-6.1.0-18-amd64"]
        self.packages = "\n".join(rows)
        found, result = self._check({**SAFE, "proc/sys/kernel/osrelease": "6.12.30-own"})
        self.assertEqual(list(found), ["openssh 1:9.2p1-2+deb12u2 has 1 published security problem"], "header files are not a kernel, and a problem without an update is not listed")
        self.assertIn("openssh-client, openssh-server", next(iter(found.values())).url)
        self.assertTrue(any("5 installed" in n or "4 installed" in n for n in result.notes))
        found, _ = self._check({**SAFE, "proc/sys/kernel/osrelease": "6.1.0-18-amd64"})
        self.assertIn("linux 6.1.76-1 has 1 published security problem", found)

    def test_windows_settings(self):
        def run(command, env=None):
            if command[:2] == ["cmd", "/c"]:
                return "Microsoft Windows [Version 10.0.19045]"
            if command[-1] == "SMB1":
                return "    SMB1    REG_DWORD    0x1\n"
            return "ERROR: not found"

        result = HostCheck(root=self.root, run=run, system="Windows").check()
        self.assertEqual([f.parameter for f in result.findings], ["CVE-2017-0144"])
        self.assertTrue(any("missing Windows updates are not listed" in n for n in result.notes))

    def test_command(self):
        out = io.StringIO()
        report = self.data.parent / "host.md"
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["host", "--report", str(report)]), 0)
        self.assertIn("system:", out.getvalue())
        self.assertIn("OmniBugHunter", report.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
