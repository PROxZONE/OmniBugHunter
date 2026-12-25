"""Security check of the computer this program runs on. It only reads: nothing is changed, exploited or sent anywhere.

Many famous bugs (Spectre, Dirty Pipe, PwnKit, the XZ backdoor, container escapes) cannot be seen from the network.
Here they are found from what the kernel says about itself, from package versions and from settings.
"""

from __future__ import annotations

import os
import platform
import re
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .code.packages import report as package_report
from .intel.advisories import Advisories
from .intel.versions import compare
from .models import Finding

Runner = Callable[..., str]

# File below /sys/devices/system/cpu/vulnerabilities: (names, CVEs)
CPU_FLAWS = {
    "spectre_v1": ("Spectre variant 1", "CVE-2017-5753"), "spectre_v2": ("Spectre variant 2", "CVE-2017-5715"), "meltdown": ("Meltdown", "CVE-2017-5754"), "spec_store_bypass": ("Speculative Store Bypass (Spectre variant 4)", "CVE-2018-3639"),
    "l1tf": ("Foreshadow (L1 Terminal Fault)", "CVE-2018-3615 CVE-2018-3620 CVE-2018-3646"), "mds": ("ZombieLoad, RIDL and Fallout (MDS)", "CVE-2018-12130 CVE-2018-12126 CVE-2018-12127 CVE-2019-11091"),
    "tsx_async_abort": ("TSX Asynchronous Abort (ZombieLoad 2)", "CVE-2019-11135"), "itlb_multihit": ("iTLB multihit", "CVE-2018-12207"), "srbds": ("CrossTalk (SRBDS)", "CVE-2020-0543"),
    "mmio_stale_data": ("MMIO stale data", "CVE-2022-21123 CVE-2022-21125 CVE-2022-21166"), "retbleed": ("Retbleed", "CVE-2022-29900 CVE-2022-29901"), "spec_rstack_overflow": ("Inception (speculative return stack overflow)", "CVE-2023-20569"),
    "gather_data_sampling": ("Downfall (gather data sampling)", "CVE-2022-40982"), "reg_file_data_sampling": ("Register file data sampling", "CVE-2023-28746"), "ghostwrite": ("GhostWrite", "CVE-2024-44067"),
    "indirect_target_selection": ("Indirect target selection", "CVE-2024-28956"), "tsa": ("Transient scheduler attacks", "CVE-2024-36350 CVE-2024-36357"), "vmscape": ("VMScape", "CVE-2025-40300"),
}

# Bugs with a name, by the version of the program: (name, CVE, program, from, fixed in, severity, note)
NAMED = (
    ("Dirty COW", "CVE-2016-5195", "kernel", "2.6.22", "4.8.3", "high"), ("Stack Clash", "CVE-2017-1000364", "kernel", "", "4.11.5", "high"), ("SACK Panic", "CVE-2019-11477", "kernel", "2.6.29", "5.1.11", "high"), ("BleedingTooth", "CVE-2020-12351", "kernel", "4.8", "5.9.1", "high"),
    ("Sequoia", "CVE-2021-33909", "kernel", "3.16", "5.13.4", "high"), ("Dirty Pipe", "CVE-2022-0847", "kernel", "5.8", "5.16.11", "high"), ("DirtyCred", "CVE-2022-2588", "kernel", "", "5.19", "high"), ("OverlayFS copy-up", "CVE-2023-0386", "kernel", "5.11", "6.1.9", "high"),
    ("nf_tables use-after-free", "CVE-2024-1086", "kernel", "3.15", "6.7.3", "high"), ("Shellshock", "CVE-2014-6271", "bash", "", "4.3.25", "critical"), ("Heartbleed", "CVE-2014-0160", "openssl", "1.0.1", "1.0.1g", "critical"),
    ("Baron Samedit", "CVE-2021-3156", "sudo", "1.8.2", "1.9.5p2", "high"), ("PwnKit", "CVE-2021-4034", "polkit", "", "0.120.1", "high"), ("Looney Tunables", "CVE-2023-4911", "glibc", "2.34", "2.38.1", "high"), ("GHOST", "CVE-2015-0235", "glibc", "2.2", "2.18", "critical"),
    ("XZ Utils backdoor", "CVE-2024-3094", "xz", "5.6.0", "5.6.2", "critical"), ("regreSSHion", "CVE-2024-6387", "openssh", "8.5p1", "9.8p1", "high"), ("SambaCry", "CVE-2017-7494", "samba", "3.5.0", "4.6.4", "critical"),
)
# Older long-term kernels got the fix under their own number.
KERNEL_FIXES = {
    "CVE-2022-0847": {"5.10": "5.10.102", "5.15": "5.15.25"}, "CVE-2021-33909": {"4.4": "4.4.276", "4.9": "4.9.276", "4.14": "4.14.240", "4.19": "4.19.198", "5.4": "5.4.134", "5.10": "5.10.52", "5.12": "5.12.19"},
    "CVE-2022-2588": {"4.9": "4.9.326", "4.14": "4.14.291", "4.19": "4.19.256", "5.4": "5.4.211", "5.10": "5.10.137", "5.15": "5.15.61", "5.18": "5.18.18"}, "CVE-2023-0386": {"5.15": "5.15.91"}, "CVE-2016-5195": {"3.10": "3.10.104", "3.12": "3.12.66", "3.16": "3.16.38", "3.18": "3.18.44", "4.4": "4.4.26", "4.7": "4.7.9"},
    "CVE-2024-1086": {"5.4": "5.4.269", "5.10": "5.10.210", "5.15": "5.15.149", "6.1": "6.1.76", "6.6": "6.6.15"}, "CVE-2020-12351": {"4.9": "4.9.240", "4.14": "4.14.202", "4.19": "4.19.152", "5.4": "5.4.72", "5.8": "5.8.16"},
    "CVE-2019-11477": {"4.4": "4.4.182", "4.9": "4.9.182", "4.14": "4.14.127", "4.19": "4.19.52"}, "CVE-2017-1000364": {"3.18": "3.18.58", "4.4": "4.4.73", "4.9": "4.9.33"},
}
_PROGRAMS = {  # name: (command, pattern)
    "bash": (["bash", "--version"], r"version (\d+\.\d+\.\d+)"), "openssl": (["openssl", "version"], r"OpenSSL (\d+\.\d+\.\d+[a-z]*)"), "sudo": (["sudo", "-V"], r"Sudo version (\S+)"), "polkit": (["pkexec", "--version"], r"version (\d[\d.]*)"),
    "glibc": (["ldd", "--version"], r"(\d+\.\d+)\s*$"), "xz": (["xz", "--version"], r"liblzma (\d+\.\d+\.\d+)"), "openssh": (["ssh", "-V"], r"OpenSSH_(\d+\.\d+p?\d*)"), "samba": (["smbd", "--version"], r"Version (\d+\.\d+\.\d+)"),
}
_RELEASE = re.compile(r'^(\w+)="?([^"\n]*)"?$', re.M)
CAPABILITIES = {2: "DAC_READ_SEARCH", 12: "NET_ADMIN", 16: "SYS_MODULE", 17: "SYS_RAWIO", 19: "SYS_PTRACE", 21: "SYS_ADMIN", 39: "BPF"}
_KERNEL_SETTINGS = (
    # file, value that is a problem, title, severity, fix
    ("kernel/randomize_va_space", r"[01]", "Memory addresses are not fully random (ASLR)", "medium", "Set kernel.randomize_va_space = 2."),
    ("kernel/unprivileged_bpf_disabled", r"0", "Every user may load BPF programs into the kernel", "medium", "Set kernel.unprivileged_bpf_disabled = 1."),
    ("fs/protected_symlinks", r"0", "Link tricks in shared folders are possible (symlink races)", "medium", "Set fs.protected_symlinks = 1."),
    ("fs/protected_hardlinks", r"0", "Hard link tricks in shared folders are possible", "medium", "Set fs.protected_hardlinks = 1."),
    ("fs/suid_dumpable", r"1", "Memory of privileged programs is written to disk after a crash", "medium", "Set fs.suid_dumpable = 0."),
    ("kernel/yama/ptrace_scope", r"0", "Programs may read the memory of other programs of the same user", "low", "Set kernel.yama.ptrace_scope = 1."),
    ("kernel/kptr_restrict", r"0", "Kernel addresses are shown to every user", "low", "Set kernel.kptr_restrict = 1."),
    ("kernel/dmesg_restrict", r"0", "Kernel messages are shown to every user", "info", "Set kernel.dmesg_restrict = 1."),
)
_SSHD = (
    (r"permitrootlogin\s+yes", "root can log in over SSH with a password", "medium", "Set PermitRootLogin no, or prohibit-password."),
    (r"permitemptypasswords\s+yes", "SSH accepts accounts without a password", "critical", "Set PermitEmptyPasswords no."),
    (r"passwordauthentication\s+yes", "SSH accepts passwords, so they can be guessed", "low", "Use keys and set PasswordAuthentication no."),
    (r"ciphers\s+[^\n]*(?:3des|arcfour|cbc)", "SSH allows old encryption", "medium", "Remove 3des, arcfour and cbc from Ciphers."),
    (r"x11forwarding\s+yes", "SSH forwards the screen of servers", "info", "Set X11Forwarding no when nobody needs it."),
)
_SHELL_TOOLS = {"awk", "bash", "busybox", "cp", "dash", "docker", "env", "find", "gdb", "less", "more", "nano", "nmap", "node", "perl", "php", "python", "python3", "ruby", "sed", "sh", "tar", "tee", "vi", "vim", "zsh"}
_OPEN_PORTS = {2375: "Docker control without encryption", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch", 11211: "memcached", 5984: "CouchDB", 10250: "Kubernetes node", 2379: "etcd", 873: "rsync", 111: "RPC", 512: "rexec", 513: "rlogin", 23: "Telnet"}
_WINDOWS = (
    # registry key, value name, value that is a problem, title, CVEs, severity, fix
    (r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", r"0x1$", "Old file sharing protocol SMBv1 is on (EternalBlue, WannaCry, NotPetya)", "CVE-2017-0144", "high", "Turn off the Windows feature SMB 1.0/CIFS."),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication", r"0x0$", "Remote Desktop works without network level authentication (BlueKeep needs that)", "CVE-2019-0708", "high", "Require network level authentication."),
    (r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint", "NoWarningNoElevationOnInstall", r"0x1$", "Printer drivers are installed without asking (PrintNightmare)", "CVE-2021-34527", "critical", "Set NoWarningNoElevationOnInstall to 0."),
    (r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint", "RestrictDriverInstallationToAdministrators", r"0x0$", "Every user may install printer drivers (PrintNightmare)", "CVE-2021-34527", "high", "Set RestrictDriverInstallationToAdministrators to 1."),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters", "FullSecureChannelProtection", r"0x0$", "Domain controller accepts insecure Netlogon connections (Zerologon)", "CVE-2020-1472", "critical", "Set FullSecureChannelProtection to 1 and install the updates."),
    (r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", "RequireSecuritySignature", r"0x0$", "File sharing does not require signatures (helps relay attacks such as PetitPotam)", "CVE-2021-36942", "medium", "Require SMB signing."),
    (r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa", "RunAsPPL", r"0x0$", "Stored logins are not protected (LSA protection is off)", "", "medium", "Set RunAsPPL to 1."),
    (r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated", r"0x1$", "Every user can install programs with full rights", "", "high", "Set AlwaysInstallElevated to 0."),
    (r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA", r"0x0$", "User Account Control is off", "", "high", "Turn User Account Control on."),
)


@dataclass
class HostResult:
    findings: list[Finding] = field(default_factory=list)
    facts: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0

    def stats(self) -> dict[str, Any]:
        return {
            "target": "this computer", "checks_run": ["host"], "findings_count": len(self.findings), "elapsed_ms": self.elapsed_ms, "errors": [], "targets": ["this computer"], "finished": True,
            "technologies": self.facts, "coverage": self.notes,
        }


def _run(command: list[str], env: dict[str, str] | None = None) -> str:
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=30, errors="replace", env={**os.environ, "LC_ALL": "C", **(env or {})})
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout + done.stderr


class HostCheck:
    def __init__(self, root: str | Path = "/", run: Runner = _run, advisories: Path | None = None, system: str = "", uid: int | None = None) -> None:
        self.root, self.run, self.advisories = Path(root), run, advisories
        self.system = system or platform.system()
        self.uid = uid if uid is not None else getattr(os, "getuid", lambda: 1000)()
        self.result = HostResult()

    # --- helpers ---

    def _read(self, path: str, limit: int = 1_000_000) -> str:
        try:
            with (self.root / path.lstrip("/")).open("rb") as handle:
                return handle.read(limit).decode("utf-8", "replace").strip()
        except OSError:
            return ""

    def _mode(self, path: str) -> int:
        try:
            return (self.root / path.lstrip("/")).lstat().st_mode
        except OSError:
            return 0

    def _add(self, title: str, bug_class: str, severity: str, place: str, evidence: str, fix: str, *, cves: str = "", cwe: str = "CWE-16", confidence: str = "confirmed", why: str = "", impact: str = "") -> None:
        self.result.findings.append(Finding(
            title=title, bug_class=bug_class, severity=severity, url=place, method="HOST", parameter=cves.split(" ")[0] if cves else "", confidence=confidence, description=why or f"{title}.", remediation=fix, cwe=cwe,
            impact=impact or "Somebody who already runs a program here, or reaches this computer over the network, gets further than planned.", evidence=[{"notes": evidence[:900]}], tags=["host", *cves.lower().split()], check="host",
        ))

    # --- parts ---

    def check(self) -> HostResult:
        began = time.monotonic()
        if self.system == "Linux":
            self._facts()
            self._cpu()
            self._shellshock()
            self._packages()
            self._container()
            self._settings()
            self._files()
            self._ports()
        elif self.system == "Windows":
            self._windows()
        else:
            self.result.notes.append(f"{self.system} is not covered; only Linux and Windows are")
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.result.findings.sort(key=lambda f: (order[f.severity], f.url))
        self.result.elapsed_ms = round((time.monotonic() - began) * 1000, 1)
        return self.result

    def _facts(self) -> None:
        release = dict(_RELEASE.findall(self._read("/etc/os-release")))
        self.release = release
        self.kernel = self._read("/proc/sys/kernel/osrelease")
        self.contained = bool(self._mode("/.dockerenv") or self._mode("/run/.containerenv") or self._mode("/var/run/secrets/kubernetes.io") or re.search(r"docker|kubepods|containerd|lxc", self._read("/proc/1/cgroup")))
        self.result.facts = {"system": release.get("PRETTY_NAME", "Linux"), "kernel": self.kernel, **({"container": "yes"} if self.contained else {})}
        if self.contained:
            self.result.notes.append("this is a container: kernel and processor belong to the computer around it")

    def _cpu(self) -> None:
        folder = "/sys/devices/system/cpu/vulnerabilities"
        seen = 0
        for name, (title, cves) in CPU_FLAWS.items():
            text = self._read(f"{folder}/{name}")
            seen += bool(text)
            # "Mitigation: ...; SMT vulnerable" is a rest risk only for computers that share cores between customers.
            if text.startswith("Vulnerable"):
                self._add(f"Processor flaw without protection: {title}", "hardware.cpu_side_channel", "medium", f"{folder}/{name}", f"{name}: {text}", "Update the kernel and the processor firmware (microcode), and do not start with mitigations=off.", cves=cves, cwe="CWE-1037", why=f"The kernel reports that this processor has the flaw {title} and that no protection is active.", impact="A program on this computer can read memory of other programs, containers or virtual machines.")
        self.result.notes.append(f"{seen} processor flaws were read from the kernel" if seen else "the kernel does not say which processor flaws it has")
        line = self._read("/proc/cmdline")
        off = re.search(r"\b(?:mitigations=off|nopti|nospectre_v[12]|spectre_v2=off|mds=off|l1tf=off|nokaslr|nosmep|nosmap)\b", line)
        if off:
            self._add("Protection against processor flaws or kernel attacks is switched off", "hardware.cpu_side_channel", "high", "/proc/cmdline", line, f"Take {off.group()} out of the start options.", cwe="CWE-1037")

    def _shellshock(self) -> None:
        # The usual harmless test: a correct shell ignores the text after the function.
        if "ombh-shellshock" in self.run(["bash", "-c", "true"], env={"OMBH_TEST": "() { :;}; echo ombh-shellshock"}):
            self._add("The shell runs commands from environment variables (Shellshock)", "injection.shellshock", "critical", "bash", "a function definition followed by an echo command in a variable was run", "Update bash.", cves="CVE-2014-6271 CVE-2014-7169", cwe="CWE-78", impact="Attackers can run their own commands through web pages, mail or DHCP that start a shell.")

    def ecosystem(self) -> str:
        """The name of this system in the advisory data."""
        release = dict(_RELEASE.findall(self._read("/etc/os-release")))
        name, version = release.get("ID", ""), release.get("VERSION_ID", "")
        if name == "ubuntu":
            year, _, month = version.partition(".")
            return f"Ubuntu:{version}" + (":LTS" if month == "04" and year.isdigit() and int(year) % 2 == 0 else "")
        if name == "debian":
            return f"Debian:{version.split('.')[0]}"
        if name == "alpine":
            return "Alpine:v" + ".".join(version.split(".")[:2])
        return ""

    def _installed(self) -> dict[tuple[str, str], list[str]]:
        """{(source package, version): [package, ...]}"""
        out: dict[tuple[str, str], list[str]] = {}
        if self.release.get("ID") in ("ubuntu", "debian"):
            text = self.run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\\t${source:Package}\\t${source:Version}\\t${Package}\\n"])
            for row in text.splitlines():
                parts = row.split("\t")
                if len(parts) == 4 and parts[0].startswith("ii"):
                    out.setdefault((parts[1], parts[2]), []).append(parts[3])
        elif self.release.get("ID") == "alpine":
            for block in self._read("/lib/apk/db/installed", 20_000_000).split("\n\n"):
                data = dict(re.findall(r"^([PVo]):(.*)$", block, re.M))
                if data.get("V"):
                    out.setdefault((data.get("o") or data.get("P", ""), data["V"]), []).append(data.get("P", ""))
        return out

    def _packages(self) -> None:
        ecosystem, installed = self.ecosystem(), self._installed()
        with Advisories(self.advisories) as data:
            if installed and data.covers(ecosystem):
                self.result.notes.append(f"{sum(len(v) for v in installed.values())} installed packages were compared with the advisories of {ecosystem} ({data.age(ecosystem)})")
                kernel_known = False
                for (name, version), names in installed.items():
                    if re.fullmatch(r"linux(?:-.*)?", name):
                        # Only the running kernel counts, not header files or older kernels that are still on the disk.
                        if self.contained or not {f"linux-image-{self.kernel}", f"linux-image-unsigned-{self.kernel}"} & set(names):
                            continue
                        kernel_known = True
                        if self.release.get("ID") == "debian":
                            name, version = "linux", version.replace("+", "-")
                        name = name.replace("linux-signed", "linux")
                    hits = [h for h in data.check(ecosystem, name, version) if h.fixed]  # what the distributor has not fixed yet cannot be installed
                    if hits:
                        self.result.findings.append(package_report(ecosystem, name, version, hits, "installed: " + ", ".join(sorted(names)[:4]) + (" and more" if len(names) > 4 else ""), method="HOST", tags=("host",)))
                if not kernel_known and not self.contained:
                    self.result.notes.append("the running kernel is not from a package of this system, so only its version number was compared")
                    self._named(("kernel",))
                return
        self.result.notes.append(
            f"packages were compared with the version numbers of {len(NAMED)} famous bugs only" + (f"; get every advisory with: ombh intel update --advisories '{ecosystem}'" if ecosystem else "; there are no advisories for this system")
        )
        self._named()

    def _named(self, only: tuple[str, ...] = ()) -> None:
        versions = {"kernel": re.match(r"[\d.]*\d", self.kernel).group() if re.match(r"\d", self.kernel) else ""}  # type: ignore[union-attr]
        for name, (command, pattern) in _PROGRAMS.items():
            found = re.search(pattern, self.run(command), re.M)
            versions[name] = found.group(1) if found else ""
        packaged = self.run(["dpkg-query", "-W", "-f", "${Version}", "liblzma5"])
        if "really" in packaged:
            versions["xz"] = ""  # the distributor went back to the clean version
        for title, cve, program, first, fixed, severity in NAMED:
            version = versions.get(program, "")
            if only and program not in only:
                continue
            if not version or (first and compare(version, first, "Debian:0") < 0):
                continue
            if program == "polkit" and version.isdigit():
                continue  # numbers without a dot are newer than 0.120
            if program == "kernel":
                fixed = KERNEL_FIXES.get(cve, {}).get(".".join(version.split(".")[:2]), fixed)
            if compare(version, fixed, "Debian:0") >= 0:
                continue
            place = f"{program} {version}"
            self._add(f"{title}: {program} {version} is older than the fixed version", "technology.known_vulnerability", severity, place, f"{program} {version}, fixed in {fixed}", f"Install the update for {program}, or ask your distributor whether this version has the fix.", cves=cve, cwe="CWE-1395", confidence="heuristic", why=f"The version number is in the range of {title} ({cve}). Distributors often add a fix without changing the number, so compare it with their security notice.")

    def _container(self) -> None:
        status = self._read("/proc/self/status")
        effective = int((re.search(r"CapEff:\s*([0-9a-f]+)", status) or ["", "0"])[1], 16)
        socket = next((p for p in ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/run/crio/crio.sock", "/run/podman/podman.sock") if self._mode(p)), "")
        if not self.contained:
            if socket and self._mode(socket) & 0o002:
                self._add("Every user can control the container engine and become root", "cloud.container_escape", "critical", socket, f"mode {oct(self._mode(socket) & 0o777)}", "Allow only root and a small group (mode 660).", cwe="CWE-732")
            return
        escape = "Whoever breaks into this container can take over the computer around it."
        if socket:
            self._add("Control socket of the container engine is inside the container (container escape)", "cloud.container_escape", "critical", socket, socket, "Do not mount the socket.", cwe="CWE-250", impact=escape)
        strong = [name for bit, name in CAPABILITIES.items() if effective >> bit & 1]
        if "SYS_ADMIN" in strong and "SYS_MODULE" in strong:
            self._add("Container runs in privileged mode (container escape)", "cloud.container_escape", "critical", "/proc/self/status", f"rights: {', '.join(strong)}", "Start it without --privileged / privileged: true.", cwe="CWE-250", impact=escape)
        elif strong:
            self._add("Container has rights that can be used to escape", "cloud.container_escape", "high", "/proc/self/status", f"rights: {', '.join(strong)}", "Drop all capabilities and add only what is needed.", cwe="CWE-250", impact=escape)
        if re.search(r"^Seccomp:\s*0$", status, re.M):
            self._add("Container may use every system call (no seccomp profile)", "cloud.container_escape", "medium", "/proc/self/status", "Seccomp: 0", "Use the default seccomp profile.", cwe="CWE-693", impact=escape)
        if self.uid == 0 and re.search(r"^\s*0\s+0\s+4294967295\s*$", self._read("/proc/self/uid_map")):
            self._add("Program in the container runs as the real root user", "cloud.container_root", "medium", "/proc/self/uid_map", "user 0 is user 0 outside", "Use a normal user in the image, or user namespaces.", cwe="CWE-250", impact=escape)
        mounts = [m for m in self._read("/proc/self/mounts").splitlines() if re.match(r"/dev/(?:sd|vd|nvme|xvd)\w+ /(?!etc/(?:hosts|hostname|resolv\.conf)\b|dev/termination-log\b)\S+ \w+ rw", m)]
        whole = [m for m in mounts if re.match(r"\S+ /(?:host\w*|rootfs|mnt/host\w*|etc|root|var/lib/kubelet)\b", m)]
        if whole:
            self._add("Folders of the computer around it can be changed from the container", "cloud.container_escape", "high", "/proc/self/mounts", "\n".join(whole[:5]), "Use volumes, or mount read-only.", cwe="CWE-552", impact=escape)
        token = "/var/run/secrets/kubernetes.io/serviceaccount/token"
        if self._mode(token):
            self._add("Cluster token is inside the pod", "cloud.service_token", "low", token, "the token file exists (it was not read)", "Set automountServiceAccountToken: false when the program does not call the cluster.", cwe="CWE-522", impact="Whoever breaks into this pod can use the cluster with the rights of its account.")

    def _settings(self) -> None:
        for name, bad, title, severity, fix in _KERNEL_SETTINGS:
            value = self._read(f"/proc/sys/{name}")
            if value and re.fullmatch(bad, value):
                self._add(title, "misconfig.kernel_setting", severity, f"/proc/sys/{name}", f"{name.replace('/', '.')} = {value}", fix)
        config = self._read("/etc/ssh/sshd_config")
        for extra in sorted(self.root.glob("etc/ssh/sshd_config.d/*.conf")):
            config = self._read("/" + extra.relative_to(self.root).as_posix()) + "\n" + config
        config = re.split(r"^\s*match\s", config, maxsplit=1, flags=re.M | re.I)[0]
        first: dict[str, str] = {}  # the first line for a setting counts
        for key, value in re.findall(r"^[ \t]*([A-Za-z]\w+)[ \t=]+([^#\n]+)", config, re.M):
            first.setdefault(key.lower(), value.strip())
        for pattern, title, severity, fix in _SSHD:
            line = next((f"{k} {v}" for k, v in first.items() if re.fullmatch(pattern + r"\S*", f"{k} {v.lower()}")), "")
            if line:
                self._add(title, "misconfig.ssh", severity, "/etc/ssh/sshd_config", line, fix)

    def _files(self) -> None:
        extra = [row.split(":")[0] for row in self._read("/etc/passwd").splitlines() if re.match(r"(?!root:)[^:]+:[^:]*:0:", row)]
        if extra:
            self._add("More than one account has full rights", "access_control.extra_root", "high", "/etc/passwd", "user number 0: " + ", ".join(extra), "Check who made these accounts, and remove them.", cwe="CWE-250")
        empty = [row.split(":")[0] for row in self._read("/etc/shadow").splitlines() if re.match(r"[^:]+::", row)] if self._mode("/etc/shadow") else []
        if empty:
            self._add("Account without a password", "auth.empty_password", "critical", "/etc/shadow", "no password: " + ", ".join(empty), "Set a password or lock the account.", cwe="CWE-258")
        for path in ("/etc/shadow", "/etc/gshadow", "/etc/sudoers"):
            if self._mode(path) & 0o004:
                self._add("Every user can read a protected file", "misconfig.file_permissions", "high", path, f"mode {oct(self._mode(path) & 0o777)}", f"chmod o-r {path}", cwe="CWE-732")
        open_ = []
        for folder in ("/etc", "/etc/cron.d", "/etc/systemd/system", "/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/usr/sbin", "/opt"):
            base = self.root / folder.lstrip("/")
            try:
                names = [folder, *(f"{folder}/{n}" for n in os.listdir(base))]
            except OSError:
                continue
            open_ += [n for n in names if self._mode(n) & 0o002 and self._mode(n) & 0o170000 in (0o100000, 0o040000) and not self._mode(n) & 0o1000]
        if open_:
            self._add("Every user can change system files", "misconfig.file_permissions", "high", open_[0], "\n".join(open_[:20]), "chmod o-w for each of them.", cwe="CWE-732", impact="Every user can put commands there that run with full rights.")
        risky = []
        for folder in ("/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/usr/local/sbin"):
            base = self.root / folder.lstrip("/")
            if base.is_symlink() or not base.is_dir():
                continue
            for name in os.listdir(base):
                if re.sub(r"[\d.]+$", "", name) in _SHELL_TOOLS or name in _SHELL_TOOLS:
                    mode = self._mode(f"{folder}/{name}")
                    if mode & 0o4000 and mode & 0o170000 == 0o100000:
                        risky.append(f"{folder}/{name}")
        if risky:
            self._add("Everyday tools run with full rights (setuid)", "access_control.privilege_escalation", "critical", risky[0], "\n".join(risky), "chmod u-s for each of them.", cwe="CWE-250", impact="Every user can become root with one command.")
        rules = "\n".join(self._read("/" + p.relative_to(self.root).as_posix()) for p in [self.root / "etc/sudoers", *sorted(self.root.glob("etc/sudoers.d/*"))])
        free = re.findall(r"^(?!\s*#)(?!root\b)\s*(\S+\s+ALL\s*=.*NOPASSWD:\s*ALL)\s*$", rules, re.M)
        if free:
            self._add("Full rights without a password", "access_control.sudo", "medium", "/etc/sudoers", "\n".join(free[:10]), "Allow single commands instead of ALL, or ask for the password.", cwe="CWE-250")

    def _ports(self) -> None:
        listening = set()
        for name in ("tcp", "tcp6"):
            for row in self._read(f"/proc/net/{name}").splitlines()[1:]:
                parts = row.split()
                if len(parts) > 3 and parts[3] == "0A":
                    address, port = parts[1].split(":")
                    if set(address) == {"0"}:
                        listening.add(int(port, 16))
        for port in sorted(listening & set(_OPEN_PORTS)):
            self._add(f"{_OPEN_PORTS[port]} listens on every network", "exposure.open_service", "high" if port in (2375, 23, 512, 513) else "medium", f"port {port}", f"port {port} is open on all addresses", "Let it listen on 127.0.0.1 or an internal address, use a firewall, and require a login.", cwe="CWE-668", confidence="likely")
        if listening:
            self.result.notes.append("open on every network: " + ", ".join(str(p) for p in sorted(listening)))

    def _windows(self) -> None:
        build = re.search(r"(\d+\.\d+\.\d+)", self.run(["cmd", "/c", "ver"]))
        self.result.facts = {"system": "Windows " + (build.group(1) if build else "")}
        for key, name, bad, title, cves, severity, fix in _WINDOWS:
            found = re.search(rf"{name}\s+REG_\w+\s+(\S+)", self.run(["reg", "query", key, "/v", name]))
            if found and re.search(bad, found.group(1)):
                self._add(title, "misconfig.windows", severity, f"{key}\\{name}", f"{name} = {found.group(1)}", fix, cves=cves)
        if "ms-msdt" in self.run(["reg", "query", r"HKCR\ms-msdt", "/ve"]).lower() and "ERROR" not in self.run(["reg", "query", r"HKCR\ms-msdt", "/ve"]):
            self._add("Office documents can start the support tool (Follina, DogWalk)", "misconfig.windows", "low", r"HKCR\ms-msdt", "the address type ms-msdt: is registered", "Install the updates from June 2022 or later, or delete the key.", cves="CVE-2022-30190 CVE-2022-34713", confidence="heuristic")
        self.result.notes += [f"{len(_WINDOWS) + 1} settings that belong to famous Windows attacks were read", "missing Windows updates are not listed: use Windows Update or your update server"]


def check_host(**options: Any) -> HostResult:
    return HostCheck(**options).check()
