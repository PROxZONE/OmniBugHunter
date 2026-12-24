"""Run a command as `nobody` inside private network + mount namespaces.

Needs root. The command gets loopback only (no route to any other host), a clean
environment, and read-only views of the folders it is given. Results go to /mnt/out.
"""

import argparse
import fcntl
import os
import shutil
import socket
import struct
import subprocess
import sys


def lo_up():
    SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ifr = struct.pack("16sh14s", b"lo", 0, b"\0" * 14)
    flags = struct.unpack("16sh14s", fcntl.ioctl(s, SIOCGIFFLAGS, ifr))[1]
    fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sh14s", b"lo", flags | IFF_UP, b"\0" * 14))
    s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", action="append", default=[], metavar="SRC=NAME", help="read-only bind to /mnt/NAME")
    ap.add_argument("--out", required=True, help="host folder that receives /mnt/out")
    ap.add_argument("--inner", action="store_true")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
    if not a.inner:
        args = [sys.executable, os.path.abspath(__file__), "--inner", "--out", os.path.abspath(a.out)]
        for b in a.bind:
            args += ["--bind", b]
        sys.exit(subprocess.call(["unshare", "-n", "-m", *args, "--", *cmd]))
    lo_up()
    run = lambda *c: subprocess.run(c, check=True)
    run("mount", "--make-rprivate", "/")
    run("mount", "-t", "tmpfs", "-o", "size=3g", "tmpfs", "/mnt")
    for b in a.bind:
        src, name = b.rsplit("=", 1)
        dst = f"/mnt/{name}"
        os.makedirs(dst)
        run("mount", "--bind", os.path.abspath(src), dst)
        run("mount", "-o", "remount,bind,ro", dst)
    for d in ("out", "work"):
        os.makedirs(f"/mnt/{d}")
        os.chmod(f"/mnt/{d}", 0o777)
    env = ["env", "-i", "PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/mnt/work", "TMPDIR=/mnt/work", "LANG=C.UTF-8", "PYTHONDONTWRITEBYTECODE=1"]
    rc = subprocess.call(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "--no-new-privs", *env, *cmd], cwd="/mnt/work")
    os.makedirs(a.out, exist_ok=True)
    for n in os.listdir("/mnt/out"):
        shutil.copy(f"/mnt/out/{n}", os.path.join(a.out, n))
    sys.exit(rc)


if __name__ == "__main__":
    main()
