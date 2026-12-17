# -*- coding: utf-8 -*-
"""TcpShark build pipeline, one command:

    python build.py

Produces dist\\TcpShark.exe (PyInstaller onefile) and dist\\TcpShark_vX.Y.zip
(exe + package\\README.txt) — the archive for colleagues.

Set TCPSHARK_PYTHON to build with a specific Python (must have PyInstaller).
"""
import io
import os
import shutil
import subprocess
import sys
import time
import zipfile

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

ROOT = os.path.dirname(os.path.abspath(__file__))
NAME = "TcpShark"

sys.path.insert(0, ROOT)
from tcpshark.config import VERSION  # noqa: E402

PY = os.environ.get("TCPSHARK_PYTHON", sys.executable)

def run(cmd, **kw):
    print("+", " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, cwd=ROOT, **kw)

# ---- 1. kill running instances (exe name is free on this machine; if a build
# ever lands where the old docs' lock problem exists, this keeps it honest)
subprocess.run(["taskkill", "/f", "/im", f"{NAME}.exe"],
               capture_output=True)
time.sleep(0.5)

# ---- 2. PyInstaller
r = run([PY, "-m", "PyInstaller", "--noconfirm", "--clean",
         "--onefile", "--windowed", "--name", NAME, "app_entry.py"])
if r.returncode != 0:
    sys.exit("BUILD FAILED: PyInstaller returned %s" % r.returncode)

exe = os.path.join(ROOT, "dist", f"{NAME}.exe")
if not os.path.exists(exe):
    sys.exit(f"BUILD FAILED: {exe} not found")

# ---- 3. colleague archive: exe + README
os.makedirs(os.path.join(ROOT, "package"), exist_ok=True)
shutil.copy2(exe, os.path.join(ROOT, "package", f"{NAME}.exe"))
zpath = os.path.join(ROOT, "dist", f"{NAME}_v{VERSION}.zip")
with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
    for fn in sorted(os.listdir(os.path.join(ROOT, "package"))):
        z.write(os.path.join(ROOT, "package", fn), fn)

size_mb = os.path.getsize(exe) / 1024 / 1024
print()
print(f"OK: {exe} ({size_mb:.1f} MB)")
print(f"OK: {zpath} ({os.path.getsize(zpath) / 1024 / 1024:.1f} MB)")
