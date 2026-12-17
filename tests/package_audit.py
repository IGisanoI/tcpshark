# -*- coding: utf-8 -*-
"""Launch the packaged app, capture its real window, close it, and inspect the ZIP."""
import ctypes
import ctypes.wintypes as wt
import io
import json
import os
import subprocess
import sys
import time
import zipfile

from PIL import Image

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from tcpshark.config import VERSION
EXE = os.environ.get("TCPSHARK_EXE", os.path.join(ROOT, "dist", "TcpShark.exe"))
ZIP = os.path.join(ROOT, "dist", f"TcpShark_v{VERSION}.zip")
SHOT = os.path.join(r"C:\LLM\Goodline\App", f"TcpShark_v{VERSION}_preview.png")
user32 = ctypes.windll.user32
gdi32 = ctypes.windll.gdi32
EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wt.HWND, wt.LPARAM)


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wt.DWORD), ("biWidth", wt.LONG), ("biHeight", wt.LONG),
        ("biPlanes", wt.WORD), ("biBitCount", wt.WORD),
        ("biCompression", wt.DWORD), ("biSizeImage", wt.DWORD),
        ("biXPelsPerMeter", wt.LONG), ("biYPelsPerMeter", wt.LONG),
        ("biClrUsed", wt.DWORD), ("biClrImportant", wt.DWORD),
    ]


class BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", BITMAPINFOHEADER), ("bmiColors", wt.DWORD * 3)]


def capture_window(hwnd, width, height, path):
    """Capture this HWND directly, even when another app covers it on screen."""
    window_dc = None
    memory_dc = None
    bitmap = None
    old_object = None
    try:
        window_dc = user32.GetWindowDC(hwnd)
        if not window_dc:
            raise RuntimeError("GetWindowDC failed")
        memory_dc = gdi32.CreateCompatibleDC(window_dc)
        if not memory_dc:
            raise RuntimeError("CreateCompatibleDC failed")
        bitmap = gdi32.CreateCompatibleBitmap(window_dc, width, height)
        if not bitmap:
            raise RuntimeError("CreateCompatibleBitmap failed")
        old_object = gdi32.SelectObject(memory_dc, bitmap)
        # PW_RENDERFULLCONTENT includes the current window content on Windows 10+.
        if not user32.PrintWindow(hwnd, memory_dc, 2):
            raise RuntimeError("PrintWindow failed")
        info = BITMAPINFO()
        info.bmiHeader.biSize = ctypes.sizeof(BITMAPINFOHEADER)
        info.bmiHeader.biWidth = width
        info.bmiHeader.biHeight = -height  # top-down rows
        info.bmiHeader.biPlanes = 1
        info.bmiHeader.biBitCount = 32
        pixels = ctypes.create_string_buffer(width * height * 4)
        rows = gdi32.GetDIBits(memory_dc, bitmap, 0, height, pixels,
                               ctypes.byref(info), 0)  # DIB_RGB_COLORS
        if rows != height:
            raise RuntimeError(f"GetDIBits returned {rows} of {height} rows")
        image = Image.frombuffer("RGB", (width, height), pixels, "raw", "BGRX", 0, 1)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        image.save(path)
    finally:
        if old_object:
            gdi32.SelectObject(memory_dc, old_object)
        if bitmap:
            gdi32.DeleteObject(bitmap)
        if memory_dc:
            gdi32.DeleteDC(memory_dc)
        if window_dc:
            user32.ReleaseDC(hwnd, window_dc)


def windows():
    found = []
    def visit(hwnd, _):
        if user32.IsWindowVisible(hwnd):
            n = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            if buf.value.startswith("TcpShark"):
                found.append((hwnd, buf.value))
        return True
    user32.EnumWindows(EnumWindowsProc(visit), 0)
    return found


before = {h for h, _ in windows()}
proc = subprocess.Popen([EXE], cwd=os.path.dirname(EXE))
new_windows = []
try:
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"Packaged process exited early: {proc.returncode}")
        new_windows = [(h, t) for h, t in windows() if h not in before]
        if new_windows:
            break
        time.sleep(0.25)
    if not new_windows:
        raise RuntimeError("No packaged TcpShark window appeared")
    time.sleep(3)
    hwnd, title = new_windows[-1]
    rect = wt.RECT()
    if not user32.GetWindowRect(hwnd, ctypes.byref(rect)):
        raise RuntimeError("GetWindowRect failed")
    box = (rect.left, rect.top, rect.right, rect.bottom)
    width, height = box[2] - box[0], box[3] - box[1]
    if width <= 0 or height <= 0:
        raise RuntimeError(f"Invalid packaged window bounds: {box}")
    capture_window(hwnd, width, height, SHOT)
    with zipfile.ZipFile(ZIP) as z:
        bad = z.testzip()
        names = sorted(z.namelist())
        exe_size = z.getinfo("TcpShark.exe").file_size if "TcpShark.exe" in names else 0
    if bad or "TcpShark.exe" not in names or "README.txt" not in names:
        raise RuntimeError(f"Bad ZIP structure: bad={bad}, names={names}")
    if exe_size != os.path.getsize(EXE):
        raise RuntimeError("ZIP contains a different EXE size")
    print(json.dumps({"status": "PACKAGE OK", "title": title, "bounds": box,
                      "zip_entries": names, "exe_bytes": exe_size,
                      "screenshot": SHOT}, ensure_ascii=False))
finally:
    for hwnd, _ in new_windows:
        user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.terminate()
        proc.wait(timeout=5)
