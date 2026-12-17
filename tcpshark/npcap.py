# -*- coding: utf-8 -*-
"""Npcap detection, download, install, and the raw libpcap API via ctypes."""
import ctypes
import ctypes.wintypes as wt
import os
import subprocess
import sys
import threading
import time
import urllib.request

from .config import DUMPS_DIR, NPCAP_URLS

def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def relaunch_as_admin():
    params = " ".join(f'"{a}"' for a in sys.argv)
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas",
        sys.executable, params, None, 1)
    return ret > 32
def find_wpcap():
    candidates = [
        r"C:\Windows\System32\Npcap\wpcap.dll",
        r"C:\Program Files\Npcap\wpcap.dll",
        r"C:\Windows\System32\wpcap.dll",
    ]
    for p in candidates:
        if os.path.exists(p):
            return p
    return None

def download_npcap(progress_cb=None):
    os.makedirs(DUMPS_DIR, exist_ok=True)
    installer = os.path.join(DUMPS_DIR, "npcap-installer.exe")
    last_err = None
    for url in NPCAP_URLS:
        try:
            if progress_cb:
                progress_cb(f"Скачивание {url} ...")
            req = urllib.request.Request(url, headers={"User-Agent": "TcpShark/1.0"})
            with urllib.request.urlopen(req, timeout=60) as r, open(installer, "wb") as f:
                while True:
                    chunk = r.read(65536)
                    if not chunk:
                        break
                    f.write(chunk)
            return installer
        except Exception as e:
            last_err = e
    raise RuntimeError(f"Не удалось скачать Npcap: {last_err}")

def install_npcap(progress_cb=None):
    installer = download_npcap(progress_cb)
    if progress_cb:
        progress_cb("Установка Npcap (тихий режим) ...")
    ret = subprocess.call([installer, "/S"], shell=False)
    for _ in range(30):
        if find_wpcap():
            return True
        time.sleep(1)
    return find_wpcap() is not None

# ---------------------------------------------------------------- Npcap capture (ctypes libpcap API)

class pcap_pkthdr(ctypes.Structure):
    _fields_ = [("ts_sec", ctypes.c_long), ("ts_usec", ctypes.c_long),
                ("caplen", ctypes.c_uint), ("len", ctypes.c_uint)]
WPCAP = None
def load_wpcap():
    global WPCAP
    path = find_wpcap()
    if not path:
        return False
    WPCAP = ctypes.CDLL(path)
    WPCAP.pcap_findalldevs.restype = ctypes.c_int
    WPCAP.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p]
    WPCAP.pcap_freealldevs.argtypes = [ctypes.c_void_p]
    WPCAP.pcap_open_live.restype = ctypes.c_void_p
    WPCAP.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
    WPCAP.pcap_compile.restype = ctypes.c_int
    WPCAP.pcap_compile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint]
    WPCAP.pcap_setfilter.restype = ctypes.c_int
    WPCAP.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    WPCAP.pcap_next_ex.restype = ctypes.c_int
    WPCAP.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(pcap_pkthdr)), ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
    WPCAP.pcap_dump_open.restype = ctypes.c_void_p
    WPCAP.pcap_dump_open.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    WPCAP.pcap_dump.argtypes = [ctypes.c_void_p, ctypes.POINTER(pcap_pkthdr), ctypes.POINTER(ctypes.c_ubyte)]
    WPCAP.pcap_dump_close.argtypes = [ctypes.c_void_p]
    WPCAP.pcap_close.argtypes = [ctypes.c_void_p]
    WPCAP.pcap_datalink.restype = ctypes.c_int
    WPCAP.pcap_datalink.argtypes = [ctypes.c_void_p]
    WPCAP.pcap_geterr.restype = ctypes.c_char_p
    WPCAP.pcap_geterr.argtypes = [ctypes.c_void_p]
    WPCAP.pcap_free_errbuf = None  # not used
    return True

_devices_cache = [0.0, []]   # [timestamp, names]
_devices_lock = threading.Lock()

def list_devices(explain=False):
    """Return adapter names; explain=True also returns the Npcap error text."""
    if not WPCAP:
        return ([], "Npcap не загружен.") if explain else []
    now = time.time()
    with _devices_lock:
        if now - _devices_cache[0] < 5 and _devices_cache[1]:
            names = list(_devices_cache[1])
            return (names, None) if explain else names
    devs = ctypes.c_void_p()
    errbuf = (ctypes.c_char * 256)()
    if WPCAP.pcap_findalldevs(ctypes.byref(devs), errbuf) != 0:
        error = errbuf.value.decode(errors="replace") or "pcap_findalldevs failed"
        return ([], error) if explain else []
    names = []
    # pcap_if_t layout (x64): next, name, description, addresses, flags
    class pcap_if_t(ctypes.Structure):
        _fields_ = [("next", ctypes.c_void_p), ("name", ctypes.c_char_p),
                    ("description", ctypes.c_char_p), ("addresses", ctypes.c_void_p),
                    ("flags", ctypes.c_uint)]
    cur = devs.value
    while cur:
        d = pcap_if_t.from_address(cur)
        if d.name:
            names.append(d.name.decode(errors="replace"))
        cur = d.next
    WPCAP.pcap_freealldevs(devs)
    with _devices_lock:
        _devices_cache[0] = now
        _devices_cache[1][:] = names
    names = list(names)
    return (names, None) if explain else names

def self_test():
    """Read-only Npcap check: list, open, filter, one read, clean close."""
    result = {"ok": False, "device": None, "lines": []}
    lines = result["lines"]
    handle = None
    try:
        if not is_admin():
            raise RuntimeError("Для проверки захвата нужны права администратора.")
        if not WPCAP and not load_wpcap():
            raise RuntimeError("wpcap.dll не найден. Установите Npcap.")
        devices, error = list_devices(explain=True)
        if error:
            raise RuntimeError(f"Список адаптеров: {error}")
        lines.append(f"OK: список адаптеров получен, найдено {len(devices)}.")
        for name in devices:
            lines.append(f"  Адаптер: {name}")
        if not devices:
            raise RuntimeError("Npcap не вернул ни одного адаптера.")
        device = next((d for d in devices if "Loopback" not in d), devices[0])
        result["device"] = device
        errbuf = (ctypes.c_char * 256)()
        handle = WPCAP.pcap_open_live(device.encode(), 65535, 1, 1000, errbuf)
        if not handle:
            raise RuntimeError("pcap_open_live: " +
                               errbuf.value.decode(errors="replace"))
        lines.append(f"OK: адаптер открыт: {device}")
        lines.append(f"OK: тип кадров (DLT): {WPCAP.pcap_datalink(handle)}")
        prog = (ctypes.c_ushort * 8)()
        if WPCAP.pcap_compile(handle, prog, b"tcp or udp", 1, 0) != 0:
            raise RuntimeError(f"pcap_compile: {_handle_error(handle)}")
        lines.append("OK: тестовый фильтр 'tcp or udp' скомпилирован.")
        if WPCAP.pcap_setfilter(handle, prog) != 0:
            raise RuntimeError(f"pcap_setfilter: {_handle_error(handle)}")
        lines.append("OK: тестовый фильтр применён.")
        ph = ctypes.POINTER(pcap_pkthdr)()
        data = ctypes.POINTER(ctypes.c_ubyte)()
        ret = WPCAP.pcap_next_ex(handle, ctypes.byref(ph), ctypes.byref(data))
        if ret == 1:
            lines.append("OK: чтение работает, получен один пакет.")
        elif ret == 0:
            lines.append("OK: чтение работает; за 1 с пакетов не было (тайм-аут — норма).")
        elif ret == -1:
            raise RuntimeError(f"pcap_next_ex: {_handle_error(handle)}")
        else:
            raise RuntimeError(f"pcap_next_ex вернул неожиданный код {ret}.")
        result["ok"] = True
    except Exception as e:
        lines.append(f"ОШИБКА: {type(e).__name__}: {e}")
    finally:
        if handle:
            try:
                WPCAP.pcap_close(handle)
                lines.append("OK: адаптер закрыт.")
            except Exception as e:
                lines.append(f"ОШИБКА закрытия адаптера: {e}")
                result["ok"] = False
    return result

def _handle_error(handle):
    value = WPCAP.pcap_geterr(handle)
    return value.decode(errors="replace") if value else "неизвестная ошибка Npcap"

def short_ascii_path(path):
    """GetShortPathName to avoid non-ASCII paths (pcap_dump_open uses ANSI fopen)."""
    k32 = ctypes.windll.kernel32
    k32.GetShortPathNameW.restype = wt.DWORD
    k32.GetShortPathNameW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
    n = k32.GetShortPathNameW(path, None, 0)
    if n == 0:
        return path
    out = ctypes.create_unicode_buffer(n)
    k32.GetShortPathNameW(path, out, n)
    p = out.value
    try:
        p.encode("ascii")
        return p
    except UnicodeEncodeError:
        return path

def pick_device_for(remote_ip):
    """Pick the Npcap device to capture on. Loopback traffic only flows
    through NPF_Loopback; other traffic goes through real adapters."""
    devs = list_devices()
    if not devs:
        return None
    if remote_ip and remote_ip.startswith("127."):
        for d in devs:
            if "Loopback" in d:
                return d
    for d in devs:
        if "Loopback" not in d:
            return d
    return devs[0]
