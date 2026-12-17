# -*- coding: utf-8 -*-
"""Split the original one-file tcpshark.py into a package, byte-exact slices."""
import io, os, sys

SRC = r"C:\LLM\Goodline\App\TcpShark_v1.2_full\tcpshark.py"
DST = r"C:\LLM\Goodline\TcpShark"

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")

with open(SRC, encoding="utf-8") as f:
    lines = f.readlines()          # lines[0] == file line 1

def sl(a, b):
    """1-based inclusive slice"""
    return "".join(lines[a - 1:b])

MODULES = {
    # filename: list of (start, end) ranges from the original file
    "npcap.py": [(31, 41), (45, 183)],
    "packet.py": [(185, 186), (188, 226), (275, 315), (317, 360)],
    "capture.py": [(228, 273), (362, 475)],
    "trace.py": [(479, 528), (530, 713)],
    "conntab.py": [(717, 778)],
}

HEADERS = {
    "npcap.py": '''# -*- coding: utf-8 -*-
"""Npcap detection, download, install, and the raw libpcap API via ctypes."""
import ctypes
import ctypes.wintypes as wt
import os
import subprocess
import sys
import time
import urllib.request

from .config import DUMPS_DIR, NPCAP_URLS

''',
    "packet.py": '''# -*- coding: utf-8 -*-
"""Packet/frame parsing: Ethernet/IPv4/IPv6, TCP/UDP, TLS SNI, DNS."""
import socket
import struct

''',
    "capture.py": '''# -*- coding: utf-8 -*-
"""Live capture thread: BPF filters, per-adapter pumps, manual pcap writing."""
import ctypes
import ctypes.wintypes as wt
import socket
import struct
import threading
import time

from .npcap import WPCAP, list_devices
from .conntab import get_tcp_connections, AF_INET
from .packet import normalize_frame

''',
    "trace.py": '''# -*- coding: utf-8 -*-
"""ICMP ping/traceroute (WinMTR-style) via IcmpSendEcho, plus reports."""
import ctypes
import ctypes.wintypes as wt
import socket
import struct
import threading
import time

''',
    "conntab.py": '''# -*- coding: utf-8 -*-
"""Windows TCP connection table via GetExtendedTcpTable + process names."""
import ctypes
import ctypes.wintypes as wt
import socket
import struct

''',
}

for name, ranges in MODULES.items():
    body = "".join(sl(a, b) for a, b in ranges)
    out = HEADERS[name] + body
    with open(os.path.join(DST, "tcpshark", name), "w", encoding="utf-8") as f:
        f.write(out)
    print(f"wrote tcpshark/{name}: {len(out)} chars")

# ---- app.py: everything from the GUI section to the end, plus new import block
app_body = sl(780, 2335)
app_imports = '''# -*- coding: utf-8 -*-
"""TcpShark GUI application (tkinter). All windows, tabs and workers."""
import ctypes
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from .config import (APP_TITLE, DUMPS_DIR, NPCAP_URLS,
                     IPERF_SERVER, IPERF_URLS, IPERF_DIR, BUILTIN_DNS)
from .npcap import (is_admin, relaunch_as_admin, find_wpcap,
                    download_npcap, install_npcap, load_wpcap,
                    list_devices, pick_device_for, WPCAP)
from .packet import parse_packet, parse_sni, parse_dns, TCP_FLAG_NAMES
from .conntab import AF_INET, MIB_TCP_STATE, refresh_process_names, get_tcp_connections
from .capture import CaptureThread, build_process_bpf, get_udp_endpoints
from .trace import (IP_SUCCESS, IP_REQ_TIMED_OUT, IP_TTL_EXPIRED_TRANSIT,
                    icmp_ping, TracerThread, build_report_text)

'''
with open(os.path.join(DST, "tcpshark", "app.py"), "w", encoding="utf-8") as f:
    f.write(app_imports + app_body)
print(f"wrote tcpshark/app.py: {len(app_imports + app_body)} chars")
print("done")
