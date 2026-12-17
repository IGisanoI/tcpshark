# -*- coding: utf-8 -*-
"""TcpShark — lightweight network diagnostics for Windows support teams."""
from .config import VERSION, APP_TITLE, DUMPS_DIR, NPCAP_URLS
from . import npcap as _npcap
from .npcap import (is_admin, relaunch_as_admin, find_wpcap, download_npcap,
                    install_npcap, load_wpcap, list_devices, short_ascii_path,
                    pick_device_for)


def __getattr__(name):
    # Keep the old tcpshark.WPCAP export without freezing its initial None value.
    if name == "WPCAP":
        return _npcap.WPCAP
    raise AttributeError(name)
from .packet import parse_packet, parse_sni, parse_dns, normalize_frame, TCP_FLAG_NAMES
from .conntab import refresh_process_names, get_tcp_connections, MIB_TCP_STATE
from .capture import CaptureThread, build_process_bpf, get_udp_endpoints
from .trace import icmp_ping, TracerThread, build_report_text

# Re-exported for the GUI layer and for tests (see docs/TESTING.md).
from . import app  # noqa: E402  (imports tkinter)
from .app import App, main  # noqa: E402
from tkinter import messagebox  # noqa: E402  (tests mock tcpshark.messagebox)
