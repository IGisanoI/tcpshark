# -*- coding: utf-8 -*-
"""Shared constants for TcpShark."""
import os
import sys

VERSION = "1.12.1"
APP_TITLE = "TcpShark — TCP connections & traffic dump"

# Next to the exe when frozen (PyInstaller), next to the project root in source runs.
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DUMPS_DIR = os.path.join(BASE_DIR, "dumps")

NPCAP_URLS = [
    "https://nmap.org/npcap/dist/npcap-1.79.exe",
    "https://nmap.org/npcap/dist/npcap-1.78.exe",
    "https://nmap.org/npcap/dist/npcap-1.71.exe",
]
