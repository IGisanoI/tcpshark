# -*- coding: utf-8 -*-
"""Command-line entry point for TcpShark's pcap analyzer."""
import io
import os
import sys

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tcpshark.dump_analysis import analyze, read_pcap, report

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "dumps", "test_live.pcap")
    print(report(target))
