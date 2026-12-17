# -*- coding: utf-8 -*-
"""One-off measurements for validating duplicate handling on a real pcap."""
import hashlib
import sys
from collections import Counter
from analyze_dump import read_pcap

path = sys.argv[1]
seen = {}
exact = 0
within_1ms = 0
within_50ms = 0
packets = 0
for sec, usec, raw in read_pcap(path):
    packets += 1
    ts = sec + usec / 1e6
    key = hashlib.sha256(raw).digest()
    if key in seen:
        exact += 1
        delta = ts - seen[key]
        if delta <= 0.001:
            within_1ms += 1
        if delta <= 0.050:
            within_50ms += 1
    seen[key] = ts
print(f"packets={packets} exact_repeats={exact} within_1ms={within_1ms} within_50ms={within_50ms}")
