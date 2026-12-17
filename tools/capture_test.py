# -*- coding: utf-8 -*-
"""Live capture test (run ELEVATED). Captures all traffic of a traffic-
generator child process for ~25 s, writes dumps\test_live.pcap + a log."""
import io, os, subprocess, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
LOG = os.path.join(ROOT, "tools", "capture_test.log")
log = open(LOG, "w", encoding="utf-8")
def say(msg):
    log.write(f"{time.strftime('%H:%M:%S')} {msg}\n")
    log.flush()

try:
    from tcpshark import CaptureThread, load_wpcap, is_admin
    from tcpshark.capture import build_process_bpf
    say(f"start, admin={is_admin()}")
    assert load_wpcap(), "no wpcap"

    GEN_CODE = r'''
import time, urllib.request, ssl
ctx = ssl.create_default_context()
hosts = ["https://www.google.com/", "https://github.com/", "https://ya.ru/",
         "https://www.wikipedia.org/", "https://www.cloudflare.com/"]
end = time.time() + 16
i = 0
while time.time() < end:
    url = hosts[i % len(hosts)]
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=6, context=ctx) as r:
            r.read(4096)
    except Exception:
        pass
    i += 1
    time.sleep(1.2)
'''
    gen_path = os.path.join(ROOT, "tools", "_traffic_gen.py")
    open(gen_path, "w", encoding="utf-8").write(GEN_CODE)

    # generator first, let it open connections, THEN capture (TESTING.md race).
    # track_pid refreshes the BPF every second, so new connections join live.
    gen = subprocess.Popen([sys.executable, gen_path])
    say(f"generator pid={gen.pid}")
    time.sleep(3)

    bpf = build_process_bpf(gen.pid)
    say(f"initial bpf: {bpf[:120] if bpf else None}")
    out = os.path.join(ROOT, "dumps", "test_live.pcap")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    cap = CaptureThread(bpf or "tcp", out, remote_ip=None, track_pid=gen.pid)
    cap.start()
    say("capture started")
    gen.wait(timeout=25)
    time.sleep(2)
    cap.stop_flag = True
    cap.join(timeout=10)
    say(f"capture done: packets={cap.packets} error={cap.error}")
    say(f"pcap: {out} size={os.path.getsize(out) if os.path.exists(out) else 'MISSING'}")
    say("OK")
except Exception as e:
    say(f"FATAL: {e}")
log.close()
