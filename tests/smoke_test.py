# -*- coding: utf-8 -*-
"""TcpShark smoke test — headless, no real clicks (pattern from docs/TESTING.md).

Run:  python tests/smoke_test.py
Exits 0 and prints SMOKE OK when everything passes.
"""
import sys, io, os, time, struct, socket, threading

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import tcpshark

FAILED = []

def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail and not cond else ""))
    if not cond:
        FAILED.append(name)

# ---- 1. imports / Npcap
check("import tcpshark (package)", hasattr(tcpshark, "App") and hasattr(tcpshark, "CaptureThread"))
check("load_wpcap()", bool(tcpshark.load_wpcap()))

# regression (v1.3.1 field bug): WPCAP must be read from the npcap module at
# USE time, never imported by value (load_wpcap runs AFTER import time)
from tcpshark import npcap as _npcap
check("WPCAP live module binding", bool(_npcap.WPCAP))
check("package WPCAP export stays live", tcpshark.WPCAP is _npcap.WPCAP and
      "WPCAP" not in vars(tcpshark))
check("no stale WPCAP by-value in app", "WPCAP" not in vars(tcpshark.app))

# ---- 2. parse_packet on a synthetic Ethernet/IPv4/TCP packet
eth = b"\x00" * 12 + b"\x08\x00"
ip = bytes([0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0,
            192, 168, 1, 2, 8, 8, 8, 8])
tcp = struct.pack(">HHIIBBHHH", 12345, 443, 1, 1, 0x50, 0x02, 8192, 0, 0)
pkt = eth + ip + tcp
info = tcpshark.parse_packet(pkt)
check("parse_packet TCP", bool(info) and info["flags"] == "SYN" and
      info["src"] == "192.168.1.2:12345" and info["dst"] == "8.8.8.8:443",
      repr(info))

# ---- 3. SNI parsing from a synthetic TLS ClientHello
def client_hello(server_name):
    name_b = server_name.encode()
    # server_name_list length + host_name type + hostname length + hostname
    ext_body = struct.pack(">H", len(name_b) + 3) + b"\x00" + \
               struct.pack(">H", len(name_b)) + name_b
    ext = struct.pack(">HH", 0, len(ext_body)) + ext_body
    exts = struct.pack(">H", len(ext)) + ext
    hs_body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02" + b"\x13\x01" \
              + b"\x01\x00" + exts
    hs = b"\x01" + len(hs_body).to_bytes(3, "big") + hs_body
    rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    return rec

names = tcpshark.parse_sni(client_hello("example.com"))
check("parse_sni", names == ["example.com"], repr(names))

# ---- 4. DNS answer parsing (synthetic response)
qname = b"\x07example\x03com\x00"
dns_msg = struct.pack(">HHHHHH", 0x4242, 0x8180, 1, 1, 0, 0) + qname + \
          b"\x00\x01\x00\x01" + b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + \
          socket.inet_aton("93.184.216.34")
qn, answers = tcpshark.parse_dns(dns_msg)
check("parse_dns", qn == "example.com" and answers == [("93.184.216.34", "example.com")],
      repr((qn, answers)))

# ---- 5. connection table
tcpshark.refresh_process_names()
conns = tcpshark.get_tcp_connections()
check("get_tcp_connections()", isinstance(conns, list) and
      all("pid" in c and "local" in c and "remote" in c for c in conns),
      f"{len(conns)} rows")

# ---- 6. process BPF for this very process
bpf = tcpshark.build_process_bpf(os.getpid())
check("build_process_bpf(os.getpid())", bpf is None or bpf.startswith("("))

# ---- 7. ICMP to loopback (always answers, no network needed)
rip, rtt = tcpshark.icmp_ping("127.0.0.1", ttl=64, timeout_ms=1000)
check("icmp_ping 127.0.0.1", rip == "127.0.0.1" and rtt is not None, repr((rip, rtt)))

# ---- 8. TracerThread filters loopback targets
tr = tcpshark.TracerThread(["127.0.0.1", "8.8.8.8", "8.8.8.8"])
check("TracerThread target filter", tr.targets == ["8.8.8.8"], repr(tr.targets))

# ---- 9. DNS query against a public resolver (needs internet)
tcpshark.messagebox.showinfo = lambda *a, **k: None
error_dialogs = []
tcpshark.messagebox.showerror = lambda *a, **k: error_dialogs.append(a)
tcpshark.messagebox.askyesno = lambda *a, **k: False
# Patch BEFORE App(): the constructor schedules bound methods and starts workers.
tcpshark.App.check_npcap = lambda self: None
tcpshark.App.ensure_iperf = lambda self, quiet=False: None
app = tcpshark.App()
app.withdraw()
app.update()
ans = app._dns_query("google.com", "8.8.8.8", timeout=4)
check("_dns_query google.com @8.8.8.8", bool(ans), repr(ans))

# ---- 10. site-check worker end-to-end against loopback (no internet needed)
lines = []
app.check_line = lambda text, mark="": lines.append((text, mark))
app._check_worker("127.0.0.1")
texts = [t for t, _ in lines]
check("site check runs", any("введён IP" in t for t in texts) and any("Готово." in t for t in texts),
      repr(texts[:4]))

# ---- 12. environment checks (read-only; fix actions are NOT run here)
from tcpshark import environ
sp = environ.check_system_proxy()
check("system proxy read", sp["error"] is None and "enabled" in sp, repr(sp))
dns = environ.check_dns_config()
check("dns config read", isinstance(dns, list) and not any("error" in r for r in dns))
hosts = environ.check_hosts()
check("hosts read", hosts["error"] is None)
procs = environ.check_processes()
check("process scan", isinstance(procs["vpn"], list) and isinstance(procs["dpi"], list))
from tcpshark import conntab
old_process_names = conntab._process_names.copy()
old_refresh_names = conntab.refresh_process_names
try:
    conntab._process_names = {901: "ExitLag.exe", 4584: "ExitLagPmService.exe",
                              900: "ExitLag.exe"}
    conntab.refresh_process_names = lambda: None
    detailed_procs = environ.check_processes()
finally:
    conntab._process_names = old_process_names
    conntab.refresh_process_names = old_refresh_names
check("environment findings include exact executable and all PIDs",
      "ExitLag (per-app routing): exitlag.exe (PID 900, 901)" in detailed_procs["vpn"] and
      "ExitLag (service): exitlagpmservice.exe (PID 4584)" in detailed_procs["vpn"],
      repr(detailed_procs["vpn"]))
tun = environ.check_tun_adapters()
check("tun adapter scan", tun["error"] is None, repr(tun))
ok, out = environ.flush_dns()
if tcpshark.is_admin():
    check("flush dns (safe fix action)", ok, out)
else:
    # no admin here: must fail GRACEFULLY with a clear message, not crash
    check("flush dns graceful without admin", isinstance(ok, bool) and
          (ok or "администратора" in out or out), out)

# block-signal logic, synthetic inputs
s = environ.block_signals(tcp443_ok=True, tls_ok=False)
check("block signal: SNI filtering", any("SNI" in x for x in s))
check("block signal: clean run", environ.block_signals(tcp443_ok=True, tls_ok=True) == [])
s = environ.block_signals(dns_local_ok=False, dns_public_ok=True)
check("block signal: DNS block", any("DNS" in x for x in s))

# ---- 13. environment tab + worker end-to-end
check("env tab exists", hasattr(app, "tab_env") and hasattr(app, "env_text"))
elines = []
app.env_line = lambda text, mark="": elines.append((text, mark))
app._env_worker()
check("env worker runs", any("Готово." in t for t, _ in elines), repr(elines[:3]))

# ---- 14. escalation zip builder
import zipfile, tempfile
zp = os.path.join(tempfile.mkdtemp(), "test.zip")
environ.build_escalation_zip(zp, {"environment.txt": "test-env"}, [])
with zipfile.ZipFile(zp) as z:
    check("escalation zip", z.read("environment.txt").decode() == "test-env")

# ---- 15. window lifecycle + trace report builder
snap, done = {"127.0.0.1": [{"ttl": 1, "ip": "127.0.0.1", "host": None,
              "sent": 2, "recv": 2, "min": 0.1, "max": 0.2, "sum": 0.3, "last": 0.2}]}, {"127.0.0.1": True}
rep = tcpshark.build_report_text(snap, done, time.time())
check("build_report_text", "127.0.0.1" in rep and "0%" in rep)
# ---- 16. v1.3.4 capture layout + hidden loopback relay hints
check("bottom controls reserve space", app.btn_frame.winfo_manager() == "pack" and
      app.btn_frame.pack_info().get("side") == "bottom",
      repr(app.btn_frame.pack_info()))
pack_order = app.pack_slaves()
check("bottom bar packed before expanding notebook",
      pack_order.index(app.btn_frame) < next(
          i for i, w in enumerate(pack_order) if w.winfo_class() == "TNotebook"))
class FakeCapture:
    def __init__(self):
        self.stop_flag = False
        self.packets = 0
        self.error = None
        self.warnings = []
        self.state = "stopped"
        self.out_path = "test.pcap"
        self.on_error = None
        self.on_warning = None
    def start(self):
        pass
    def is_alive(self):
        return False
fake = FakeCapture()
app.begin_capture(fake, None, "test")
app.geometry("1100x500")
app.update()
check("stop remains packed and enabled during capture",
      app.btn_frame.winfo_manager() == "pack" and
      str(app.stop_btn["state"]) == "normal" and
      app.pkt_frame.winfo_manager() == "pack")
check("bottom bar fits inside short window during capture",
      app.btn_frame.winfo_y() >= 0 and
      app.btn_frame.winfo_y() + app.btn_frame.winfo_height() <= app.winfo_height(),
      f"bar y={app.btn_frame.winfo_y()} h={app.btn_frame.winfo_height()} window={app.winfo_height()}")
app.stop_dump()
app._wait_capture_stop()
check("capture controls restore after stop", app.capture is None and
      app.pkt_frame.winfo_manager() == "" and str(app.stop_btn["state"]) == "disabled")
failed_capture = FakeCapture()
failed_capture.error = "pump died"
failed_capture.state = "failed"
app.begin_capture(failed_capture, None, "test failure")
app._flush_packets()
check("dead capture finishes with a visible GUI error",
      app.capture is None and "pump died" in app.dump_status.get() and error_dialogs,
      app.dump_status.get())
app._counter_capture_error("counter dead")
app.update()
check("background counter failure reaches status bar",
      "counter dead" in app.status_var.get(), app.status_var.get())
app.count_capture = failed_capture
app._check_counter_capture()
check("dead background capture is detached", app.count_capture is None)
relay_rows = [
    {"pid": 10, "process": "brave.exe", "state": "ESTABLISHED",
     "local": "127.0.0.1:50000", "remote": "127.0.0.1:52197"},
    {"pid": 10, "process": "brave.exe", "state": "ESTABLISHED",
     "local": "127.0.0.1:50001", "remote": "127.0.0.1:52197"},
]
app.internet_only.set(True)
hint = app.local_relay_hint(relay_rows)
check("hidden loopback process gets useful hint",
      "brave.exe" in hint and "127.0.0.1:52197" in hint and "Снимите фильтр" in hint,
      hint)
app.internet_only.set(False)
check("relay hint clears when all connections shown", app.local_relay_hint(relay_rows) == "")

# ---- Capture failures and synthetic packet-through-pump regression tests.
from tcpshark import capture as capture_mod
import ctypes
check("no stale WPCAP by-value in capture", "WPCAP" not in vars(capture_mod))
class EndCapture:
    def pcap_next_ex(self, h, ph, data):
        return -1
    def pcap_geterr(self, h):
        return b"injected read failure"
probe = capture_mod.CaptureThread("tcp", "unused.pcap")
probe._wpcap = EndCapture()
probe._pump(None, None, 1, None, threading.Lock())
check("capture pump reports detailed Npcap read errors",
      probe.error and "Ошибка чтения пакета" in probe.error and
      "injected read failure" in probe.error and probe.stop_flag)

class OnePacketNpcap:
    def __init__(self, raw):
        self.raw = raw
        self.owner = None
        self.sent = False
        self.closed = 0
    def pcap_open_live(self, dev, snaplen, promisc, timeout, errbuf):
        return 123
    def pcap_datalink(self, h):
        return 1
    def pcap_compile(self, h, prog, bpf, optimize, netmask):
        return 0
    def pcap_setfilter(self, h, prog):
        return 0
    def pcap_next_ex(self, h, ph, data):
        if self.sent:
            return 0
        self.sent = True
        self.header = capture_mod.pcap_pkthdr(100, 250, len(self.raw), len(self.raw))
        self.buffer = (ctypes.c_ubyte * len(self.raw)).from_buffer_copy(self.raw)
        ctypes.cast(ph, ctypes.POINTER(ctypes.POINTER(capture_mod.pcap_pkthdr)))[0] = \
            ctypes.pointer(self.header)
        ctypes.cast(data, ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)))[0] = \
            ctypes.cast(self.buffer, ctypes.POINTER(ctypes.c_ubyte))
        self.owner.stop_flag = True
        return 1
    def pcap_geterr(self, h):
        return b"injected Npcap failure"
    def pcap_close(self, h):
        self.closed += 1

old_wpcap = _npcap.WPCAP
old_list_devices = _npcap.list_devices
old_is_admin = _npcap.is_admin
try:
    capture_dir = tempfile.mkdtemp()
    capture_out = os.path.join(capture_dir, "pump.pcap")
    fake_npcap = OnePacketNpcap(pkt)
    seen_packets = []
    pump_capture = capture_mod.CaptureThread(
        "tcp", capture_out, on_packet=lambda raw, sec, usec: seen_packets.append(raw))
    fake_npcap.owner = pump_capture
    pump_capture._resolve_devices = lambda: ["dev0"]
    _npcap.WPCAP = fake_npcap
    pump_capture.run()
    with open(capture_out, "rb") as f:
        written = f.read()
    check("synthetic packet survives full pump and pcap write/read",
          pump_capture.state == "stopped" and pump_capture.error is None and
          pump_capture.packets == 1 and seen_packets == [pkt] and
          written[:4] == struct.pack("<I", 0xA1B2C3D4) and written.endswith(pkt),
          repr((pump_capture.state, pump_capture.error, len(written))))
    check("successful synthetic capture closes its adapter", fake_npcap.closed == 1)

    class OpenFailNpcap(OnePacketNpcap):
        def pcap_open_live(self, dev, snaplen, promisc, timeout, errbuf):
            return None
    open_fail = OpenFailNpcap(pkt)
    failed_open = capture_mod.CaptureThread("tcp", os.path.join(capture_dir, "open.pcap"))
    failed_open._resolve_devices = lambda: ["dev0"]
    _npcap.WPCAP = open_fail
    failed_open.run()
    check("open failure becomes fatal when no adapter starts",
          failed_open.state == "failed" and failed_open.warnings and
          "pcap_open_live" in failed_open.warnings[0] and failed_open.error,
          repr((failed_open.error, failed_open.warnings)))

    missing_out = os.path.join(capture_dir, "missing", "write.pcap")
    write_fake = OnePacketNpcap(pkt)
    failed_write = capture_mod.CaptureThread("tcp", missing_out)
    write_fake.owner = failed_write
    failed_write._resolve_devices = lambda: ["dev0"]
    _npcap.WPCAP = write_fake
    failed_write.run()
    check("dump create failure is reported and adapter closes",
          failed_write.state == "failed" and "файл дампа" in failed_write.error and
          write_fake.closed == 1, failed_write.error)

    def broken_callback(raw, sec, usec):
        raise ValueError("callback exploded")
    callback_fake = OnePacketNpcap(pkt)
    callback_capture = capture_mod.CaptureThread(
        "tcp", os.path.join(capture_dir, "callback.pcap"), on_packet=broken_callback)
    callback_fake.owner = callback_capture
    callback_capture._resolve_devices = lambda: ["dev0"]
    _npcap.WPCAP = callback_fake
    callback_capture.run()
    check("packet callback exception cannot kill capture silently",
          callback_capture.state == "failed" and
          "callback exploded" in callback_capture.error, callback_capture.error)

    class SelfTestNpcap(OnePacketNpcap):
        def __init__(self):
            super().__init__(pkt)
            self.next_ret = 0
            self.compile_ret = 0
            self.setfilter_ret = 0
        def pcap_compile(self, h, prog, bpf, optimize, netmask):
            return self.compile_ret
        def pcap_setfilter(self, h, prog):
            return self.setfilter_ret
        def pcap_next_ex(self, h, ph, data):
            return self.next_ret
    _npcap.is_admin = lambda: True
    _npcap.list_devices = lambda explain=False: (["dev0"], None) if explain else ["dev0"]
    selftest_fake = SelfTestNpcap()
    _npcap.WPCAP = selftest_fake
    selftest_ok = _npcap.self_test()
    check("Npcap self-test success includes read timeout and clean close",
          selftest_ok["ok"] and selftest_fake.closed == 1 and
          any("тайм-аут" in x for x in selftest_ok["lines"]), repr(selftest_ok))
    selftest_bad_read = SelfTestNpcap()
    selftest_bad_read.next_ret = -1
    _npcap.WPCAP = selftest_bad_read
    selftest_read = _npcap.self_test()
    check("Npcap self-test reports read failure and still closes",
          not selftest_read["ok"] and selftest_bad_read.closed == 1 and
          any("pcap_next_ex" in x for x in selftest_read["lines"]), repr(selftest_read))
    selftest_bad_compile = SelfTestNpcap()
    selftest_bad_compile.compile_ret = 1
    _npcap.WPCAP = selftest_bad_compile
    selftest_compile = _npcap.self_test()
    check("Npcap self-test reports compile failure and still closes",
          not selftest_compile["ok"] and selftest_bad_compile.closed == 1 and
          any("pcap_compile" in x for x in selftest_compile["lines"]), repr(selftest_compile))
finally:
    _npcap.WPCAP = old_wpcap
    _npcap.list_devices = old_list_devices
    _npcap.is_admin = old_is_admin
check("Npcap self-test GUI control exists", hasattr(app, "run_npcap_self_test") and
      hasattr(app, "npcap_test_btn"))

# ---- 17. direction-aware pcap analysis + GUI report window
from tcpshark.dump_analysis import analyze, report, format_report
pcap_path = os.path.join(tempfile.mkdtemp(), "synthetic.pcap")
def tcp_frame(src, dst, sport, dport, seq, flags, payload=b""):
    src_b, dst_b = socket.inet_aton(src), socket.inet_aton(dst)
    ip_header = bytes([0x45, 0]) + struct.pack(">H", 40 + len(payload)) + \
                b"\x00\x01\x00\x00\x40\x06\x00\x00" + src_b + dst_b
    tcp_header = struct.pack(">HHIIBBHHH", sport, dport, seq, 1, 0x50, flags, 8192, 0, 0)
    return b"\x00" * 12 + b"\x08\x00" + ip_header + tcp_header + payload
frames = [
    (0, tcp_frame("192.168.1.2", "8.8.8.8", 12345, 443, 1, 0x02)),
    (100, tcp_frame("192.168.1.2", "8.8.8.8", 12345, 443, 1, 0x02)),
    (20000, tcp_frame("8.8.8.8", "192.168.1.2", 443, 12345, 9000, 0x12)),
    (40000, tcp_frame("192.168.1.2", "8.8.8.8", 12345, 443, 2, 0x18,
                      client_hello("example.com"))),
    (3000000, tcp_frame("192.168.1.2", "8.8.8.8", 12345, 443, 1000, 0x18, b"more-client-data")),
]
with open(pcap_path, "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for usec, raw in frames:
        f.write(struct.pack("<IIII", 100, usec, len(raw), len(raw)))
        f.write(raw)
res = analyze(pcap_path)
st = res["streams"][0]
check("pcap analysis detects client/server from SYN",
      st["client"] == ("192.168.1.2", 12345) and st["server"] == ("8.8.8.8", 443))
check("pcap analysis separates exact adapter duplicates",
      res["duplicate_frames"] == 1 and st["packets"] == 4)
check("pcap analysis does not treat client data as server TLS response",
      st["sni"] == "example.com" and not st["server_data_after_ch"] and
      "TLS без ответа" in report(pcap_path))
check("analyze dump GUI button exists", hasattr(app, "analyze_dump_file"))
app._show_dump_report(pcap_path, "synthetic report")
check("dump report window displays analysis", app._report_text.get("1.0", "end").strip() ==
      "synthetic report")
app._report_text.winfo_toplevel().destroy()

# A low-volume target outside the default top 8 must remain discoverable.
import copy
many = dict(res)
many["streams"] = []
many["dns_names"] = {"185.71.64.171": "goodline.ru"}
for i in range(9):
    busy = copy.deepcopy(st)
    busy["server"] = (f"10.0.0.{i + 1}", 443)
    busy["sni"] = None
    busy["clienthello_ts"] = None
    busy["bytes_out"] = busy["bytes_in"] = 1000000 + i
    busy["payload_out"] = busy["payload_in"] = 1000000 + i
    many["streams"].append(busy)
small = copy.deepcopy(st)
small["server"] = ("185.71.64.171", 443)
small["sni"] = None
small["clienthello_ts"] = None
small["bytes_out"] = small["bytes_in"] = 100
small["payload_out"] = small["payload_in"] = 100
small["retrans_out"] = 7
many["streams"].append(small)
default_text = format_report(pcap_path, many)
filtered_text = format_report(pcap_path, many, query="GoOdLiNe.Ru")
ip_text = format_report(pcap_path, many, query="185.71.64.171")
all_text = format_report(pcap_path, many, show_all=True)
check("default dump report keeps top 8 and hides small target",
      "185.71.64.171" not in default_text and "Показано потоков: 8 из 10" in default_text)
check("site filter searches beyond top 8 with full TCP evidence",
      "185.71.64.171:443 (goodline.ru)" in filtered_text and
      "повторы ↑7" in filtered_text and "Показано потоков: 1 из 10" in filtered_text)
check("IP filter works without captured SNI", "185.71.64.171:443" in ip_text)
check("show all reveals small target outside top 8",
      "185.71.64.171:443" in all_text and "Показано потоков: 10 из 10" in all_text)
check("empty filter has a useful no-match message",
      "Совпадений не найдено" in format_report(pcap_path, many, query="missing.test"))

app._show_dump_report(pcap_path, analysis=res)
app.update()
check("dump report has site/IP filter and show-all controls",
      hasattr(app, "_report_query") and hasattr(app, "_report_filter_btn") and
      hasattr(app, "_report_show_all_btn"))
check("dump report has Copy and Save controls",
      hasattr(app, "_report_copy_btn") and hasattr(app, "_report_save_btn"))
app._report_query.set("EXAMPLE.COM")
app._refresh_dump_report()
check("report GUI filter reuses analysis and finds stream",
      "8.8.8.8:443 (example.com)" in app._report_text.get("1.0", "end"))
displayed_report = app._report_text.get("1.0", "end-1c")
app._report_copy_btn.invoke()
check("Copy uses exactly the currently filtered report",
      app._report_text.winfo_toplevel().clipboard_get() == displayed_report)
save_target = os.path.join(tempfile.mkdtemp(), "filtered-report.txt")
save_dialog_kwargs = {}
old_save_dialog = tcpshark.app.filedialog.asksaveasfilename
try:
    def fake_save_dialog(**kwargs):
        save_dialog_kwargs.update(kwargs)
        return save_target
    tcpshark.app.filedialog.asksaveasfilename = fake_save_dialog
    app._report_save_btn.invoke()
finally:
    tcpshark.app.filedialog.asksaveasfilename = old_save_dialog
with open(save_target, "r", encoding="utf-8-sig") as saved_report:
    saved_text = saved_report.read()
check("Save writes exactly the displayed report as readable UTF-8",
      saved_text == displayed_report + "\n" and
      save_dialog_kwargs.get("initialfile") == "synthetic_report.txt")
app._show_all_dump_report()
check("report GUI show-all clears filter",
      not app._report_query.get() and "Все соединения" in app._report_text.get("1.0", "end"))
app._report_text.winfo_toplevel().destroy()

# ---- 17b. Phase B known-truth TCP/TLS, ACK timing and timeline captures
def phase_b_frame(src, dst, sport, dport, seq, flags, payload=b"", ack=1):
    src_b, dst_b = socket.inet_aton(src), socket.inet_aton(dst)
    ip_header = bytes([0x45, 0]) + struct.pack(">H", 40 + len(payload)) + \
                b"\x00\x01\x00\x00\x40\x06\x00\x00" + src_b + dst_b
    tcp_header = struct.pack(">HHIIBBHHH", sport, dport, seq, ack,
                             0x50, flags, 8192, 0, 0)
    return b"\x00" * 12 + b"\x08\x00" + ip_header + tcp_header + payload


def write_phase_b_capture(frames):
    path = os.path.join(tempfile.mkdtemp(), "phase-b.pcap")
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for usec, raw in frames:
            sec = 100 + usec // 1000000
            f.write(struct.pack("<IIII", sec, usec % 1000000, len(raw), len(raw)))
            f.write(raw)
    return path


def pb_client(seq, payload=b"", flags=0x18, ack=1):
    return phase_b_frame("192.168.10.2", "93.184.216.34", 23456, 443,
                         seq, flags, payload, ack)


def pb_server(seq, payload=b"", flags=0x18, ack=1):
    return phase_b_frame("93.184.216.34", "192.168.10.2", 443, 23456,
                         seq, flags, payload, ack)


# The second and third TCP segments arrive before the first. Reassembly must
# still recover SNI, and a later server segment must count as a TLS response.
hello = client_hello("split.example")
cut1, cut2 = 7, 31
split_capture = write_phase_b_capture([
    (0, pb_client(5000 + cut1, hello[cut1:cut2])),
    (10000, pb_client(5000 + cut2, hello[cut2:])),
    (20000, pb_client(5000, hello[:cut1])),
    (30000, pb_server(9000, b"server-response")),
])
split_res = analyze(split_capture)
split_st = split_res["streams"][0]
check("mid-stream roles use the TLS server port",
      split_st["client"] == ("192.168.10.2", 23456) and
      split_st["server"] == ("93.184.216.34", 443))
check("split out-of-order TLS ClientHello is reassembled",
      split_st["sni"] == "split.example" and split_st["clienthello_ts"] is not None)
check("server data after reassembled ClientHello is detected",
      split_st["server_data_after_ch"] and "TLS без ответа" not in report(split_capture))

# Two TLS records share one TCP payload; the ClientHello is not at offset zero.
prefix_record = b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00"
coalesced_capture = write_phase_b_capture([
    (0, pb_client(7000, prefix_record + client_hello("coalesced.example"))),
])
coalesced_st = analyze(coalesced_capture)["streams"][0]
check("coalesced TLS records reveal a non-zero-offset ClientHello",
      coalesced_st["sni"] == "coalesced.example", repr(coalesced_st["sni"]))

# Out-of-order new data is not a retransmission. Partial and exact overlaps are.
retrans_capture = write_phase_b_capture([
    (0, pb_client(110, b"second")),
    (10000, pb_client(100, b"first!")),
    (20000, pb_client(102, b"rst!")),
    (30000, pb_client(100, b"first!")),
])
retrans_st = analyze(retrans_capture)["streams"][0]
check("out-of-order new TCP ranges are not retransmissions",
      retrans_st["payload_segments_out"] == 4 and retrans_st["retrans_out"] == 2,
      repr((retrans_st["payload_segments_out"], retrans_st["retrans_out"])))
retrans_text = report(retrans_capture)
check("retransmission rates include explicit segment denominators",
      "повторы ↑2/4 (50.0%) ↓0/0 (0.0%)" in retrans_text and
      "Повторы TCP: ↑2/4 (50.0%)" in retrans_text)

# Known one-way data-to-ACK delays: out = 10/30/200 ms, in = 40/60 ms.
latency_capture = write_phase_b_capture([
    (0, pb_client(1, flags=0x02)),
    (10000, pb_server(9000, flags=0x12, ack=2)),
    (100000, pb_client(100, b"a" * 10)),
    (110000, pb_server(9001, flags=0x10, ack=110)),
    (150000, pb_server(500, b"b" * 20)),
    (190000, pb_client(110, flags=0x10, ack=520)),
    (200000, pb_client(200, b"c" * 10)),
    (230000, pb_server(9001, flags=0x10, ack=210)),
    (300000, pb_client(300, b"d" * 10)),
    (400000, pb_server(600, b"e" * 20)),
    (460000, pb_client(310, flags=0x10, ack=620)),
    (500000, pb_server(9001, flags=0x10, ack=310)),
])
latency_res = analyze(latency_capture)
latency_st = latency_res["streams"][0]
ack_out = latency_st["ack_stats_out"]
ack_in = latency_st["ack_stats_in"]
check("client data-to-ACK median/p95/max and sample count",
      ack_out["count"] == 3 and round(ack_out["median"], 6) == 30.0 and
      round(ack_out["p95"], 6) == 200.0 and round(ack_out["max"], 6) == 200.0,
      repr(ack_out))
check("server data-to-ACK median/p95/max and sample count",
      ack_in["count"] == 2 and round(ack_in["median"], 6) == 50.0 and
      round(ack_in["p95"], 6) == 60.0 and round(ack_in["max"], 6) == 60.0,
      repr(ack_in))
latency_text = report(latency_capture)
check("report shows bidirectional ACK timing and separate connect timing",
      "ACK ↑30/200/200 мс (n=3)" in latency_text and
      "ACK ↓50/60/60 мс (n=2)" in latency_text and "connect 10 мс" in latency_text)

# Three capture-wide windows: two full 5 s buckets and one final 2 s bucket.
# 62,500 bytes fit the IPv4 packet limit and give round known rates.
timeline_capture = write_phase_b_capture([
    (0, pb_client(1000, b"x" * 62500)),
    (6000000, pb_server(5000, b"y" * 62500)),
    (6100000, pb_server(67500, b"y" * 62500)),
    (12000000, pb_client(1000, b"x" * 62500)),
    (12000000, pb_server(6000, flags=0x14)),
    (12000000, pb_client(2000, flags=0x11)),
])
timeline_res = analyze(timeline_capture)
check("timeline has two full windows and one final partial window",
      len(timeline_res["timeline"]) == 3 and
      [b["duration"] for b in timeline_res["timeline"]] == [5.0, 5.0, 2.0],
      repr(timeline_res["timeline"]))
timeline_text = report(timeline_capture)
check("timeline reports known throughput in both directions",
      "0–5 с: ↑0.10 ↓0.00 Мбит/с" in timeline_text and
      "5–10 с: ↑0.00 ↓0.20 Мбит/с" in timeline_text)
check("final timeline window keeps retrans/RST/FIN evidence",
      "10–12 с: ↑0.25 ↓0.00 Мбит/с; повторы ↑1 ↓0; RST 1; FIN 1" in timeline_text,
      timeline_text)

# ---- 17c. Ethernet padding must not become TCP payload (real ExitLag regression)
padding_capture = write_phase_b_capture([
    (0, pb_server(9000, flags=0x10) + b"\x00" * 6),
    (10000, pb_server(9000, flags=0x10) + b"\x00" * 6),
])
padding_st = analyze(padding_capture)["streams"][0]
check("padded pure ACKs create no payload segments or fake retransmissions",
      padding_st["payload_in"] == 0 and padding_st["payload_segments_in"] == 0 and
      padding_st["retrans_in"] == 0 and padding_st["packets"] == 2,
      repr(padding_st))
padded_tls_capture = write_phase_b_capture([
    (0, pb_client(5000, client_hello("padded.example")) + b"\x00" * 6),
])
padded_tls_st = analyze(padded_tls_capture)["streams"][0]
check("IPv4 length trimming preserves real TLS payload after padding",
      padded_tls_st["sni"] == "padded.example" and
      padded_tls_st["payload_segments_out"] == 1 and padded_tls_st["retrans_out"] == 0)

# ---- 17d. iperf live output, manual server and traceroute compatibility
check("iperf Clear, Save and manual server controls exist",
      hasattr(app, "iperf_clear_btn") and hasattr(app, "iperf_save_btn") and
      hasattr(app, "iperf_server_entry") and app.iperf_server_var.get() == "")
iperf_call = {}
find_iperf_calls = []
app._find_iperf = lambda: find_iperf_calls.append(True) or "iperf3"
app._iperf_supports_bidir = lambda exe: True
def fake_iperf_worker(args, mode, secs):
    iperf_call.update(args=args, mode=mode, secs=secs)
app._iperf_worker = fake_iperf_worker
app.iperf_run()
check("empty iperf server blocks the test before executable lookup",
      not iperf_call and not find_iperf_calls and app.iperf_thread is None and
      not hasattr(app, "IPERF_SERVER"))
app.iperf_t_var.set("10")
app.iperf_dir_var.set("Входящая ▼ (скачивание)")
app.iperf_server_var.set("  192.0.2.10  ")
app.iperf_run()
app.iperf_thread.join(timeout=2)
check("iperf uses the manually entered unsaved server and 60-second reports",
      iperf_call["secs"] == 10 and iperf_call["mode"] == "in" and
      iperf_call["args"][iperf_call["args"].index("-c") + 1] == "192.0.2.10" and
      "-i60" in iperf_call["args"] and "--forceflush" in iperf_call["args"] and
      "-R" in iperf_call["args"], repr(iperf_call))

# Both directions must run in order, and the status clock must actually move.
iperf_runs = []
def fake_iperf_exec(args):
    iperf_runs.append(args)
    return 0
app._iperf_exec = fake_iperf_exec
tcpshark.App._iperf_worker(app, ["iperf3", "-t5", "--forceflush"], "bidir", 5)
app.update()
check("bidirectional iperf keeps sequential reverse then upload phases",
      len(iperf_runs) == 2 and iperf_runs[0][-1] == "-R" and
      iperf_runs[1][-1] != "-R" and app.iperf_phase_text == "Тест 2/2: ▲ исходящая")

# One raw chunk containing many stream rows must produce one GUI callback.
read_fd, write_fd = os.pipe()
os.write(write_fd, b"stream-one\nstream-two\npartial-tail")
os.close(write_fd)
class FakeRawProcess:
    def __init__(self):
        self.stdout = os.fdopen(read_fd, "rb", buffering=0)
    def wait(self):
        self.stdout.close()
        return 0
iperf_say_calls = []
old_iperf_say = app._iperf_say
old_iperf_popen = tcpshark.app.subprocess.Popen
try:
    app._iperf_say = lambda text, mark="": iperf_say_calls.append(text)
    tcpshark.app.subprocess.Popen = lambda *args, **kwargs: FakeRawProcess()
    raw_exec_result = tcpshark.App._iperf_exec(app, ["iperf3", "test"])
finally:
    app._iperf_say = old_iperf_say
    tcpshark.app.subprocess.Popen = old_iperf_popen
check("iperf raw chunks are split into lines but batched for the GUI",
      raw_exec_result == 0 and iperf_say_calls[1] == "stream-one\nstream-two" and
      iperf_say_calls[2] == "partial-tail", repr(iperf_say_calls))

app.iperf_phase_text = "▼ входящая"
app._iperf_set_ui(True, mode="in", total_secs=10)
app.update()
clock_first = app.iperf_status.get()
time.sleep(1.1)
app.update()
clock_second = app.iperf_status.get()
check("iperf remaining-time status updates while the test runs",
      clock_first != clock_second and "прошло" in clock_second and
      "осталось" in clock_second, repr((clock_first, clock_second)))
app._iperf_set_ui(False)
app.update()
check("iperf countdown cancels cleanly on completion",
      not app.iperf_running and app.iperf_timer is None and not app.iperf_status.get())
app._iperf_set_ui(True, mode="in", total_secs=1)
app.update()
time.sleep(1.2)
app.update()
check("iperf shows connection cleanup after transfer time reaches zero",
      "завершение соединений" in app.iperf_status.get(), app.iperf_status.get())
app._iperf_set_ui(False)
app.update()

app._iperf_say("final iperf summary")
app.update()
iperf_visible = app._text_of(app.iperf_text)
iperf_save_target = os.path.join(tempfile.mkdtemp(), "iperf-result.txt")
old_iperf_save_dialog = tcpshark.app.filedialog.asksaveasfilename
try:
    tcpshark.app.filedialog.asksaveasfilename = lambda **kwargs: iperf_save_target
    app.iperf_save()
finally:
    tcpshark.app.filedialog.asksaveasfilename = old_iperf_save_dialog
with open(iperf_save_target, "r", encoding="utf-8-sig") as saved_iperf:
    iperf_saved_text = saved_iperf.read()
check("iperf Save writes the visible log including the final result",
      iperf_saved_text == iperf_visible + "\n" and
      "final iperf summary" in iperf_saved_text)
app.iperf_clear()
check("iperf Clear empties the log without restarting the app",
      app._text_of(app.iperf_text) == "")

from tcpshark import trace as trace_mod
check("traceroute uses WinMTR-compatible statistics defaults",
      trace_mod.TRACE_PAYLOAD_SIZE == 64 and trace_mod.TRACE_INTERVAL == 1.0 and
      trace_mod.TRACE_TIMEOUT_MS == 5000 and trace_mod.TRACE_DONT_FRAGMENT)
icmp_options = {}
class FakeIcmpApi:
    def IcmpCreateFile(self):
        return 1
    def IcmpSendEcho(self, handle, addr, payload, size, options, reply, reply_size, timeout):
        icmp_options.update(size=size, flags=options._obj.Flags, timeout=timeout)
        answer = trace_mod.ICMP_ECHO_REPLY(
            Address=struct.unpack("<I", socket.inet_aton("127.0.0.1"))[0],
            Status=trace_mod.IP_SUCCESS, RoundTripTime=7)
        ctypes.memmove(reply, bytes(answer), ctypes.sizeof(answer))
        return 1
    def IcmpCloseHandle(self, handle):
        return True
old_icmp_api = trace_mod.icmp_api
try:
    trace_mod.icmp_api = lambda: FakeIcmpApi()
    fake_ping = trace_mod.icmp_ping("127.0.0.1", 1, timeout_ms=5000,
                                    payload_size=64, dont_fragment=True)
finally:
    trace_mod.icmp_api = old_icmp_api
check("ICMP probe applies payload size, DF and timeout to the Windows API",
      fake_ping == ("127.0.0.1", 7.0) and
      icmp_options == {"size": 64, "flags": 2, "timeout": 5000}, repr(icmp_options))

# Normal discovery: TTL 3 is silent and the destination answers at TTL 4.
trace_probe = trace_mod.TracerThread(["4.4.4.4"])
trace_probe._resolve_host = lambda hop, ip: None
stats_probe_calls = []
stats_lock = threading.Lock()
old_trace_ping = trace_mod.icmp_ping
try:
    def fake_trace_ping(ip, ttl, timeout_ms=800, payload_size=14, dont_fragment=False):
        if timeout_ms == trace_mod.TRACE_TIMEOUT_MS:
            with stats_lock:
                stats_probe_calls.append((ttl, payload_size, dont_fragment))
                if len({call[0] for call in stats_probe_calls}) == 4:
                    trace_probe.stop_flag = True
            return None, None
        answers = {1: "10.0.0.1", 2: "10.0.0.2", 4: "4.4.4.4", 5: "5.5.5.5"}
        return answers.get(ttl), 1.0 if ttl in answers else None
    trace_mod.icmp_ping = fake_trace_ping
    trace_probe._work("4.4.4.4")
finally:
    trace_mod.icmp_ping = old_trace_ping
trace_snapshot, trace_done = trace_probe.snapshot()
trace_rows = trace_mod.TracerThread.fmt_rows(trace_snapshot, trace_done)
check("normal trace stops at destination and keeps silent gaps",
      [row[1] for row in trace_rows] == [1, 2, 3, 4] and
      trace_rows[2][2] == "Нет ответа" and trace_rows[2][4] == 100.0,
      repr(trace_rows))
check("statistics probes all use the WinMTR-compatible payload and DF",
      {call[0] for call in stats_probe_calls} == {1, 2, 3, 4} and
      all(size == 64 and df for _, size, df in stats_probe_calls),
      repr(stats_probe_calls))
trace_report_with_gap = trace_mod.build_report_text(trace_snapshot, trace_done, time.time())
check("traceroute report records settings and the silent hop",
      "ICMP 64 байта" in trace_report_with_gap and "таймаут 5000 мс" in
      trace_report_with_gap and "Нет ответа" in trace_report_with_gap)

# A silent destination must not truncate the route. TTL 5 starts answering
# only during statistics, proving that trailing silent hops stay under test.
tail_probe = trace_mod.TracerThread(["203.0.113.8"])
tail_probe._resolve_host = lambda hop, ip: None
tail_stats = set()
tail_lock = threading.Lock()
try:
    def fake_tail_ping(ip, ttl, timeout_ms=800, payload_size=14, dont_fragment=False):
        if timeout_ms == trace_mod.TRACE_TIMEOUT_MS:
            with tail_lock:
                tail_stats.add(ttl)
                if len(tail_stats) == 30:
                    tail_probe.stop_flag = True
            if ttl == 5:
                return "198.51.100.5", 2.0
            return None, None
        answers = {1: "192.0.2.1", 2: "192.0.2.2"}
        return answers.get(ttl), 1.0 if ttl in answers else None
    trace_mod.icmp_ping = fake_tail_ping
    tail_probe._work("203.0.113.8")
finally:
    trace_mod.icmp_ping = old_trace_ping
tail_snapshot, tail_done = tail_probe.snapshot()
tail_rows = trace_mod.TracerThread.fmt_rows(tail_snapshot, tail_done)
check("silent destination keeps all trailing hops through TTL 30",
      [row[1] for row in tail_rows] == list(range(1, 31)) and
      tail_stats == set(range(1, 31)) and tail_rows[2][4] == 100.0,
      repr(tail_rows))
check("a trailing silent hop appears when it starts answering later",
      tail_rows[4][3] == "198.51.100.5" and tail_rows[4][4] == 0.0,
      repr(tail_rows[4]))

# ---- 18. server check against a real local TCP listener
from tcpshark.servercheck import check_server, format_server_report
listener = socket.socket()
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
listener.listen(3)
test_port = listener.getsockname()[1]
def accept_checks():
    for _ in range(3):
        try:
            conn, _ = listener.accept()
            conn.close()
        except OSError:
            break
accept_thread = threading.Thread(target=accept_checks, daemon=True)
accept_thread.start()
srv = check_server("127.0.0.1", test_port, use_tls=False, attempts=3, timeout=1)
listener.close()
accept_thread.join(timeout=2)
check("server check: DNS bypass, ping and repeated TCP success",
      srv["ip"] == "127.0.0.1" and len(srv["tcp_times"]) == 3 and
      srv["failure_stage"] is None, repr(srv))
check("server report states reachable service", "сервис доступен" in format_server_report(srv))
closed = socket.socket()
closed.bind(("127.0.0.1", 0))
closed_port = closed.getsockname()[1]
closed.close()
srv_bad = check_server("127.0.0.1", closed_port, use_tls=False, attempts=1, timeout=0.2)
check("server check identifies TCP failure stage", srv_bad["failure_stage"] == "TCP",
      repr(srv_bad))

check("server GUI control exists", hasattr(app, "run_server_check"))
app.destroy()

# ---- 12. python -m tcpshark entry imports cleanly
import subprocess
r = subprocess.run([sys.executable, "-c", "import tcpshark; print(tcpshark.VERSION)"],
                   capture_output=True, text=True, timeout=30,
                   cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
check("package imports standalone", r.returncode == 0 and tcpshark.VERSION in r.stdout,
      r.stderr[-300:])

print()
if FAILED:
    print("SMOKE FAILED:", ", ".join(FAILED))
    sys.exit(1)
print("SMOKE OK — all checks passed")
