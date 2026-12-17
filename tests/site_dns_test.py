# -*- coding: utf-8 -*-
"""Controlled website/DNS regressions. Run: python tests/site_dns_test.py."""
import http.server
import os
import socket
import ssl
import struct
import sys
import tempfile
import threading
import zipfile
from tkinter import filedialog, font as tkfont

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import tcpshark
from tcpshark import dnscheck, environ, sitecheck
from tcpshark.dnscheck import DNSResult, configured_dns, query_a
from tcpshark.sitecheck import (DirectHTTPSConnection, SiteTarget, check_site,
                                fetch_page, parse_site_target)

FAILED = []


def check(name, condition, detail=""):
    print(f"[{'PASS' if condition else 'FAIL'}] {name}" +
          (f" — {detail}" if detail and not condition else ""))
    if not condition:
        FAILED.append(name)


# URL parsing keeps the resource, but rejects non-standard ports in the site UI.
target = parse_site_target("https://Example.COM/login?id=7#ignored")
check("full URL keeps path and query",
      target.host == "example.com" and target.resource == "/login?id=7" and
      target.port == 443 and target.url == "https://example.com/login?id=7",
      repr(target))
plain_http = parse_site_target("http://example.com/status")
check("HTTP URL selects port 80", plain_http.port == 80 and plain_http.scheme == "http")
try:
    parse_site_target("https://example.com:8443/private")
    bad_port_rejected = False
except ValueError:
    bad_port_rejected = True
check("unusual site port is sent to server checker", bad_port_rejected)


# Fake connected UDP DNS socket: known answers, no external network.
class FakeDNS:
    def __init__(self, mode):
        self.mode = mode
        self.query = None
        self.recv_count = 0

    def connect(self, address):
        self.address = address

    def send(self, query):
        self.query = query

    def settimeout(self, value):
        self.timeout = value

    def close(self):
        pass

    def recv(self, size):
        self.recv_count += 1
        if self.mode == "timeout":
            raise socket.timeout()
        txid = struct.unpack_from(">H", self.query, 0)[0]
        flags = {"a": 0x8180, "nx": 0x8183, "empty": 0x8180,
                 "servfail": 0x8182, "wrong_id": 0x8180}[self.mode]
        response_id = txid + 1 if self.mode == "wrong_id" and self.recv_count == 1 else txid
        answer_count = 1 if self.mode in ("a", "wrong_id") else 0
        message = struct.pack(">HHHHHH", response_id & 0xFFFF, flags, 1,
                              answer_count, 0, 0) + self.query[12:]
        if answer_count:
            message += (b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) +
                        socket.inet_aton("93.184.216.34"))
        return message


real_socket = socket.socket
mode = ["a"]
fakes = []


def dns_socket_factory(*args, **kwargs):
    fake = FakeDNS(mode[0])
    fakes.append(fake)
    return fake


dnscheck.socket.socket = dns_socket_factory
try:
    for test_mode, expected_kind, expected_answers in (
            ("a", "ok", {"93.184.216.34"}),
            ("nx", "nxdomain", set()),
            ("empty", "no_a", set()),
            ("servfail", "server", None),
            ("timeout", "timeout", None),
            ("wrong_id", "ok", {"93.184.216.34"})):
        mode[0] = test_mode
        result = query_a("example.com", "8.8.8.8", timeout=0.3)
        check(f"DNS state: {test_mode}",
              result.kind == expected_kind and result.answers == expected_answers,
              repr(result))
    stop = threading.Event()
    stop.set()
    mode[0] = "a"
    result = query_a("example.com", "8.8.8.8", stop_event=stop)
    check("DNS stop event is honoured", result.kind == "stopped", repr(result))
finally:
    dnscheck.socket.socket = real_socket

real_dns_config = environ.check_dns_config
environ.check_dns_config = lambda: [
    {"name": "Ethernet", "static": [], "dhcp": ["192.0.2.53"]},
    {"name": "VPN", "static": ["198.51.100.1"], "dhcp": []},
]
try:
    configured = configured_dns()
finally:
    environ.check_dns_config = real_dns_config
check("system DNS keeps adapter and source labels",
      ("Ethernet [DHCP]", "192.0.2.53") in configured and
      ("VPN [вручную]", "198.51.100.1") in configured, repr(configured))


# Real local HTTP server proves Host and the complete request resource.
class Handler(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):
        self.__class__.seen.append((self.path, self.headers.get("Host")))
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
port = server.server_address[1]
local_target = SiteTarget("http", "unit.test", port, "/exact/path?x=1",
                          f"http://unit.test:{port}/exact/path?x=1")
try:
    page = fetch_page(local_target, "127.0.0.1", timeout=2)
finally:
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)
check("local HTTP reaches exact path with URL Host",
      page["status"] == 200 and Handler.seen == [("/exact/path?x=1", "unit.test")],
      repr(Handler.seen))

# Redirect handling with known responses and normal ports.
real_http_once = sitecheck._http_once


def fake_http_once(current, ip, timeout):
    if current.resource == "/start":
        return {"url": current.url, "status": 302, "reason": "Found",
                "location": "/final?ok=1", "elapsed": 0.01}
    return {"url": current.url, "status": 200, "reason": "OK",
            "location": None, "elapsed": 0.02}


sitecheck._http_once = fake_http_once
try:
    redirected = fetch_page(parse_site_target("http://example.com/start"), "192.0.2.1")
finally:
    sitecheck._http_once = real_http_once
check("redirect chain and final URL are preserved",
      [r["status"] for r in redirected["chain"]] == [302, 200] and
      redirected["final_url"] == "http://example.com/final?ok=1", repr(redirected))


# SNI spy: direct IP connection must retain the domain for TLS.
class FakeSocket:
    def settimeout(self, value):
        pass

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class FakeTLS(FakeSocket):
    def version(self):
        return "TLSv1.3"


class FakeContext:
    def __init__(self, sni_seen):
        self.sni_seen = sni_seen
        self.check_hostname = True
        self.verify_mode = ssl.CERT_REQUIRED

    def wrap_socket(self, sock, server_hostname=None):
        self.sni_seen.append(server_hostname)
        return FakeTLS()


sni_seen = []
connect_seen = []
context = FakeContext(sni_seen)
real_create_connection = sitecheck.socket.create_connection
real_ssl_context = sitecheck.ssl.create_default_context
sitecheck.socket.create_connection = lambda address, *args, **kwargs: (
    connect_seen.append(address), FakeSocket())[1]
sitecheck.ssl.create_default_context = lambda: context
https_target = parse_site_target("https://sni.example/proof")
try:
    version, _ = sitecheck._tls_time(https_target, "192.0.2.10", timeout=1)
    direct = DirectHTTPSConnection(https_target, "192.0.2.11", 1, context)
    direct.connect()
    direct.close()
finally:
    sitecheck.socket.create_connection = real_create_connection
    sitecheck.ssl.create_default_context = real_ssl_context
check("TLS checks use the domain for SNI",
      sni_seen == ["sni.example", "sni.example"], repr(sni_seen))
check("TLS connects to the chosen IP addresses",
      connect_seen[:2] == [("192.0.2.10", 443), ("192.0.2.11", 443)],
      repr(connect_seen))


# Full site flow: every resolved IPv4 is checked, CDN difference stays factual.
flow_lines = []
flow_fetch = []
real_resolve = sitecheck.resolve_ipv4
real_ping = sitecheck.icmp_ping
real_tcp = sitecheck._tcp_time
real_tls = sitecheck._tls_time
real_fetch = sitecheck.fetch_page
real_query = sitecheck.query_a
real_sleep = sitecheck.time.sleep
sitecheck.resolve_ipv4 = lambda host: ["192.0.2.1", "192.0.2.2"]
sitecheck.icmp_ping = lambda ip, ttl, timeout_ms: (ip, 1.0)
sitecheck._tcp_time = lambda ip, port, timeout=5: 0.01
sitecheck._tls_time = lambda target, ip, timeout=8: ("TLSv1.3", 0.02)


def flow_fetch_page(target, ip, **kwargs):
    flow_fetch.append((target.resource, ip))
    return {"chain": [{"url": target.url, "status": 200, "reason": "OK",
                       "location": None, "elapsed": 0.03}],
            "final_url": target.url, "status": 200, "elapsed": 0.03}


def flow_query(name, server, **kwargs):
    answers = {"192.0.2.1", "192.0.2.2"}
    if server == "1.1.1.1":
        answers = {"203.0.113.8"}
    return DNSResult(answers, "", 1.0, "ok")


sitecheck.fetch_page = flow_fetch_page
sitecheck.query_a = flow_query
sitecheck.time.sleep = lambda seconds: None
try:
    flow = check_site("https://example.com/path?q=1",
                      lambda text, mark="": flow_lines.append((text, mark)))
finally:
    sitecheck.resolve_ipv4 = real_resolve
    sitecheck.icmp_ping = real_ping
    sitecheck._tcp_time = real_tcp
    sitecheck._tls_time = real_tls
    sitecheck.fetch_page = real_fetch
    sitecheck.query_a = real_query
    sitecheck.time.sleep = real_sleep
flow_text = "\n".join(text for text, _ in flow_lines)
check("site flow checks every returned IPv4 and keeps URL resource",
      flow["ips"] == ["192.0.2.1", "192.0.2.2"] and
      flow_fetch == [("/path?q=1", "192.0.2.1"), ("/path?q=1", "192.0.2.2")],
      repr(flow_fetch))
check("CDN DNS difference is not called proof of spoofing",
      "CDN тоже может давать разные адреса" in flow_text and
      "не итоговый вердикт" in flow_text, flow_text[-1000:])


# GUI report actions and escalation package.
tcpshark.messagebox.showinfo = lambda *args, **kwargs: None
error_dialogs = []
tcpshark.messagebox.showerror = lambda *args, **kwargs: error_dialogs.append(args)
tcpshark.App.check_npcap = lambda self: None
tcpshark.App.ensure_iperf = lambda self, quiet=False: None
tcpshark.App.refresh_table = lambda self: None
app = tcpshark.App()
app.withdraw()
app.update()
check("site and DNS report controls exist",
      hasattr(app, "copy_diagnostic_report") and hasattr(app, "save_diagnostic_report") and
      hasattr(app, "dns_stop") and hasattr(app, "dns_report_text"))

app.copy_diagnostic_report("clipboard-proof")
check("Copy writes the exact report to clipboard", app.clipboard_get() == "clipboard-proof")

save_path = os.path.join(tempfile.mkdtemp(), "site report.txt")
real_save_dialog = filedialog.asksaveasfilename
filedialog.asksaveasfilename = lambda **kwargs: save_path
try:
    app.save_diagnostic_report("первая строка\nвторая строка", "site.txt")
finally:
    filedialog.asksaveasfilename = real_save_dialog
with open(save_path, encoding="utf-8-sig") as saved:
    saved_text = saved.read()
check("Save writes readable UTF-8 report", saved_text == "первая строка\nвторая строка")

app_module = tcpshark.app
real_app_query = app_module.query_a
real_app_configured = app_module.configured_dns
real_custom = app._dns_custom_list
real_builtin = app.BUILTIN_DNS
app_module.configured_dns = lambda: [("Ethernet [DHCP]", "192.0.2.53")]
app_module.query_a = lambda name, server, **kwargs: DNSResult(
    {"203.0.113.9"} if server == "1.1.1.1" else {"192.0.2.1"}, "", 2.0, "ok")
app._dns_custom_list = lambda: []
app.BUILTIN_DNS = [("Google", "8.8.8.8"), ("Cloudflare", "1.1.1.1")]
try:
    app._dns_worker("example.com")
    app.update()
finally:
    app_module.query_a = real_app_query
    app_module.configured_dns = real_app_configured
    app._dns_custom_list = real_custom
    app.BUILTIN_DNS = real_builtin
check("DNS GUI report retains adapter labels and CDN note",
      "Ethernet [DHCP]" in app.dns_report_text and
      "ОТЛИЧАЕТСЯ от большинства; возможен CDN" in app.dns_report_text,
      app.dns_report_text)
check("DNS button returns after worker completion",
      app.dns_btn["text"] == "▶ Проверить" and str(app.dns_btn["state"]) == "normal",
      repr((app.dns_btn["text"], app.dns_btn["state"])))
note_text = "ОТЛИЧАЕТСЯ от большинства; возможен CDN"
note_width = int(app.dns_tree.column("note", "width"))
note_text_width = tkfont.nametofont("TkDefaultFont").measure(note_text)
check("DNS Note column fits the full common note and stretches",
      note_width >= note_text_width + 8 and int(app.dns_tree.column("note", "stretch")) == 1,
      repr((note_width, note_text_width, app.dns_tree.column("note", "stretch"))))

app.site_report_text = "site-proof"
app.server_report_text = "server-proof"
app.dns_report_text = "dns-proof"
zip_path = os.path.join(tempfile.mkdtemp(), "escalation.zip")
real_open_dialog = filedialog.askopenfilenames
real_save_dialog = filedialog.asksaveasfilename
filedialog.askopenfilenames = lambda **kwargs: []
filedialog.asksaveasfilename = lambda **kwargs: zip_path
try:
    app.collect_escalation()
finally:
    filedialog.askopenfilenames = real_open_dialog
    filedialog.asksaveasfilename = real_save_dialog
with zipfile.ZipFile(zip_path) as archive:
    names = set(archive.namelist())
    contents = {name: archive.read(name).decode("utf-8-sig") for name in names}
check("escalation includes latest site, server and DNS reports",
      {"website_check.txt", "server_check.txt", "dns_check.txt"} <= names and
      contents["website_check.txt"] == "site-proof" and
      contents["server_check.txt"] == "server-proof" and
      contents["dns_check.txt"] == "dns-proof", repr(names))
check("no GUI error dialogs during report tests", not error_dialogs, repr(error_dialogs))

app.check_stop.clear()
app.dns_stop.clear()
app.on_close()
check("closing app signals site and DNS workers to stop",
      app.check_stop.is_set() and app.dns_stop.is_set())

if FAILED:
    print(f"\nSITE/DNS TEST FAILED: {len(FAILED)}: {FAILED}")
    sys.exit(1)
print("\nSITE/DNS OK — all controlled checks passed")
