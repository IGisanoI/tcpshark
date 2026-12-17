# -*- coding: utf-8 -*-
"""ICMP ping/traceroute (WinMTR-style) via IcmpSendEcho, plus reports."""
import ctypes
import ctypes.wintypes as wt
import socket
import struct
import threading
import time

IP_SUCCESS = 0
IP_REQ_TIMED_OUT = 11010
IP_TTL_EXPIRED_TRANSIT = 11013

# Statistics probes match WinMTR v0.92 for fair side-by-side comparisons.
TRACE_PAYLOAD_SIZE = 64
TRACE_INTERVAL = 1.0
TRACE_TIMEOUT_MS = 5000
TRACE_DONT_FRAGMENT = True

class IP_OPTION_INFORMATION(ctypes.Structure):
    _fields_ = [("Ttl", ctypes.c_ubyte), ("Tos", ctypes.c_ubyte),
                ("Flags", ctypes.c_ubyte), ("OptionsSize", ctypes.c_ubyte),
                ("OptionsData", ctypes.c_void_p)]

class ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [("Address", ctypes.c_uint32), ("Status", ctypes.c_uint32),
                ("RoundTripTime", ctypes.c_uint32), ("DataSize", ctypes.c_uint16),
                ("Reserved", ctypes.c_uint16), ("Data", ctypes.c_void_p),
                ("Options", ctypes.POINTER(IP_OPTION_INFORMATION))]

_icmp = None
def icmp_api():
    global _icmp
    if _icmp is None:
        i = ctypes.windll.iphlpapi
        i.IcmpCreateFile.restype = wt.HANDLE
        i.IcmpCloseHandle.argtypes = [wt.HANDLE]
        i.IcmpSendEcho.argtypes = [wt.HANDLE, ctypes.c_uint32, ctypes.c_char_p,
                                   ctypes.c_ushort, ctypes.POINTER(IP_OPTION_INFORMATION),
                                   ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32]
        _icmp = i
    return _icmp

def icmp_ping(ip, ttl, timeout_ms=800, payload_size=14, dont_fragment=False):
    """Returns (responder_ip or None, rtt_ms or None). Uses raw IP u32."""
    i = icmp_api()
    h = i.IcmpCreateFile()
    if not h:
        return None, None
    try:
        base_payload = b"tcpshark-trace"
        payload = (base_payload * (max(1, payload_size) // len(base_payload) + 1))[:payload_size]
        opt = IP_OPTION_INFORMATION(Ttl=ttl, Flags=0x02 if dont_fragment else 0)
        reply = (ctypes.c_char * (ctypes.sizeof(ICMP_ECHO_REPLY) + len(payload) + 8))()
        addr = struct.unpack("<I", socket.inet_aton(ip))[0]
        n = i.IcmpSendEcho(h, addr, payload, len(payload), ctypes.byref(opt),
                           reply, ctypes.sizeof(reply), timeout_ms)
        if n > 0:
            r = ICMP_ECHO_REPLY.from_buffer_copy(reply[:ctypes.sizeof(ICMP_ECHO_REPLY)])
            rip = socket.inet_ntoa(struct.pack("<I", r.Address))
            # rtt to intermediate routers (TTL expired in transit) is valid too
            if r.Status in (IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT):
                return rip, float(r.RoundTripTime)
        return None, None
    finally:
        i.IcmpCloseHandle(h)
class TracerThread(threading.Thread):
    """Continuous traceroute with per-hop statistics (WinMTR-style)."""
    MAX_TARGETS = 4

    def __init__(self, targets):
        super().__init__(daemon=True)
        # dedupe, drop loopback/link-local (nothing to trace there)
        uniq = []
        for t in targets or []:
            t = (t or "").strip()
            if not t or t.lower() in (u.lower() for u in uniq):
                continue
            if t.startswith(("127.", "0.0.0.0", "169.254.")) or t in ("::1", "[::1]"):
                continue
            uniq.append(t)
        self.targets = uniq[:self.MAX_TARGETS]
        self.stop_flag = False
        self.error = None
        self.lock = threading.Lock()
        # target -> list of hop dicts
        self.results = {t: [] for t in self.targets}
        self.done = {t: False for t in self.targets}
        self.workers = []

    def run(self):
        for t in self.targets:
            w = threading.Thread(target=self._work, daemon=True, args=(t,))
            w.start()
            self.workers.append(w)
        for w in self.workers:
            w.join()

    def snapshot(self):
        with self.lock:
            out = {}
            for t, hops in self.results.items():
                out[t] = [dict(h) for h in hops]
            return out, dict(self.done)

    def _work(self, target):
        try:
            # пинг требует IP: домен резолвим один раз в начале
            if self._is_ip_str(target):
                dest_ip = target
            else:
                try:
                    dest_ip = socket.gethostbyname(target)
                except Exception as e:
                    self.error = f"не удалось определить адрес {target}: {e}"
                    return
            hops = []
            with self.lock:
                self.results[target] = hops
            # -- discovery pass: TTLs probe in small parallel batches
            #    (a burst of 30 at once trips router ICMP rate limits)
            prev_ip = None
            reached = False
            reached_ttl = None
            answered_ttls = set()
            for group_start in range(1, 31, 5):
                if self.stop_flag or reached:
                    break
                ttls = list(range(group_start, min(group_start + 5, 31)))
                results = {}

                def probe(ttl):
                    rip = rtt = None
                    for _ in range(2):
                        if self.stop_flag:
                            return
                        rip2, rtt2 = icmp_ping(
                            dest_ip, ttl=ttl, timeout_ms=600,
                            payload_size=TRACE_PAYLOAD_SIZE,
                            dont_fragment=TRACE_DONT_FRAGMENT)
                        if rip2:
                            rip, rtt = rip2, rtt2
                            break
                        time.sleep(0.1)
                    results[ttl] = (rip, rtt)

                probes = [threading.Thread(target=probe, daemon=True, args=(t,))
                          for t in ttls]
                for t in probes:
                    t.start()
                deadline = time.time() + 2.2
                while any(t.is_alive() for t in probes):
                    if time.time() > deadline:
                        break
                    time.sleep(0.05)
                for ttl in ttls:
                    rip, rtt = results.get(ttl, (None, None))
                    if rip is None:
                        continue
                    answered_ttls.add(ttl)
                    if rip == dest_ip:
                        reached = True
                        reached_ttl = ttl if reached_ttl is None else min(reached_ttl, ttl)
                    if rip == prev_ip:      # same router answers for several TTLs
                        continue
                    with self.lock:
                        hops.append({"ttl": ttl, "ip": rip, "host": None,
                                     "sent": 1, "recv": 1, "min": rtt, "max": rtt or 0.0,
                                     "sum": rtt or 0.0, "last": rtt})
                    prev_ip = rip
                if reached:
                    break

            # Keep every silent TTL, including the tail after the last answer.
            # If the destination itself blocks ICMP, keep watching through TTL 30.
            # Duplicate answers from one router remain deduplicated.
            last_ttl = reached_ttl if reached else 30
            by_ttl = {hop["ttl"]: hop for hop in hops}
            complete_hops = []
            for ttl in range(1, last_ttl + 1):
                if ttl in by_ttl:
                    complete_hops.append(by_ttl[ttl])
                elif ttl not in answered_ttls:
                    complete_hops.append({
                        "ttl": ttl, "ip": None, "host": None,
                        "sent": 0, "recv": 0, "min": None,
                        "max": 0.0, "sum": 0.0, "last": None,
                    })
            hops[:] = complete_hops

            # -- stats pass: each hop is pinged concurrently in its own loop.
            # Timing matches WinMTR: one second from start to start on success;
            # a timed-out probe starts the next attempt immediately.
            def stat_loop(hop):
                while not self.stop_flag:
                    probe_started = time.monotonic()
                    rip, rtt = icmp_ping(
                        dest_ip, ttl=hop["ttl"], timeout_ms=TRACE_TIMEOUT_MS,
                        payload_size=TRACE_PAYLOAD_SIZE,
                        dont_fragment=TRACE_DONT_FRAGMENT)
                    need_resolve = False
                    with self.lock:
                        hop["sent"] += 1
                        if rip:
                            hop["recv"] += 1
                            hop["ip"] = rip
                            if rtt is not None:
                                hop["last"] = rtt
                                hop["sum"] += rtt
                                hop["min"] = rtt if hop["min"] is None else min(hop["min"], rtt)
                                hop["max"] = max(hop["max"], rtt)
                            if not hop["host"] and not hop.get("resolving"):
                                hop["resolving"] = True
                                need_resolve = True
                    if need_resolve:
                        threading.Thread(target=self._resolve_host, daemon=True,
                                         args=(hop, rip)).start()
                    delay = max(0.0, TRACE_INTERVAL - (time.monotonic() - probe_started))
                    if delay:
                        time.sleep(delay)
            for hop in hops:
                threading.Thread(target=stat_loop, daemon=True, args=(hop,)).start()
            while not self.stop_flag:
                time.sleep(0.2)
        except Exception as e:
            self.error = f"трассировка {target}: {e}"
        finally:
            with self.lock:
                self.done[target] = True

    @staticmethod
    def _is_ip_str(s):
        try:
            socket.inet_aton(s)
            return True
        except OSError:
            return False

    def _resolve_host(self, hop, ip):
        try:
            name = socket.gethostbyaddr(ip)[0]
            with self.lock:
                hop["host"] = name
        except Exception:
            with self.lock:
                hop["host"] = None

    @staticmethod
    def fmt_rows(results, done):
        """Convert snapshot into table rows: (target, ttl, host, ip, loss%, sent, recv, best, avg, worst, last)."""
        rows = []
        for target, hops in results.items():
            for h in sorted(hops, key=lambda x: x["ttl"]):
                sent = h["sent"]; recv = h["recv"]
                loss = 100.0 * (sent - recv) / sent if sent else 0.0
                avg = h["sum"] / recv if recv else None
                rows.append((target, h["ttl"], h["host"] or ("Нет ответа" if not h["ip"] else ""),
                             h["ip"] or "*", loss, sent, recv,
                             h["min"], avg, h["max"] if recv else None, h["last"]))
            if not hops:
                rows.append((target, None, "", "нет ответа", 100.0, 0, 0, None, None, None, None))
        return rows

def build_report_text(results, done, started_at):
    lines = [f"TcpShark — отчёт трассировки   {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(started_at))}"]
    for target, hops in results.items():
        lines.append("")
        lines.append(f"Цель: {target}" + ("   [сбор завершён]" if done.get(target) else "   [сбор прерван]"))
        lines.append(f"Проверки: ICMP {TRACE_PAYLOAD_SIZE} байта, интервал {TRACE_INTERVAL:.1f} с, "
                     f"таймаут {TRACE_TIMEOUT_MS} мс, DF={'on' if TRACE_DONT_FRAGMENT else 'off'}")
        lines.append(f"{'Hop':>3}  {'Хост':35}  {'IP':16}  {'Потери':>7}  {'Отправлено':>10}  {'Принято':>8}  {'Лучший':>7}  {'Средний':>8}  {'Худший':>7}  {'Последний':>9}")
        for h in sorted(hops, key=lambda x: x["ttl"]):
            sent, recv = h["sent"], h["recv"]
            loss = 100.0 * (sent - recv) / sent if sent else 0.0
            avg = f"{h['sum']/recv:.0f}" if recv else "-"
            best = f"{h['min']:.0f}" if h["min"] is not None else "-"
            worst = f"{h['max']:.0f}" if recv else "-"
            last = f"{h['last']:.0f}" if h["last"] is not None else "-"
            host = h["host"] or ("Нет ответа" if not h["ip"] else "-")
            ip = h["ip"] or "*"
            lines.append(f"{h['ttl']:>3}  {host[:35]:35}  {ip:16}  {loss:>6.0f}%  {sent:>10}  {recv:>8}  {best:>7}  {avg:>8}  {worst:>7}  {last:>9}")
        if not hops:
            lines.append("  — трассировка не успела собрать путь")
    return "\n".join(lines)
