# -*- coding: utf-8 -*-
"""Live capture thread: BPF filters, per-adapter pumps, manual pcap writing."""
import ctypes
import ctypes.wintypes as wt
import socket
import struct
import threading
import time

from . import npcap
from .npcap import list_devices, pcap_pkthdr
from .conntab import get_tcp_connections, AF_INET
from .packet import normalize_frame

def build_process_bpf(pid):
    """BPF covering all current TCP connections and UDP endpoints of a process."""
    parts = []
    for c in get_tcp_connections():
        if c["pid"] != pid:
            continue
        raddr, rport = c["remote"].rsplit(":", 1)
        laddr, lport = c["local"].rsplit(":", 1)
        if raddr in ("0.0.0.0", "*"):
            continue
        parts.append(f"(host {raddr} and port {rport} and port {lport})")
    for la, lp in get_udp_endpoints(pid):
        parts.append(f"(host {la} and udp port {lp})")
    if not parts:
        return None
    return "(" + " or ".join(parts) + ")"

def get_udp_endpoints(pid):
    """[(local ip, local port)] bound by a process (UDP has no connections)."""
    iphlpapi = ctypes.windll.iphlpapi
    UDP_TABLE_OWNER_PID = 1
    size = wt.DWORD(0)
    if iphlpapi.GetExtendedUdpTable(None, ctypes.byref(size), False, AF_INET,
                                    UDP_TABLE_OWNER_PID, 0) != 0 and size.value == 0:
        return []
    buf = ctypes.create_string_buffer(size.value)
    if iphlpapi.GetExtendedUdpTable(buf, ctypes.byref(size), False, AF_INET,
                                    UDP_TABLE_OWNER_PID, 0) != 0:
        return []
    (n,) = struct.unpack_from("<I", buf, 0)
    # row: dwLocalAddr, dwLocalPort, dwOwningPid (12 bytes).
    # Use size.value (bytes written by the API), not len(buf): the first
    # call's size may be stale by the time the second call completes.
    stride = 12
    if n:
        guess = (size.value - 4) // n
        if 12 <= guess <= 64:
            stride = guess
    n = min(n, max(0, (size.value - 4) // stride))
    out = []
    for i in range(n):
        la, lp, p = struct.unpack_from("<3I", buf, 4 + i * stride)
        if p == pid:
            out.append((socket.inet_ntoa(struct.pack("<I", la)),
                        (lp >> 8) | ((lp & 0xFF) << 8)))
    return out
class CaptureThread(threading.Thread):
    """Sniff packets and report every failure to the owner of the thread."""
    def __init__(self, bpf, out_path, on_packet=None, write_dump=True, remote_ip=None,
                 track_pid=None, all_devices=False, on_error=None, on_warning=None):
        super().__init__(daemon=True)
        self.bpf = bpf.encode()
        self.out_path = out_path
        self.remote_ip = remote_ip
        self.on_packet = on_packet
        self.write_dump = write_dump
        self.track_pid = track_pid   # re-apply filter as the process opens new connections
        self.all_devices = all_devices
        self.on_error = on_error
        self.on_warning = on_warning
        self.stop_flag = False
        self.error = None
        self.errors = []
        self.warnings = []
        self.packets = 0
        self.state = "created"       # created/starting/running/stopped/failed
        self._wpcap = None
        self._message_lock = threading.Lock()

    def _notify(self, callback, message):
        if callback:
            try:
                callback(message)
            except Exception:
                pass

    def _fail(self, message):
        with self._message_lock:
            if message not in self.errors:
                self.errors.append(message)
            self.error = "; ".join(self.errors)
        self.state = "failed"
        self.stop_flag = True
        self._notify(self.on_error, message)

    def _warn(self, message):
        with self._message_lock:
            if message in self.warnings:
                return
            self.warnings.append(message)
        self._notify(self.on_warning, message)

    def _pcap_error(self, handle):
        try:
            value = self._wpcap.pcap_geterr(handle)
            return value.decode(errors="replace") if value else "неизвестная ошибка Npcap"
        except Exception as e:
            return f"не удалось получить текст ошибки Npcap: {e}"

    def _resolve_devices(self):
        """Devices to capture on. Loopback traffic only flows through
        NPF_Loopback; external traffic may flow through any adapter
        (physical NIC, VPN TUN, ...), so we listen on all of them."""
        devs = list_devices()
        loop = [d for d in devs if "Loopback" in d]
        phys = [d for d in devs if "Loopback" not in d]
        if self.remote_ip:
            use_loop = self.remote_ip.startswith("127.")
        elif self.track_pid:
            use_loop = any(c["pid"] == self.track_pid and
                           c["remote"].rsplit(":", 1)[0].startswith("127.")
                           for c in get_tcp_connections())
        else:
            use_loop = self.all_devices
        result = list(phys)
        if use_loop and loop:
            result.append(loop[0])
        return result

    def run(self):
        self.state = "starting"
        self._wpcap = npcap.WPCAP   # live: load_wpcap() runs after import time
        if not self._wpcap:
            self._fail("Npcap не загружен. Захват невозможен.")
            return
        errbuf = (ctypes.c_char * 256)()
        handles = []
        dumper = None
        try:
            devices = self._resolve_devices()
            if not devices:
                self._fail("Не найден сетевой адаптер для захвата.")
                return
            for dev in devices:
                h = self._wpcap.pcap_open_live(dev.encode(), 65535, 1, 1000, errbuf)
                if not h:
                    self._warn(f"pcap_open_live ({dev}): "
                               f"{errbuf.value.decode(errors='replace')}")
                    continue
                linktype = self._wpcap.pcap_datalink(h)
                prog = (ctypes.c_ushort * 8)()  # bpf_program header space
                if self._wpcap.pcap_compile(h, prog, self.bpf, 1, 0) != 0:
                    self._warn(f"pcap_compile ({dev}): {self._pcap_error(h)}")
                    self._wpcap.pcap_close(h)
                    continue
                if self._wpcap.pcap_setfilter(h, prog) != 0:
                    self._warn(f"pcap_setfilter ({dev}): {self._pcap_error(h)}")
                    self._wpcap.pcap_close(h)
                    continue
                handles.append((h, prog, linktype))
            if not handles:
                self._fail("Не удалось запустить захват ни на одном адаптере.")
                return
            if self.write_dump:
                # pcap_dump_open uses ANSI fopen and fails on non-ASCII paths,
                # so we write the pcap file ourselves.
                dumper = open(self.out_path, "wb")
                dumper.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            # One pump per adapter. Its own wrapper catches every exception;
            # a dead Python thread must never look like an active capture.
            lock = threading.Lock()
            pumps = [threading.Thread(target=self._pump_safe, daemon=True,
                                      args=(h, prog, lt, dumper, lock))
                     for h, prog, lt in handles]
            self.state = "running"
            for p in pumps:
                p.start()
            for p in pumps:
                p.join()
        except OSError as e:
            self._fail(f"Не удалось создать или записать файл дампа {self.out_path}: {e}")
        except Exception as e:
            self._fail(f"Ошибка запуска захвата: {type(e).__name__}: {e}")
        finally:
            if dumper:
                try:
                    dumper.close()
                except OSError as e:
                    self._fail(f"Ошибка закрытия файла дампа {self.out_path}: {e}")
            for h, _, _ in handles:
                try:
                    self._wpcap.pcap_close(h)
                except Exception as e:
                    self._warn(f"pcap_close: {e}")
            if self.state != "failed":
                self.state = "stopped"

    def _pump_safe(self, h, prog, linktype, dumper, lock):
        try:
            self._pump(h, prog, linktype, dumper, lock)
        except Exception as e:
            self._fail(f"Ошибка потока захвата: {type(e).__name__}: {e}")

    def _pump(self, h, prog, linktype, dumper, lock):
        ph = ctypes.POINTER(pcap_pkthdr)()
        data = ctypes.POINTER(ctypes.c_ubyte)()
        last_track = time.time()
        while not self.stop_flag:
            if self.track_pid and time.time() - last_track > 1:
                last_track = time.time()
                try:
                    new_bpf = build_process_bpf(self.track_pid)
                    if new_bpf and new_bpf.encode() != self.bpf:
                        p = (ctypes.c_ushort * 8)()
                        if self._wpcap.pcap_compile(h, p, new_bpf.encode(), 1, 0) != 0:
                            self._warn(f"Обновление фильтра, pcap_compile: {self._pcap_error(h)}")
                        elif self._wpcap.pcap_setfilter(h, p) != 0:
                            self._warn(f"Обновление фильтра, pcap_setfilter: {self._pcap_error(h)}")
                        else:
                            self.bpf = new_bpf.encode()
                except Exception as e:
                    self._warn(f"Не удалось обновить фильтр процесса: {e}")
            ret = self._wpcap.pcap_next_ex(h, ctypes.byref(ph), ctypes.byref(data))
            if ret == 1:
                hdr = ph.contents
                raw = normalize_frame(ctypes.string_at(data, hdr.caplen), linktype)
                if dumper:
                    try:
                        with lock:
                            dumper.write(struct.pack("<IIII", hdr.ts_sec, hdr.ts_usec,
                                                     len(raw), hdr.len))
                            dumper.write(raw)
                    except OSError as e:
                        self._fail(f"Ошибка записи дампа {self.out_path}: {e}")
                        break
                with self._message_lock:
                    self.packets += 1
                if self.on_packet:
                    try:
                        self.on_packet(raw, hdr.ts_sec, hdr.ts_usec)
                    except Exception as e:
                        self._fail(f"Ошибка обработки пакета: {type(e).__name__}: {e}")
                        break
            elif ret == -1:
                self._fail(f"Ошибка чтения пакета: {self._pcap_error(h)}")
                break
            elif ret == -2:
                self._fail("Захват завершился неожиданно: конец источника пакетов.")
                break
            elif ret < 0:
                self._fail(f"Неизвестная ошибка pcap_next_ex: код {ret}.")
                break
