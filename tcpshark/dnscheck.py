# -*- coding: utf-8 -*-
"""Small, shared IPv4 DNS-over-UDP checks with explicit result states."""
import random
import socket
import struct
import time
from dataclasses import dataclass

from .packet import parse_dns


@dataclass
class DNSResult:
    answers: object = None       # set[str] for a valid answer, None for an error
    note: str = ""
    elapsed_ms: float = 0.0
    kind: str = "ok"            # ok, nxdomain, no_a, timeout, server, error, stopped


def _qname(name):
    name = (name or "").strip().rstrip(".")
    if not name or len(name) > 253:
        raise ValueError("Введите корректное доменное имя.")
    labels = []
    for part in name.split("."):
        raw = part.encode("idna")
        if not 1 <= len(raw) <= 63:
            raise ValueError("Введите корректное доменное имя.")
        labels.append(bytes([len(raw)]) + raw)
    return name, b"".join(labels) + b"\x00"


def query_a(name, server, timeout=2.5, stop_event=None):
    """Query one resolver. Validate source, transaction ID and question name."""
    started = time.monotonic()

    def result(answers=None, note="", kind="ok"):
        return DNSResult(answers, note, (time.monotonic() - started) * 1000, kind)

    try:
        plain_name, encoded_name = _qname(name)
        socket.inet_aton(server)
    except (OSError, UnicodeError, ValueError) as e:
        return result(note=f"ошибка: {e}", kind="error")

    txid = random.SystemRandom().randrange(0, 65536)
    query = (struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0) +
             encoded_name + b"\x00\x01\x00\x01")
    deadline = started + max(0.1, float(timeout))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # A connected UDP socket rejects packets from other source addresses.
        sock.connect((server, 53))
        sock.send(query)
        while True:
            if stop_event is not None and stop_event.is_set():
                return result(note="остановлено", kind="stopped")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return result(note="нет ответа (таймаут)", kind="timeout")
            sock.settimeout(min(0.25, remaining))
            try:
                data = sock.recv(4096)
            except socket.timeout:
                continue
            if len(data) < 12:
                continue
            response_id, flags = struct.unpack_from(">HH", data, 0)
            if response_id != txid or not flags & 0x8000:
                continue
            try:
                question, answers = parse_dns(data)
            except (IndexError, struct.error, UnicodeError):
                return result(note="повреждённый DNS-ответ", kind="error")
            if question and question.rstrip(".").lower() != plain_name.lower():
                continue

            rcode = flags & 0x0F
            elapsed = (time.monotonic() - started) * 1000
            ips = {ip for ip, _ in answers}
            if rcode == 3:
                return DNSResult(set(), "домен не существует (NXDOMAIN)", elapsed,
                                 "nxdomain")
            if rcode:
                names = {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 5: "REFUSED"}
                label = names.get(rcode, f"rcode {rcode}")
                return DNSResult(None, f"ошибка DNS-сервера ({label})", elapsed,
                                 "server")
            if not ips:
                return DNSResult(set(), "пустой ответ: нет A-записей", elapsed, "no_a")
            return DNSResult(ips, "", elapsed, "ok")
    except OSError as e:
        return result(note=f"ошибка: {e}", kind="error")
    finally:
        sock.close()


def configured_dns():
    """[(adapter/source label, IPv4)] without hiding secondary adapters."""
    from .environ import check_dns_config

    out = []
    seen = set()
    for rec in check_dns_config():
        if "error" in rec:
            continue
        for field, source in (("static", "вручную"), ("dhcp", "DHCP")):
            for ip in rec.get(field, []):
                try:
                    socket.inet_aton(ip)
                except OSError:
                    continue
                key = (rec.get("name", ""), ip, source)
                if key in seen:
                    continue
                seen.add(key)
                out.append((f"{rec.get('name', 'адаптер')} [{source}]", ip))
    return out


def format_dns_report(target, rows):
    """Plain-text version of the visible DNS table for Copy/Save/escalation."""
    lines = [f"DNS-проверка: {target}", "Тип: A, UDP. Разные адреса могут быть нормой для CDN."]
    for name, ip, result in rows:
        answers = ", ".join(sorted(result.answers)) if result.answers else "—"
        note = result.note or ""
        lines.append(f"{name} {ip} | {answers} | {result.elapsed_ms:.0f} мс | {note}")
    return "\n".join(lines)
