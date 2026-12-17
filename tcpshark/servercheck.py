# -*- coding: utf-8 -*-
"""Reusable no-admin DNS/ICMP/TCP/TLS server checks."""
import socket
import ssl
import time

from .trace import icmp_ping


def check_server(target, port=443, use_tls=None, attempts=3, timeout=4, stop_event=None):
    """Return structured results. Network errors are data, not exceptions."""
    target = (target or "").strip()
    port = int(port)
    if not target or not 1 <= port <= 65535:
        raise ValueError("Введите адрес и порт 1–65535.")
    if use_tls is None:
        use_tls = port == 443
    result = {"target": target, "port": port, "ips": [], "ip": None,
              "dns": None, "ping_sent": 0, "ping_rtts": [],
              "tcp_times": [], "tcp_errors": [], "tls_ok": None,
              "tls_error": None, "tls_time": None, "failure_stage": None,
              "stopped": False}

    def stopped():
        return stop_event is not None and stop_event.is_set()

    try:
        socket.inet_aton(target)
        result["ips"] = [target]
    except OSError:
        try:
            infos = socket.getaddrinfo(target, port, socket.AF_INET, socket.SOCK_STREAM)
            result["ips"] = sorted({i[4][0] for i in infos})
            result["dns"] = True
        except OSError as e:
            result["dns"] = False
            result["dns_error"] = str(e)
            result["failure_stage"] = "DNS"
            return result
    result["ip"] = result["ips"][0]
    ip = result["ip"]

    for _ in range(attempts):
        if stopped():
            result["stopped"] = True
            return result
        result["ping_sent"] += 1
        rip, rtt = icmp_ping(ip, ttl=64, timeout_ms=int(min(1500, timeout * 1000)))
        if rip and rtt is not None:
            result["ping_rtts"].append(rtt)
        time.sleep(0.1)

    for _ in range(attempts):
        if stopped():
            result["stopped"] = True
            return result
        started = time.monotonic()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                result["tcp_times"].append(time.monotonic() - started)
        except OSError as e:
            result["tcp_errors"].append(str(e))
    if not result["tcp_times"]:
        result["failure_stage"] = "TCP"
        return result

    if use_tls:
        if stopped():
            result["stopped"] = True
            return result
        started = time.monotonic()
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # transport reachability, not cert audit
            with socket.create_connection((ip, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                with ctx.wrap_socket(sock, server_hostname=target) as tls_sock:
                    result["tls_version"] = tls_sock.version() or "TLS"
            result["tls_ok"] = True
            result["tls_time"] = time.monotonic() - started
        except (OSError, ssl.SSLError) as e:
            result["tls_ok"] = False
            result["tls_error"] = str(e)
            result["failure_stage"] = "TLS"
    return result


def format_server_report(r):
    target, port = r["target"], r["port"]
    out = [f"Проверка сервера: {target}:{port}"]
    if r["dns"] is False:
        out.append(f"❌ DNS: {r.get('dns_error', 'адрес не получен')}")
        out.append("Этап сбоя: DNS — до проверки маршрута и сервера дело не дошло.")
        return "\n".join(out)
    out.append(f"✅ Адрес: {r['ip']}" + (" (DNS)" if r["dns"] else " (введён IP)"))
    if r["ping_rtts"]:
        values = r["ping_rtts"]
        out.append(f"ICMP: ответов {len(values)}/{r['ping_sent']}, "
                   f"мин {min(values):.0f} / средний {sum(values)/len(values):.0f} / "
                   f"макс {max(values):.0f} мс")
    else:
        out.append("⚠ ICMP: нет ответов. Само по себе это не доказывает неисправность.")
    if r["tcp_times"]:
        values = r["tcp_times"]
        out.append(f"✅ TCP {port}: успешно {len(values)}/{len(values)+len(r['tcp_errors'])}, "
                   f"среднее {sum(values)/len(values)*1000:.0f} мс, "
                   f"макс {max(values)*1000:.0f} мс")
        if r["tcp_errors"]:
            out.append(f"⚠ Часть TCP-попыток не прошла: {len(r['tcp_errors'])}")
    else:
        out.append(f"❌ TCP {port}: все попытки не прошли: {r['tcp_errors'][:1]}")
        out.append("Этап сбоя: TCP — DNS и ping не доказывают доступность порта.")
        return "\n".join(out)
    if r["tls_ok"] is True:
        out.append(f"✅ TLS: {r.get('tls_version', 'OK')}, {r['tls_time']*1000:.0f} мс")
    elif r["tls_ok"] is False:
        out.append(f"❌ TLS: {r['tls_error']}")
        out.append("Этап сбоя: TLS — TCP открывается, но защищённое рукопожатие не проходит.")
    if r["stopped"]:
        out.append("Проверка остановлена пользователем.")
    if not r["failure_stage"] and not r["stopped"]:
        out.append("Итог: выбранный TCP-сервис доступен; заявленных ошибок на этих этапах нет.")
    return "\n".join(out)
