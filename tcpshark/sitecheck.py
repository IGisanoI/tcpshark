# -*- coding: utf-8 -*-
"""Full-URL website diagnostics with direct-IP HTTP and correct TLS SNI."""
import http.client
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

from .dnscheck import query_a
from .trace import icmp_ping


@dataclass(frozen=True)
class SiteTarget:
    scheme: str
    host: str
    port: int
    resource: str
    url: str

    @property
    def is_ip(self):
        try:
            socket.inet_aton(self.host)
            return True
        except OSError:
            return False


class CheckStopped(Exception):
    pass


def parse_site_target(raw):
    """Accept normal HTTP(S) URLs; unusual ports belong to the server checker."""
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("Введите адрес сайта.")
    candidate = raw if "://" in raw else "https://" + raw
    try:
        parts = urlsplit(candidate)
        host = (parts.hostname or "").strip().rstrip(".").lower()
        explicit_port = parts.port
    except ValueError as e:
        raise ValueError(f"Некорректный адрес: {e}") from e
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        raise ValueError("Используйте HTTP/HTTPS-адрес, например https://example.com/page.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Адреса с логином и паролем не поддерживаются.")
    if ":" in host:
        raise ValueError("IPv6 в этой проверке не поддерживается.")
    default_port = 443 if scheme == "https" else 80
    port = explicit_port or default_port
    if port != default_port:
        raise ValueError("Нестандартный порт проверяется в разделе «Проверить сервер».")
    resource = parts.path or "/"
    if parts.query:
        resource += "?" + parts.query
    url = f"{scheme}://{host}{resource}"
    return SiteTarget(scheme, host, port, resource, url)


def resolve_ipv4(host):
    infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    return sorted({i[4][0] for i in infos})


def _tcp_time(ip, port, timeout=5):
    started = time.monotonic()
    with socket.create_connection((ip, port), timeout=timeout):
        return time.monotonic() - started


def _tls_time(target, ip, timeout=8):
    started = time.monotonic()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # reachability only; reported in the output
    with socket.create_connection((ip, target.port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        with ctx.wrap_socket(sock, server_hostname=target.host) as tls_sock:
            return tls_sock.version() or "TLS", time.monotonic() - started


class DirectHTTPSConnection(http.client.HTTPSConnection):
    """Connect to one chosen IP while retaining the URL host for SNI."""

    def __init__(self, target, connect_ip, timeout, context):
        super().__init__(target.host, target.port, timeout=timeout, context=context)
        self.connect_ip = connect_ip

    def connect(self):
        self.sock = socket.create_connection(
            (self.connect_ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


def _http_once(target, ip, timeout):
    if target.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = DirectHTTPSConnection(target, ip, timeout, ctx)
    else:
        conn = http.client.HTTPConnection(ip, target.port, timeout=timeout)
    started = time.monotonic()
    try:
        conn.request("GET", target.resource, headers={
            "Host": target.host,
            "User-Agent": "Mozilla/5.0 TcpSharkCheck",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Connection": "close",
        })
        response = conn.getresponse()
        return {
            "url": target.url,
            "status": response.status,
            "reason": response.reason,
            "location": response.getheader("Location"),
            "elapsed": time.monotonic() - started,
        }
    finally:
        conn.close()


def fetch_page(target, ip, timeout=10, stop_event=None, max_redirects=5):
    """Return each HTTP response and the final URL. Only headers are timed/read."""
    chain = []
    current, current_ip = target, ip
    for _ in range(max_redirects + 1):
        if stop_event is not None and stop_event.is_set():
            raise CheckStopped()
        item = _http_once(current, current_ip, timeout)
        chain.append(item)
        if item["status"] not in (301, 302, 303, 307, 308) or not item["location"]:
            return {"chain": chain, "final_url": current.url,
                    "status": item["status"], "elapsed": item["elapsed"]}
        previous_host = current.host
        current = parse_site_target(urljoin(current.url, item["location"]))
        if current.host != previous_host:
            addresses = resolve_ipv4(current.host)
            if not addresses:
                raise OSError("DNS не дал адрес для перехода.")
            current_ip = addresses[0]
    raise OSError(f"Слишком много переходов (больше {max_redirects}).")


def check_site(raw, progress, stop_event=None):
    """Run the complete factual check, streaming short Russian report lines."""
    target = parse_site_target(raw)

    def say(text, mark=""):
        progress(text, mark)

    def stopped():
        return stop_event is not None and stop_event.is_set()

    def checkpoint():
        if stopped():
            raise CheckStopped()

    say(f"Проверка: {target.url}", "head")
    if target.scheme == "https":
        say("Проверка TLS-сертификата отключена: проверяем только соединение.", "dim")

    local_ips = []
    ips = []
    public = {}
    dns_local_ok = None
    dns_public_ok = None
    if target.is_ip:
        ips = [target.host]
        say("— введён IP, DNS-запрос пропущен", "dim")
    else:
        say("[1] DNS-запрос через системный резолвер ...", "head")
        started = time.monotonic()
        try:
            local_ips = resolve_ipv4(target.host)
            ips = list(local_ips)
            dns_local_ok = True
            say(f"    ✅ {target.host} = {', '.join(ips)} "
                f"({(time.monotonic() - started) * 1000:.0f} мс)", "ok")
        except OSError as e:
            dns_local_ok = False
            say(f"    ⚠ системный резолвер не дал адрес: {e}", "warn")
            for server in ("8.8.8.8", "1.1.1.1"):
                checkpoint()
                result = query_a(target.host, server, stop_event=stop_event)
                public[server] = result
                if result.answers:
                    ips = sorted(result.answers)
                    dns_public_ok = True
                    say(f"    ✅ адреса получены через {server}: {', '.join(ips)}", "ok")
                    break
                say(f"    ⚠ {server}: {result.note}", "warn")
        if not ips:
            say(f"    ❌ {target.host}: IPv4-адрес не получен", "bad")
            say("Этап сбоя: DNS — соединение и HTTP ещё не проверялись.", "bad")
            say("Готово.", "head")
            return {"target": target, "ips": [], "failure_stage": "DNS"}

    tcp_results = []
    tls_results = []
    http_statuses = []
    for index, ip in enumerate(ips, 1):
        checkpoint()
        say(f"--- Адрес {ip} ({index}/{len(ips)}) ---", "head")

        say(f"[2] Пинг {ip} (5 попыток) ...", "head")
        rtts = []
        for _ in range(5):
            checkpoint()
            rip, rtt = icmp_ping(ip, ttl=64, timeout_ms=1500)
            if rip:
                rtts.append(rtt or 0.0)
            time.sleep(0.2)
        if rtts:
            say(f"    ✅ ответов {len(rtts)}/5, мин {min(rtts):.0f} мс, "
                f"средний {sum(rtts) / len(rtts):.0f} мс, макс {max(rtts):.0f} мс", "ok")
        else:
            say("    ⚠ ICMP не отвечает. Само по себе это не доказывает неисправность.",
                "warn")

        say("[3] Трассировка маршрута ...", "head")
        reached = False
        for ttl in range(1, 21):
            checkpoint()
            rip, rtt = icmp_ping(ip, ttl=ttl, timeout_ms=700)
            if rip is None:
                say(f"    {ttl:2}.  *  нет ICMP-ответа", "dim")
            else:
                who = " ← цель" if rip == ip else ""
                timing = f", {rtt:.0f} мс" if rtt is not None else ""
                say(f"    {ttl:2}. {rip:16}{timing}{who}", "ok")
            if rip == ip:
                reached = True
                break
        if not reached:
            say("    ⚠ цель не дала ICMP-ответ на трассировку; это не доказывает обрыв.",
                "warn")

        say(f"[4] TCP {target.port} ...", "head")
        try:
            elapsed = _tcp_time(ip, target.port)
            tcp_results.append(True)
            say(f"    ✅ TCP {target.port} проходит за {elapsed * 1000:.0f} мс", "ok")
        except OSError as e:
            tcp_results.append(False)
            say(f"    ❌ TCP {target.port} не проходит: {e}", "bad")
            if target.scheme == "https":
                try:
                    elapsed = _tcp_time(ip, 80)
                    say(f"    ✅ дополнительно TCP 80 проходит за {elapsed * 1000:.0f} мс",
                        "warn")
                except OSError:
                    say("    ❌ дополнительно TCP 80 тоже не проходит", "bad")
            continue

        if target.scheme == "https":
            say("[5] TLS-рукопожатие ...", "head")
            try:
                version, elapsed = _tls_time(target, ip)
                tls_results.append(True)
                say(f"    ✅ TLS проходит за {elapsed * 1000:.0f} мс ({version})", "ok")
            except (OSError, ssl.SSLError) as e:
                tls_results.append(False)
                say(f"    ❌ TLS не проходит: {e}", "bad")
                continue
        else:
            say("[5] TLS пропущен для HTTP-адреса", "dim")

        say("[6] HTTP-запрос: время до первого ответа сервера ...", "head")
        try:
            page = fetch_page(target, ip, stop_event=stop_event)
            for item in page["chain"]:
                status = item["status"]
                mark = "bad" if status >= 500 else "warn" if status >= 400 else "ok"
                location = f" → {item['location']}" if item["location"] else ""
                say(f"    HTTP {status} {item['reason']} за {item['elapsed']:.1f} с"
                    f"{location}", mark)
                http_statuses.append(status)
            if page["final_url"] != target.url:
                say(f"    Итоговый URL: {page['final_url']}", "head")
        except (OSError, ssl.SSLError, http.client.HTTPException) as e:
            say(f"    ❌ HTTP не отвечает: {e}", "bad")

    if not target.is_ip:
        say("[7] Сравнение DNS с публичными серверами ...", "head")
        local_set = set(local_ips)
        mismatch = False
        for server in ("8.8.8.8", "1.1.1.1"):
            checkpoint()
            result = public.get(server) or query_a(target.host, server,
                                                   stop_event=stop_event)
            public[server] = result
            if result.answers is None or not result.answers:
                say(f"    ⚠ {server}: {result.note}", "warn")
            elif local_set and result.answers == local_set:
                say(f"    ✅ {server}: совпадает ({', '.join(sorted(result.answers))})", "ok")
            elif local_set:
                mismatch = True
                say(f"    ⚠ {server}: ОТЛИЧАЕТСЯ — {', '.join(sorted(result.answers))}. "
                    "CDN тоже может давать разные адреса.", "warn")
            else:
                say(f"    {server}: {', '.join(sorted(result.answers))}", "dim")

        from .environ import block_signals
        signals = block_signals(
            dns_local_ok=dns_local_ok,
            dns_public_ok=dns_public_ok,
            dns_mismatch=mismatch,
            tcp443_ok=(any(tcp_results) if target.port == 443 and tcp_results else None),
            tls_ok=any(tls_results) if tls_results else None,
            http_status=next((s for s in http_statuses if s in (403, 451)),
                             http_statuses[-1] if http_statuses else None),
        )
        if signals:
            say("Признаки блокировки/фильтрации — не итоговый вердикт:", "head")
            for signal in signals:
                say(f"    ⚠ {signal}", "warn")
    say("Готово.", "head")
    return {"target": target, "ips": ips, "failure_stage": None}
