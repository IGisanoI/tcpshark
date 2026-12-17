# -*- coding: utf-8 -*-
"""Offline Ethernet/IPv4 pcap analysis with TCP reassembly and timing metrics."""
import bisect
import hashlib
import math
import os
import socket
import statistics
import struct

from .packet import parse_sni, parse_dns


_TIMELINE_WINDOW = 5.0
_TLS_PORTS = (443, 853, 8443)


def read_pcap(path):
    """Yield (ts_sec, ts_usec, raw) from our little-endian microsecond pcap."""
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) != 24 or struct.unpack("<I", gh[:4])[0] != 0xA1B2C3D4:
            raise ValueError("Поддерживается только little-endian pcap (microseconds).")
        while True:
            hdr = f.read(16)
            if not hdr:
                return
            if len(hdr) != 16:
                raise ValueError("Повреждён заголовок пакета в pcap.")
            ts_sec, ts_usec, caplen, _len = struct.unpack("<IIII", hdr)
            data = f.read(caplen)
            if len(data) != caplen:
                raise ValueError("PCAP оборван в середине пакета.")
            yield ts_sec, ts_usec, data


def _new_stream(client, server, ts):
    return {
        "client": client, "server": server,
        "packets": 0, "bytes_out": 0, "bytes_in": 0,
        "payload_out": 0, "payload_in": 0,
        "payload_segments_out": 0, "payload_segments_in": 0,
        "first": ts, "last": ts,
        "retrans_out": 0, "retrans_in": 0,
        "rst": 0, "fin": 0, "syn_ts": None, "synack_ts": None,
        "clienthello_ts": None, "server_data_after_ch": False, "sni": None,
        "last_server_payload_ts": None,
        "ack_stats_out": None, "ack_stats_in": None,
        "_ranges_out": [], "_ranges_in": [],
        "_pending_out": {}, "_pending_in": {},
        "_ack_samples_out": [], "_ack_samples_in": [],
        "_tls": None,
    }


def _overlap_and_insert(intervals, start, end):
    """Return True for any old byte overlap, then store a merged byte range."""
    starts = [item[0] for item in intervals]
    pos = bisect.bisect_left(starts, start)
    overlapped = False
    if pos and intervals[pos - 1][1] > start:
        overlapped = True
    if pos < len(intervals) and intervals[pos][0] < end:
        overlapped = True

    first = pos
    if first and intervals[first - 1][1] >= start:
        first -= 1
    last = first
    new_start, new_end = start, end
    while last < len(intervals) and intervals[last][0] <= new_end:
        old_start, old_end = intervals[last]
        if old_start < end and old_end > start:
            overlapped = True
        new_start = min(new_start, old_start)
        new_end = max(new_end, old_end)
        last += 1
    intervals[first:last] = [(new_start, new_end)]
    return overlapped


class _TLSReassembler:
    """Keep non-overlapping TCP bytes until a complete ClientHello is found."""

    def __init__(self):
        self.parts = []

    def add(self, seq, payload):
        """Add only bytes not already present; retransmissions cannot duplicate data."""
        pieces = [(seq, payload)]
        for old_start, old_end, _old_data in self.parts:
            next_pieces = []
            for start, data in pieces:
                end = start + len(data)
                if end <= old_start or start >= old_end:
                    next_pieces.append((start, data))
                    continue
                if start < old_start:
                    next_pieces.append((start, data[:old_start - start]))
                if end > old_end:
                    next_pieces.append((old_end, data[old_end - start:]))
            pieces = next_pieces
            if not pieces:
                break
        for start, data in pieces:
            if data:
                self.parts.append((start, start + len(data), data))
        self.parts.sort(key=lambda item: item[0])

    def find_clienthello(self):
        """Scan each contiguous TCP run for one complete TLS ClientHello record."""
        if not self.parts:
            return None
        runs = []
        current = bytearray()
        next_seq = None
        for start, end, data in self.parts:
            if next_seq is None or start > next_seq:
                if current:
                    runs.append(bytes(current))
                current = bytearray(data)
            else:
                current.extend(data)
            next_seq = end
        if current:
            runs.append(bytes(current))

        for buf in runs:
            offset = 0
            while offset + 9 <= len(buf):
                if (buf[offset] != 0x16 or buf[offset + 1] != 0x03
                        or buf[offset + 2] > 0x04):
                    offset += 1
                    continue
                record_len = struct.unpack(">H", buf[offset + 3:offset + 5])[0]
                record_end = offset + 5 + record_len
                if record_len < 4:
                    offset += 1
                    continue
                if record_end > len(buf):
                    offset += 1
                    continue
                record = buf[offset:record_end]
                if (record[5] != 0x01
                        or int.from_bytes(record[6:9], "big") != record_len - 4):
                    offset += 1
                    continue
                names = parse_sni(record)
                if names:
                    return names[0]
                offset = record_end
        return None


def _record_ack(st, direction, ack, ts):
    pending = st["_pending_out" if direction == "out" else "_pending_in"]
    samples = st["_ack_samples_out" if direction == "out" else "_ack_samples_in"]
    acknowledged = sorted((key for key in pending if key[1] <= ack),
                          key=lambda key: key[1])
    for key in acknowledged:
        sent_ts = pending.pop(key)
        if ts >= sent_ts:
            samples.append((ts - sent_ts) * 1000.0)


def _latency_stats(samples):
    if not samples:
        return {"median": None, "p95": None, "max": None, "count": 0}
    ordered = sorted(samples)
    p95_index = max(0, math.ceil(len(ordered) * 0.95) - 1)
    return {
        "median": statistics.median(ordered),
        "p95": ordered[p95_index],
        "max": ordered[-1],
        "count": len(ordered),
    }


def _build_timeline(events, start, end):
    if not events:
        return []
    last_index = max(0, int((end - start) // _TIMELINE_WINDOW))
    buckets = []
    for index in range(last_index + 1):
        offset = index * _TIMELINE_WINDOW
        buckets.append({
            "offset": offset,
            "duration": min(_TIMELINE_WINDOW, max(0.0, end - start - offset)),
            "payload_out": 0, "payload_in": 0,
            "retrans_out": 0, "retrans_in": 0,
            "rst": 0, "fin": 0,
        })
    for ts, direction, payload_len, retrans, rst, fin in events:
        index = max(0, int((ts - start) // _TIMELINE_WINDOW))
        bucket = buckets[index]
        suffix = "out" if direction == "out" else "in"
        bucket["payload_" + suffix] += payload_len
        if retrans:
            bucket["retrans_" + suffix] += 1
        bucket["rst"] += rst
        bucket["fin"] += fin
    return buckets


def analyze(path):
    """Return stream statistics, DNS names, timing metrics and a capture timeline.

    Direction comes from the TCP handshake, never lexical address ordering.
    Identical frames arriving within 1 ms are treated as multi-adapter capture
    duplicates and excluded from stream statistics. Any repeated TCP payload
    byte range counts as a retransmission, even when segmentation changed.
    """
    streams = {}       # unordered endpoint pair -> stream
    dns_names = {}
    recent_frames = {}
    timeline_events = []
    total_packets = 0
    duplicate_frames = 0
    t0 = t1 = None

    for ts_sec, ts_usec, raw in read_pcap(path):
        ts = ts_sec + ts_usec / 1e6
        total_packets += 1
        t0 = ts if t0 is None else min(t0, ts)
        t1 = ts if t1 is None else max(t1, ts)
        frame_hash = hashlib.sha256(raw).digest()
        previous = recent_frames.get(frame_hash)
        if previous is not None and 0 <= ts - previous <= 0.001:
            duplicate_frames += 1
            continue
        recent_frames[frame_hash] = ts
        if len(recent_frames) > 20000:
            recent_frames = {h: t for h, t in recent_frames.items() if ts - t <= 1.0}
        if len(raw) < 54 or struct.unpack(">H", raw[12:14])[0] != 0x0800:
            continue
        ihl = (raw[14] & 0x0F) * 4
        if ihl < 20 or len(raw) < 14 + ihl:
            continue
        proto = raw[23]
        src = socket.inet_ntoa(raw[26:30])
        dst = socket.inet_ntoa(raw[30:34])
        l4 = 14 + ihl
        if proto == 17 and len(raw) >= l4 + 8:
            sport = struct.unpack(">H", raw[l4:l4+2])[0]
            if sport == 53:
                _, answers = parse_dns(raw[l4+8:])
                for ip, name in answers:
                    dns_names[ip] = name
            continue
        if proto != 6 or len(raw) < l4 + 20:
            continue
        sport, dport = struct.unpack(">HH", raw[l4:l4+4])
        seq = struct.unpack(">I", raw[l4+4:l4+8])[0]
        ack = struct.unpack(">I", raw[l4+8:l4+12])[0]
        doff = (raw[l4+12] >> 4) * 4
        if doff < 20 or len(raw) < l4 + doff:
            continue
        flags = raw[l4+13]
        # Ethernet may pad short frames. Those bytes are outside the IPv4 total
        # length and must not become fake payload, ACK samples or retransmissions.
        ip_total = struct.unpack(">H", raw[16:18])[0]
        payload_end = min(len(raw), 14 + ip_total) if ip_total >= ihl + doff else len(raw)
        payload = raw[l4+doff:payload_end]
        a, b = (src, sport), (dst, dport)
        pair = frozenset((a, b))
        st = streams.get(pair)
        if st is None:
            # With a handshake the roles are certain. For a capture started
            # mid-stream, use the well-known server port, then ephemeral-port
            # convention as a clearly bounded fallback.
            if flags & 0x02 and not flags & 0x10:
                client, server = a, b
            elif dport in (53, 80, 443, 853, 8443, 8080):
                client, server = a, b
            elif sport in (53, 80, 443, 853, 8443, 8080):
                client, server = b, a
            else:
                client, server = (a, b) if sport >= dport else (b, a)
            st = _new_stream(client, server, ts)
            streams[pair] = st
        elif flags & 0x02 and not flags & 0x10 and st["syn_ts"] is None:
            st["client"], st["server"] = a, b
        from_client = a == st["client"]
        direction = "out" if from_client else "in"
        st["packets"] += 1
        st["last"] = max(st["last"], ts)
        st["first"] = min(st["first"], ts)
        if from_client:
            st["bytes_out"] += len(raw)
            st["payload_out"] += len(payload)
        else:
            st["bytes_in"] += len(raw)
            st["payload_in"] += len(payload)
        if flags & 0x04:
            st["rst"] += 1
        if flags & 0x01:
            st["fin"] += 1
        if flags & 0x02 and not flags & 0x10 and from_client and st["syn_ts"] is None:
            st["syn_ts"] = ts
        if flags & 0x12 == 0x12 and not from_client and st["synack_ts"] is None:
            st["synack_ts"] = ts

        # An ACK on the reverse path acknowledges earlier data. Keep the first
        # send time when a segment is retransmitted before that ACK arrives.
        if flags & 0x10:
            _record_ack(st, "in" if from_client else "out", ack, ts)

        is_retrans = False
        if payload:
            suffix = "out" if from_client else "in"
            st["payload_segments_" + suffix] += 1
            end_seq = seq + len(payload)
            is_retrans = _overlap_and_insert(st["_ranges_" + suffix], seq, end_seq)
            if is_retrans:
                st["retrans_" + suffix] += 1
            pending = st["_pending_" + suffix]
            pending.setdefault((seq, end_seq), ts)

            if from_client and st["sni"] is None:
                if st["_tls"] is None and st["server"][1] in _TLS_PORTS:
                    st["_tls"] = _TLSReassembler()
                if st["_tls"] is None and payload.startswith(b"\x16\x03"):
                    st["_tls"] = _TLSReassembler()
                if st["_tls"] is not None:
                    st["_tls"].add(seq, payload)
                    name = st["_tls"].find_clienthello()
                    if name:
                        st["sni"] = name
                        st["clienthello_ts"] = ts
            elif not from_client:
                st["last_server_payload_ts"] = ts

        timeline_events.append((ts, direction, len(payload), is_retrans,
                                1 if flags & 0x04 else 0, 1 if flags & 0x01 else 0))

    for st in streams.values():
        st["server_data_after_ch"] = (
            st["clienthello_ts"] is not None
            and st["last_server_payload_ts"] is not None
            and st["last_server_payload_ts"] >= st["clienthello_ts"]
        )
        st["ack_stats_out"] = _latency_stats(st["_ack_samples_out"])
        st["ack_stats_in"] = _latency_stats(st["_ack_samples_in"])
        for key in ("_ranges_out", "_ranges_in", "_pending_out", "_pending_in",
                    "_ack_samples_out", "_ack_samples_in", "_tls",
                    "last_server_payload_ts"):
            st.pop(key, None)
    return {
        "streams": list(streams.values()), "dns_names": dns_names,
        "total_packets": total_packets, "duplicate_frames": duplicate_frames,
        "start": t0 or 0, "end": t1 or 0,
        "timeline": _build_timeline(timeline_events, t0 or 0, t1 or 0),
    }


def _format_retrans(retrans, segments):
    percent = retrans * 100.0 / segments if segments else 0.0
    return f"{retrans}/{segments} ({percent:.1f}%)"


def _format_ack(stats):
    if not stats or not stats["count"]:
        return "—"
    return (f"{stats['median']:.0f}/{stats['p95']:.0f}/{stats['max']:.0f} мс "
            f"(n={stats['count']})")


def _format_seconds(value):
    return f"{value:.1f}".rstrip("0").rstrip(".")


def _format_rate(payload_bytes, duration):
    if duration <= 0:
        return "—"
    return f"{payload_bytes * 8.0 / duration / 1e6:.2f}"


def format_report(path, result, show_all=False, query=""):
    """Format an existing analysis, optionally filtering all captured streams."""
    streams = result["streams"]
    size_mb = os.path.getsize(path) / 1048576
    duration = result["end"] - result["start"]
    out = [f"Дамп: {os.path.basename(path)}  ({size_mb:.1f} МБ, "
           f"{result['total_packets']} пакетов, {len(streams)} потоков, {duration:.0f} сек)"]
    if result["duplicate_frames"]:
        out.append(f"Исключено одинаковых кадров с разных адаптеров: {result['duplicate_frames']}")

    query = query.strip().casefold()
    ranked = sorted(streams, key=lambda s: s["bytes_out"] + s["bytes_in"], reverse=True)
    if query:
        def matches(st):
            cip, cport = st["client"]
            ip, port = st["server"]
            fields = (st["sni"] or "", result["dns_names"].get(ip) or "",
                      cip, str(cport), ip, str(port), f"{cip}:{cport}", f"{ip}:{port}")
            return any(query in str(value).casefold() for value in fields)
        selected = [st for st in ranked if matches(st)]
        heading = "Соединения по фильтру (отправлено / получено):"
    elif show_all:
        selected = ranked
        heading = "Все соединения (отправлено / получено):"
    else:
        selected = ranked[:8]
        heading = "Основные соединения (отправлено / получено):"
    out.append(f"Показано потоков: {len(selected)} из {len(streams)}")
    out.extend(["", heading])
    if not selected:
        out.append("  Совпадений не найдено. Проверьте сайт, IP или порт.")
    for st in selected:
        ip, port = st["server"]
        name = st["sni"] or result["dns_names"].get(ip) or ""
        connect_ms = (f", connect {(st['synack_ts']-st['syn_ts'])*1000:.0f} мс"
                      if st["syn_ts"] is not None and st["synack_ts"] is not None else "")
        out.append(f"  {ip}:{port} {('(' + name + ')') if name else ''} — "
                   f"{st['payload_out']/1e6:.2f}/{st['payload_in']/1e6:.2f} МБ данных{connect_ms}")
        out.append(f"    повторы ↑{_format_retrans(st['retrans_out'], st['payload_segments_out'])} "
                   f"↓{_format_retrans(st['retrans_in'], st['payload_segments_in'])}, "
                   f"RST {st['rst']}, FIN {st['fin']}; "
                   f"ACK ↑{_format_ack(st.get('ack_stats_out'))}; "
                   f"ACK ↓{_format_ack(st.get('ack_stats_in'))}")

    retrans_out = sum(s["retrans_out"] for s in streams)
    retrans_in = sum(s["retrans_in"] for s in streams)
    segments_out = sum(s["payload_segments_out"] for s in streams)
    segments_in = sum(s["payload_segments_in"] for s in streams)
    payload_out = sum(s["payload_out"] for s in streams)
    payload_in = sum(s["payload_in"] for s in streams)
    rsts = sum(s["rst"] for s in streams)
    stalled = [s for s in streams if s["clienthello_ts"] is not None
               and not s["server_data_after_ch"] and s["last"] - s["clienthello_ts"] > 2]
    out.extend(["", "ACK: данные → подтверждение, медиана/p95/max; n — сегментов.",
                f"Повторы TCP: ↑{_format_retrans(retrans_out, segments_out)} "
                f"↓{_format_retrans(retrans_in, segments_in)}   RST: {rsts}   "
                f"Подвисших TLS-рукопожатий: {len(stalled)}"])
    out.append(f"Данные: ↑{payload_out/1e6:.2f} МБ ↓{payload_in/1e6:.2f} МБ")
    for st in stalled[:5]:
        cip, cp = st["client"]
        sip, sp = st["server"]
        name = f" ({st['sni']})" if st["sni"] else ""
        out.append(f"  TLS без ответа: {cip}:{cp} → {sip}:{sp}{name}")

    timeline = result.get("timeline", [])
    if timeline:
        out.extend(["", "Шкала дампа (5 с; скорость TCP, повторы, RST, FIN):"])
        for bucket in timeline:
            offset = bucket["offset"]
            bucket_duration = bucket["duration"]
            end = offset + bucket_duration
            out.append(
                f"  {_format_seconds(offset)}–{_format_seconds(end)} с: "
                f"↑{_format_rate(bucket['payload_out'], bucket_duration)} "
                f"↓{_format_rate(bucket['payload_in'], bucket_duration)} Мбит/с; "
                f"повторы ↑{bucket['retrans_out']} ↓{bucket['retrans_in']}; "
                f"RST {bucket['rst']}; FIN {bucket['fin']}"
            )
    return "\n".join(out)


def report(path):
    """CLI-compatible default report: the eight most active streams."""
    return format_report(path, analyze(path))
