# -*- coding: utf-8 -*-
"""Packet/frame parsing: Ethernet/IPv4/IPv6, TCP/UDP, TLS SNI, DNS."""
import socket
import struct

TCP_FLAG_NAMES = ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"),
                  (0x08, "PSH"), (0x10, "ACK"))
def parse_packet(raw):
    """Parse an Ethernet/IPv4/IPv6 TCP-or-UDP packet into display info, or None.
    Loopback packets are normalized to Ethernet before reaching here."""
    try:
        if len(raw) < 34:
            return None
        et = struct.unpack(">H", raw[12:14])[0]
        if et == 0x0800:      # IPv4
            ihl = (raw[14] & 0x0F) * 4
            proto = raw[14 + 9]
            src = socket.inet_ntoa(raw[14+12:14+16]); dst = socket.inet_ntoa(raw[14+16:14+20])
            total = struct.unpack(">H", raw[14+2:14+4])[0]
            l4 = 14 + ihl
        elif et == 0x86DD:    # IPv6
            proto = raw[20]    # next header
            src = socket.inet_ntop(socket.AF_INET6, raw[22:38])
            dst = socket.inet_ntop(socket.AF_INET6, raw[38:54])
            payload_len = struct.unpack(">H", raw[18:20])[0]
            total = 14 + 40 + payload_len
            l4 = 54
        else:
            return None
        if proto == 6 and len(raw) >= l4 + 20:      # TCP
            tcp = raw[l4:]
            sport = struct.unpack(">H", tcp[0:2])[0]; dport = struct.unpack(">H", tcp[2:4])[0]
            flags = tcp[13]
            fl = "-".join(n for bit, n in TCP_FLAG_NAMES if flags & bit) or f"0x{flags:02X}"
            payload = len(raw) - l4 - ((tcp[12] >> 4) * 4)
            return {"src": f"{src}:{sport}", "dst": f"{dst}:{dport}",
                    "flags": fl, "len": len(raw), "payload": payload}
        if proto == 17 and len(raw) >= l4 + 8:      # UDP
            udp = raw[l4:]
            sport = struct.unpack(">H", udp[0:2])[0]; dport = struct.unpack(">H", udp[2:4])[0]
            return {"src": f"{src}:{sport}", "dst": f"{dst}:{dport}",
                    "flags": "UDP", "len": len(raw),
                    "payload": max(0, len(raw) - l4 - 8)}
        return None
    except Exception:
        return None
def normalize_frame(raw, linktype):
    """Convert a captured frame to Ethernet representation.
    Npcap's NPF_Loopback uses DLT_NULL (4-byte address family prefix),
    which neither pcap files (network=1) nor the parser understand."""
    if linktype != 0 or len(raw) < 4:   # DLT_NULL
        return raw
    family = struct.unpack("<I", raw[:4])[0]
    et = b"\x86\xdd" if family in (23, 30) else b"\x08\x00"  # AF_INET6 : AF_INET
    return b"\x00" * 6 + b"\x00" * 6 + et + raw[4:]

def parse_sni(payload):
    """Extract server names from a TLS ClientHello in the payload."""
    out = []
    i = 0
    while i + 5 <= len(payload):
        if payload[i] != 0x16:
            break
        rec_len = struct.unpack(">H", payload[i+3:i+5])[0]
        hs = payload[i+5:i+5+rec_len]
        if hs and hs[0] == 0x01:
            try:
                # hs: [0]=type, [1:4]=length, [4:6]=version, [6:38]=random,
                # [38]=session_id_len ...
                p = 38
                sid_len = hs[p]; p += 1 + sid_len
                cs_len = struct.unpack(">H", hs[p:p+2])[0]; p += 2 + cs_len
                cm_len = hs[p]; p += 1 + cm_len
                ext_len = struct.unpack(">H", hs[p:p+2])[0]; p += 2
                end = min(p + ext_len, len(hs))
                while p + 4 <= end:
                    etype, elen = struct.unpack(">HH", hs[p:p+4])
                    if etype == 0x0000:      # server_name
                        body = hs[p+4:p+4+elen]
                        # server_name_list: uint16 list length, then
                        # uint8 name_type (0=host_name), uint16 name length.
                        if len(body) >= 5 and body[2] == 0x00:
                            slen = struct.unpack(">H", body[3:5])[0]
                            out.append(body[5:5+slen].decode(errors="replace"))
                    p += 4 + elen
            except Exception:
                pass
        i += 5 + rec_len
    return out
def parse_dns(payload):
    """(query name, [(ip, name)]) from a DNS message, best-effort."""
    if len(payload) < 12:
        return "", []

    def read_name(buf, p, depth=0):
        labels, jumped = [], False
        end = p
        steps = 0
        while p < len(buf) and steps < 128:
            steps += 1
            l = buf[p]
            if l & 0xC0 == 0xC0:            # compression pointer
                if not jumped:
                    end = p + 2
                p = ((l & 0x3F) << 8) | buf[p+1]
                jumped = True
                depth += 1
                if depth > 8:
                    break
                continue
            if l == 0:
                if not jumped:
                    end = p + 1
                break
            labels.append(buf[p+1:p+1+l].decode(errors="replace"))
            p += 1 + l
        return ".".join(labels), end

    qd, an = struct.unpack_from(">HH", payload, 4)
    qname, p = read_name(payload, 12)
    p += 4                                   # qtype + qclass
    answers = []
    for _ in range(an):
        if p + 10 > len(payload):
            break
        name, p = read_name(payload, p)
        rtype, _, _, rdlen = struct.unpack_from(">HHIH", payload, p)
        p += 10
        if rtype == 1 and rdlen == 4 and p + 4 <= len(payload):
            answers.append((socket.inet_ntoa(payload[p:p+4]),
                            name or qname))
        p += rdlen
    return qname, answers
