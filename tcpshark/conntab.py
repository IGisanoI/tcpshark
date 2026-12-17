# -*- coding: utf-8 -*-
"""Windows TCP connection table via GetExtendedTcpTable + process names."""
import ctypes
import ctypes.wintypes as wt
import socket
import struct

AF_INET = 2
TCP_TABLE_OWNER_MODULE_ALL = 5
MIB_TCP_STATE = {
    1: "CLOSED", 2: "LISTENING", 3: "SYN_SENT", 4: "SYN_RCVD", 5: "ESTABLISHED",
    6: "FIN_WAIT1", 7: "FIN_WAIT2", 8: "CLOSE_WAIT", 9: "CLOSING",
    10: "LAST_ACK", 11: "TIME_WAIT", 12: "DELETE_TCB",
}

_process_names = {}
def refresh_process_names():
    """pid -> name map via CreateToolhelp32Snapshot (works without admin)."""
    TH32CS_SNAPPROCESS = 0x2
    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
                    ("th32ProcessID", wt.DWORD), ("th32DefaultHeap", ctypes.POINTER(wt.ULONG)),
                    ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                    ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wt.DWORD), ("szExeFile", wt.WCHAR * 260)]
    k32 = ctypes.windll.kernel32
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1:
        return
    pe = PROCESSENTRY32W()
    pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    names = {}
    ok = k32.Process32FirstW(snap, ctypes.byref(pe))
    while ok:
        names[pe.th32ProcessID] = pe.szExeFile
        ok = k32.Process32NextW(snap, ctypes.byref(pe))
    k32.CloseHandle(snap)
    _process_names.clear()
    _process_names.update(names)

def get_tcp_connections():
    """Returns list of dicts for TCP connections (owner module table)."""
    iphlpapi = ctypes.windll.iphlpapi
    size = wt.DWORD(0)
    iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, AF_INET,
                                 TCP_TABLE_OWNER_MODULE_ALL, 0)
    buf = ctypes.create_string_buffer(size.value)
    if iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, AF_INET,
                                    TCP_TABLE_OWNER_MODULE_ALL, 0) != 0:
        return []
    # Rows arrive as MIB_TCPROW_OWNER_PID (24 bytes):
    # state, local addr, local port, remote addr, remote port, pid.
    # (Verified against netstat: dwNumEntries matches the full table.)
    ROW = 24
    (n,) = struct.unpack_from("<I", buf, 0)
    out = []
    for i in range(n):
        off = 4 + i * ROW
        state, laddr, lport, raddr, rport, pid = struct.unpack_from("<6I", buf, off)
        lport, rport = (lport >> 8) | ((lport & 0xFF) << 8), (rport >> 8) | ((rport & 0xFF) << 8)
        fmt = lambda ip: socket.inet_ntoa(struct.pack("<I", ip))
        out.append({
            "state": MIB_TCP_STATE.get(state, str(state)),
            "local": f"{fmt(laddr)}:{lport}",
            "remote": f"{fmt(raddr)}:{rport}",
            "pid": pid,
            "process": _process_names.get(pid, "?"),
        })
    return out
