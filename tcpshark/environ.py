# -*- coding: utf-8 -*-
"""Subscriber environment checks (read-only) + fix actions + escalation zip.

Everything here is best-effort and safe: scans never change the machine.
Fix actions (proxy off, flush DNS, adapter reset) live at the bottom and are
called only from explicit, confirmed UI buttons.
"""
import json
import os
import subprocess
import time

# ---------------------------------------------------------------- known tools

# process exe (lowercase) -> display name. Grow from real tickets.
KNOWN_VPN = {
    "sing-box.exe": "sing-box",
    "xray.exe": "Xray",
    "v2ray.exe": "V2Ray",
    "v2rayn.exe": "v2rayN",
    "hiddify.exe": "Hiddify",
    "nekoray.exe": "NekoRay",
    "nekobox.exe": "NekoBox",
    "clash.exe": "Clash",
    "clash-verge.exe": "Clash Verge",
    "mihomo.exe": "Mihomo (Clash Meta)",
    "openvpn.exe": "OpenVPN",
    "openvpn-gui.exe": "OpenVPN GUI",
    "wireguard.exe": "WireGuard",
    "wg.exe": "WireGuard (wg)",
    "amnezia.exe": "Amnezia VPN",
    "amneziawg.exe": "AmneziaWG",
    "windscribe.exe": "Windscribe",
    "warp.exe": "Cloudflare WARP",
    "warp-svc.exe": "Cloudflare WARP (service)",
    "nordvpn.exe": "NordVPN",
    "protonvpn.exe": "ProtonVPN",
    "outline.exe": "Outline",
    "shadowsocks.exe": "Shadowsocks",
    "tun2socks.exe": "tun2socks",
    "exitlag.exe": "ExitLag (per-app routing)",
    "exitlagpmservice.exe": "ExitLag (service)",
}

# DPI-bypass tools: they MODIFY packets (fragmentation etc.) — flagged apart
# from plain VPNs because they break connectivity in non-obvious ways.
KNOWN_DPI = {
    "goodbyedpi.exe": "GoodbyeDPI",
    "byedpi.exe": "ByeDPI",
    "ciadpi.exe": "ByeByeDPI (ciadpi)",
    "winws.exe": "Zapret (winws)",
    "winws2.exe": "Zapret (winws2)",
    "zapret.exe": "Zapret",
    "zapret-zen.exe": "Zapret-Zen",
    "powertunnel.exe": "PowerTunnel",
    # PowerTunnel usually runs as java.exe/javaw.exe — not reliably detectable
    # by process name; document this instead of pretending.
}

TUN_HINTS = ("tun", "tap", "wintun", "wireguard", "singbox", "sing-box",
             "warp", "openvpn", "amnezia", "zerotier", "tailscale")


# ---------------------------------------------------------------- helpers

def _ps_json(cmd, timeout=20):
    """Run PowerShell, parse JSON stdout (UTF-8 safe). None on any failure."""
    try:
        full = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " + cmd
        r = subprocess.run(["powershell", "-NoProfile", "-Command", full],
                           capture_output=True, timeout=timeout)
        text = r.stdout.decode("utf-8", errors="replace").strip()
        if not text:
            return None
        return json.loads(text)
    except Exception:
        return None


def adapter_names():
    """{guid lowercase: display name} via Get-NetAdapter (best effort)."""
    data = _ps_json("Get-NetAdapter -IncludeHidden | Select-Object Name, InterfaceGuid | "
                    "ConvertTo-Json -Compress")
    out = {}
    if not data:
        return out
    if isinstance(data, dict):
        data = [data]
    for a in data:
        guid = str(a.get("InterfaceGuid", "")).strip("{}").lower()
        if guid:
            out[guid] = a.get("Name") or guid
    return out


def active_adapters():
    """[(name, description)] of adapters with Status=Up (for the reset UI)."""
    data = _ps_json("Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | "
                    "Select-Object Name, InterfaceDescription | ConvertTo-Json -Compress")
    out = []
    if not data:
        return out
    if isinstance(data, dict):
        data = [data]
    for a in data:
        if a.get("Name"):
            out.append((a["Name"], a.get("InterfaceDescription") or ""))
    return out


# ---------------------------------------------------------------- scans

def check_system_proxy():
    """WinINet (system) proxy state from HKCU — the 'Windows is guilty' case."""
    out = {"enabled": False, "server": None, "autoconfig_url": None, "error": None}
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        try:
            out["enabled"] = bool(winreg.QueryValueEx(key, "ProxyEnable")[0])
        except OSError:
            pass
        for name, field in (("ProxyServer", "server"), ("AutoConfigURL", "autoconfig_url")):
            try:
                v, _ = winreg.QueryValueEx(key, name)
                out[field] = v or None
            except OSError:
                pass
        winreg.CloseKey(key)
    except Exception as e:
        out["error"] = str(e)
    return out


def check_dns_config():
    """Per-interface DNS servers: static (manual) vs DHCP, with adapter names."""
    import winreg
    out = []
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError as e:
        return [{"error": str(e)}]
    i = 0
    while True:
        try:
            guid = winreg.EnumKey(key, i)
        except OSError:
            break
        i += 1
        try:
            sub = winreg.OpenKey(key, guid)
        except OSError:
            continue
        rec = {"guid": guid, "name": guid, "static": [], "dhcp": []}
        for val, field in (("NameServer", "static"), ("DhcpNameServer", "dhcp")):
            try:
                v, _ = winreg.QueryValueEx(sub, val)
                rec[field] = [s for s in v.replace(",", " ").split() if s]
            except OSError:
                pass
        winreg.CloseKey(sub)
        if rec["static"] or rec["dhcp"]:
            out.append(rec)
    winreg.CloseKey(key)
    names = adapter_names()
    for rec in out:
        rec["name"] = names.get(rec["guid"].strip("{}").lower(), rec["guid"])
    return out


def check_hosts():
    """Active (non-comment) lines in the hosts file."""
    path = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                        r"System32\drivers\etc\hosts")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            entries = [ln.split("#", 1)[0].strip() for ln in f]
        return {"error": None, "entries": [e for e in entries if e]}
    except OSError as e:
        return {"error": str(e), "entries": []}


def check_processes():
    """Running tools with exact executable names and all matching process IDs."""
    from .conntab import _process_names, refresh_process_names
    refresh_process_names()
    running = {}
    for pid, name in _process_names.items():
        running.setdefault(name.lower(), []).append(pid)

    def describe(known):
        found = []
        for exe, label in known.items():
            pids = sorted(running.get(exe, []))
            if pids:
                pid_text = ", ".join(str(pid) for pid in pids)
                found.append(f"{label}: {exe} (PID {pid_text})")
        return sorted(found)

    return {"vpn": describe(KNOWN_VPN), "dpi": describe(KNOWN_DPI)}


def check_tun_adapters():
    """Tunnel-like adapters with an IPv4 address (fake ping/trace suspects)."""
    try:
        r = subprocess.run(["ipconfig"], capture_output=True, timeout=15)
        text = r.stdout.decode("cp866", errors="replace")
    except Exception as e:
        return {"error": str(e), "adapters": []}
    adapters, current, has_ip = [], None, False
    for line in text.splitlines() + [""]:
        if line and not line.startswith(" "):
            if current and has_ip and any(h in current.lower() for h in TUN_HINTS):
                adapters.append(current)
            current, has_ip = line.strip().rstrip(":"), False
        elif "IPv4" in line:
            has_ip = True
    return {"error": None, "adapters": adapters}


def block_signals(dns_local_ok=None, dns_public_ok=None, dns_mismatch=False,
                  tcp443_ok=None, tls_ok=None, http_status=None):
    """Short markers of likely filtering/blocking. Signs, not verdicts."""
    out = []
    if dns_local_ok is False and dns_public_ok:
        out.append("системный резолвер не дал адрес, публичный DNS дал — проверьте локальный DNS и фильтрацию")
    if dns_mismatch:
        out.append("ответы DNS различаются — возможен CDN или фильтрация; сравните с другим ПК")
    if tcp443_ok and tls_ok is False:
        out.append("TCP 443 проходит, а TLS обрывается — типичный признак фильтрации по SNI")
    if http_status in (403, 451):
        out.append(f"HTTP {http_status} — возможна блокировка/заглушка")
    return out


# ---------------------------------------------------------------- fix actions

def disable_system_proxy():
    """ProxyEnable=0 (HKCU, no admin). Returns (ok, human message)."""
    import winreg
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE)
        try:
            prev = winreg.QueryValueEx(key, "ProxyServer")[0]
        except OSError:
            prev = None
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        winreg.CloseKey(key)
        # tell running apps the proxy settings changed (WinINet)
        try:
            import ctypes
            wininet = ctypes.windll.wininet
            wininet.InternetSetOptionW(0, 39, 0, 0)   # SETTINGS_CHANGED
            wininet.InternetSetOptionW(0, 37, 0, 0)   # REFRESH
        except Exception:
            pass
        return True, ("системный прокси отключён (был: %s). "
                      "Перезапустите браузер у абонента." % (prev or "не задан"))
    except Exception as e:
        return False, f"не удалось отключить прокси: {e}"


def flush_dns():
    """ipconfig /flushdns. Returns (ok, output). Needs admin on some builds."""
    try:
        r = subprocess.run(["ipconfig", "/flushdns"], capture_output=True, timeout=20)
        text = r.stdout.decode("cp866", errors="replace").strip()
        if r.returncode != 0 and "elevation" in text.lower():
            return False, "очистка DNS-кэша требует прав администратора"
        return r.returncode == 0, text
    except Exception as e:
        return False, str(e)


def reset_adapter(name):
    """Restart-NetAdapter (admin). WARNING: drops the link for a few seconds —
    the remote session may die with it. UI must confirm loudly."""
    safe = name.replace("'", "''")
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"Restart-NetAdapter -Name '{safe}' -Confirm:$false"],
            capture_output=True, timeout=90)
        if r.returncode == 0:
            return True, f"адаптер «{name}» перезапущен"
        err = r.stderr.decode("cp866", errors="replace").strip()
        return False, f"сброс адаптера не удался: {err or r.returncode}"
    except Exception as e:
        return False, f"сброс адаптера не удался: {e}"


# ---------------------------------------------------------------- escalation zip

def build_escalation_zip(path, texts, attachments):
    """texts: {filename_in_zip: text}; attachments: [file paths]."""
    import zipfile
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in texts.items():
            z.writestr(name, text)
        for fp in attachments:
            z.write(fp, os.path.basename(fp))
    return path
