from __future__ import annotations

import ipaddress
import socket
import subprocess
from typing import Optional

import psutil

from .models import ConnectionInfo, ListenerInfo, ProcessInfo

KNOWN_SERVICES = {20:"FTP-DATA",21:"FTP",22:"SSH",23:"TELNET",25:"SMTP",53:"DNS",67:"DHCP",68:"DHCP",80:"HTTP",110:"POP3",123:"NTP",135:"MS-RPC",139:"NETBIOS",143:"IMAP",443:"HTTPS",445:"SMB",465:"SMTPS",587:"SMTP-SUBMISSION",993:"IMAPS",995:"POP3S",1433:"MSSQL",3306:"MYSQL",3389:"RDP",5432:"POSTGRESQL",5900:"VNC",6379:"REDIS",8080:"HTTP-ALT",8443:"HTTPS-ALT"}


def classify_ip(address: Optional[str]) -> str:
    if not address:
        return "NONE"
    clean = address.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return "INVALID"
    if ip.is_loopback: return "LOOPBACK"
    if ip.is_private: return "PRIVATE"
    if ip.is_link_local: return "LINK_LOCAL"
    if ip.is_multicast: return "MULTICAST"
    if ip.is_reserved: return "RESERVED"
    return "PUBLIC"


def format_endpoint(address: Optional[str], port: Optional[int]) -> str:
    if not address: return "-"
    if port is None: return address
    clean = address.split("%", 1)[0]
    try:
        if ipaddress.ip_address(clean).version == 6:
            return f"[{address}]:{port}"
    except ValueError:
        pass
    return f"{address}:{port}"


def reverse_dns(address: Optional[str], timeout: float = 1.0) -> Optional[str]:
    if not address or classify_ip(address) != "PUBLIC": return None
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        host, _, _ = socket.gethostbyaddr(address.split("%", 1)[0])
        return host or None
    except (socket.herror, socket.gaierror, OSError):
        return None
    finally:
        socket.setdefaulttimeout(old)


def service_name(port: Optional[int]) -> str:
    if port is None: return "NONE"
    if port in KNOWN_SERVICES: return KNOWN_SERVICES[port]
    try: return socket.getservbyport(port, "tcp").upper()
    except OSError: return "UNKNOWN"


def get_process_info(pid: Optional[int]) -> ProcessInfo:
    if pid is None: return ProcessInfo(None)
    try:
        p = psutil.Process(pid)
        def get(fn, default="Permission denied"):
            try: return fn()
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess): return default
        cmd = get(p.cmdline, [])
        if isinstance(cmd, list): cmd = " ".join(str(x) for x in cmd)
        return ProcessInfo(pid, str(get(p.name)), str(get(p.username)), str(get(p.exe)), str(cmd or "Unknown"))
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return ProcessInfo(pid)


def collect_interfaces() -> list[dict]:
    out = []
    stats = psutil.net_if_stats()
    for name, entries in psutil.net_if_addrs().items():
        ipv4, ipv6, mac = [], [], None
        for e in entries:
            if e.family == socket.AF_INET: ipv4.append(e.address)
            elif e.family == socket.AF_INET6: ipv6.append(e.address)
            elif hasattr(psutil, "AF_LINK") and e.family == psutil.AF_LINK: mac = e.address
        out.append({"name":name,"is_up":bool(stats.get(name) and stats[name].isup),"ipv4":ipv4,"ipv6":ipv6,"mac":mac})
    return sorted(out, key=lambda x:x["name"])


def _run(command: list[str], timeout: int = 3) -> str:
    try:
        r = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def get_default_gateway() -> dict:
    output = _run(["ip", "route", "show", "default"])
    for line in output.splitlines():
        parts = line.split()
        if "via" in parts and "dev" in parts:
            try: return {"gateway":parts[parts.index("via")+1],"interface":parts[parts.index("dev")+1]}
            except (IndexError, ValueError): pass
    return {"gateway":None,"interface":None}


def _protocol(c) -> str:
    if c.type == socket.SOCK_STREAM: return "TCP"
    if c.type == socket.SOCK_DGRAM: return "UDP"
    return "UNKNOWN"


def collect_connections() -> list[ConnectionInfo]:
    try: raw = psutil.net_connections(kind="inet")
    except psutil.AccessDenied: return []
    out, seen = [], set()
    for c in raw:
        if not c.laddr: continue
        rip = c.raddr.ip if c.raddr else None
        rport = c.raddr.port if c.raddr else None
        proto = _protocol(c)
        key = (proto, c.status, c.laddr.ip, c.laddr.port, rip, rport, c.pid)
        if key in seen: continue
        seen.add(key)
        out.append(ConnectionInfo(proto, c.status or "NONE", c.laddr.ip, c.laddr.port, rip, rport, get_process_info(c.pid), classify_ip(rip), reverse_dns(rip), service_name(rport)))
    return sorted(out, key=lambda x:x.key())


def exposure(address: str) -> str:
    clean = address.split("%", 1)[0]
    if clean in {"0.0.0.0", "::"}: return "ALL_INTERFACES"
    category = classify_ip(address)
    return {"LOOPBACK":"LOCALHOST","PRIVATE":"PRIVATE_NETWORK","PUBLIC":"PUBLIC"}.get(category, category)


def collect_listeners() -> list[ListenerInfo]:
    try: raw = psutil.net_connections(kind="tcp")
    except psutil.AccessDenied: return []
    out, seen = [], set()
    for c in raw:
        if c.status != psutil.CONN_LISTEN or not c.laddr: continue
        address, port = c.laddr.ip, c.laddr.port
        key=(address,port,c.pid)
        if key in seen: continue
        seen.add(key)
        out.append(ListenerInfo(address,port,exposure(address),service_name(port),get_process_info(c.pid)))
    return sorted(out, key=lambda x:(x.address,x.port,x.process.pid or -1))
