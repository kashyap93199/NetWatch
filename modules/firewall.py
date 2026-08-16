from __future__ import annotations
import ipaddress
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

@dataclass(frozen=True)
class FirewallResult:
    success: bool
    backend: str
    action: str
    target: str
    message: str
    command: tuple[str,...]


def validate_ip(value: str) -> str:
    clean=value.split("%",1)[0]
    ipaddress.ip_address(clean)
    return clean


def choose_backend() -> str | None:
    if shutil.which("nft"): return "nft"
    if shutil.which("iptables"): return "iptables"
    return None


def build_block_command(ip: str, backend: str) -> list[str]:
    ip=validate_ip(ip)
    if backend == "nft":
        return ["nft","add","rule","inet","netwatch","output","ip","daddr",ip,"counter","drop"] if ":" not in ip else ["nft","add","rule","inet","netwatch","output","ip6","daddr",ip,"counter","drop"]
    if backend == "iptables": return ["iptables","-I","OUTPUT","-d",ip,"-j","DROP"]
    raise ValueError("No supported firewall backend available")


def _run(cmd: list[str]) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        return r.returncode, r.stdout.strip(), r.stderr.strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 1, "", str(e)


def _ensure_nft_chain() -> tuple[bool, str]:
    # NetWatch keeps its own table/chain so it does not rewrite the user's
    # existing firewall policy. The commands are idempotent at the Python
    # level: existence is checked before creation.
    rc, _, _ = _run(["nft", "list", "table", "inet", "netwatch"])
    if rc != 0:
        rc, _, err = _run(["nft", "add", "table", "inet", "netwatch"])
        if rc != 0:
            return False, err or "unable to create nftables netwatch table"

    rc, _, _ = _run(["nft", "list", "chain", "inet", "netwatch", "output"])
    if rc != 0:
        rc, _, err = _run([
            "nft", "add", "chain", "inet", "netwatch", "output",
            "{", "type", "filter", "hook", "output", "priority", "0", ";", "policy", "accept", ";", "}"
        ])
        if rc != 0:
            return False, err or "unable to create nftables output chain"
    return True, ""


def block_ip(ip: str, *, execute: bool=True) -> FirewallResult:
    try:
        clean = validate_ip(ip)
    except ValueError as e:
        return FirewallResult(False, "none", "block", ip, str(e), ())

    backend = choose_backend()
    if not backend:
        return FirewallResult(False, "none", "block", clean, "No nft or iptables backend found", ())

    if backend == "nft":
        family = "ip6" if ":" in clean else "ip"
        cmd = ["nft", "add", "rule", "inet", "netwatch", "output", family, "daddr", clean, "counter", "drop"]
    else:
        cmd = ["iptables", "-I", "OUTPUT", "-d", clean, "-j", "DROP"]

    if not execute:
        return FirewallResult(True, backend, "dry-run", clean, "Firewall command generated; not executed", tuple(cmd))

    if backend == "nft":
        ok, message = _ensure_nft_chain()
        if not ok:
            return FirewallResult(False, backend, "block", clean, message, tuple(cmd))
        rc, out, err = _run(cmd)
    else:
        # Avoid duplicate iptables rules when the same IP is approved twice.
        rc_check, _, _ = _run(["iptables", "-C", "OUTPUT", "-d", clean, "-j", "DROP"])
        if rc_check == 0:
            return FirewallResult(True, backend, "block", clean, "Firewall rule already exists", tuple(cmd))
        rc, out, err = _run(cmd)

    if rc == 0:
        return FirewallResult(True, backend, "block", clean, "Firewall rule added", tuple(cmd))

    text = (err or out or "firewall command failed").strip()
    if "Operation not permitted" in text or "Permission denied" in text:
        text = "Root privileges are required to modify the firewall"
    return FirewallResult(False, backend, "block", clean, text, tuple(cmd))


def audit_log(path: Path, result: FirewallResult) -> None:
    path.parent.mkdir(parents=True,exist_ok=True)
    line=f"{datetime.now().isoformat(timespec='seconds')} | {result.action} | {result.target} | {result.backend} | {'SUCCESS' if result.success else 'FAILED'} | {result.message}\n"
    with path.open("a",encoding="utf-8") as f: f.write(line)
