from __future__ import annotations
from dataclasses import dataclass, asdict
from pathlib import Path
from .models import ConnectionInfo, ListenerInfo

SUSPICIOUS_PORTS={23,135,139,445,1433,3306,3389,5432,5900,6379}
NETWORK_TOOLS={"nc","netcat","ncat","socat","telnet"}
SYSTEM_EXEC_PREFIXES=("/usr/bin/","/usr/sbin/","/bin/","/sbin/","/usr/lib/","/usr/libexec/")
TEMP_PREFIXES=("/tmp/","/var/tmp/","/dev/shm/")

@dataclass(frozen=True)
class Finding:
    kind: str
    risk: str
    score: int
    title: str
    target: str
    process: str
    pid: int | None
    remote_ip: str | None
    remote_port: int | None
    reasons: tuple[str,...]
    blockable: bool = False
    def to_dict(self): return asdict(self)


def executable_reasons(exe: str) -> list[str]:
    if not exe or exe in {"Unknown","Permission denied"}: return []
    p=Path(exe)
    reasons=[]
    if str(p).startswith(TEMP_PREFIXES): reasons.append("executable is located in a temporary/shared-memory directory")
    try:
        if not p.is_absolute(): reasons.append("executable path is not absolute")
    except Exception: pass
    return reasons


def _risk(score:int)->str:
    return "HIGH" if score>=60 else "MEDIUM" if score>=30 else "LOW"


def analyze_connection(c: ConnectionInfo, baseline_new: bool=False) -> Finding:
    score=0; reasons=[]; p=c.process
    reasons += executable_reasons(p.executable)
    if reasons: score += 40
    if p.name.lower() in NETWORK_TOOLS:
        score += 20; reasons.append("process is a direct network utility")
    if c.remote_class == "PUBLIC" and c.remote_port in SUSPICIOUS_PORTS:
        score += 30; reasons.append("public connection uses a commonly targeted service port")
    if baseline_new and c.remote_class == "PUBLIC":
        score += 10; reasons.append("public connection is new relative to the saved baseline")
    if c.status == "LISTEN":
        score += 5; reasons.append("connection is in a listening state")
    if not reasons: reasons.append("no immediate suspicious indicators")
    risk=_risk(score)
    title="Suspicious network connection" if risk!="LOW" else "Normal network connection"
    return Finding("connection",risk,min(score,100),title,f"{c.local_ip}:{c.local_port}",p.name,p.pid,c.remote_ip,c.remote_port,tuple(reasons), bool(c.remote_ip and risk in {"HIGH","MEDIUM"}))


def analyze_listener(l: ListenerInfo) -> Finding:
    score=0; reasons=[]; p=l.process
    reasons += executable_reasons(p.executable)
    if reasons: score += 40
    if l.exposure == "PUBLIC": score += 40; reasons.append("listener is bound to a public address")
    elif l.exposure == "ALL_INTERFACES": score += 25; reasons.append("listener is exposed on all interfaces")
    elif l.exposure == "PRIVATE_NETWORK": score += 15; reasons.append("listener is reachable on the private network")
    if l.port in SUSPICIOUS_PORTS and l.exposure != "LOCALHOST": score += 25; reasons.append("listener uses a commonly targeted port")
    if not reasons: reasons.append("localhost-only listener with no immediate suspicious indicators")
    risk=_risk(score)
    return Finding("listener",risk,min(score,100),"Suspicious listening service" if risk!="LOW" else "Normal listener",f"{l.address}:{l.port}",p.name,p.pid,None,None,tuple(reasons),False)


def analyze(connections:list[ConnectionInfo], listeners:list[ListenerInfo], new_connection_keys:set[str]) -> list[Finding]:
    findings=[]
    for c in connections:
        f=analyze_connection(c,c.key() in new_connection_keys)
        if f.risk != "LOW": findings.append(f)
    for l in listeners:
        f=analyze_listener(l)
        if f.risk != "LOW": findings.append(f)
    return findings


def summary(findings:list[Finding], total_connections:int) -> dict:
    high=sum(f.risk=="HIGH" for f in findings); med=sum(f.risk=="MEDIUM" for f in findings)
    score=min(100, high*40+med*15)
    overall="HIGH" if score>=70 else "MEDIUM" if score>=30 else "LOW"
    return {"high":high,"medium":med,"low_connections":total_connections,"risk_score":score,"overall_risk":overall,"findings":[f.to_dict() for f in findings]}
