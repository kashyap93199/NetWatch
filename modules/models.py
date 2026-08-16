from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Optional

@dataclass(frozen=True)
class ProcessInfo:
    pid: Optional[int]
    name: str = "Unknown"
    username: str = "Unknown"
    executable: str = "Unknown"
    command: str = "Unknown"

    def to_dict(self) -> dict:
        return asdict(self)

@dataclass(frozen=True)
class ConnectionInfo:
    protocol: str
    status: str
    local_ip: str
    local_port: int
    remote_ip: Optional[str]
    remote_port: Optional[int]
    process: ProcessInfo
    remote_class: str
    hostname: Optional[str]
    service: str

    def key(self) -> str:
        p = self.process
        return "|".join((self.protocol, self.status, self.local_ip, str(self.local_port), self.remote_ip or "-", str(self.remote_port) if self.remote_port is not None else "-", p.name, p.executable))

@dataclass(frozen=True)
class ListenerInfo:
    address: str
    port: int
    exposure: str
    service: str
    process: ProcessInfo

    def key(self) -> str:
        p = self.process
        return "|".join((self.address, str(self.port), self.exposure, p.name, p.executable))
