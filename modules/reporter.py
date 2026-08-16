from __future__ import annotations
import json
from datetime import datetime
from pathlib import Path
from .models import ConnectionInfo, ListenerInfo
from .risk_engine import Finding


def save_report(path: Path, report: dict) -> Path:
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(report,indent=2),encoding="utf-8")
    return path


def build_report(system,interfaces,gateway,connections:list[ConnectionInfo],listeners:list[ListenerInfo],changes,security,firewall_actions):
    return {"tool":"NetWatch","version":"1.0.0","scan":system,"interfaces":interfaces,"gateway":gateway,"connections":[{**c.__dict__,"process":c.process.to_dict()} for c in connections],"listeners":[{**l.__dict__,"process":l.process.to_dict()} for l in listeners],"baseline":changes,"security":security,"firewall_actions":[a.__dict__ for a in firewall_actions]}
