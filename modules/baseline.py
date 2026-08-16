from __future__ import annotations
import json
from datetime import datetime
from pathlib import Path
from typing import Optional
from .models import ConnectionInfo, ListenerInfo


def load(path: Path) -> Optional[dict]:
    try:
        if not path.exists(): return None
        data=json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError): return None


def save(path: Path, connections: list[ConnectionInfo], listeners: list[ListenerInfo]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data={"created_at":datetime.now().isoformat(timespec="seconds"),"connections":sorted(x.key() for x in connections),"listeners":sorted(x.key() for x in listeners)}
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def compare(old: Optional[dict], connections: list[ConnectionInfo], listeners: list[ListenerInfo]) -> dict:
    cur_c={x.key() for x in connections}; cur_l={x.key() for x in listeners}
    if not old:
        return {"baseline_available":False,"new_connections":sorted(cur_c),"removed_connections":[],"new_listeners":sorted(cur_l),"removed_listeners":[]}
    old_c=set(old.get("connections",[])); old_l=set(old.get("listeners",[]))
    return {"baseline_available":True,"new_connections":sorted(cur_c-old_c),"removed_connections":sorted(old_c-cur_c),"new_listeners":sorted(cur_l-old_l),"removed_listeners":sorted(old_l-cur_l)}
