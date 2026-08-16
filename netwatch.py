#!/usr/bin/env python3
from __future__ import annotations

import argparse
import platform
import socket
import sys
from datetime import datetime
from pathlib import Path

from modules.baseline import compare, load, save
from modules.firewall import FirewallResult, audit_log, block_ip
from modules.intelligence import collect_connections, collect_interfaces, collect_listeners, get_default_gateway, format_endpoint
from modules.reporter import build_report, save_report
from modules.risk_engine import analyze, summary

ROOT=Path(__file__).resolve().parent
DATA=ROOT/"data"; REPORTS=ROOT/"reports"
BASELINE=DATA/"baseline.json"; FIREWALL_LOG=REPORTS/"firewall_actions.log"


def system_info():
    boot=datetime.fromtimestamp(__import__('psutil').boot_time()); now=datetime.now(); sec=max(0,int((now-boot).total_seconds())); d,rem=divmod(sec,86400); h,rem=divmod(rem,3600); m=rem//60
    return {"hostname":socket.gethostname(),"operating_system":platform.system(),"kernel":platform.release(),"architecture":platform.machine(),"uptime":f"{d}d {h}h {m}m","scan_time":now.isoformat(timespec="seconds")}


def ask_block(finding) -> FirewallResult | None:
    if not finding.blockable or not finding.remote_ip: return None
    print("\n"+"!"*72)
    print("🚨 SUSPICIOUS TRAFFIC REQUIRES YOUR APPROVAL")
    print("!"*72)
    print(f"Risk       : {finding.risk}")
    print(f"Process    : {finding.process} (PID {finding.pid})")
    print(f"Remote     : {format_endpoint(finding.remote_ip,finding.remote_port)}")
    print("Reasons    :")
    for r in finding.reasons: print(f"  • {r}")
    print("\nNetWatch will NOT block anything without your explicit approval.")
    while True:
        choice=input("Block this remote IP? [y/N]: ").strip().lower()
        if choice in {"y","yes"}: return block_ip(finding.remote_ip)
        if choice in {"","n","no"}: return FirewallResult(True,"none","declined",finding.remote_ip,"User declined blocking",())
        print("Please enter y or n.")


def print_console(report, findings, actions):
    s=report["scan"]; sec=report["security"]; ch=report["baseline"]
    print("="*76); print("🛡️ NetWatch - PROFESSIONAL NETWORK SECURITY MONITOR"); print("="*76)
    print(f"Scan time: {s['scan_time']}\n")
    print("🖥️ SYSTEM INFORMATION"); print("-"*62)
    for k,label in (("hostname","Hostname"),("operating_system","Operating OS"),("kernel","Kernel"),("architecture","Architecture"),("uptime","Uptime")): print(f"{label:<13}: {s[k]}")
    print("\n🌐 NETWORK INTERFACES"); print("-"*62)
    for i in report["interfaces"]: print(f"\nInterface : {i['name']}\nStatus    : {'UP' if i['is_up'] else 'DOWN'}\nIPv4      : {', '.join(i['ipv4']) or 'None'}\nIPv6      : {', '.join(i['ipv6']) or 'None'}\nMAC       : {i['mac'] or 'None'}")
    print("\n🚪 DEFAULT GATEWAY"); print("-"*62); print(f"Gateway   : {report['gateway']['gateway'] or 'Unknown'}"); print(f"Interface : {report['gateway']['interface'] or 'Unknown'}")
    print("\n🔗 NETWORK INTELLIGENCE"); print("-"*62); print(f"Connections detected: {len(report['connections'])}")
    for c in report["connections"]:
        print("\n"+"="*64); print(f"Protocol     : {c['protocol']}\nStatus       : {c['status']}\nLocal        : {format_endpoint(c['local_ip'],c['local_port'])}\nRemote       : {format_endpoint(c['remote_ip'],c['remote_port'])}\nHostname     : {c['hostname'] or 'Not resolved'}\nService      : {c['service']}\nRemote Type  : {c['remote_class']}\nPID          : {c['process']['pid']}\nProcess      : {c['process']['name']}\nUser         : {c['process']['username']}\nExecutable   : {c['process']['executable']}")
    print("\n🔌 LISTENING SERVICES"); print("-"*62); print(f"Listening services detected: {len(report['listeners'])}")
    for l in report["listeners"]: print(f"\nPort       : {l['port']}\nAddress    : {l['address']}\nService    : {l['service']}\nExposure   : {l['exposure']}\nPID        : {l['process']['pid']}\nProcess    : {l['process']['name']}\nExecutable : {l['process']['executable']}")
    print("\n🧠 BASELINE CHANGE DETECTION"); print("-"*62); print(f"Baseline available : {ch['baseline_available']}\nNew connections    : {len(ch['new_connections'])}\nRemoved connections: {len(ch['removed_connections'])}\nNew listeners      : {len(ch['new_listeners'])}\nRemoved listeners  : {len(ch['removed_listeners'])}")
    print("\n🚨 SECURITY REPORT"); print("-"*62)
    if not findings: print("[INFO] No immediate network security concerns detected.")
    else:
        for f in findings: print(f"[{f.risk}] {f.title} | {f.process} | {format_endpoint(f.remote_ip,f.remote_port) if f.remote_ip else f.target}\n  " + "\n  ".join("• "+r for r in f.reasons))
    print("\n"+"-"*62); print(f"HIGH findings   : {sec['high']}\nMEDIUM findings : {sec['medium']}\nLOW connections : {sec['low_connections']}\nRISK SCORE      : {sec['risk_score']}/100\nOverall Risk    : {sec['overall_risk']}")
    if actions: print("\n🧱 FIREWALL ACTIONS"); [print(f"{a.action.upper():<10} {a.target:<40} {'OK' if a.success else 'FAILED'} - {a.message}") for a in actions]
    print("\n"+"="*76); print("✅ NETWATCH SCAN COMPLETE"); print("="*76)


def run(args):
    DATA.mkdir(exist_ok=True); REPORTS.mkdir(exist_ok=True)
    conns=collect_connections(); listeners=collect_listeners(); old=load(BASELINE); changes=compare(old,conns,listeners)
    new_keys=set(changes["new_connections"])
    findings=analyze(conns,listeners,new_keys)
    actions=[]
    if not args.no_block_prompt:
        for f in findings:
            result=ask_block(f)
            if result: actions.append(result); audit_log(FIREWALL_LOG,result)
    sec=summary(findings,len(conns)); report=build_report(system_info(),collect_interfaces(),get_default_gateway(),conns,listeners,changes,sec,actions)
    print_console(report,findings,actions)
    stamp=datetime.now().strftime("%Y%m%d_%H%M%S"); path=save_report(REPORTS/f"netwatch_{stamp}.json",report); save(BASELINE,conns,listeners)
    print(f"\n📄 JSON report: {path.relative_to(ROOT)}"); print(f"💾 Baseline: {BASELINE.relative_to(ROOT)}")
    return 0


def main():
    if sys.version_info<(3,10): print("ERROR: Python 3.10+ required."); return 1
    p=argparse.ArgumentParser(description="NetWatch - defensive network security monitor")
    p.add_argument("--no-block-prompt",action="store_true",help="scan without asking about blocking suspicious traffic")
    args=p.parse_args(); return run(args)

if __name__=="__main__": raise SystemExit(main())
