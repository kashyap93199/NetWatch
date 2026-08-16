from modules.models import ConnectionInfo, ProcessInfo
from modules.risk_engine import analyze_connection

def test_public_https_is_low():
    c=ConnectionInfo("TCP","ESTABLISHED","192.168.1.5",50000,"8.8.8.8",443,ProcessInfo(1,"firefox","u","/usr/bin/firefox","firefox"),"PUBLIC",None,"HTTPS")
    assert analyze_connection(c).risk=="LOW"

def test_temp_process_is_elevated():
    c=ConnectionInfo("TCP","ESTABLISHED","192.168.1.5",50000,"8.8.8.8",443,ProcessInfo(1,"x","u","/tmp/x","x"),"PUBLIC",None,"HTTPS")
    assert analyze_connection(c).risk in {"MEDIUM","HIGH"}
