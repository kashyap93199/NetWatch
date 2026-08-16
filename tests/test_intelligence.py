from modules.intelligence import classify_ip, format_endpoint

def test_classify():
    assert classify_ip("127.0.0.1")=="LOOPBACK"
    assert classify_ip("192.168.1.1")=="PRIVATE"
    assert classify_ip("8.8.8.8")=="PUBLIC"

def test_ipv6_endpoint():
    assert format_endpoint("2001:4860:4860::8888",443)=="[2001:4860:4860::8888]:443"
