from modules.firewall import build_block_command, validate_ip

def test_ipv4_nft_command():
    assert build_block_command("8.8.8.8","nft")==["nft","add","rule","inet","netwatch","output","ip","daddr","8.8.8.8","counter","drop"]

def test_ipv6_nft_command():
    assert build_block_command("2001:4860:4860::8888","nft")==["nft","add","rule","inet","netwatch","output","ip6","daddr","2001:4860:4860::8888","counter","drop"]

def test_invalid_ip():
    try: validate_ip("not-an-ip")
    except ValueError: return
    assert False
