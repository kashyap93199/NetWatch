from modules.baseline import compare

def test_baseline_change():
    old={"connections":["old"],"listeners":["listener"]}
    out=compare(old,[],[])
    assert out["removed_connections"]==["old"]
    assert out["removed_listeners"]==["listener"]
