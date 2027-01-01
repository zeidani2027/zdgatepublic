"""A core that removed settings.vnext (Xray 26.12): VLESS / VMess outbounds are converted to the flat form."""
import json, os, stat, sys, tempfile
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
dump = os.path.join(tmp, "dump.json")
fake = os.path.join(tmp, "xray")
open(fake, "w").write('''#!/usr/bin/env python3
import json, os, socket, sys
args = sys.argv[1:]
flat = [x for x in os.environ.get("FAKE_FLAT", "").split(",") if x]
if args[:1] == ["version"]:
    print("Xray 26.12.22 (fake)"); sys.exit(0)
test = "-test" in args
if test and os.environ.get("FAKE_NOTEST"):
    print("flag provided but not defined: -test"); sys.exit(2)
cfg = json.load(open(args[args.index("-c") + 1]))
for o in cfg.get("outbounds", []):
    if o.get("protocol") in flat and (o.get("settings") or {}).get("vnext"):
        print('infra/conf: The feature %s outbound "settings.vnext" has been removed and migrated to flat "settings" ("address", "port", ... directly in "settings")' % o["protocol"].upper())
        sys.exit(1)
if test:
    sys.exit(0)
json.dump(cfg, open(os.environ["FAKE_DUMP"], "w"))
port = cfg["inbounds"][0]["port"]
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", port)); s.listen(5)
print("[Warning] core: Xray started", flush=True)
while True:
    c, _ = s.accept(); c.recv(4096)
    c.sendall(b"HTTP/1.1 204 No Content\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n"); c.close()
''')
os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
os.environ["ZGATE_XRAY"] = fake; os.environ["FAKE_DUMP"] = dump
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engine

VL = {"protocol": "vless", "settings": {"vnext": [{"address": "h.example", "port": 443, "users": [
      {"id": "11111111-2222-3333-4444-555555555555", "encryption": "none", "flow": "xtls-rprx-vision", "level": 0}]}]},
      "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {"serverName": "x.example", "publicKey": "k"}}}
VM = {"protocol": "vmess", "settings": {"vnext": [{"address": "m.example", "port": 2082, "users": [
      {"id": "11111111-2222-3333-4444-555555555555", "alterId": 0, "security": "auto"}]}]},
      "streamSettings": {"network": "ws", "security": "tls", "tlsSettings": {"serverName": "m.example"}}}

# ---- to_flat
f = engine.to_flat(VL)
assert "vnext" not in f["settings"] and f["settings"] == {"address": "h.example", "port": 443, "id": "11111111-2222-3333-4444-555555555555",
       "encryption": "none", "flow": "xtls-rprx-vision", "level": 0}, f["settings"]
assert f["streamSettings"] == VL["streamSettings"] and f["protocol"] == "vless"
assert "vnext" in VL["settings"], "the original is not modified"
g = engine.to_flat(VM)["settings"]
assert g == {"address": "m.example", "port": 2082, "id": "11111111-2222-3333-4444-555555555555", "security": "auto"}, g
tr = {"protocol": "trojan", "settings": {"servers": [{"address": "t", "port": 1, "password": "p"}]}}
assert engine.to_flat(tr)["settings"] == {"address": tr["settings"]["servers"][0]["address"], **tr["settings"]["servers"][0]}, "trojan is flattened too"

def run(flat_env, ob, notest=False):
    engine._FLAT_CACHE.clear()
    os.environ["FAKE_FLAT"] = flat_env
    if notest: os.environ["FAKE_NOTEST"] = "1"
    else: os.environ.pop("FAKE_NOTEST", None)
    if os.path.exists(dump): os.remove(dump)
    ms, why, lines = engine.ping_debug(ob, 6)
    return ms, why, json.load(open(dump))["outbounds"][0]["settings"]

# ---- 1) a core that removed vnext for VLESS: the config the core really receives is flat and it works
ms, why, st = run("vless", VL)
assert ms is not None and why == "ok", (ms, why)
assert "vnext" not in st and st["address"] == "h.example" and st["id"].startswith("1111") and st["flow"] == "xtls-rprx-vision", st
# ---- 2) VMess still on vnext in that core: left alone
ms, why, st = run("vless", VM)
assert ms is not None and "vnext" in st, st
# ---- 3) both removed
ms, why, st = run("vless,vmess", VM)
assert ms is not None and "vnext" not in st and st["security"] == "auto" and "alterId" not in st, st
# ---- 4) an older core: nothing changes
ms, why, st = run("", VL)
assert ms is not None and "vnext" in st
# ---- 5) the core does not know -test: decided by the version (26.12.22 is flat)
ms, why, st = run("vless", VL, notest=True)
assert ms is not None and "vnext" not in st, st
# ---- 6) added at run time through the API
captured = []
engine._api = lambda port, *a: (captured.append(json.load(open(a[-1]))), True)[1]
engine._FLAT_CACHE.clear(); os.environ["FAKE_FLAT"] = "vless"
assert engine.api_add_outbound(12345, "srv-9", VL)
assert "vnext" not in captured[0]["outbounds"][0]["settings"], captured
# ---- 7) the report says what the core needs
import connreport
r = connreport.Report(None)
b = type("B", (), {"cfg": {}, "state": "off", "tun": None})()
connreport.step_system(r, b, "t")
assert any("outbound settings form" in l and "vless=flat" in l for l in r.lines), r.lines
print("flat outbound ok")
