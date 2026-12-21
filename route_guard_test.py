"""Server host routes survive a gateway change; sharing never switches off the input Wi-Fi and undoes itself when the
internet does not come back."""
import os, sys, tempfile, threading, time
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tun as T
import sharing

# ---- Tun.fix_server_routes
calls = []
T._run = lambda args, timeout=15: (calls.append(list(args)) or (0, ""))
T.Tun._save_state = lambda self: None
def rows(default_gw, host_gw, ip="203.0.113.5"):
    r = [["Network", "Destination", "Netmask"], ["0.0.0.0", "0.0.0.0", default_gw, "192.168.1.20", "25"]]
    if host_gw:
        r.append([ip, "255.255.255.255", host_gw, "192.168.1.20", "28"])
    return r
t = T.Tun(); t.up_ok = True; t.routes = {"203.0.113.5"}; t.gw = "192.168.1.1"

T._route_rows = lambda: rows("192.168.1.1", "192.168.1.1")
assert t.fix_server_routes() is False and not calls, "all present: nothing to do (and no PowerShell)"

T._route_rows = lambda: rows("10.0.0.1", None)                       # Wi-Fi reconnected: new gateway, host route gone
T.default_gateway = lambda: ("10.0.0.1", "Wi-Fi")
assert t.fix_server_routes() is True
assert t.gw == "10.0.0.1"
assert ["route", "add", "203.0.113.5", "mask", "255.255.255.255", "10.0.0.1", "metric", "3"] in calls
assert ["route", "delete", "203.0.113.5", "mask", "255.255.255.255"] in calls

calls.clear()
T._route_rows = lambda: rows("10.0.0.1", "10.0.0.1")
assert t.fix_server_routes() is False and not calls, "after the repair it is quiet again"

def nogw():
    raise T.CoreError("Could not find the default gateway.")
T._route_rows = lambda: rows(None, None); T.default_gateway = nogw    # no real network at this moment
t.gw = "10.0.0.1"
assert t.fix_server_routes() is False and t.gw == "10.0.0.1", "wait for the next look, change nothing"

# fix_routes uses it and reports it
T._route_present = lambda gw, rows=None: True
T._route_rows = lambda: rows("10.0.0.1", None); T.default_gateway = lambda: ("10.0.0.1", "Wi-Fi")
assert t.fix_routes() is True
t.up_ok = False
assert t.fix_routes() is False

# ---- Sharing: _host_card / _others_off(protect) / _settle
class FakeTun:
    n = 0
    def fix_routes(self): FakeTun.n += 1; return False
class FakeB:
    tun = FakeTun()
    def ports(self): return (1080, 1081)
    def log(self, m): pass
    def notify(self, k): pass
sh = sharing.Sharing.__new__(sharing.Sharing)
sh.b, sh._gen, sh._disabled = FakeB(), 1, []
sh.events = []
sh.event = lambda *a, **k: sh.events.append(a)
sharing.time.sleep = lambda s: None

inp = {"name": "Wi-Fi", "kind": "wifi", "usb": False}
dongle = {"name": "Wi-Fi 2", "kind": "wifi", "usb": True}
sh._wifi_present = lambda: [inp, dongle]
assert sh._host_card(inp, dongle) == "Wi-Fi", "a dongle that cannot host: the built-in (input) card does"
assert sh._host_card(inp, inp, same=True) == "Wi-Fi", "same-adapter mode: the input hosts"
eth = {"name": "Ethernet", "kind": "lan", "usb": False}
assert sh._host_card(eth, dongle) == "Wi-Fi", "cable input: the built-in Wi-Fi card"

off = []
sh.ps = lambda script, timeout=45: off.append(script) or (0, "{}", "")
sh._save_state = lambda: None
assert sh._others_off("Wi-Fi 2", protect="Wi-Fi") is False and not off, "the input is never switched off"
sh._wifi_present = lambda: [inp, dongle, {"name": "Wi-Fi 3", "kind": "wifi", "usb": True}]
assert sh._others_off("Wi-Fi 2", protect="Wi-Fi") is True and sh._disabled == ["Wi-Fi 3"]

# settle: internet back after a repair -> fine
sh._disabled = []
seq = iter([False, False, True]); sh._net_ok = lambda timeout=4: next(seq)
sh._settle(1, True)
assert FakeTun.n >= 3, "routes are re-checked on every round"
# settle: it never comes back -> ShareError, so Sharing._fail takes everything down
sh._net_ok = lambda timeout=4: False
real_time = sharing.time.time; clock = [1000.0]
sharing.time.time = lambda: clock.__setitem__(0, clock[0] + 5) or clock[0]
try:
    sh._settle(1, True); raise SystemExit("must fail")
except sharing.ShareError as e:
    assert e.key == "sh_e_cut"
# settle: it was already dead before -> not our fault, no rollback
sh._settle(1, False)
sharing.time.time = real_time
import i18n
assert i18n.tr("sh_e_cut") != "sh_e_cut"
print("route guard ok")
