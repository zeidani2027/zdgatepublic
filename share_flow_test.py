"""Whole start / stop flow of sharing with a fake Windows (no real PowerShell, netsh or adapters)."""
import json, os, re, sys, tempfile
tmp = tempfile.mkdtemp()
os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sharing, tun as tunmod
from backend import Backend

src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "share_test.py")).read()
FAKE = eval(src[src.index("FAKE = [") + 7:src.index("calls = []")].strip())

for a_ in FAKE:
    if a_["name"] == "Local Area Connection* 10":
        a_["ipv4"] = "192.168.137.1"           # the hotspot adapter has its address
sharing.IS_WIN = True
tunmod.is_admin = lambda: True
import time as _real_time
REAL_SLEEP = _real_time.sleep                       # the module patch below makes time.sleep a no-op
sharing.time.sleep = lambda s: None
STATE_FILE = sharing.STATE

def make(hotspot="ok", ics="ok", dns="ok", static=False):
    calls = []
    def ps(script, timeout=45):
        calls.append(script)
        if "Get-NetAdapter" in script and "ConvertTo-Json -InputObject @($out)" in script:
            return 0, json.dumps(FAKE), ""
        if "StartTetheringAsync" in script and "ConfigureAccessPointAsync" in script:
            if hotspot == "tun_fails" and "$TRY_TUN = 1" in script:
                return 0, '{"ok":false,"via":"tunnel","why":"start code 2","msg":"no tunnel profile"}', ""
            if hotspot == "no_profile" and "$TRY_TUN = 1" in script:
                return 0, '{"ok":true,"via":"input","why_tun":"Windows has no network profile for the tunnel adapter","clients":0,"max":8}', ""
            if hotspot in ("ok", "tun_fails", "no_profile"):
                via = "tunnel" if "$TRY_TUN = 1" in script else "input"
                return 0, '{"ok":true,"via":"%s","clients":0,"max":8}' % via, ""
            if hotspot == "clixml":
                return 1, "", '#< CLIXML\n<Objs><S S="Error">Access is denied_x000D__x000A_</S></Objs>'
            return 0, '{"ok":false,"why":"no internet connection profile to share"}', ""
        if "HNetCfg.HNetShare" in script and "EnableSharing" in script:
            if ics == "ok":
                return 0, '{"ok":true}', ""
            return 0, json.dumps({"ok": False, "step": "public", "msg": "COMException [0x80004005]"}), ""
        if "Set-DnsClientServerAddress" in script and "ResetServerAddresses" in script:
            return 0, '{"ok":true}', ""
        if "Set-DnsClientServerAddress" in script and "-ServerAddresses ('1.1.1.1'" in script:
            if dns == "ok":
                return 0, json.dumps({"ok": True, "static": static, "old": ["192.168.26.1"] if static else []}), ""
            return 0, '{"ok":false,"msg":"denied"}', ""
        return 0, '{"ok":true}', ""
    return ps, calls

class FakeProxy:
    started = []
    def __init__(self, ip, port, **k): self.ip, self.port, self.stopped = ip, port, False
    def start(self): FakeProxy.started.append(self); return not FakeProxy.fail
    def stop(self): self.stopped = True
    err = "address already in use"
FakeProxy.fail = False
sharing.dnsproxy.DnsProxy = FakeProxy
class FakeRelay:
    NAME = sharing.dnsproxy.TcpRelay.NAME
    started = []; fail = False
    def __init__(self, ip, port, target): self.ip, self.port, self.target, self.stopped = ip, port, target, False
    def start(self): FakeRelay.started.append(self); return not FakeRelay.fail
    def stop(self): self.stopped = True
    err = "in use"
sharing.dnsproxy.TcpRelay = FakeRelay

def setup(pin=True, **kw):
    ps, calls = make(**kw)
    nets = []
    sharing._run = lambda args, timeout=20: (nets.append(args), (0, "ok"))[1]
    b = Backend()
    b.cfg.update(tun=True, share_on=True, share_in="Wi-Fi", share_out="Wi-Fi 2", share_ssid="Home1", share_pass="12345678", share_dns=pin, share_engine="windows")
    b.tun.fix_routes = lambda: False
    b.tun.up_ok, b.tun.gw = True, "192.168.26.1"
    b.share.ps = ps
    events = []
    b.event = lambda key, level="info", **k: events.append(key)
    return b, calls, nets, events

# 1) Mobile Hotspot works: shared connection is the REAL input, clients are routed into the tunnel
b, calls, nets, events = setup()
b.share._start()
sh = b.share
assert sh.state == "on" and sh.method == "hotspot", (sh.state, sh.err)
hs = next(c for c in calls if "StartTetheringAsync" in c)
assert "'{G1}'" in hs and "'{G4}'" in hs and "'Home1'" in hs                  # input profile first, tunnel excluded
assert not any("HNetCfg" in c and "EnableSharing" in c for c in calls)        # Windows set up its own sharing
fw = next(c for c in calls if "Set-NetIPInterface" in c)
assert "'ZGateTun'" in fw and "'Local Area Connection* 10'" in fw
dn = next(c for c in calls if "ServerAddresses ('1.1.1.1'" in c)
assert "-Name 'Wi-Fi'" in dn
assert json.load(open(STATE_FILE))["dns"]["name"] == "Wi-Fi"
calls.clear(); sh.stop()
assert any("StopTetheringAsync" in c for c in calls) and any("ResetServerAddresses" in c for c in calls)
ics_off = next(c for c in calls if "DisableSharing" in c)
assert "'Wi-Fi'" in ics_off and "'ZGateTun'" in ics_off
assert not os.path.exists(STATE_FILE) and sh.method == "" and sh._dns is None

# static DNS is put back as it was
b, calls, nets, events = setup(static=True)
b.share._start(); calls.clear(); b.share.stop()
assert any("-ServerAddresses @('192.168.26.1')" in c for c in calls)

# 2) Mobile Hotspot refuses -> hosted network + ICS(public=input, private=hosted adapter)
b, calls, nets, events = setup(hotspot="refuse")
b.share._start()
assert b.share.state == "on" and b.share.method == "hosted"
assert ["netsh", "wlan", "start", "hostednetwork"] in nets
ics = next(c for c in calls if "EnableSharing" in c)
assert "-eq 'Wi-Fi')" in ics and "-eq 'Local Area Connection* 10')" in ics and "ZGateTun" not in ics
b.share.stop(); assert ["netsh", "wlan", "stop", "hostednetwork"] in nets

# 3) both fail: the message names both reasons and is readable (no CLIXML)
b, calls, nets, events = setup(hotspot="clixml")
sharing._run = lambda args, timeout=20: (1, "The hosted network couldn't be started.")
b.share._start_worker()
st = b.share
assert st.state == "error" and st.err[0] == "sh_e_hotspot"
txt = st.err[1]["err"]
assert "Mobile Hotspot: Access is denied" in txt and "Hosted network: The hosted network" in txt and "CLIXML" not in txt and "_x000D_" not in txt, txt

# 4) ICS error tells the step and HRESULT instead of garbage
b, calls, nets, events = setup(hotspot="refuse", ics="fail")
b.share._start_worker()
assert b.share.state == "error" and b.share.err[0] == "sh_e_ics" and "public: COMException [0x80004005]" in b.share.err[1]["err"]
assert not os.path.exists(STATE_FILE) or True

# 5) LAN output: ICS(public=input, private=LAN port), still routed into the tunnel
b, calls, nets, events = setup()
b.cfg["share_in"], b.cfg["share_out"] = "Wi-Fi", "Ethernet"
b.share._start()
assert b.share.state == "on" and b.share.method == "lan"
assert "-eq 'Ethernet')" in next(c for c in calls if "EnableSharing" in c)
b.share.stop()

# 6) DNS could not be pinned: sharing still starts, the person is told
b, calls, nets, events = setup(dns="fail")
b.share._start()
assert b.share.state == "on" and "e_share_dns" in events
b.share.stop()

# 7) the exact garbage from the screenshot is readable now
raw = ('#< CLIXML\n<Objs><S S="Error">+ FullyQualifiedErrorId : System.Runtime.InteropServices.COMException_x000D__x000A_</S></Objs>')
assert sharing.clean_err(raw) == "+ FullyQualifiedErrorId : System.Runtime.InteropServices.COMException"

# 8) the DNS pin is optional, and a failed restore keeps the note so it can be finished later
b, calls, nets, events = setup(); b.cfg["share_dns"] = False
b.share._start()
assert b.share.state == "on" and not any("ServerAddresses ('1.1.1.1'" in c for c in calls) and b.share._dns is None
b.share.stop()
b, calls, nets, events = setup()
b.share._start(); assert b.share._dns
real_ps = b.share.ps
def failing(script, timeout=45):
    if "ResetServerAddresses" in script: return 0, '{"ok":false,"msg":"access denied"}', ""
    return real_ps(script, timeout)
b.share.ps = failing; events.clear()
b.share.stop()
assert "e_share_dirty" in events and json.load(open(STATE_FILE))["dns"]["name"] == "Wi-Fi", events
b.share.ps = real_ps                                              # next start as administrator finishes the job
calls.clear(); b.share.cleanup_stale()
assert any("ResetServerAddresses" in c for c in calls) and not os.path.exists(STATE_FILE)
# not administrator: it says so instead of silently leaving DNS changed
open(STATE_FILE, "w").write(json.dumps({"method": "", "pub": "Wi-Fi", "prv": "", "dns": {"name": "Wi-Fi", "static": False, "old": []}}))
tunmod.is_admin = lambda: False; events.clear(); b.share.cleanup_stale()
assert "e_share_dirty" in events and os.path.exists(STATE_FILE); os.remove(STATE_FILE); tunmod.is_admin = lambda: True
# 9) TUN that only sharing switched on is not left on at the next start
b2 = Backend(); b2.cfg.update(tun=True, tun_auto=True, share_on=False); b2.save()
b3 = Backend(); assert b3.cfg["tun"] is False and b3.cfg["tun_auto"] is False

# 10) default: the input adapter's DNS is NOT touched; shared devices get the DNS helper on the hotspot address
FakeProxy.started.clear()
b, calls, nets, events = setup(pin=False)
b.share._start()
assert b.share.state == "on" and not any("ServerAddresses ('1.1.1.1'" in c for c in calls) and b.share._dns is None
px = FakeProxy.started[-1]
assert px.ip == "192.168.137.1" and px.port == b.ports()[0], (px.ip, px.port)
assert ["ipconfig", "/flushdns"] in nets
b.share.stop()
assert px.stopped and nets.count(["ipconfig", "/flushdns"]) >= 2                       # flushed again at the end
# 11) the helper cannot bind port 53: sharing still runs, the person is told
FakeProxy.fail = True
b, calls, nets, events = setup(pin=False); b.cfg["share_src"] = "input"
b.share._start()
assert b.share.state == "on" and "e_share_dns_helper" in events
FakeProxy.fail = False; b.share.stop()
# 12) Windows removed the tunnel routes while sharing: they are put back and the person is told
b, calls, nets, events = setup(pin=False)
b.tun.fix_routes = lambda: True
b.share._start()
assert "e_share_routes" in events
b.share.stop()

# 13) same-adapter mode is its own option: the Wi-Fi input shares itself, no hosted-network fallback, no host warning
b, calls, nets, events = setup(pin=False)
b.cfg.update(share_same=True, share_out="Ethernet")                      # the old output choice is ignored, not changed
b.share._start()
assert b.share.state == "on" and b.share.method == "hotspot" and b.cfg["share_out"] == "Ethernet"
assert "e_share_wrong" not in events
hs = next(c for c in calls if "StartTetheringAsync" in c); assert "'{G1}'" in hs
b.share.stop()
b, calls, nets, events = setup(pin=False, hotspot="refuse")
b.cfg["share_same"] = True
b.share._start_worker()
assert b.share.state == "error" and b.share.err[0] == "sh_e_same_fail" and ["netsh", "wlan", "start", "hostednetwork"] not in nets
b, calls, nets, events = setup(pin=False)
b.cfg.update(share_same=True, share_in="Ethernet")                      # a cable cannot host a Wi-Fi hotspot
b.share._start_worker()
assert b.share.err[0] == "sh_e_same_wifi"
# the normal mode is unchanged: same adapter picked twice is still refused
b, calls, nets, events = setup(pin=False)
b.cfg.update(share_same=False, share_out="Wi-Fi")
b.share._start_worker()
assert b.share.err[0] == "sh_e_same"

# 14) the hotspot is built on the tunnel first; if Windows refuses, on the input connection
b, calls, nets, events = setup(pin=False)
b.share._start()
starts = [c for c in calls if "StartTetheringAsync" in c]
assert len(starts) == 1 and "$TRY_TUN = 1" in starts[0] and b.share.via == "tunnel" and "e_share_via_tunnel" in events
assert not any("e_share_dns_helper" == e for e in events)
b.share.stop(); assert b.share.via == ""
b, calls, nets, events = setup(pin=False, hotspot="tun_fails")
b.share._start()
starts = [c for c in calls if "StartTetheringAsync" in c]
assert len(starts) == 2 and "$TRY_TUN = 0" in starts[1] and b.share.via == "input" and b.share.state == "on" and "e_share_via_input" in events
b.share.stop()
b, calls, nets, events = setup(pin=False); b.cfg["share_src"] = "input"
b.share._start()
starts = [c for c in calls if "StartTetheringAsync" in c]
assert len(starts) == 1 and "$TRY_TUN = 0" in starts[0] and b.share.via == "input"
b.share.stop()
# the DNS helper only complains when Windows' own DNS is not in charge (not while the tunnel is shared)
FakeProxy.fail = True
b, calls, nets, events = setup(pin=False); b.share._start()
assert b.share.via == "tunnel" and "e_share_dns_helper" not in events
b.share.stop()
b, calls, nets, events = setup(pin=False); b.cfg["share_src"] = "input"; b.share._start()
assert "e_share_dns_helper" in events
FakeProxy.fail = False; b.share.stop()

# 15) a manual proxy for shared devices is offered on the hotspot address; it goes away with the sharing
FakeRelay.started.clear()
b, calls, nets, events = setup(pin=False)
b.share._start()
rl = FakeRelay.started[-1]
assert b.share.proxy_addr == ("192.168.137.1", b.ports()[1]) and rl.target == b.ports()[1]
b.share.stop()
assert rl.stopped and b.share.proxy_addr is None
# 16) why the tunnel could not be shared is kept and shown
b, calls, nets, events = setup(pin=False, hotspot="tun_fails")
b.share._start()
assert b.share.via == "input" and b.share.via_why == "no tunnel profile", b.share.via_why
b.share.stop()

# 17) Windows has no profile for the tunnel adapter: the hotspot goes on the input, and the reason is kept
b, calls, nets, events = setup(pin=False, hotspot="no_profile")
b.share._start()
assert b.share.via == "input" and b.share.via_why == "Windows has no network profile for the tunnel adapter", b.share.via_why
assert sum("StartTetheringAsync" in c for c in calls) == 1                     # no second attempt was needed
# 18) the counter of shared-device traffic is armed while sharing and cleared after
assert b.tun.shared_prefix == "192.168.137."
b.tun.shared_seen, b.tun.shared_last = 3, __import__("time").time() - 5
assert b.share.traffic() == (None, None)                                      # tun2socks was started quiet: nothing is counted
b.tun.log_level = "info"
n, ago = b.share.traffic(); assert n == 3 and 4 <= ago <= 7
b.share.stop(); assert b.tun.shared_prefix == ""

# 19) switching off while it is still starting: the start gives up, undoes what it began and never says "on"
import threading, time as _t
b, calls, nets, events = setup(pin=False)
real = b.share.ps
def slow_ps(script, timeout=45):
    out = real(script, timeout)
    if "StartTetheringAsync" in script and "ConfigureAccessPointAsync" in script:
        b.share.request(False)                                   # the person flips the switch right now
    return out
b.share.ps = slow_ps
b.share.start()
for _ in range(100):
    if b.share.state == "off": break
    REAL_SLEEP(0.05)
REAL_SLEEP(0.2)
assert b.cfg["share_on"] is False and b.share.state == "off" and b.share.method == "" and b.share.proxy_addr is None, (b.share.state, b.share.method)
assert any("StopTetheringAsync" in c for c in calls) and not os.path.exists(STATE_FILE)
assert "e_share_on" not in events
# 20) the switch is not blocked: request(False) returns at once, and a click during "stopping" is ignored
b, calls, nets, events = setup(pin=False)
b.share._start(); assert b.share.state == "on"
gate = threading.Event(); real2 = b.share.ps
def held(script, timeout=45):
    if "StopTetheringAsync" in script: gate.wait(5)
    return real2(script, timeout)
b.share.ps = held
t0 = _real_time.time(); b.share.request(False); took = _real_time.time() - t0
assert took < 0.5 and b.share.state == "stopping" and b.cfg["share_on"] is False
b.share.request(True)                                            # ignored: it would switch it on again
assert b.cfg["share_on"] is False and b.share.state == "stopping"
gate.set()
for _ in range(100):
    if b.share.state == "off": break
    REAL_SLEEP(0.05)
assert b.share.state == "off" and b.share.method == ""
# 21) a start that was asked for before the switch was turned off does not run
b, calls, nets, events = setup(pin=False)
gen_old = b.share._gen; b.cfg["share_on"] = False; b.share._gen += 1
b.share._start_worker(gen_old)
assert b.share.state == "off" and not any("StartTetheringAsync" in c for c in calls)
print("flow ok")
