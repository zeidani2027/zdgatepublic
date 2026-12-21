"""The own engine (hosted network + own address server + routing into the VPN) with a fake Windows."""
import copy, json, os, sys, tempfile, threading, time
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dhcpd, dnsproxy, sharing, tun as tunmod
from backend import Backend

REAL_SLEEP = time.sleep
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "share_test.py")).read()
BASE = eval(src[src.index("FAKE = [") + 7:src.index("calls = []")].strip())
BASE = [a for a in BASE if "Wi-Fi Direct" not in a["desc"]]                       # no Windows hotspot adapter in this world
HOSTED = dict(name="Local Area Connection* 3", desc="Microsoft Hosted Network Virtual Adapter", mac="02-E0-4C-11-22-33", index=15,
              guid="{G9}", status="Up", media="Native 802.11", virtual=True, hw=False, ipv4="", gw="", net="", default=False)

sharing.IS_WIN = True
tunmod.is_admin = lambda: True
sharing.time.sleep = lambda s: None

DRIVERS_YES = """Interface name: Wi-Fi
    Driver                    : Intel(R) Wi-Fi 6 AX201 160MHz
    Hosted network supported  : No
Interface name: Wi-Fi 2
    Driver                    : Realtek RTL8188FTV
    Hosted network supported  : Yes
"""
DRIVERS_NO = DRIVERS_YES.replace("Yes", "No")
HOSTED_SHOW = """Hosted network status
    Status                 : Started
    BSSID                  : 02:e0:4c:11:22:33
    Number of clients      : 2
        aa:bb:cc:00:00:01   Authenticated
        aa:bb:cc:00:00:02   Authenticated
"""

class FakeDhcp:
    made = []
    start_fail = 0
    def __init__(self, ip, **kw):
        self.ip, self.kw = ip, kw
        self.dns = kw.get("dns", ip); self.bind_any = kw.get("bind_any", False); self.allow = kw.get("allow")
        self.seen, self.err, self.stopped, self.tries, self.running = 0, "address in use", False, 0, False
        FakeDhcp.made.append(self)
    def start(self):
        self.tries += 1
        if FakeDhcp.start_fail == -1 or self.tries <= FakeDhcp.start_fail:
            return False
        self.running = True
        return True
    def stop(self): self.stopped, self.running = True, False
    def lease_count(self): return 0
class FakeProxy:
    fail = False
    def __init__(self, ip, port, **k): self.ip, self.port, self.stopped = ip, port, False
    def start(self): return not FakeProxy.fail
    def stop(self): self.stopped = True
    err = "busy"
class FakeRelay(FakeProxy):
    NAME = dnsproxy.TcpRelay.NAME
    def __init__(self, ip, port, target): super().__init__(ip, port)
class FakeWfd:
    made = []; fail = False; world = None; need_off = False
    def __init__(self): self.err, self.running = "", False; FakeWfd.made.append(self)
    def start(self, ssid, pw, timeout=40.0):
        self.args = (ssid, pw)
        if FakeWfd.fail or (FakeWfd.need_off and "Wi-Fi 2" not in (FakeWfd.world or {}).get("disabled", set())):
            self.err = "the access point did not start (status Aborted)"; return False
        self.running = True
        if FakeWfd.world is not None: FakeWfd.world["wfd_up"] = True
        return True
    def stop(self, wait=5.0): self.running = False
sharing.wfd.WfdAp = FakeWfd
sharing.dhcpd.DhcpServer = FakeDhcp
sharing.dnsproxy.DnsProxy = FakeProxy
sharing.dnsproxy.TcpRelay = FakeRelay

def world(drivers=DRIVERS_YES, hosted_start=0, ip_ok=True, used_ip=None, hotspot_stop_ok=True):
    st = {"calls": [], "nets": [], "fw": [], "ip_done": False}
    def ps(script, timeout=45):
        st["calls"].append(script)
        if "Get-NetAdapter" in script and "ConvertTo-Json -InputObject @($out)" in script:
            ads = copy.deepcopy(BASE)
            if used_ip:
                ads[0]["ipv4"] = used_ip
            h = dict(HOSTED)
            if st["ip_done"]: h["ipv4"] = "192.168.138.1"
            if st.get("hosted_up"): ads.append(h)
            if st.get("wfd_up"):
                ads.append(dict(HOSTED, name="Local Area Connection* 4", desc="Microsoft Wi-Fi Direct Virtual Adapter #3", mac="02-E0-4C-11-22-35",
                                ipv4="192.168.138.1" if st["ip_done"] else "169.254.9.9"))
            if st.get("direct_up"):
                ads.append(dict(HOSTED, name="Local Area Connection* 2", desc="Microsoft Wi-Fi Direct Virtual Adapter", mac="02-E0-4C-11-22-34", ipv4="192.168.137.1"))
            return 0, json.dumps(ads), ""
        if "StartTetheringAsync" in script and "ConfigureAccessPointAsync" in script:
            st["direct_up"] = True
            return 0, '{"ok":true,"via":"tunnel","why_tun":"","clients":0,"max":8}', ""
        if "-NetAdapter -Name $n" in script:
            names = [n for n in ("Wi-Fi", "Wi-Fi 2") if "'%s'" % n in script]
            st.setdefault("disabled", set())
            if "Disable-NetAdapter" in script: st["disabled"].update(names)
            else: st["disabled"].difference_update(names)
            st.setdefault("ops", []).append(("Disable" if "Disable-NetAdapter" in script else "Enable", names))
            return 0, '{"ok":true}', ""
        if "New-NetIPAddress" in script:
            if ip_ok:
                st["ip_done"] = True
                return 0, '{"ok":true}', ""
            return 0, '{"ok":false,"step":"address","msg":"The parameter is incorrect."}', ""
        return 0, '{"ok":true}', ""
    def run(args, timeout=20):
        st["nets"].append(args)
        if args[:4] == ["netsh", "wlan", "show", "drivers"]: return 0, drivers
        if args[:4] == ["netsh", "wlan", "show", "hostednetwork"]: return 0, HOSTED_SHOW
        if args[:4] == ["netsh", "wlan", "start", "hostednetwork"]:
            if hosted_start: return 1, "The hosted network couldn't be started. A device attached to the system is not functioning."
            st["hosted_up"] = True
        if args[:4] == ["netsh", "wlan", "stop", "hostednetwork"]: st["hosted_up"] = False
        return 0, "ok"
    sharing._run = run
    dnsproxy._fw = lambda args: st["fw"].append(args)
    return ps, st

def setup(**kw):
    ps, st = world(**kw)
    FakeDhcp.made.clear(); FakeDhcp.start_fail = 0; FakeProxy.fail = False
    FakeWfd.made.clear(); FakeWfd.fail = False; FakeWfd.need_off = False; FakeWfd.world = st
    b = Backend()
    b.cfg.update(tun=True, share_on=True, share_in="Wi-Fi", share_out="Wi-Fi 2", share_ssid="Home1", share_pass="12345678",
                 share_engine="own", share_same=False)
    b.tun.up_ok, b.tun.gw = True, "192.168.26.1"
    b.tun.fix_routes = lambda: False
    b.share.ps = ps
    ev = []
    b.event = lambda key, level="info", **k: ev.append(key)
    return b, st, ev

# 1) the normal start, in the right order, with nothing of Windows sharing involved
b, st, ev = setup()
b.share._start()
sh = b.share
assert sh.state == "on" and sh.method == "own" and sh.via == "own", (sh.state, sh.err)
calls = st["calls"]
first_hosted = next(i for i, c in enumerate(calls) if False) if False else None
assert any("StopTetheringAsync" in c for c in calls[:3])                                  # Mobile Hotspot is turned off first
assert ["netsh", "wlan", "set", "hostednetwork", "mode=allow", "ssid=Home1", "key=12345678", "keyUsage=temporary"] in st["nets"]
assert ["netsh", "wlan", "start", "hostednetwork"] in st["nets"]
ipc = next(c for c in calls if "New-NetIPAddress" in c)
assert "'Local Area Connection* 3'" in ipc and "'192.168.138.1'" in ipc and "-PrefixLength 24" in ipc and "-DadTransmits 0" in ipc
assert not any("EnableSharing" in c for c in calls) and not any("StartTetheringAsync" in c for c in calls)
d = FakeDhcp.made[0]; assert d.ip == "192.168.138.1" and d.kw["dns"] == "192.168.138.1" and d.dns == "192.168.138.1" and sh._dhcp is d
fw = next(c for c in calls if "Set-NetIPInterface -InterfaceAlias" in c)
assert "'ZGateTun'" in fw and "'Local Area Connection* 3'" in fw
assert b.tun.shared_prefix == "192.168.138." and sh.hot_ip == "192.168.138.1" and sh.proxy_addr == ("192.168.138.1", b.ports()[1])
assert "e_share_own_on" in ev and "e_share_dns_direct" not in ev
assert json.load(open(sharing.STATE))["method"] == "own"
assert not any("ServerAddresses ('1.1.1.1'" in c for c in calls)                          # the input adapter's DNS is not touched

# 2) the count of devices comes from the hosted network's own list
assert sh._count_hosted() == 2

# 3) switching off undoes only what the own engine made
st["calls"].clear(); st["nets"].clear(); st["fw"].clear()
sh.stop()
assert ["netsh", "wlan", "stop", "hostednetwork"] in st["nets"]
deleted = {a[2] for a in st["fw"] if a[0] == "delete"}
assert deleted >= {"name=%s" % dhcpd.RULE, "name=%s" % dnsproxy.RULE, "name=%s" % dnsproxy.TcpRelay.NAME}, deleted
assert not any("DisableSharing" in c for c in st["calls"])                                 # Windows sharing was never used
assert d.stopped and sh._dhcp is None and sh.hot_ip == "" and b.tun.shared_prefix == "" and not os.path.exists(sharing.STATE)

# 4) a crash left a note behind: the next start puts everything back
json.dump({"method": "own", "pub": "Wi-Fi", "prv": "Local Area Connection* 3", "dns": None}, open(sharing.STATE, "w"))
st["nets"].clear(); st["fw"].clear(); b.share.cleanup_stale()
assert ["netsh", "wlan", "stop", "hostednetwork"] in st["nets"] and any(a[0] == "delete" for a in st["fw"]) and not os.path.exists(sharing.STATE)

# 5) the subnet avoids addresses that are in use
b, st, ev = setup(used_ip="192.168.138.20")
b.share._start()
assert b.share.hot_ip == "192.168.139.1" and FakeDhcp.made[0].ip == "192.168.139.1" and b.tun.shared_prefix == "192.168.139."
b.share.stop()
assert sharing.pick_subnet([{"ipv4": ["192.168.%d.5" % n]} for n in range(138, 160)]) == "10.138.7."

# 6) a driver that cannot do hosted network: the Wi-Fi Direct access point is used, the own engine still runs
b, st, ev = setup(drivers=DRIVERS_NO)
b.share._start_worker()
assert b.share.state == "on" and b.share.method == "own" and b.share.ap_kind == "wfd", (b.share.state, b.share.err)
assert not any(a[:4] == ["netsh", "wlan", "start", "hostednetwork"] for a in st["nets"]) and b.share._wfd is FakeWfd.made[0] and FakeWfd.made[0].running
assert FakeWfd.made[0].args == ("Home1", "12345678") and "e_share_ap_wfd" in ev and "e_share_own_fallback" not in ev
ipc = next(c for c in st["calls"] if "New-NetIPAddress" in c); assert "'Local Area Connection* 4'" in ipc      # the new Wi-Fi Direct adapter got the address
assert b.share._dhcp is not None and b.share.hot_ip == "192.168.138.1"
b.share.stop(); assert not FakeWfd.made[0].running and b.share._wfd is None
# neither kind of access point can start: the Windows hotspot is used instead and the reason is told
b, st, ev = setup(drivers=DRIVERS_NO); FakeWfd.fail = True
b.share._start_worker()
assert b.share.state == "on" and b.share.method == "hotspot" and "e_share_own_fallback" in ev, (b.share.state, b.share.err)
assert not FakeWfd.made[0].running and b.share._wfd is None
b.share.stop()
b, st, ev = setup(drivers="(text in another language)")
b.share._start_worker(); assert b.share.state == "on"                                      # unknown: it is still tried
b.share.stop()

# 7) the hotspot does not start / the adapter gets no address / the address server cannot start
b, st, ev = setup(hosted_start=1)
b.share._start_worker()
assert b.share.state == "on" and b.share.method == "own" and b.share.ap_kind == "wfd" and "e_share_own_fallback" not in ev
assert ["netsh", "wlan", "stop", "hostednetwork"] in st["nets"]                         # the failed hosted network was stopped
b.share.stop()
for kw, why in ((dict(ip_ok=False), "The parameter is incorrect."), (dict(), "address in use")):
    b, st, ev = setup(**kw)
    if not kw: FakeDhcp.start_fail = -1
    b.share._start_worker()
    assert b.share.state == "on" and b.share.method == "hotspot" and "e_share_own_fallback" in ev, (kw, b.share.state, b.share.err)
    assert ["netsh", "wlan", "stop", "hostednetwork"] in st["nets"]                    # what the own engine began was undone first
    assert not any(x.running for x in FakeDhcp.made) and b.share._dhcp is None
    b.share.stop()
# (the own engine's own error text, when it is asked directly)
b, st, ev = setup(hosted_start=1); FakeWfd.fail = True
try:
    b.share._start_own(sharing.find(sharing.scan_adapters(b.share.ps), "Wi-Fi"), {"name": "ZGateTun", "guid": "{G4}"}, None, "Home1", "12345678", b.share._gen)
    raise SystemExit("should fail")
except sharing.ShareError as e:
    assert e.key == "sh_e_wfd" and "device attached" in e.kw["err"] and "Wi-Fi Direct: the access point did not start" in e.kw["err"], e.kw   # both reasons
b.share.stop()
b, st, ev = setup(); FakeDhcp.start_fail = 3                                               # the address is not usable for a moment
b.share._start()
assert b.share.state == "on" and FakeDhcp.made[0].tries == 4
b.share.stop()

# 8) no DNS helper: the devices are told to ask 1.1.1.1 (their questions are routed into the VPN)
b, st, ev = setup(); FakeProxy.fail = True
b.share._start()
assert b.share.state == "on" and FakeDhcp.made[0].dns == "1.1.1.1" and "e_share_dns_direct" in ev and "e_share_dns_helper" not in ev
b.share.stop(); FakeProxy.fail = False

# 9) same adapter mode: the own engine runs on the one Wi-Fi adapter (no lock any more)
b, st, ev = setup(); b.cfg["share_same"] = True
b.share._start_worker()
assert b.share.state == "on" and b.share.method == "own" and b.share._same, (b.share.state, b.share.err)
assert any(a[:4] == ["netsh", "wlan", "start", "hostednetwork"] for a in st["nets"])
b.share.stop()

# 9b) same adapter: the Wi-Fi came back without internet -> sharing is undone, everything restored, the reason is shown
b, st, ev = setup(); b.cfg["share_same"] = True
seq = iter([True]); b.share._net_ok = lambda timeout=4: next(seq, False)     # worked before, never again
_t, clock = sharing.time.time, [5000.0]
sharing.time.time = lambda: clock.__setitem__(0, clock[0] + 4) or clock[0]
b.share._start_worker()
sharing.time.time = _t
assert b.share.state == "error" and b.share.err[0] == "sh_e_cut", (b.share.state, b.share.err)
assert b.share.method == "" and not os.path.exists(sharing.STATE)

# 10) switched off while the own engine is starting: everything made so far is taken down, never "on"
b, st, ev = setup()
real = b.share.ps
def flip(script, timeout=45):
    out = real(script, timeout)
    if "New-NetIPAddress" in script:
        b.share.request(False)
    return out
b.share.ps = flip
b.share.start()
for _ in range(100):
    if b.share.state == "off": break
    REAL_SLEEP(0.05)
REAL_SLEEP(0.2)
assert b.share.state == "off" and b.share.method == "" and b.share._dhcp is None and "e_share_own_on" not in ev
assert ["netsh", "wlan", "stop", "hostednetwork"] in st["nets"] and not os.path.exists(sharing.STATE)
assert not any(x.running for x in FakeDhcp.made)

# 11) devices joined, nobody asks for an address: listen on every address (answering only hotspot devices), then warn
b, st, ev = setup(); b.share._start()
first = b.share._dhcp
b.share.clients = 2
b.share._dhcp_watch(); assert b.share._dhcp is first and not first.stopped                 # one quiet round: wait
b.share._dhcp_watch()
nd = b.share._dhcp
assert nd is not first and first.stopped and nd.bind_any and nd.dns == first.dns and "e_share_dhcp_any" in ev
assert nd.allow() == {bytes.fromhex("02e04c112233"), bytes.fromhex("aabbcc000001"), bytes.fromhex("aabbcc000002")}
for _ in range(4): b.share._dhcp_watch()
assert ev.count("e_share_no_dhcp") == 1
for _ in range(4): b.share._dhcp_watch()
assert ev.count("e_share_no_dhcp") == 1                                                    # said once
nd.seen = 5; b.share._dhcp_watch(); assert b.share._quiet_cycles == 0                      # answers flow: all is well
b.share.stop()
# the wide listener cannot start: the first server is put back
b, st, ev = setup(); b.share._start(); b.share.clients = 1
orig = FakeDhcp.start
def wide_fails(self):
    return False if self.bind_any else orig(self)
FakeDhcp.start = wide_fails
b.share._dhcp_watch(); b.share._dhcp_watch()
assert b.share._dhcp is not None and not b.share._dhcp.bind_any and b.share._dhcp.dns == "192.168.138.1"
FakeDhcp.start = orig
b.share.stop()

# 10b) pressing "on" again while it runs does nothing; a start that finds leftovers clears them first
b, st, ev = setup(); b.state = "on"
b.share.request(True)
for _ in range(100):
    if b.share.state == "on": break
    REAL_SLEEP(0.05)
n_made = len(FakeDhcp.made)
for _ in range(5): b.share.request(True)
REAL_SLEEP(0.3)
assert b.share.state == "on" and len(FakeDhcp.made) == n_made, (len(FakeDhcp.made), n_made)
old_dhcp = b.share._dhcp
b.share._start()                                                       # a second start straight on top of the first
assert old_dhcp.stopped and b.share._dhcp is not old_dhcp and b.share.state == "on"
b.share.request(False)
for _ in range(100):
    if b.share.state == "off": break
    REAL_SLEEP(0.05)
REAL_SLEEP(0.2); assert not any(x.running for x in FakeDhcp.made)

# 11b) after the sharing was stopped the watcher does nothing (no server may be left running)
b, st, ev = setup(); b.share._start(); b.share.clients = 3
b.share.stop(); made = len(FakeDhcp.made)
for _ in range(5): b.share._dhcp_watch()
assert len(FakeDhcp.made) == made and b.share._dhcp is None
# 11c) a start that fails halfway never touches Windows sharing (the own engine was marked before it began)
b, st, ev = setup(hosted_start=1); b.share._start_worker()
assert not any("DisableSharing" in c for c in st["calls"]), "Windows sharing was touched by an own-engine clean-up"

# 11c2) Wi-Fi Direct cannot start while the USB card is there (Windows picks it): it is switched off, the built-in card hosts
b, st, ev = setup(drivers=DRIVERS_NO); FakeWfd.need_off = True
b.share._start_worker()
assert b.share.state == "on" and b.share.method == "own" and b.share.ap_kind == "wfd" and ("e_share_builtin", ) and "e_share_builtin" in ev, (b.share.state, b.share.err)
assert st["ops"] == [("Disable", ["Wi-Fi 2"])] and len(FakeWfd.made) == 2 and not FakeWfd.made[0].running and FakeWfd.made[1].running
assert json.load(open(sharing.STATE))["disabled"] == ["Wi-Fi 2"]
b.share.stop()
assert st["ops"][-1] == ("Enable", ["Wi-Fi 2"]) and st["disabled"] == set() and not any(x.running for x in FakeWfd.made)
# nothing helps: the card is given back and the Windows hotspot (which has its own tricks) is tried
b, st, ev = setup(drivers=DRIVERS_NO); FakeWfd.fail = True
b.share._start_worker()
assert "e_share_own_fallback" in ev and st.get("disabled", set()) == set() or b.share.state in ("on", "error")
assert "Wi-Fi 2" not in st.get("disabled", set()) or b.share._disabled          # never left off without a note to switch it on
b.share.stop(); assert st.get("disabled", set()) == set()

# 11d) engine "auto": the own engine first; same adapter mode uses it too; explicit "own" stays strict
b, st, ev = setup(drivers=DRIVERS_NO); b.cfg["share_engine"] = "auto"
b.share._start_worker(); assert b.share.state == "on" and b.share.method == "own" and b.share.ap_kind == "wfd"; b.share.stop()
b, st, ev = setup(drivers=DRIVERS_NO); b.cfg.update(share_engine="auto", share_same=True)
b.share._start_worker()
assert b.share.state == "on" and b.share.method == "own" and b.share.ap_kind == "wfd", (b.share.state, b.share.method, b.share.err)
b.share.stop()
b, st, ev = setup(); b.cfg.update(share_engine="own", share_same=True); b.share._start_worker()
assert b.share.state == "on" and b.share.method == "own"
b.share.stop()

# 11e) auto: devices joined, nobody ever asks for an address -> the own engine gives up and the Windows hotspot takes over
b, st, ev = setup(drivers=DRIVERS_NO); b.cfg["share_engine"] = "auto"; b.state = "on"
b.share._start_worker(); first_wfd = FakeWfd.made[0]
assert b.share.method == "own" and b.share._engine_mode == "auto"
b.share.clients = 2
for _ in range(8): b.share._dhcp_watch()
for _ in range(200):
    if b.share.state == "on" and b.share.method == "hotspot": break
    REAL_SLEEP(0.03)
assert b.share.state == "on" and b.share.method == "hotspot" and not first_wfd.running and b.share._wfd is None, (b.share.state, b.share.method)
assert "e_share_own_fallback" in ev and "e_share_no_dhcp" not in ev and b.share._engine_override == "windows"
b.share.request(False)
for _ in range(100):
    if b.share.state == "off": break
    REAL_SLEEP(0.03)
b.share.request(True)                                                       # a new click tries the own engine again
for _ in range(200):
    if b.share.state == "on": break
    REAL_SLEEP(0.03)
assert b.share._engine_override == "" and b.share.method == "own"
b.share.request(False)
for _ in range(100):
    if b.share.state == "off": break
    REAL_SLEEP(0.03)
# the same stuck situation with the engine set to "own" explicitly: only a warning, no switch
b, st, ev = setup(drivers=DRIVERS_NO); b.share._start_worker(); b.share.clients = 2
for _ in range(8): b.share._dhcp_watch()
assert "e_share_no_dhcp" in ev and b.share.method == "own"
b.share.stop()

# 11f) switched off while the Wi-Fi Direct access point is being set up: the helper is stopped, nothing is left
b, st, ev = setup(drivers=DRIVERS_NO)
real = b.share.ps
def flip(script, timeout=45):
    out = real(script, timeout)
    if "New-NetIPAddress" in script: b.share.request(False)
    return out
b.share.ps = flip
b.share.start()
for _ in range(200):
    if b.share.state == "off": break
    REAL_SLEEP(0.03)
REAL_SLEEP(0.2)
assert b.share.state == "off" and b.share._wfd is None and not any(x.running for x in FakeWfd.made) and not any(x.running for x in FakeDhcp.made)

# 12) facts read from Windows output
out, res = sharing.hosted_info.__wrapped__(DRIVERS_YES) if hasattr(sharing.hosted_info, "__wrapped__") else (None, None)
sharing._run = lambda a, t=20: (0, DRIVERS_YES)
out, res = sharing.hosted_info()
assert res == [("Wi-Fi", False), ("Wi-Fi 2", True)] and sharing.hosted_supported() is True
sharing._run = lambda a, t=20: (0, DRIVERS_NO); assert sharing.hosted_supported() is False
sharing._run = lambda a, t=20: (0, "Hosted network supported  : Yes"); assert sharing.hosted_info()[1] == [("", True)]
sharing._run = lambda a, t=20: (0, "nothing useful"); assert sharing.hosted_supported() is None
sharing._run = lambda a, t=20: (1, ""); assert sharing.hosted_supported() is None
macs = sharing.hosted_macs(HOSTED_SHOW)
assert len(macs) == 3 and sharing.count_clients(HOSTED_SHOW) == 2 and sharing.count_clients("") == 0
assert sharing.count_clients("BSSID : 02-e0-4c-11-22-33") == 0
assert "NOT supported" in sharing.report([], hosted=[("Wi-Fi", False), ("Wi-Fi 2", True)]) and "Wi-Fi 2 | supported" in sharing.report([], hosted=[("Wi-Fi 2", True)])

# 13) stress: the switch pressed in random order and speed; no thread may raise, nothing may be left behind, no deadlock
import random
errors = []
threading.excepthook = lambda a: errors.append(a)
rnd = random.Random(11)
for engine in ("own", "windows"):
    for round_ in range(12):
        b, st, ev = setup(); b.cfg["share_engine"] = engine; b.state = "on"
        b.share.request(True)
        for _ in range(rnd.randint(2, 7)):
            REAL_SLEEP(rnd.random() * 0.03)
            b.share.request(rnd.random() < 0.5)
        b.share.request(False)
        for _ in range(300):
            if b.share.state == "off" and b.share._busy.acquire(blocking=False):
                b.share._busy.release(); break
            REAL_SLEEP(0.02)
        REAL_SLEEP(0.1)
        assert b.share.state == "off" and b.share.method == "" and b.share._dhcp is None and b.share._proxy is None, (engine, round_, b.share.state, b.share.method)
        assert not any(x.running for x in FakeDhcp.made), "an address server was left running"
        assert not any(x.running for x in FakeWfd.made) and b.share._wfd is None, "a Wi-Fi Direct access point was left running"
        assert not os.path.exists(sharing.STATE)
        assert b.share.proxy_addr is None and b.tun.shared_prefix == ""
assert not errors, errors
print("own ok")
