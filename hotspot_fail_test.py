"""Windows says "Wi-Fi device off" (code 3): radios are switched on, other Wi-Fi cards are switched off, and given back."""
import copy, json, os, sys, tempfile, threading, time
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dnsproxy, sharing, tun as tunmod
from backend import Backend

REAL_SLEEP = time.sleep
sharing.IS_WIN = True
tunmod.is_admin = lambda: True
sharing.time.sleep = lambda s: None

def adapter(name, desc, mac, kind_media, status, ipv4="", gw="", usb=False, default=False, guid="{G?}"):
    return dict(name=name, desc=desc, mac=mac, index=1, guid=guid, status=status, media=kind_media, virtual=False, hw=True,
                speed="", ipv4=ipv4, gw=gw, net="", default=default)
INTEL = adapter("Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", "58-6C-25-C7-4D-04", "Native 802.11", "Up", "192.168.26.5", "192.168.26.1", default=True, guid="{G1}")
DONGLE = adapter("Wi-Fi 2", "Realtek RTL8188FTV Wireless LAN 802.11n USB 2.0 Network Adapter", "98-03-CF-03-B0-5B", "Native 802.11", "Disconnected", "169.254.47.35", guid="{G3}")
TUN = dict(name="ZGateTun", desc="tun2socks Tunnel", mac="", index=12, guid="{G4}", status="Up", media="Unspecified", virtual=True, hw=False,
           speed="", ipv4="198.18.0.2", gw="198.18.0.1", net="", default=True)
DIRECT = dict(name="Local Area Connection* 2", desc="Microsoft Wi-Fi Direct Virtual Adapter", mac="5A-6C-25-C7-4D-04", index=14, guid="{G5}",
              status="Up", media="Native 802.11", virtual=True, hw=False, speed="", ipv4="192.168.137.1", gw="", net="", default=False)

class FakeProxy:
    def __init__(self, ip, port, **k): pass
    def start(self): return True
    def stop(self): pass
class FakeRelay(FakeProxy):
    NAME = dnsproxy.TcpRelay.NAME
    def __init__(self, ip, port, target): self.port = port
dnsproxy.DnsProxy, dnsproxy.TcpRelay = FakeProxy, FakeRelay
sharing.dnsproxy.DnsProxy, sharing.dnsproxy.TcpRelay = FakeProxy, FakeRelay

def world(mode, radios_changed=True):
    st = {"calls": [], "ops": [], "disabled": set(), "radios_done": False, "up": False, "state_during": None}
    def ps(script, timeout=45):
        st["calls"].append(script)
        if "Get-NetAdapter" in script and "ConvertTo-Json -InputObject @($out)" in script:
            ads = [copy.deepcopy(INTEL), copy.deepcopy(DONGLE), copy.deepcopy(TUN)]
            for a in ads:
                if a["name"] in st["disabled"]: a["status"] = "Disabled"
            if st["up"]: ads.append(copy.deepcopy(DIRECT))
            return 0, json.dumps(ads), ""
        if "GetRadiosAsync" in script and "SetStateAsync" in script:
            st["radios_done"] = True
            before = "Off" if radios_changed else "On"
            return 0, json.dumps({"ok": True, "radios": [{"name": "Wi-Fi 2", "before": before, "after": "On"}]}), ""
        if "-NetAdapter -Name $n" in script:
            op = "Disable" if script.count("Disable-NetAdapter") else "Enable"
            names = [n for n in ("Wi-Fi", "Wi-Fi 2") if "'%s'" % n in script]
            st["ops"].append((op, names))
            (st["disabled"].update if op == "Disable" else st["disabled"].difference_update)(names)
            if op == "Disable" and os.path.exists(sharing.STATE):
                st["state_during"] = json.load(open(sharing.STATE)).get("disabled")
            return 0, '{"ok":true}', ""
        if "StartTetheringAsync" in script and "ConfigureAccessPointAsync" in script:
            ok = (mode == "ok" or (mode == "radios" and st["radios_done"]) or (mode == "dongle" and "Wi-Fi 2" in st["disabled"]))
            if ok:
                st["up"] = True
                return 0, '{"ok":true,"via":"input","why_tun":"no profile","clients":0,"max":8}', ""
            return 0, '{"ok":false,"why":"start code 3","msg":""}', ""
        return 0, '{"ok":true}', ""
    def run(args, timeout=20):
        if args[:4] == ["netsh", "wlan", "start", "hostednetwork"]:
            return 1, "The hosted network couldn't be started. The group or resource is not in the correct state to perform the requested operation."
        return 0, "ok"
    sharing._run = run
    return ps, st

def setup(mode, same=False, **kw):
    ps, st = world(mode, **kw)
    b = Backend()
    b.cfg.update(tun=True, share_on=True, share_in="Wi-Fi", share_out="Wi-Fi 2", share_ssid="Home1", share_pass="12345678",
                 share_engine="windows", share_same=same, share_dns=False)
    b.tun.up_ok, b.tun.gw = True, "192.168.26.1"; b.tun.fix_routes = lambda: False
    b.share.ps = ps
    ev = []; b.event = lambda key, level="info", **k: ev.append((key, k))
    return b, st, ev
keys = lambda ev: [k for k, _ in ev]

# 1) the Wi-Fi radio was off: it is switched on and the hotspot started again; nothing else is touched
b, st, ev = setup("radios")
b.share._start()
assert b.share.state == "on" and b.share.method == "hotspot" and "e_share_radios_on" in keys(ev), (b.share.state, b.share.err)
assert not st["ops"] and b.share._disabled == []                                       # no adapter was switched off
b.share.stop()

# 2) the USB card cannot host: it is switched off, the built-in card hosts, the USB card is given back at stop
b, st, ev = setup("dongle", radios_changed=False)
b.share._start()
assert b.share.state == "on" and ("e_share_builtin", {"name": "Wi-Fi"}) in ev, (b.share.state, b.share.err)
assert st["ops"] == [("Disable", ["Wi-Fi 2"])] and st["state_during"] == ["Wi-Fi 2"]  # written to the state file BEFORE switching off
assert json.load(open(sharing.STATE))["disabled"] == ["Wi-Fi 2"]                       # and kept while sharing runs
b.share.stop()
assert st["ops"][-1] == ("Enable", ["Wi-Fi 2"]) and st["disabled"] == set() and not os.path.exists(sharing.STATE)

# 3) same adapter mode: the other cards are switched off before the first try (Windows must use this card)
b, st, ev = setup("dongle", same=True, radios_changed=False)
b.share._start()
assert b.share.state == "on" and st["ops"][0] == ("Disable", ["Wi-Fi 2"]), (b.share.state, b.share.err)
first_start = next(i for i, c in enumerate(st["calls"]) if "StartTetheringAsync" in c)
first_disable = next(i for i, c in enumerate(st["calls"]) if "Disable-NetAdapter" in c)
assert first_disable < first_start
b.share.stop(); assert st["disabled"] == set()

# 4) nothing works: a readable error (both reasons) and the cards are on again
b, st, ev = setup("never", radios_changed=False)
b.share._start_worker()
assert b.share.state == "error" and b.share.err[0] == "sh_e_hotspot"
txt = b.share.err[1]["err"]
assert "the Wi-Fi device is off or cannot host a hotspot (code 3)" in txt and "Hosted network:" in txt, txt
assert st["disabled"] == set() and b.share._disabled == [] and not os.path.exists(sharing.STATE)
assert ("Disable", ["Wi-Fi 2"]) in st["ops"] and st["ops"][-1][0] == "Enable"
b, st, ev = setup("never", same=True, radios_changed=False); b.share._start_worker()
assert b.share.err[0] == "sh_e_same_fail" and "code 3" in b.share.err[1]["err"] and st["disabled"] == set()

# 5) switched off while the other card is off: it is switched on again
b, st, ev = setup("dongle", radios_changed=False)
real = b.share.ps
def flip(script, timeout=45):
    out = real(script, timeout)
    if "Disable-NetAdapter" in script: b.share.request(False)
    return out
b.share.ps = flip
b.share.start()
for _ in range(200):
    if b.share.state == "off": break
    REAL_SLEEP(0.03)
REAL_SLEEP(0.2)
assert b.share.state == "off" and st["disabled"] == set() and not os.path.exists(sharing.STATE), (b.share.state, st["disabled"])

# 6) a crash while a card was off: the next start (as administrator) switches it on again
b, st, ev = setup("ok"); st["disabled"].add("Wi-Fi 2")                                # (the program start already runs this once)
with open(sharing.STATE, "w") as f:
    json.dump({"method": "hotspot", "pub": "Wi-Fi", "prv": "", "dns": None, "disabled": ["Wi-Fi 2"]}, f)
b.share.cleanup_stale()
assert st["disabled"] == set() and not os.path.exists(sharing.STATE)

# 7) readable reasons, and the diagnosis lines in the report
assert "Wi-Fi device is off" in sharing._why({"why": "start code 3"}) and sharing._why({"why": "start code 99"}) == "start code 99"
rep = sharing.report([], diag={"radios": ["Intel=On", "Wi-Fi 2=Off"], "capability": "DisabledByHardwareLimitation"})
assert "Wi-Fi 2=Off" in rep and "DisabledByHardwareLimitation" in rep
ps, st = world("ok")
d = sharing.hotspot_diag(lambda s, t=0: (0, json.dumps({"radios": ["Intel=On"], "capability": "Enabled"}), ""), "{G1}"); assert d["capability"] == "Enabled"
assert "error" in sharing.hotspot_diag(lambda s, t=0: (_ for _ in ()).throw(RuntimeError("x")), "{G1}")

# 8) the DNS option that older versions switched on by default is switched off once, then left alone
b = Backend(); b.cfg["share_dns"] = True; b.cfg.pop("share_dns_reset_done", None); b.save()
b = Backend(); assert b.cfg["share_dns"] is False and b.cfg["share_dns_reset_done"] is True
b.cfg["share_dns"] = True; b.save()
b = Backend(); assert b.cfg["share_dns"] is True                                       # chosen on purpose afterwards: kept
# 9) stress: the switch pressed in random order while the cards are being switched off / on; no card may stay off
import random
errors = []
threading.excepthook = lambda a: errors.append(a)
rnd = random.Random(21)
for mode in ("radios", "dongle", "never", "ok"):
    for same in (False, True):
        for round_ in range(8):
            b, st, ev = setup(mode, same=same, radios_changed=rnd.random() < 0.5); b.state = "on"
            b.share.request(True)
            for _ in range(rnd.randint(1, 7)):
                REAL_SLEEP(rnd.random() * 0.03)
                b.share.request(rnd.random() < 0.45)
            b.share.request(False)
            for _ in range(400):
                if b.share.state == "off" and b.share._busy.acquire(blocking=False):
                    b.share._busy.release(); break
                REAL_SLEEP(0.02)
            REAL_SLEEP(0.1)
            assert b.share.state == "off" and st["disabled"] == set() and b.share._disabled == [] and not os.path.exists(sharing.STATE), (mode, same, round_, b.share.state, st["disabled"], st["ops"])
assert not errors, errors
print("hotspot fail ok")
