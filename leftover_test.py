"""Leftovers of an older run are reported (never changed on their own); the VPN's own start stays as quiet as before."""
import json, os, sys, tempfile
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sharing, tun as tunmod
from backend import Backend

sharing.IS_WIN = True
def make(dns="1.1.1.1/8.8.8.8", hotspot_on=False, reset_ok=True):
    calls = []
    def ps(script, timeout=45):
        calls.append(script)
        if "Get-DnsClientServerAddress" in script and "Write-Output ('{\"dns\"" in script:
            return 0, json.dumps({"dns": dns}), ""
        if "NetworkOperatorTetheringManager" in script and "TetheringOperationalState" in script and "ClientCount" in script:
            return 0, json.dumps({"on": hotspot_on, "clients": 0, "max": 8}), ""
        if "ResetServerAddresses" in script:
            return 0, json.dumps({"ok": reset_ok}), ""
        return 0, "{}", ""
    b = Backend(); b.cfg.update(share_in="Wi-Fi", share_dns=False); b.share.ps = ps
    ev = []; b.event = lambda key, level="info", **k: ev.append((key, k))
    return b, calls, ev

b, calls, ev = make()
b.share.check_leftovers()
assert ("e_dns_leftover", {"name": "Wi-Fi"}) in ev and not any("Set-DnsClientServerAddress" in c and "ResetServer" in c for c in calls), ev   # told, not changed
b, calls, ev = make(dns="192.168.26.1"); b.share.check_leftovers(); assert not ev                                   # a normal DNS is left alone
b, calls, ev = make(); b.cfg["share_dns"] = True; b.share.check_leftovers(); assert not any(k == "e_dns_leftover" for k, _ in ev)   # chosen on purpose
b, calls, ev = make(hotspot_on=True); b.share.check_leftovers(); assert any(k == "e_hotspot_leftover" for k, _ in ev)
b, calls, ev = make(); b.share.state = "on"; b.share.check_leftovers(); assert not ev and not calls                 # never while sharing runs
b, calls, ev = make(); b.share.ps = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")); b.share.check_leftovers()   # a failing check is silent
b, calls, ev = make(); assert b.share.reset_dns("Wi-Fi") is True and any("-ResetServerAddresses" in c and "'Wi-Fi'" in c for c in calls)
b, calls, ev = make(reset_ok=False); assert b.share.reset_dns("Wi-Fi") is False

# the program starts a check only when sharing was used before; without it nothing extra happens at start-up
import threading
timers = []
orig = threading.Timer
class T(orig):
    def start(self): timers.append(self.function.__name__)
threading.Timer = T
b1 = Backend(); assert "check_leftovers" not in timers
b1.cfg["share_ssid"] = "x"; b1.save()
b2 = Backend(); assert "check_leftovers" in timers
threading.Timer = orig

# tun2socks stays quiet (as before) unless sharing is wanted
assert tunmod.LOG_LEVEL == "warn" and tunmod.Tun().log_level == "warn"
print("leftover ok")
