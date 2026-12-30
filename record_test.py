"""Background scans are forgiving: one missed probe does not kill a working server; no 'dead, reason ok'."""
import os, sys, tempfile, time
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from backend import Backend
b = Backend()
L = "vless://11111111-2222-3333-4444-555555555555@127.0.0.2:443?security=none&type=tcp#a"

b.record(L, 900)
assert b.pings[L] == 900 and b.why[L] == "ok"
b.record(L, None, strict=False)                                   # one missed scan on a slow line
assert b.pings[L] == 900 and b.fails[L] == 1, "a working server survives one miss"
b.record(L, None, strict=False)                                   # second miss in a row
assert b.pings[L] == -1 and b.why[L] == "timeout", (b.pings[L], b.why[L])
b.record(L, 1200)                                                 # it answers again
assert b.pings[L] == 1200 and b.why[L] == "ok" and L not in b.fails
for _ in range(4): b.record(L, None, strict=False)
assert b.quarantine[L] - time.time() < 301, "rested for 5 minutes, not 10"
b.record(L, 800); assert L not in b.quarantine

# strict results (a switch that failed, a failed recovery) still mark dead at once, and never keep a stale "ok"
b.record(L, None)
assert b.pings[L] == -1 and b.why[L] == "timeout"
b.why[L] = "dns"; b.record(L, None); assert b.why[L] == "dns", "a real reason is kept"
# a remembered variant that went stale does not stop the variant search when the user connects
b.cfg["variants"] = {L: "mux"}; b.pings[L] = -1
searched = []
b.compat_search = lambda links, force=False: searched.append((list(links), force)) or 0
def boom(*a, **k): raise RuntimeError("stop here")
b.connect_core = boom
b._connect_thread("g1", L)
assert searched == [([L], True)], searched          # the user asked for it: no resting period
b.pings[L] = 500; searched.clear(); b._connect_thread("g1", L)
assert searched == [], "a working server is not searched"
print("record ok")
