"""Stable server choice: a working server is kept; switching needs an unhealthy server or (balanced) a proven big win."""
import collections, os, sys, tempfile, threading, time
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import backend
from backend import Backend

U = "11111111-2222-3333-4444-555555555555"
L = lambda n: "vless://%s@127.0.0.2:%d?security=none&type=tcp#%s" % (U, 1000 + n, "s%d" % n)
CUR, GOOD, LUCKY = L(1), L(2), L(3)

def fresh(mode="stable"):
    b = Backend(); b.cfg["switch_mode"] = mode
    b.hist.clear(); b.speed.clear(); b.switch_log.clear(); b.last_switch = 0.0; b._weak_n = 0; b.better_since = (None, 0.0)
    return b
def feed(b, link, vals):
    b.hist[link] = collections.deque(vals, maxlen=12)
def alive(b, *links):
    return sorted((b.score(l), l) for l in links)
NOW = time.time()

assert Backend().cfg["switch_mode"] == "stable", "stable is the default"

# 1) healthy current server, a much better candidate: stable never switches
b = fresh()
feed(b, CUR, [550] * 12); feed(b, GOOD, [100] * 12)
for i in range(40):
    assert b.decide_switch(CUR, 540, alive(b, GOOD), 100, NOW + i * 10) is None
assert b._weak_n == 0

# 2) current becomes weak (2 misses of 12): only after 3 scans in a row, then it leaves
b = fresh()
feed(b, CUR, [500, None, 500, 500, None, 500, 500, 500, 500, 500, 500, 500]); feed(b, GOOD, [200] * 12)
assert b.decide_switch(CUR, 500, alive(b, GOOD), 200, NOW) is None
assert b.decide_switch(CUR, 500, alive(b, GOOD), 200, NOW + 10) is None
pick = b.decide_switch(CUR, 500, alive(b, GOOD), 200, NOW + 20)
assert pick and pick[0] == GOOD and pick[1] == "w_weak" and "ok of" in pick[2] and "samples" in pick[2], pick
# a good scan in between resets the count
b._weak_n = 2; feed(b, CUR, [500] * 12)
assert b.decide_switch(CUR, 500, alive(b, GOOD), 200, NOW + 30) is None and b._weak_n == 0

# 3) bad (half the probes fail): leaves at once, but not within 20 s of the last switch
b = fresh()
feed(b, CUR, [None, None, None, 500, None, None, 500, 500, None, None, None, None]); feed(b, GOOD, [200] * 12)
b.last_switch = NOW - 5
assert b.decide_switch(CUR, None, alive(b, GOOD), 200, NOW) is None
b.last_switch = NOW - 60
assert b.decide_switch(CUR, None, alive(b, GOOD), 200, NOW)[1] == "w_weak"

# 4) at most 3 such switches per hour (weak is held, bad is not)
b = fresh()
for k in (100, 200, 300): b.switch_log.append(NOW - k)
feed(b, CUR, [500, None, 500, 500, None, 500, 500, 500, 500, 500, 500, 500]); feed(b, GOOD, [200] * 12)
for i in range(5): r = b.decide_switch(CUR, 500, alive(b, GOOD), 200, NOW + i * 10)
assert r is None, "cap reached: a merely weak server stays"
feed(b, CUR, [None] * 12)
assert b.decide_switch(CUR, None, alive(b, GOOD), 200, NOW + 60) is not None, "a failing server is always left"
b.switch_log.clear(); b.switch_log.append(NOW - 4000)
assert b.switch_allowed(NOW), "old switches do not count"

# 5) a lucky newcomer does not beat a proven server
b = fresh()
feed(b, GOOD, [300] * 12); feed(b, LUCKY, [80, 90])
al = alive(b, GOOD, LUCKY)
assert al[0][1] == LUCKY, "by score the newcomer looks best"
assert b.pick_candidate(al) == GOOD, "but a proven one is preferred"
assert b.pick_candidate(alive(b, LUCKY)) == LUCKY, "with nothing proven the best alive one is used"
assert b.proven(GOOD) and not b.proven(LUCKY)
b.hist[GOOD] = collections.deque([300, None, None, 300, 300, 300, 300, 300], maxlen=12)
assert not b.proven(GOOD), "75% ok is not proven"

# 6) slow transfer makes the current server weak
b = fresh()
feed(b, CUR, [500] * 12); b.speed[CUR] = (50, time.time())
assert b.current_health(CUR, 500, 100)[0] == "weak"
b.speed[CUR] = (900, time.time()); assert b.current_health(CUR, 500, 100)[0] == "good"
assert b.current_health(CUR, 500, 100)[1].startswith("median 500 ms")
feed(b, CUR, [500, 500]); assert b.current_health(CUR, None, 100)[0] == "good", "too little data to judge"
feed(b, CUR, [2500] * 12); assert b.current_health(CUR, 2500, 100)[0] == "weak", "median far above the group's best"

# 7) balanced: a much better PROVEN server wins only after 5 minutes, 30 minutes on the current one, within the cap
b = fresh("balanced")
feed(b, CUR, [700] * 12); feed(b, GOOD, [250] * 12)
assert b.current_health(CUR, 700, 250)[0] == "good"
assert b.decide_switch(CUR, 700, alive(b, GOOD), 250, NOW) is None                         # starts the clock
assert b.decide_switch(CUR, 700, alive(b, GOOD), 250, NOW + 200) is None                   # not yet
r = b.decide_switch(CUR, 700, alive(b, GOOD), 250, NOW + 310)
assert r and r[0] == GOOD and r[1] == "w_faster", r                                         # 5 minutes, long on the current
b.better_since = (None, 0.0); b.last_switch = NOW + 310 - 600                              # but if it switched 10 minutes ago:
b.decide_switch(CUR, 700, alive(b, GOOD), 250, NOW + 310)                                  # clock restarts
assert b.decide_switch(CUR, 700, alive(b, GOOD), 250, NOW + 700) is None, "30 minutes on a server first"
b.last_switch = 0.0
b.better_since = (GOOD, NOW); assert b.decide_switch(CUR, 700, alive(b, GOOD), 250, NOW + 400)[1] == "w_faster"
for k in (10, 20, 30): b.switch_log.append(NOW + 400 - k)
b.better_since = (GOOD, NOW)
assert b.decide_switch(CUR, 700, alive(b, GOOD), 250, NOW + 400) is None, "hourly cap"
# a candidate that is not proven never wins on a big gap alone
b = fresh("balanced"); feed(b, CUR, [700] * 12); feed(b, LUCKY, [50, 60])
b.better_since = (LUCKY, NOW - 1000)
assert b.decide_switch(CUR, 700, alive(b, LUCKY), 50, NOW) is None
# small advantage never counts, stable mode never uses it
b = fresh("balanced"); feed(b, CUR, [500] * 12); feed(b, GOOD, [400] * 12)
for i in range(60): assert b.decide_switch(CUR, 500, alive(b, GOOD), 400, NOW + i * 10) is None
b = fresh("stable"); feed(b, CUR, [700] * 12); feed(b, GOOD, [250] * 12)
for i in range(100): assert b.decide_switch(CUR, 700, alive(b, GOOD), 250, NOW + i * 10) is None

# 8) through pilot_cycle: stable keeps the server, fast keeps the old behaviour
def run_cycle(mode, cur_ms, good_ms):
    b = fresh(mode)
    links = [CUR, GOOD]
    b.cfg["groups"] = [{"id": "g1", "name": "G", "links": links, "url": "", "interval": 0}]
    b.state, b.conn, b.hot = "on", ("g1", CUR), True
    b.cfg["auto_switch"] = True
    feed(b, CUR, [cur_ms] * 8); feed(b, GOOD, [good_ms] * 8)
    b.reap_outbounds = lambda: None; b.notify = lambda *a, **k: None; b.stage_standby = lambda l: None
    b.scan_set = lambda g: list(links); b._prep_outbounds = lambda c: [object() for _ in c]
    b.measure_speeds = lambda *a, **k: None
    sw = []
    b.hot_switch = lambda gid, l, why, detail="": sw.append((l, why)) or True
    vals = {0: cur_ms, 1: good_ms}
    backend.ping_many = lambda obs, cb, **k: [cb(i, vals[i]) for i in range(len(obs))]
    backend.http_ping = lambda port, timeout=6: cur_ms
    b.last_switch = 0.0
    for _ in range(4):
        b.pilot_cycle(threading.Event())
    return sw
assert run_cycle("stable", 600, 150) == [], "a healthy server is kept in stable mode"
assert run_cycle("balanced", 600, 150) == [], "and, for now, in balanced mode (needs 5 minutes)"
fast = run_cycle("fast", 600, 150)
assert fast and fast[0][0] == GOOD, "fastest mode still moves"
print("switch mode ok")
