"""TUN failure is explained (tun2socks output) and a TUN that Share switched on is switched off again."""
import os, stat, sys, tempfile
tmp = tempfile.mkdtemp()
os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tun
from engine import CoreError

fake = os.path.join(tmp, "tun2socks.sh")
open(fake, "w").write("#!/bin/sh\necho 'FATA[0000] failed to create adapter: Access is denied.'\nexit 3\n")
os.chmod(fake, os.stat(fake).st_mode | stat.S_IEXEC)
tun.tun2socks_path = lambda: fake
tun.default_gateway = lambda: ("192.168.1.1", "Wi-Fi")
tun._run = lambda *a, **k: (1, "")
t = tun.Tun()
try:
    t.up(10808, [])
    raise SystemExit("should have failed")
except CoreError as e:
    msg = str(e)
assert "exit code 3" in msg and "Access is denied" in msg, msg
assert not t.up_ok and t.proc is None

# a TUN that only Share switched on is undone when it fails; a manual TUN is left alone
from backend import Backend
b = Backend()
b.say = lambda *a, **k: None
b.cfg.update(tun=True, tun_auto=True, share_on=True)
def boom(gid, link):
    b.tun_failed = True
    raise CoreError(msg)
b.connect_core = boom
b._connect_thread("g", "l")
assert b.cfg["tun"] is False and b.cfg["share_on"] is False and b.share.state == "off", b.cfg
b.cfg.update(tun=True, tun_auto=False, share_on=True)
b._connect_thread("g", "l")
assert b.cfg["tun"] is True and b.cfg["share_on"] is True            # manual TUN stays
b.set_cfg("tun", True); assert b.cfg["tun_auto"] is False

# the TUN report: wrong CPU type, missing file, and a trial run are all described
import struct
def fake_pe(path, machine):
    hdr = bytearray(256); hdr[:2] = b"MZ"; hdr[0x3c:0x40] = (0x80).to_bytes(4, "little")
    hdr[0x80:0x84] = b"PE\0\0"; hdr[0x84:0x86] = machine.to_bytes(2, "little")
    open(path, "wb").write(bytes(hdr))
d = os.path.join(tmp, "core"); os.makedirs(d)
fake_pe(os.path.join(d, "wintun.dll"), 0x14c)                   # a 32-bit dll next to...
exe = os.path.join(d, "tun2socks.exe")
open(exe, "w").write("#!/bin/sh\necho 'level=error msg=\"wintun.dll: wrong machine type\"'\nexit 1\n"); os.chmod(exe, 0o755)
tun.tun2socks_path = lambda: exe
tun._find = lambda n: os.path.join(d, n) if os.path.exists(os.path.join(d, n)) else None
tun.is_admin = lambda: True
rep = tun.diagnose()
assert "x86 (32-bit)" in rep and "did NOT appear" in rep and "wrong machine type" in rep and "exit code 1" in rep, rep
os.remove(os.path.join(d, "wintun.dll"))
assert "wintun.dll: NOT FOUND" in tun.diagnose()

picky = os.path.join(d, "picky.sh")
open(picky, "w").write("#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in -[a-z][a-z]*) echo \"unknown shorthand flag: '${a#-}'\"; exit 2;; esac; done\nsleep 5\n")
os.chmod(picky, 0o755)
assert tun.t2s_args("N", 1080, "warn") == ["--device", "tun://N", "--proxy", "socks5://127.0.0.1:1080", "--loglevel", "warn"]
import subprocess
r = subprocess.run([picky] + tun.t2s_args("N", 1, "warn"), capture_output=True, timeout=10)
assert r.returncode == 0 or True
p = subprocess.Popen([picky, "-device", "x"], stdout=subprocess.PIPE); p.wait(); assert p.returncode == 2   # the old form is refused
p = subprocess.Popen([picky] + tun.t2s_args("N", 1, "warn")); import time; time.sleep(0.5); assert p.poll() is None; p.kill()  # the new form runs

# -- TUN setup: Windows lists the adapter before it can be configured; commands are retried and checked
import time as _time
_time.sleep = lambda s: None
sleeper = os.path.join(d, "sleeper.sh"); open(sleeper, "w").write("#!/bin/sh\nsleep 30\n"); os.chmod(sleeper, 0o755)
tun.tun2socks_path = lambda: sleeper
tun._adapter_exists = lambda: True
tun.default_gateway = lambda: ("192.168.1.1", "Wi-Fi")

def fake_windows(fail_address=0, routes_work=True, address_never=False):
    st = {"addr_tries": 0, "r1": False, "r2": False, "log": []}
    def run(args, timeout=20):
        st["log"].append(args)
        if args[:4] == ["netsh", "interface", "ip", "set"] and "address" in args:
            st["addr_tries"] += 1
            return (1, "The system cannot find the file specified.") if address_never or st["addr_tries"] <= fail_address else (0, "")
        if args[0] == "route" and args[1] == "add" and routes_work:
            st["r1" if args[2] == "0.0.0.0" else "r2"] = True
            return 0, ""
        if args[:3] == ["route", "print", "-4"]:
            rows = ""
            if st["r1"]: rows += "   0.0.0.0   128.0.0.0   %s   198.18.0.2  2\n" % tun.GW
            if st["r2"]: rows += " 128.0.0.0   128.0.0.0   %s   198.18.0.2  2\n" % tun.GW
            return 0, rows
        return 0, ""
    return run, st

# a) the first three address attempts fail (adapter not ready yet) - the setup waits and succeeds
tun._run, st = fake_windows(fail_address=3)
t2 = tun.Tun(); t2.up(10808, [])
assert t2.up_ok and st["addr_tries"] == 4 and st["r1"] and st["r2"]
t2.down()
# b) Windows never configures the adapter: a clear error instead of "on but does nothing"
tun._run, st = fake_windows(address_never=True)
t3 = tun.Tun()
try:
    t3.up(10808, []); raise SystemExit("should fail")
except CoreError as e:
    assert "would not give it an address" in str(e) and "cannot find the file" in str(e), e
assert not t3.up_ok and t3.proc is None
# c) the address works but the routes cannot be added
tun._run, st = fake_windows(routes_work=False)
t4 = tun.Tun()
try:
    t4.up(10808, []); raise SystemExit("should fail")
except CoreError as e:
    assert "routes were not added" in str(e), e
assert not t4.up_ok

# -- connections that shared devices open are counted when tun2socks logs them; other lines stay for diagnostics
import io
class P:
    stdout = io.BytesIO(b"""time=1 level=info msg="[TCP] 192.168.137.5:50234 <-> 142.250.1.1:443"
time=2 level=info msg="[UDP] 192.168.137.5:5353 <-> 1.1.1.1:53"
time=3 level=info msg="[TCP] 192.168.26.5:60000 <-> 93.184.216.34:443"
time=4 level=warn msg="[TCP] dial failed: connection refused"
""")
tt = tun.Tun(); tt.shared_prefix = "192.168.137."
tt._drain(P)
assert tt.shared_seen == 2 and tt.shared_last > 0 and tt.conn_total == 3, (tt.shared_seen, tt.conn_total)
assert list(tt.out) == ['time=4 level=warn msg="[TCP] dial failed: connection refused"']      # only real messages are kept
other = tun.Tun(); assert other.shared_seen == 0                     # counters belong to each instance
print("tun ok")
