"""The Wi-Fi Direct helper: starts, reports problems in words, stops cleanly, never leaves a process behind."""
import os, subprocess, sys, tempfile, time
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import wfd

def fake(kind):
    """A Python process that talks like the PowerShell helper."""
    code = {
        "ok": 'import sys,json\nprint(json.dumps({"ok":True,"status":"Started"}),flush=True)\nfor l in sys.stdin:\n    if l.strip()=="stop": break\nprint("stopped",flush=True)',
        "aborted": 'import json\nprint(json.dumps({"ok":False,"status":"Aborted","msg":"the access point did not start (status Aborted)"}),flush=True)',
        "exception": 'import json\nprint(json.dumps({"ok":False,"msg":"Class not registered"}),flush=True)',
        "crash": 'print("Exception: something broke",flush=True)\nraise SystemExit(3)',
        "silent": 'import time\ntime.sleep(30)',
        "noise": 'import sys,json\nprint("warning: ignore me",flush=True)\nprint(json.dumps({"ok":True,"status":"Started"}),flush=True)\nsys.stdin.read()',
    }[kind]
    return lambda script: subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

# the script carries the name and the password (quoted), and asks for the legacy access point
s = wfd.PS_HELPER % {"ssid": wfd.q("it's"), "pw": wfd.q("pass word")}
assert "'it''s'" in s and "'pass word'" in s and "LegacySettings" in s and "IsAutonomousGroupOwnerEnabled" in s and "%(" not in s

a = wfd.WfdAp(fake("ok")); assert a.start("Home", "12345678", timeout=10) and a.alive
p = a.proc
a.stop(); assert p.poll() == 0 and not a.alive and a.proc is None            # asked to stop: ends by itself
a.stop()                                                                    # stopping twice is harmless

a = wfd.WfdAp(fake("noise")); assert a.start("Home", "12345678", timeout=10)    # other output lines do not confuse it
p = a.proc; a.stop(); assert p.poll() is not None

for kind, text in (("aborted", "Aborted"), ("exception", "Class not registered"), ("crash", "something broke")):
    a = wfd.WfdAp(fake(kind)); t0 = time.time()
    assert a.start("Home", "12345678", timeout=10) is False and text in a.err, (kind, a.err)
    assert time.time() - t0 < 8 and not a.alive

a = wfd.WfdAp(fake("silent")); t0 = time.time()
assert a.start("Home", "12345678", timeout=1.0) is False and "no answer" in a.err and not a.alive and time.time() - t0 < 3.5   # killed, not left running
def broken(script): raise OSError("powershell not found")
a = wfd.WfdAp(broken); assert a.start("x", "12345678") is False and "powershell not found" in a.err

# when the program that holds it vanishes (stdin closes) the helper ends too: nothing stays behind
a = wfd.WfdAp(fake("ok")); assert a.start("Home", "12345678", timeout=10)
p = a.proc; p.stdin.close()
for _ in range(50):
    if p.poll() is not None: break
    time.sleep(0.1)
assert p.poll() == 0
print("wfd ok")
