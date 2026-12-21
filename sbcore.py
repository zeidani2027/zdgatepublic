"""Second core (sing-box) for protocols Xray does not speak: TUIC v5, AnyTLS, Hysteria 1, NaiveProxy.

How it fits in: such a link is parsed into a normal Xray outbound of type "socks" that carries a private
"_sb" entry (the sing-box outbound). Right before an outbound reaches Xray, `resolve_one` / `resolve_many`
start a small sing-box helper with a local SOCKS inbound and point the Xray outbound at it:

    app -> Xray (routing, stats, hot swap, tests ...) -> socks 127.0.0.1:N -> sing-box -> server

so every existing feature (testing, speed probes, pilot, failover, traffic counters) keeps working.
"""
import copy
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time

_lock = threading.RLock()
_persist = {}                      # key -> {"proc","port","cfg"}
_TL = threading.local()            # current test batch (list of processes), if any
NAME = "sing-box.exe" if sys.platform.startswith("win") else "sing-box"


def find_singbox():
    override = os.environ.get("ZGATE_SINGBOX")
    if override and os.path.isfile(override):
        return override
    import engine
    for base in (engine.app_dir(), os.path.join(engine.app_dir(), "core")):
        p = os.path.join(base, NAME)
        if os.path.isfile(p):
            return p
    return shutil.which("sing-box")


def is_sb(ob):
    return bool(ob and ob.get("_sb"))


def key_of(ob):
    return json.dumps(ob["_sb"], sort_keys=True)


def _pinned(sb):
    """sing-box gets an IP address (no DNS inside the helper); the TLS name stays the original host."""
    sb = copy.deepcopy(sb)
    host = sb.get("server", "")
    try:
        socket.inet_aton(host)
        return sb
    except OSError:
        pass
    try:
        import dnsfast
        ips = dnsfast.resolve(host)
    except Exception:                                          # noqa: BLE001
        ips = []
    if ips:
        tls = sb.get("tls")
        if tls is not None and not tls.get("server_name"):
            tls["server_name"] = host
        sb["server"] = ips[0]
    return sb


def _config(sbs, ports):
    ins, outs, rules = [], [], []
    for i, (sb, port) in enumerate(zip(sbs, ports)):
        o = dict(_pinned(sb))
        o["tag"] = "out%d" % i
        outs.append(o)
        ins.append({"type": "socks", "tag": "in%d" % i, "listen": "127.0.0.1", "listen_port": port})
        rules.append({"inbound": ["in%d" % i], "action": "route", "outbound": "out%d" % i})
    return {"log": {"level": "error", "timestamp": False}, "inbounds": ins, "outbounds": outs,
            "route": {"rules": rules, "final": "out0"}}


def _wait(port, proc, timeout=8.0):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            return True
        except OSError:
            time.sleep(0.08)
    return False


def _spawn(sbs):
    """Start one sing-box with an inbound per outbound. Returns (proc, ports, cfg_path)."""
    import engine
    exe = find_singbox()
    if not exe:
        raise engine.CoreError("sing-box core not found. Put sing-box.exe next to ZGate.exe (or in a 'core' folder).")
    ports = engine.free_ports(len(sbs))
    path = os.path.join(engine.DATA_DIR, "sb-%d.json" % ports[0])
    with open(path, "w", encoding="utf-8") as f:
        json.dump(_config(sbs, ports), f)
    flags = 0x08000000 if engine.IS_WIN else 0                 # CREATE_NO_WINDOW
    proc = subprocess.Popen([exe, "run", "-c", path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, cwd=os.path.dirname(exe), creationflags=flags)
    ok = all(_wait(p, proc) for p in (ports[0], ports[-1]))
    try:
        os.remove(path)                                        # holds credentials; already loaded
    except OSError:
        pass
    if not ok:
        tail = b""
        if proc.poll() is not None:
            try:
                tail = proc.stdout.read() or b""
            except Exception:                                  # noqa: BLE001
                pass
        else:
            proc.kill()
        raise engine.CoreError("sing-box failed to start: " + tail.decode("utf-8", "replace")[-300:].strip())
    return proc, ports


def _patch(ob, port):
    ob = copy.deepcopy(ob)
    ob.pop("_sb", None)
    ob["protocol"] = "socks"
    ob["settings"] = {"servers": [{"address": "127.0.0.1", "port": port}]}
    return ob


# ---------------------------------------------------------------- test batches (temporary helpers)
def begin_batch():
    stack = getattr(_TL, "stack", None)
    if stack is None:
        stack = _TL.stack = []
    cur = []
    stack.append(cur)
    return cur


def end_batch(cur):
    stack = getattr(_TL, "stack", None) or []
    for i, item in enumerate(stack):
        if item is cur:                                        # identity: empty lists compare equal
            del stack[i]
            break
    for p in cur or []:
        if p.poll() is None:
            p.kill()


def resolve_many(obs):
    """Patched copies of `obs`: sing-box based outbounds are routed through one temporary helper."""
    idx = [i for i, o in enumerate(obs) if is_sb(o)]
    if not idx:
        return list(obs)
    proc, ports = _spawn([obs[i]["_sb"] for i in idx])
    stack = getattr(_TL, "stack", None)
    if stack:
        stack[-1].append(proc)
    else:                                                      # no batch: keep it like a persistent helper
        with _lock:
            _persist["batch-%d" % ports[0]] = {"proc": proc, "port": ports[0], "cfg": None}
    out = list(obs)
    for i, port in zip(idx, ports):
        out[i] = _patch(obs[i], port)
    return out


# ---------------------------------------------------------------- persistent helpers (live connection)
def resolve_one(ob):
    if not is_sb(ob):
        return ob
    key = key_of(ob)
    with _lock:
        h = _persist.get(key)
        if h and h["proc"].poll() is None:
            return _patch(ob, h["port"])
        proc, ports = _spawn([ob["_sb"]])
        _persist[key] = {"proc": proc, "port": ports[0], "cfg": None}
        return _patch(ob, ports[0])


def keep_only(keys):
    """Stop persistent helpers that are no longer used by the connection or the standby server."""
    keys = set(keys)
    with _lock:
        for k in list(_persist):
            if k not in keys:
                p = _persist.pop(k)["proc"]
                if p.poll() is None:
                    p.kill()


def stop_all():
    keep_only(())


def alive_count():
    with _lock:
        return sum(1 for h in _persist.values() if h["proc"].poll() is None)


import atexit  # noqa: E402
atexit.register(stop_all)
