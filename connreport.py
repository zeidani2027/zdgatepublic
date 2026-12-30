"""Step by step connection report.

Runs the checks one after another and writes every result as a line (OK / WARN / FAIL / INFO) so the text can
be copied and sent for help.  Passwords, UUIDs and keys are masked; server addresses are kept (they are needed
to find out what is blocked).

    run(backend, links, emit, cancel, app_version)  ->  the whole report as text
"""
import collections
import datetime
import email.utils
import os
import platform
import re
import socket
import ssl
import struct
import subprocess
import sys
import time

import compat
import dnsfast
import engine
import sbcore
import tun

IS_WIN = sys.platform.startswith("win")
MAX_DEAD, MAX_ALIVE, MAX_VARIANT_SERVERS = 16, 3, 4
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_LONGKEY = re.compile(r"\b[A-Za-z0-9_\-]{40,}\b")


def mask(v):
    """Keep only a hint of a secret: first 3 characters and the length."""
    v = str(v or "")
    return "" if not v else "%s...(%d)" % (v[:3], len(v))


def scrub(text):
    """Remove UUIDs and long keys from free text (log lines)."""
    return _LONGKEY.sub("<key>", _UUID.sub("<uuid>", str(text)))


def _err(e):
    code = getattr(e, "winerror", None) or getattr(e, "errno", None)
    return "%s%s: %s" % (type(e).__name__, " [%s]" % code if code else "", str(e)[:130])


class Report:
    def __init__(self, emit, path=None):
        self.lines = []
        self.emit = emit
        self.path = path
        self.t0 = time.time()
        self.counts = collections.Counter()

    def _w(self, s):
        self.lines.append(s)
        if self.emit:
            try:
                self.emit(s)
            except Exception:                                           # noqa: BLE001
                pass
        if self.path:                                                   # on disk at once: survives a hang
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(s + "\n")
            except OSError:
                pass

    def line(self, s=""):
        self._w(s)

    def step(self, n, title):
        self._w("")
        self._w("=== STEP %s: %s  (+%ds)" % (n, title, int(time.time() - self.t0)))

    def sub(self, title):
        self._w("")
        self._w("--- " + title)

    def tag(self, level, s):
        self.counts[level] += 1
        self._w("  [%s] %s" % (level.ljust(4), s))

    def ok(self, s):
        self.tag("OK", s)

    def warn(self, s):
        self.tag("WARN", s)

    def bad(self, s):
        self.tag("FAIL", s)

    def info(self, s):
        self.tag("INFO", s)

    def text(self):
        return "\n".join(self.lines)


# ---------------------------------------------------------------- low level probes
def _der_names(der):
    """Common names (issuer first, subject last) found in a DER certificate; best effort."""
    out = []
    i = 0
    while True:
        i = der.find(b"\x55\x04\x03", i)
        if i < 0 or i + 5 > len(der):
            break
        tag, ln = der[i + 3], der[i + 4]
        if tag in (0x0C, 0x13, 0x16) and ln < 100 and i + 5 + ln <= len(der):
            out.append(der[i + 5:i + 5 + ln].decode("utf-8", "replace"))
        i += 3
    return out


def probe_detail(ip, port, sni, tls, timeout, alpn=None):
    """TCP connect (and TLS handshake) to one address with timings and the exact error."""
    res = {"ip": ip, "stage": "tcp"}
    t = time.time()
    try:
        s = socket.create_connection((ip, int(port)), timeout=timeout)
    except OSError as e:
        res.update(ok=False, reason=engine._connect_reason(e), err=_err(e), ms=int((time.time() - t) * 1000))
        return res
    res["tcp_ms"] = int((time.time() - t) * 1000)
    try:
        if not tls:
            res.update(ok=True, reason="open")
            return res
        res["stage"] = "tls"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if alpn:
            try:
                ctx.set_alpn_protocols(list(alpn))                      # offer what the config offers
            except (NotImplementedError, ssl.SSLError):
                pass
        s.settimeout(timeout)
        t = time.time()
        try:
            with ctx.wrap_socket(s, server_hostname=sni or None) as w:
                der = w.getpeercert(True) or b""
                names = _der_names(der)
                res.update(ok=True, reason="open", tls_ms=int((time.time() - t) * 1000), version=w.version(),
                           alpn=w.selected_alpn_protocol(), issuer=names[0] if names else "",
                           subject=names[-1] if names else "")
        except Exception as e:                                          # noqa: BLE001
            res.update(ok=False, reason="tls", err=_err(e), ms=int((time.time() - t) * 1000))
        return res
    finally:
        try:
            s.close()
        except OSError:
            pass


def _is_ip(host):
    try:
        socket.inet_aton(host)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- step 1 and 2
def step_system(r, b, app_version):
    r.step(1, "Program and system")
    r.info("Zdgate %s | Python %s | %s | %d-bit program" % (app_version, platform.python_version(), platform.platform(),
                                                           struct.calcsize("P") * 8))
    try:
        r.info("administrator: %s" % tun.is_admin())
    except Exception:                                                   # noqa: BLE001
        pass
    r.info("local time %s | UTC offset %s" % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                              time.strftime("%z") or "?"))
    xray = engine.find_xray()
    if not xray:
        r.bad("Xray core NOT FOUND - every proxy test fails without it")
    else:
        ver = "?"
        try:
            out = subprocess.run([xray, "version"], capture_output=True, timeout=8, stdin=subprocess.DEVNULL,
                                 creationflags=0x08000000 if IS_WIN else 0).stdout.decode("utf-8", "replace")
            ver = (out.strip().splitlines() or ["?"])[0][:80]
        except Exception as e:                                          # noqa: BLE001
            ver = "could not run: %s" % _err(e) if isinstance(e, OSError) else "?"
        r.ok("xray: %s | %s" % (ver, xray))
        try:
            want = engine.core_wants_flat(xray)
            r.info("outbound settings form this core needs: %s" % (
                ", ".join("%s=%s" % (k, "flat (converted automatically)" if v else "vnext") for k, v in want.items())))
        except Exception as e:                                          # noqa: BLE001
            r.warn("could not ask the core which outbound form it needs: %s" % _err(e))
    sb = sbcore.find_singbox()
    r.info("sing-box: %s" % (sb or "not found (TUIC / AnyTLS / Hysteria1 links cannot be tested)"))
    try:
        t2s, dll = tun.tun2socks_path(), tun._find("wintun.dll")
        r.info("tun2socks: %s | wintun.dll: %s" % (t2s or "not found", dll or "not found"))
    except Exception:                                                   # noqa: BLE001
        pass
    keep = ("mode", "tun", "tun_auto", "fast_dns", "bypass_ir", "socks_port", "http_port", "share_on",
            "share_same", "share_engine", "auto_switch")
    r.info("settings: " + ", ".join("%s=%s" % (k, b.cfg[k]) for k in keep if k in b.cfg))
    tun_up = bool(getattr(getattr(b, "tun", None), "up_ok", False))
    r.info("connection state: %s | TUN up: %s" % (b.state, tun_up))
    if tun_up:
        r.warn("TUN is up: the direct checks below go through the tunnel, so they do not show this network. "
               "Disconnect first for an exact report")
    if IS_WIN:
        try:
            import winreg
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
            vals = []
            for name in ("ProxyEnable", "ProxyServer", "AutoConfigURL"):
                try:
                    vals.append("%s=%s" % (name, winreg.QueryValueEx(k, name)[0]))
                except OSError:
                    pass
            winreg.CloseKey(k)
            r.info("Windows proxy: " + (" | ".join(vals) or "none"))
        except Exception:                                               # noqa: BLE001
            pass
    env = ["%s=%s" % (k, os.environ[k]) for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy",
                                                  "https_proxy") if os.environ.get(k)]
    if env:
        r.warn("proxy environment variables: " + " | ".join(env))


def step_network(r, cancel):
    r.step(2, "This computer's network (direct, outside the VPN)")
    reached = 0
    for ip, port in (("1.1.1.1", 443), ("8.8.8.8", 443), ("9.9.9.9", 443)):
        if cancel.is_set():
            return {}
        d = probe_detail(ip, port, None, False, 4)
        if d["ok"]:
            reached += 1
            r.ok("TCP %s:%d connects in %d ms" % (ip, port, d["tcp_ms"]))
        else:
            r.bad("TCP %s:%d -> %s (%s)" % (ip, port, d["reason"], d["err"]))
    facts = {"internet": reached > 0}
    if not reached:
        r.bad("no public address answers: no internet, or everything is filtered. Server results below mean little")
    d = probe_detail("1.1.1.1", 443, "www.cloudflare.com", True, 5)
    if d["ok"]:
        r.ok("TLS to 1.1.1.1 with a normal SNI works (%s, %d ms): this PC can open TLS connections" %
             (d.get("version"), d["tls_ms"]))
        facts["tls_ok"] = True
    else:
        r.bad("TLS to 1.1.1.1 with SNI www.cloudflare.com fails: %s - TLS is cut on this network (or by a firewall / "
              "antivirus), which explains TLS errors on many servers" % d.get("err", d.get("reason")))
        facts["tls_ok"] = False
    for name in ("cloudflare.com", "www.google.com", "www.microsoft.com"):
        if cancel.is_set():
            return facts
        try:
            ips = dnsfast.system_resolve(name)
        except Exception:                                               # noqa: BLE001
            ips = []
        if not ips:
            r.bad("system DNS cannot resolve %s" % name)
            facts["dns_ok"] = False
        elif any(dnsfast.bogus(i) for i in ips):
            r.warn("system DNS answers %s with %s: looks injected (private/reserved address)" % (name, ", ".join(ips)))
            facts["dns_poison"] = True
        else:
            r.ok("system DNS: %s -> %s" % (name, ", ".join(ips[:3])))
            facts.setdefault("dns_ok", True)
    if not cancel.is_set():
        _dns_channels(r, "example.com", facts)
    try:
        import http.client
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        c = http.client.HTTPSConnection("1.1.1.1", 443, timeout=6, context=ctx)
        c.request("HEAD", "/")
        date = c.getresponse().getheader("Date")
        c.close()
        remote = email.utils.parsedate_to_datetime(date).timestamp()
        skew = time.time() - remote
        facts["skew"] = skew
        if abs(skew) > 90:
            r.bad("system clock is off by %+.0f s: VMess / Reality / TLS fail with a wrong clock - fix the date and time" % skew)
        elif abs(skew) > 30:
            r.warn("system clock is off by %+.0f s (VMess allows about 90 s)" % skew)
        else:
            r.ok("system clock is correct (off by %+.1f s)" % skew)
    except Exception as e:                                              # noqa: BLE001
        r.info("clock check skipped: %s" % _err(e))
    return facts


# ---------------------------------------------------------------- step 3
def _describe(r, b, link, info):
    ob = info["outbound"]
    ss = ob.get("streamSettings") or {}
    st = ob.get("settings") or {}
    sec, net = ss.get("security", "none"), ss.get("network", "tcp")
    tl = ss.get("tlsSettings") or ss.get("realitySettings") or {}
    user = ((st.get("vnext") or [{}])[0].get("users") or [{}])[0] if st.get("vnext") else {}
    bits = ["proto=%s" % info.get("proto"), "net=%s" % net, "security=%s" % sec, "host=%s" % info["host"],
            "port=%s" % info["port"]]
    for k, v in (("sni", tl.get("serverName")), ("fp", tl.get("fingerprint")), ("alpn", ",".join(tl.get("alpn") or [])),
                 ("flow", user.get("flow")), ("enc", user.get("encryption")), ("pbk", mask(tl.get("publicKey"))),
                 ("sid", mask(tl.get("shortId"))), ("uuid", mask(user.get("id")))):
        if v:
            bits.append("%s=%s" % (k, v))
    for key in ("wsSettings", "grpcSettings", "xhttpSettings", "httpupgradeSettings", "kcpSettings"):
        s = ss.get(key)
        if s:
            for k in ("path", "serviceName", "mode", "host", "authority", "seed"):
                v = s.get(k) or (s.get("headers") or {}).get("Host") if k == "host" else s.get(k)
                if v:
                    bits.append("%s.%s=%s" % (key[:-8], k, mask(v) if k == "seed" else v))
    if ss.get("_insecure"):
        bits.append("allowInsecure=yes")
    var = b.cfg.get("variants", {}).get(link)
    if var:
        bits.append("remembered-variant=%s" % var)
    r.info("config: " + " | ".join(bits))
    prev = b.why.get(link)
    ms = b.pings.get(link)
    r.info("last result in the list: %s%s%s" % (("%d ms" % ms) if ms is not None and ms >= 0 else "dead", " | reason: %s" % prev if prev else "",
                                               " | core says: %s" % scrub(b.why_detail.get(link, ""))[:160] if b.why_detail.get(link) else ""))
    return net, sec, tl.get("serverName"), tl.get("alpn") or None


def _dns_channels(r, host, facts=None):
    """Every way of getting an answer that does not depend on the system DNS, one line each."""
    res = dnsfast.probe_methods(host, timeout=4)
    good = [x for x in res if x[1]]
    for name, ips, ms, err in res:
        (r.ok if ips else r.info)("DNS channel %-46s %s" % (name, ("%s (%d ms)" % (", ".join(ips[:2]), ms)) if ips else "- " + err))
    if facts is not None:
        facts["dns_channels"] = len(good)
    if dnsfast.PROXY_PORT and len(good) <= max(1, len(res) // 10) and not any(x[0].startswith("vpn") for x in good):
        r.warn("almost every DNS channel times out, including the one THROUGH the connected VPN: the connection you are on is "
               "barely carrying traffic right now. Results below are from a degraded line.")
    if not good:
        r.bad("no DNS channel works for %s: DoH, plain DNS and the VPN are all blocked or offline" % host)
    elif not any(x[0].startswith(("doh", "vpn")) for x in good):
        r.warn("only plain DNS (TCP/UDP) works: secure DNS-over-HTTPS is blocked here")
    else:
        r.ok("%d of %d DNS channels work" % (len(good), len(res)))
    return good


def _dns(r, host, b=None):
    if _is_ip(host):
        r.info("DNS: the address is an IP, no lookup needed")
        return [host]
    sysips = dnsfast.system_resolve(host)
    final = dnsfast.resolve(host, use_cache=False)
    r.info("DNS system: %s | used: %s" % (", ".join(sysips) or "none", ", ".join(final) or "none"))
    injected = bool(sysips) and any(dnsfast.bogus(i) for i in sysips)
    if not sysips or injected:
        r.warn("DNS: the system DNS %s for this name (%s)" % (
            "gives a private/reserved address" if injected else "cannot resolve it",
            "injected by the network" if injected else "blocked or filtered by the DNS server"))
        _dns_channels(r, host)
        if final and b is not None and not b.cfg.get("fast_dns", True):
            r.bad("'Fast secure DNS' is OFF: the core uses the system DNS for this name and fails; turn it ON "
                  "(Settings) - Zdgate then connects to %s" % final[0])
    if not final:
        r.bad("DNS: the host name cannot be resolved by the system or by any other channel")
    elif not sysips or injected:
        r.ok("DNS: resolved by a channel that does not depend on the system DNS")
    else:
        r.ok("DNS resolves")
    return final


def _via_tcp(ip, port, timeout=6):
    """TCP connect to ip:port THROUGH the connected VPN (its local SOCKS port): 'open' | 'refused' | 'timeout' | 'error' | None
    (None = no VPN connected).  It answers 'is the server alive for somebody else?'."""
    sp = dnsfast.PROXY_PORT
    if not sp:
        return None
    try:
        s = socket.create_connection(("127.0.0.1", sp), timeout=3)
    except OSError:
        return None
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return "error"
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", int(port)))
        rep = s.recv(10)
        if len(rep) < 2:
            return "error"
        return {0: "open", 5: "refused", 4: "refused", 3: "refused", 6: "timeout"}.get(rep[1], "error")
    except socket.timeout:
        return "timeout"
    except OSError:
        return "error"
    finally:
        s.close()


def _direct(r, ips, port, sni, tls, host, alpn=None, sec="tls"):
    """TCP (and TLS) to every address, up to 3.  Returns the list of probe results."""
    out = []
    for ip in ips[:3]:
        d = probe_detail(ip, port, sni or (None if _is_ip(host) else host), tls, 6, alpn)
        out.append(d)
        if d["ok"]:
            extra = ""
            if tls:
                extra = " | TLS %s %d ms | cert issuer=%s subject=%s%s" % (
                    d.get("version"), d.get("tls_ms", 0), d.get("issuer") or "?", d.get("subject") or "?",
                    " | alpn=%s" % d["alpn"] if d.get("alpn") else "")
            r.ok("direct %s:%s TCP %d ms%s" % (ip, port, d["tcp_ms"], extra))
        elif d["stage"] == "tcp" and d["reason"] == "tcp_timeout":
            r.warn("direct %s:%s TCP -> no answer in 6 s | %s | a slow or lossy line does this to a good server too: "
                   "the core test below decides" % (ip, port, d["err"]))
        elif d["stage"] == "tcp":
            r.bad("direct %s:%s TCP -> %s | %s" % (ip, port, d["reason"], d["err"]))
        else:
            hint = ""
            if sec == "reality":
                hint = " (Reality: a server that answers TCP but stays silent to a TLS hello is down or its IP is filtered after the TCP handshake)"
            elif "WRONG_VERSION" in d["err"]:
                hint = " (the port answers this probe with something that is not TLS: a relay / forwarder, an ISP proxy, " \
                       "or a server that only talks to browser-like TLS)"
            r.warn("direct %s:%s TCP ok (%d ms), this probe's TLS handshake fails | %s%s | Python's TLS looks different "
                   "from the core's: trust the core test below" % (ip, port, d["tcp_ms"], d["err"], hint))
    if sec == "reality" and any(p["ok"] for p in out):
        r.info("Reality: the TLS answer above (certificate of the decoy site) is what any visitor gets; it does not prove the keys are right")
    return out


_LOG_KEYS = ("error", "fail", "reject", "refus", "timeout", "deadline", "tls", "reset", "eof", "no such host", "reality",
             "dial", "certificate", "handshake", "unreachable", "closed", "invalid", "denied", "x509")
_LOG_SKIP = ("[Debug] app/proxyman", "accepted", "feature", "started", "reading config", "infra/conf")


def _core_log(r, lines):
    """The lines of the core's own log that say what went wrong (secrets removed, duplicates dropped)."""
    seen, shown = set(), 0
    for ln in lines:
        low = ln.lower()
        if any(k in low for k in _LOG_KEYS) and not any(k.lower() in low for k in _LOG_SKIP) \
                and not any(n in low for n in ("failed to read http request", "connection ends")):
            txt = scrub(re.sub(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(\.\d+)? ", "", ln))[:230]
            if txt in seen:
                continue
            seen.add(txt)
            r.line("      core said: " + txt)
            shown += 1
            if shown >= 12:
                break
    if not shown:
        r.line("      (the core's log had no error line)")


def _prep(r, b, link):
    """The outbound the list test would use.  With TUN up this also pins the server's route outside the tunnel, so the
    direct probes that follow see the real network and not the VPN."""
    try:
        obs = b._prep_outbounds([link])
    except Exception as e:                                              # noqa: BLE001
        r.bad("the config could not be prepared: %s" % _err(e))
        return None, "prep"
    if obs and obs[0] is not None:
        return obs[0], None
    return None, b.why.get(link, "nocore")


def _core(r, b, link, ob, why0):
    """One real test through the Xray core with a generous timeout and the core's own log.  Returns (ms|None, why)."""
    if ob is None:
        if why0 != "prep":
            r.warn("core test skipped (%s)%s" % (why0, ": sing-box.exe is missing" if why0 == "nocore" else ""))
        return None, why0
    t = time.time()
    try:
        ms, why, lines = engine.ping_debug(ob, 8)
    except engine.CoreError as e:
        r.bad("core test: the core could not run: %s" % scrub(e)[:240])
        return None, "core"
    if ms is not None and ms >= 0:
        slow = " (SLOW: the normal list test gives up after 4 s, so it can show this server as dead)" if ms > 3500 else ""
        (r.warn if slow else r.ok)("core test through the real core: %d ms%s" % (ms, slow))
        return ms, "ok"
    meaning = {"timeout": "no answer within 8 s (blocked or dead)", "reset": "the core was cut off by the server or the network",
               "http": "the proxy connection was refused", "other": "failed"}.get(why, why)
    r.bad("core test FAILED in %.1f s: %s" % (time.time() - t, meaning))
    if why == "timeout":                                                # no answer in 8 s: dead, or only slow?
        try:
            ms2, why2, lines2 = engine.ping_debug(ob, 22)
        except engine.CoreError:
            ms2, lines2 = None, lines
        if ms2 is not None and ms2 >= 0:
            r.warn("...but it DOES answer when given 22 s (%d ms): this server is only slow / lossy on this line, not dead" % ms2)
            return ms2, "slow"
        lines = lines2 or lines
        r.info("still no answer after 22 s")
    _core_log(r, lines)
    return None, why


def _run_variants(r, vs, timeout, label):
    """-> (best, ok, total).  best = the simplest working method that is not much slower than the fastest one."""
    if not vs:
        return None, 0, 0
    r.info("trying %d %s" % (len(vs), label))
    obs = compat.prepare_many([v[1] for v in vs])
    res = [None] * len(vs)

    def cb(i, ms):
        res[i] = ms
    try:
        engine.ping_many(obs, cb, timeout=timeout, chunk=len(vs), cores=1, workers=len(vs))
    except engine.CoreError as e:
        r.warn("variants could not run: %s" % scrub(e)[:160])
        return None, 0, len(vs)
    works = []
    for (name, _o), ms in zip(vs, res):
        if ms is not None and ms >= 0:
            r.ok("variant %-16s works: %d ms" % (name[:60], ms))
            works.append((name, ms))
        else:
            r.info("variant %-16s fails" % name[:60])
    if not works:
        return None, 0, len(vs)
    fastest = min(ms for _n, ms in works)
    best = next((n, ms) for n, ms in works if ms <= fastest * 1.3 + 200)        # vs is ordered simplest first
    return best, len(works), len(vs)


def _variants(r, b, link, ob, via_links=()):
    """Try ways to reach the same server: usual variants, then the long tail and other addresses, then through a
    server that works.  Returns (name, ms) of the method, ("plain-slow", ms) when the server works with almost any
    method (it is only slow), or None."""
    best, ok, tot = _run_variants(r, compat.variants(ob)[:9], 6, "alternative ways to connect (fingerprint, fragment, ALPN, SNI, mux ...)")
    if not best:
        more = compat.variants(ob, True)[len(compat.variants(ob)):]
        host = compat._addr(ob)
        if host and not _is_ip(host):
            more += compat.ip_variants(ob, len(dnsfast.resolve(host)))
        best, ok, tot = _run_variants(r, more[:30], 7, "more ways (other fingerprints, fragment sizes, TLS 1.2, other addresses)")
    if best and tot >= 3 and ok >= 3 and ok / float(tot) >= 0.4:
        r.warn("%d of %d methods work: this server accepts almost any method, so no special method is needed - it is only "
               "slow / lossy on this line (a method that wins here is noise)" % (ok, tot))
        return ("plain-slow", best[1])
    if not best:
        vs = []
        for w in via_links:
            if w != link and compat._addr(b.get_info(w)["outbound"]) != compat._addr(ob):
                vs.append((compat.VIA + w, compat.via_variant(ob, b.plain_ob(w))))
            if len(vs) >= 2:
                break
        best, _ok, _tot = _run_variants(r, [(n, o) for n, o in vs], 9, "way(s) through a server that works")
        if best:
            r.ok("-> this server is alive: only the direct path from this network is blocked; it works THROUGH another server")
        elif vs:
            try:                                                        # why does the chained attempt fail?
                vob = compat.prepare_many([vs[0][1]])[0]
                _ms, _why, lines = engine.ping_debug(vob, 12)
                r.info("the first chained attempt, in the core's own words:")
                _core_log(r, lines)
            except Exception as e:                                      # noqa: BLE001
                r.info("could not capture the chained attempt: %s" % _err(e))
    if best:
        r.ok("-> this server works with '%s': Zdgate can remember it" % (
            "via " + b.get_info(best[0][len(compat.VIA):])["name"] if best[0].startswith(compat.VIA) else best[0]))
    else:
        r.bad("no variant works")
    return best


def _via_probe(r, ips, port):
    """Is the server alive for somebody else?  Asked through the connected VPN."""
    st = None
    for ip in ips[:2]:
        st = _via_tcp(ip, port)
        if st == "open":
            break
    if st is None:
        r.info("alive? (not asked: connect to a working server first - then the report can try the address through it)")
    elif st == "open":
        r.ok("through the connected VPN this address ANSWERS: the server is alive, only the direct path from this network is blocked")
    else:
        r.bad("through the connected VPN this address does not answer either (%s): the service is down or blocks everyone" % st)
    return st


def _verdict(core_ok, why, dns_ips, probes, sec, variant, via_state=None):
    if core_ok:
        return "WORKS"
    if variant and variant[0] == "plain-slow":
        return "SLOW_BUT_ALIVE"
    if variant:
        return "WORKS_VIA_ANOTHER_SERVER" if variant[0].startswith(compat.VIA) else "WORKS_WITH_VARIANT"
    if via_state == "open":
        return "BLOCKED_ON_PATH"
    if via_state in ("refused", "timeout", "error") and not any(p["ok"] for p in probes):
        return "SERVER_DOWN"
    if not dns_ips:
        return "DNS"
    if not probes:
        return "UDP/OTHER (%s)" % why
    if any(p["ok"] for p in probes):
        if why in ("core", "prep", "nocore"):
            return "CORE_UNAVAILABLE"
        return "REALITY_DECOY" if sec == "reality" else "REACHABLE_BUT_PROTOCOL_FAILS"
    if sec == "reality" and any(p["stage"] == "tls" for p in probes) and why not in ("core", "prep", "nocore"):
        return "REALITY_SILENT"
    reasons = {p["reason"] for p in probes}
    for k in ("tls", "reset", "closed", "no_route", "tcp_timeout"):
        if k in reasons:
            return {"tls": "TLS_CUT", "reset": "RESET", "closed": "PORT_CLOSED", "no_route": "NO_ROUTE",
                    "tcp_timeout": "TCP_TIMEOUT"}[k]
    return "UNKNOWN"


_VERDICT_TEXT = {
    "SLOW_BUT_ALIVE": "works with almost any method but slowly: the line is slow or lossy, the server is not dead",
    "WORKS_VIA_ANOTHER_SERVER": "the direct path is blocked, but the server works when reached through another server",
    "BLOCKED_ON_PATH": "the server is alive (it answers through the VPN) but this network blocks the direct path; no variant of the connection itself helps",
    "SERVER_DOWN": "the address does not answer even through the VPN: the service is down (or blocks everyone)",
    "WORKS": "works through the core",
    "CORE_UNAVAILABLE": "port (and TLS) answer, but the core test could not run (core missing or rejected the config) - see the core line above",
    "WORKS_WITH_VARIANT": "dead with the saved settings but works with an alternative variant",
    "DNS": "host name cannot be resolved",
    "REACHABLE_BUT_PROTOCOL_FAILS": "port (and TLS) answer but traffic does not pass: transport / key / SNI / Reality settings, or server side",
    "REALITY_DECOY": "answers like the decoy site but the core cannot pass traffic: Reality public key / short id / flow do not match the server",
    "REALITY_SILENT": "TCP opens but the server never answers a TLS hello: it is down, or this IP is filtered after the TCP handshake",
    "TLS_CUT": "TCP opens but the TLS handshake is cut (DPI / SNI filtering, or just this probe's fingerprint)",
    "RESET": "connection reset as it opens (filtering)",
    "PORT_CLOSED": "the port refuses connections (server off or port closed)",
    "NO_ROUTE": "no route to the server from this network",
    "TCP_TIMEOUT": "no TCP answer (IP/port blocked on this network, or server down)",
}


def pick(b, links):
    """Which servers to check: the dead ones first, plus a few working ones to compare with."""
    real = [l for l in dict.fromkeys(links) if b.is_real(l)]
    if len(real) <= MAX_DEAD + MAX_ALIVE:
        return real
    dead = [l for l in real if b.pings.get(l, 0) < 0][:MAX_DEAD]
    alive = sorted((l for l in real if b.pings.get(l, -1) >= 0), key=lambda x: b.pings[x])[:MAX_ALIVE]
    rest = [l for l in real if l not in dead and l not in alive]
    return (dead + alive + rest)[:MAX_DEAD + MAX_ALIVE]


def step_servers(r, b, links, cancel):
    import backend
    r.step(3, "Servers (%d checked)" % len(links))
    r.line("  Each server: config -> DNS -> direct TCP/TLS (this PC, no proxy) -> test through the real core -> variants")
    results = []
    working_links = []
    tried_variants = 0
    for n, link in enumerate(links, 1):
        if cancel.is_set():
            r.warn("stopped by the user")
            break
        info = b.get_info(link)
        r.sub("3.%d  %s" % (n, scrub(info["name"])[:70]))
        try:
            net, sec, sni, alpn = _describe(r, b, link, info)
            ob, why0 = _prep(r, b, link)
            udp = info["proto"] in backend.UDP_PROTOS
            if udp:
                r.info("%s runs over UDP/QUIC: a direct TCP/TLS check is not possible, the core test decides" % info["proto"])
                ips, probes = [info["host"]], []
            else:
                ips = _dns(r, info["host"], b)
                probes = _direct(r, ips, info["port"], sni, sec in ("tls", "reality"), info["host"], alpn, sec) if ips else []
            ms, why = _core(r, b, link, ob, why0)
            variant = None
            can_try = (udp or any(p["ok"] for p in probes)) and ms is None and why not in ("nocore", "prep", "core")
            via_state = None
            if ms is None and probes and not any(p["ok"] for p in probes) and not udp:
                via_state = _via_probe(r, ips, info["port"])
                can_try = via_state in ("open", None) and why not in ("nocore", "prep", "core") and bool(working_links)
            if can_try and tried_variants < MAX_VARIANT_SERVERS and not cancel.is_set():
                tried_variants += 1
                variant = _variants(r, b, link, info["outbound"], working_links)
                if not any(p["ok"] for p in probes) and variant and variant[0].startswith(compat.VIA):
                    via_state = "open"
            v = _verdict(ms is not None, why, ips, probes, sec, variant, via_state)
            note = " (only with a 22 s limit)" if why == "slow" else ""
            (r.ok if v.startswith("WORKS") or v == "SLOW_BUT_ALIVE" else r.bad)("VERDICT: %s - %s%s" % (v, _VERDICT_TEXT.get(v, ""), note))
            if ms is not None:
                working_links.append(link)
            results.append({"link": link, "name": info["name"], "port": str(info["port"]),
                            "addr": "%s:%s" % (ips[0] if ips else info["host"], info["port"]), "sec": sec, "net": net,
                            "proto": info["proto"], "verdict": v, "core_ok": ms is not None, "ms": ms,
                            "direct_ok": any(p["ok"] for p in probes), "slow": why == "slow" or v == "SLOW_BUT_ALIVE", "tcp_ok": any(p["ok"] or p["stage"] == "tls" for p in probes),
                            "udp": udp})
        except Exception as e:                                          # noqa: BLE001
            r.bad("the check itself failed: %s" % _err(e))
    return results


# ---------------------------------------------------------------- step 4
def step_snapshots(r, b):
    """The snapshots Zdgate took by itself when the connection was lost (what it looked like at that moment)."""
    snaps = list(getattr(b, "snapshots", []))[-3:]
    if not snaps:
        try:
            with open(os.path.join(engine.DATA_DIR, "failure-snapshots.txt"), encoding="utf-8", errors="replace") as f:
                snaps = [x.strip() for x in f.read().split("\n\n") if x.strip()][-3:]
        except OSError:
            snaps = []
    r.step("4c", "Connection losses Zdgate saw by itself (%d shown)" % len(snaps))
    if not snaps:
        r.line("  (none recorded yet: when the live probe misses twice, Zdgate saves a snapshot and re-dials the server)")
    for s in snaps:
        for ln in s.splitlines():
            r.line("  " + scrub(ln)[:230])
        r.line("")


def step_summary(r, facts, results, b):
    r.step(4, "Summary and what it points to")
    if not results:
        r.warn("no server was checked")
    else:
        cnt = collections.Counter(x["verdict"] for x in results)
        r.info("servers: %d checked | %s" % (len(results), " | ".join("%s=%d" % (k, v) for k, v in cnt.most_common())))
        by_port = collections.defaultdict(lambda: [0, 0])
        for x in results:
            if not x["udp"]:
                by_port[x["port"]][0] += 1
                by_port[x["port"]][1] += 1 if x["tcp_ok"] else 0
        if by_port:
            r.info("TCP reachable per port (reachable/tested): " + ", ".join("%s: %d/%d" % (p, v[1], v[0]) for p, v in sorted(by_port.items())))
        notes = []
        working = [x for x in results if x["core_ok"]]
        if not facts.get("internet", True):
            notes.append("This PC has no direct internet in step 2: fix that first (cable/Wi-Fi/router/firewall).")
        if facts.get("skew") is not None and abs(facts["skew"]) > 90:
            notes.append("The system clock is wrong; set date/time automatically and retest.")
        if facts.get("dns_poison"):
            notes.append("System DNS is poisoned for some names; Zdgate's DoH fallback helps only when 'fast DNS' is on.")
        if facts.get("tls_ok") is False:
            notes.append("TLS is cut on this network even to 1.1.1.1; TLS/Reality servers fail until that is resolved (antivirus/firewall HTTPS scanning, ISP filter).")
        tls_cut = [x for x in results if x["verdict"] == "TLS_CUT"]
        if tls_cut and facts.get("tls_ok"):
            notes.append("%d server(s): TCP opens but TLS is cut while TLS to 1.1.1.1 works: typical SNI/DPI filtering. "
                         "If the core test still passes for similar servers the 'TLS' label is only this probe." % len(tls_cut))
        timeouts = [x for x in results if x["verdict"] == "TCP_TIMEOUT"]
        refused = [x for x in results if x["verdict"] == "PORT_CLOSED"]
        if timeouts and working:
            notes.append("No TCP answer from %s while %d other server(s) answer: those addresses look filtered on this network, "
                         "or the servers are down. If they worked before, the block is new." %
                         (", ".join(x["addr"] for x in timeouts[:6]), len(working)))
        if refused and working:
            notes.append("These endpoints refuse the connection while other servers answer: %s. Either the provider stopped "
                         "those services or this network resets them; try the same list on another network or ask the "
                         "provider." % ", ".join(x["addr"] for x in refused[:6]))
        if timeouts and not working and facts.get("internet", True):
            notes.append("No server answers at all although the internet works: the server IPs are probably blocked on this network (ISP), "
                         "or the whole list is dead. Compare with the same servers on another network/device.")
        if any(x["verdict"] == "REACHABLE_BUT_PROTOCOL_FAILS" for x in results):
            notes.append("Some servers accept TCP/TLS but carry no traffic: check key, UUID, SNI, Reality public key / short id, flow, path and transport with the provider.")
        if any(x.get("slow") for x in results):
            notes.append("%d server(s) answer only slowly (some only with a 22 s limit) - they are alive. The line itself is the "
                         "problem; do not delete these servers." % sum(1 for x in results if x.get("slow")))
        mss = sorted(x["ms"] for x in working if x.get("ms"))
        slowones = [x for x in working if x.get("ms") and x["ms"] > 3500]
        if (mss and mss[len(mss) // 2] > 1800) or len(slowones) >= 2:
            notes.append("The line to the servers is slow or lossy (median %d ms, %d server(s) above 3.5 s). The list test "
                         "gives up at 4-5 s, so good servers can look dead there. Zdgate now tests longer and fewer at a "
                         "time on such a line, and a single missed scan no longer marks a server dead." %
                         (mss[len(mss) // 2] if mss else 0, len(slowones)))
        if any(x["verdict"] == "REALITY_DECOY" for x in results):
            notes.append("A Reality server answers like its decoy site but carries no traffic: compare its public key, short id "
                         "and flow with a Reality server of the same list that works.")
        if any(x["verdict"] == "REALITY_SILENT" for x in results):
            notes.append("A Reality server opens TCP but never answers TLS: if other servers of the same list work with the same "
                         "keys, that server (or its IP) is down or filtered - nothing to fix on this PC.")
        if any(x["verdict"] == "BLOCKED_ON_PATH" for x in results):
            notes.append("Some servers are ALIVE (they answer through the VPN) but unreachable directly: this network blocks the "
                         "path to them. When you test the group or connect, Zdgate tries them through a working server by itself.")
        if any(x["verdict"] == "SERVER_DOWN" for x in results):
            notes.append("Some addresses do not answer even through the VPN: those services are down, nothing to fix on this PC.")
        if any(x["verdict"] == "WORKS_VIA_ANOTHER_SERVER" for x in results):
            notes.append("A blocked server works through another server (extra hop: slower, and the helper server carries its traffic).")
        if any(x["verdict"] == "WORKS_WITH_VARIANT" for x in results):
            notes.append("Some servers need a variant (fingerprint/fragment/ALPN): Zdgate finds and saves it by itself when you test the group or connect.")
        for n in notes:
            r.warn(n)
        if not notes:
            r.ok("no network-level limitation found in these checks")
    r.step("4b", "Recent activity (UUIDs and keys removed)")
    for ln in list(b.full_log)[-25:]:
        r.line("  " + scrub(ln)[:220])
    try:
        p = os.path.join(engine.DATA_DIR, "core-errors.txt")
        if os.path.isfile(p):
            with open(p, encoding="utf-8", errors="replace") as f:
                tail = f.read().splitlines()[-12:]
            r.line("  core-errors.txt (last %d lines):" % len(tail))
            for ln in tail:
                r.line("    " + scrub(ln)[:220])
    except OSError:
        pass
    step_snapshots(r, b)
    r.line("")
    r.line("=== END OF REPORT (%d s) | OK=%d WARN=%d FAIL=%d" % (int(time.time() - r.t0), r.counts["OK"], r.counts["WARN"], r.counts["FAIL"]))


def run(b, links, emit=None, cancel=None, app_version="?"):
    import threading
    cancel = cancel or threading.Event()
    path = os.path.join(engine.DATA_DIR, "connection-report.txt")
    try:
        open(path, "w", encoding="utf-8").close()
    except OSError:
        path = None
    r = Report(emit, path)
    r.line("Zdgate connection report | %s" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    r.line("Passwords, UUIDs and keys are masked. Server addresses are NOT masked (they are needed to see what is blocked).")
    r.line("Direct checks use this PC's network without the proxy; 'core test' uses the real Xray core.")
    try:
        step_system(r, b, app_version)
        facts = step_network(r, cancel)
        results = step_servers(r, b, pick(b, links), cancel) if not cancel.is_set() else []
        step_summary(r, facts, results, b)
    except Exception as e:                                              # noqa: BLE001
        r.bad("the report stopped with an error: %s" % _err(e))
    return r.text()
