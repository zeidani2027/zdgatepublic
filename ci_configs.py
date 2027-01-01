"""Every link shape ZGate can produce must be accepted by the real Xray (xray run -test).

Catches things like removed transports (http/h2, quic, mKCP header+seed) before a release is built.
"""
import base64, json, os, subprocess, sys, tempfile, urllib.parse as up

os.environ.setdefault("APPDATA", tempfile.mkdtemp())
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compat, engine, parsers                                           # noqa: E402

xray = engine.find_xray()
if not xray:
    print("SKIP no xray")
    sys.exit(0)
U = "11111111-2222-3333-4444-555555555555"


def check(link):
    ob = compat.prepare(parsers.parse_link(link)["outbound"])      # what ZGate really hands to Xray
    cfg = engine.adapt_config(xray, engine.build_test_config([ob], [23456]))
    f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(cfg, f)
    f.close()
    r = subprocess.run([xray, "run", "-test", "-c", f.name], capture_output=True, text=True,
                       env=dict(os.environ, XRAY_LOCATION_ASSET=os.path.dirname(xray)))
    os.unlink(f.name)
    return None if r.returncode == 0 else (r.stdout + r.stderr).strip().splitlines()[-1][-200:]


links = []
secs = {"tcp": ("none", "tls", "reality"), "xhttp": ("none", "tls", "reality"), "grpc": ("none", "tls", "reality"),
        "ws": ("none", "tls"), "httpupgrade": ("none", "tls"), "http": ("none", "tls"), "h2": ("tls",),
        "kcp": ("none",), "splithttp": ("tls",)}
extras = ["", "&host=h.example.com&path=%2Fp", "&mode=stream-up", "&alpn=h2,http/1.1", "&fp=",
          "&headerType=srtp", "&seed=abc", "&allowInsecure=1",
          "&extra=" + up.quote(json.dumps({"xPaddingBytes": "100-1000"}))]
for net, ss in secs.items():
    for sec in ss:
        base = "type=%s&security=%s&encryption=none" % (net, sec)
        if sec == "tls":
            base += "&sni=a.example.com&fp=chrome"
        if sec == "reality":
            base += "&sni=www.microsoft.com&fp=chrome&pbk=%s&sid=ab12&spx=%%2F" % ("A" * 43)
        for e in extras:
            links.append(("vless://%s@a.example.com:443?%s%s#n" % (U, base, e), "vless " + net + " " + sec + e))


def vm(**k):
    d = {"v": "2", "ps": "n", "add": "a.example.com", "port": "443", "id": U, "aid": "0", "scy": "auto",
         "net": "tcp", "type": "none", "host": "", "path": "", "tls": ""}
    d.update(k)
    return "vmess://" + base64.b64encode(json.dumps(d).encode()).decode()


for net in ("tcp", "ws", "h2", "grpc", "kcp", "httpupgrade", "xhttp", "quic"):
    for tls in ("", "tls"):
        links.append((vm(net=net, tls=tls), "vmess %s %s" % (net, tls)))
for ip in ("151.101.129.111", "23.235.33.98", "10.0.0.5"):          # plain VLESS to an IP (CDN style)
    for net in ("xhttp", "ws", "tcp", "httpupgrade"):
        links.append(("vless://%s@%s:80?type=%s&security=none&encryption=none&host=h.example.com&path=%%2F#n" % (U, ip, net),
                      "vless plain-IP %s %s" % (ip, net)))
links += [("trojan://pw@a.example.com:443?security=tls&sni=s.com#t", "trojan"),
          ("ss://" + base64.b64encode(b"aes-256-gcm:pw").decode() + "@a.example.com:443#s", "ss")]

bad = 0
for link, label in links:
    err = check(link)
    if err:
        bad += 1
        print("FAIL", label, "->", err)
print("checked %d, failed %d" % (len(links), bad))
print("RESULT:", "OK" if not bad else "FAILED")
sys.exit(1 if bad else 0)
