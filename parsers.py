"""Share-link and subscription parsing -> Xray outbound dicts."""
import base64
import json
import re
import urllib.parse as up
import urllib.error
import urllib.request

SCHEMES = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "wireguard://",
           "socks://", "socks5://", "xjson://", "tuic://", "hysteria://", "anytls://")
UNSUPPORTED = ("ssr://", "naive+https://", "naive+quic://", "mieru://", "juicity://")

HWID = ""          # set by the application: a stable per-install device id some panels ask for

NET_LABEL = {"tcp": "TCP", "ws": "WS", "grpc": "gRPC", "httpupgrade": "HTTPUpgrade",
             "xhttp": "XHTTP", "http": "H2", "kcp": "mKCP", "hysteria": "UDP", "udp": "UDP"}
SEC_LABEL = {"tls": "TLS", "reality": "Reality", "none": ""}


class LinkError(Exception):
    pass


def _b64decode(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def _truthy(v):
    return str(v).lower() in ("1", "true", "yes")


def _query(u):
    return {k: v[-1] for k, v in up.parse_qs(u.query, keep_blank_values=True).items()}


def build_stream(net, sec, p, address):
    net = {"h2": "http", "splithttp": "xhttp", "raw": "tcp"}.get(net or "tcp", net or "tcp")
    if net in ("http", "quic"):            # Xray 26 removed the HTTP/2 and QUIC transports: now XHTTP stream-one
        net = "xhttp"
        p = dict(p, mode="stream-one")
        if p.get("alpn") is None and (p.get("type") == "quic" or p.get("net") == "quic"):
            p["alpn"] = "h3"
    ss = {"network": net}
    host = p.get("host", "")
    path = p.get("path", "")
    if net == "ws":
        ss["wsSettings"] = {"path": path or "/", "headers": {"Host": host} if host else {}}
    elif net == "grpc":
        g = {"serviceName": p.get("serviceName") or path, "multiMode": p.get("mode") == "multi"}
        if p.get("authority"):
            g["authority"] = p["authority"]
        ss["grpcSettings"] = g
    elif net == "httpupgrade":
        ss["httpupgradeSettings"] = {"path": path or "/", "host": host}
    elif net == "xhttp":
        x = {"path": path or "/", "mode": p.get("mode") or "auto"}
        if host:
            x["host"] = host
        if p.get("extra"):
            try:
                x["extra"] = json.loads(p["extra"])
            except ValueError:
                pass
        ss["xhttpSettings"] = x
    elif net == "kcp":
        # Xray 26 moved mKCP's header / seed into "finalmask": no seed = the old "original" obfuscation,
        # a seed = AES-128-GCM keyed by it, a header type becomes header-<type>
        ss["kcpSettings"] = {}
        masks = []
        ht = p.get("headerType") or "none"
        if ht in ("srtp", "utp", "wechat-video", "dtls", "wireguard"):
            masks.append({"type": "header-" + ("wechat" if ht == "wechat-video" else ht)})
        if p.get("seed"):
            masks.append({"type": "mkcp-aes128gcm", "settings": {"password": p["seed"]}})
        else:
            masks.append({"type": "mkcp-original"})
        ss["finalmask"] = {"udp": masks}
    elif net == "tcp" and p.get("headerType") == "http":
        ss["tcpSettings"] = {"header": {"type": "http", "request": {
            "path": [path or "/"], "headers": {"Host": [h for h in host.split(",") if h]}}}}

    if sec == "tls":
        ss["security"] = "tls"
        tls = {"serverName": p.get("sni") or host or address}
        if _truthy(p.get("allowInsecure") or p.get("insecure") or "0"):
            ss["_insecure"] = True            # current Xray has no allowInsecure: compat.prepare pins the cert
        if p.get("alpn"):
            tls["alpn"] = [a for a in p["alpn"].split(",") if a]
        if p.get("fp"):
            tls["fingerprint"] = p["fp"]
        if p.get("ech"):
            tls["echConfigList"] = p["ech"]
        if p.get("pcs"):
            tls["pinnedPeerCertSha256"] = ",".join(x.replace(":", "").lower() for x in p["pcs"].split(",") if x)
        ss["tlsSettings"] = tls
    elif sec == "reality":
        ss["security"] = "reality"
        ss["realitySettings"] = {
            "serverName": p.get("sni", ""), "fingerprint": p.get("fp") or "chrome",
            "publicKey": p.get("pbk", ""), "shortId": p.get("sid", ""), "spiderX": p.get("spx", "")}
        if p.get("pqv"):
            ss["realitySettings"]["mldsa65Verify"] = p["pqv"]
    else:
        ss["security"] = "none"
    return ss


_INFO_START = re.compile(r"^\W*(usage|expiry|expires?|expired|remaining|traffic|data|volume)\b", re.I)
_INFO_TAIL = re.compile(r"\|\s*(active|expired|inactive)\b", re.I)
_INFO_SIZE = re.compile(r"\d(\.\d+)?\s*(gb|mb|tb)\b", re.I)


def is_info(name, host):
    """Subscription providers add fake 'servers' that only display usage/expiry text."""
    if host in ("127.0.0.1", "0.0.0.0", "localhost", "::1", ""):
        return True
    return bool(_INFO_START.search(name) or _INFO_TAIL.search(name) or _INFO_SIZE.search(name))


def is_plain(ob):
    """Plain VLESS (no TLS / Reality, no VLESS encryption): nothing hides the traffic from the path."""
    try:
        if ob.get("protocol") != "vless" or (ob.get("streamSettings") or {}).get("security", "none") != "none":
            return False
        return (ob["settings"]["vnext"][0]["users"][0].get("encryption") or "none") == "none"
    except (KeyError, IndexError, TypeError, AttributeError):
        return False


def _result(name, proto, host, port, net, sec, outbound):
    return {"plain": is_plain(outbound), "name": name, "proto": proto, "host": host, "port": port,
            "net": NET_LABEL.get(net, net.upper()), "sec": SEC_LABEL.get(sec, sec),
            "outbound": outbound, "info": is_info(name, host)}


def parse_vless(link):
    u = up.urlsplit(link)
    host, port = u.hostname, u.port
    if not (host and port and u.username):
        raise LinkError("bad vless link")
    q = _query(u)
    net, sec = q.get("type", "tcp"), q.get("security", "none")
    user = {"id": up.unquote(u.username), "encryption": q.get("encryption", "none")}
    if q.get("flow"):
        user["flow"] = q["flow"]
    ob = {"protocol": "vless",
          "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
          "streamSettings": build_stream(net, sec, q, host)}
    name = up.unquote(u.fragment) or "%s:%s" % (host, port)
    return _result(name, "VLESS", host, port, ob["streamSettings"]["network"], sec, ob)


def parse_vmess(link):
    raw = link[len("vmess://"):]
    try:
        d = json.loads(_b64decode(raw.split("#")[0]).decode("utf-8"))
    except Exception:
        u = up.urlsplit(link)
        if not (u.hostname and u.port and u.username):
            raise LinkError("bad vmess link")
        q = _query(u)
        net, sec = q.get("type", "tcp"), q.get("security", "none")
        user = {"id": up.unquote(u.username), "alterId": 0, "security": q.get("encryption", "auto")}
        ob = {"protocol": "vmess",
              "settings": {"vnext": [{"address": u.hostname, "port": u.port, "users": [user]}]},
              "streamSettings": build_stream(net, sec, q, u.hostname)}
        name = up.unquote(u.fragment) or "%s:%s" % (u.hostname, u.port)
        return _result(name, "VMess", u.hostname, u.port, ob["streamSettings"]["network"], sec, ob)

    host, port = d.get("add", ""), int(d.get("port") or 0)
    if not (host and port and d.get("id")):
        raise LinkError("bad vmess link")
    net = d.get("net") or "tcp"
    sec = "tls" if d.get("tls") == "tls" else "none"
    p = {"host": d.get("host", ""), "path": d.get("path", ""), "sni": d.get("sni", ""),
         "alpn": d.get("alpn", ""), "fp": d.get("fp", ""), "headerType": d.get("type", ""),
         "serviceName": d.get("path", ""), "mode": "multi" if d.get("type") == "multi" else ""}
    user = {"id": d["id"], "alterId": int(d.get("aid") or 0), "security": d.get("scy") or "auto"}
    ob = {"protocol": "vmess",
          "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]},
          "streamSettings": build_stream(net, sec, p, host)}
    return _result(d.get("ps") or "%s:%s" % (host, port), "VMess", host, port,
                   ob["streamSettings"]["network"], sec, ob)


def parse_trojan(link):
    u = up.urlsplit(link)
    if not (u.hostname and u.port and u.username):
        raise LinkError("bad trojan link")
    q = _query(u)
    net, sec = q.get("type", "tcp"), q.get("security", "tls")
    ob = {"protocol": "trojan",
          "settings": {"servers": [{"address": u.hostname, "port": u.port,
                                    "password": up.unquote(u.username)}]},
          "streamSettings": build_stream(net, sec, q, u.hostname)}
    name = up.unquote(u.fragment) or "%s:%s" % (u.hostname, u.port)
    return _result(name, "Trojan", u.hostname, u.port, ob["streamSettings"]["network"], sec, ob)


def parse_ss(link):
    body, _, frag = link[len("ss://"):].partition("#")
    main = body.partition("?")[0]
    try:
        if "@" in main:
            userinfo, hostport = main.rsplit("@", 1)
            userinfo = up.unquote(userinfo)
            if ":" not in userinfo:
                userinfo = _b64decode(userinfo).decode("utf-8")
        else:
            userinfo, hostport = _b64decode(main).decode("utf-8").rsplit("@", 1)
        method, password = userinfo.split(":", 1)
        host, port = hostport.rsplit(":", 1)
        host, port = host.strip("[]"), int(port.rstrip("/"))
    except Exception:
        raise LinkError("bad ss link")
    ob = {"protocol": "shadowsocks",
          "settings": {"servers": [{"address": host, "port": port, "method": method,
                                    "password": password}]},
          "streamSettings": {"network": "tcp", "security": "none"}}
    name = up.unquote(frag) or "%s:%s" % (host, port)
    return _result(name, "Shadowsocks", host, port, "tcp", "none", ob)


def _hostport(u):
    """(host, port) that also survives odd forms such as host:443,5000-6000."""
    try:
        return u.hostname, u.port
    except ValueError:
        m = re.match(r"^(?:.*@)?(\[[^\]]+\]|[^:/]+):(\d+)", u.netloc)
        return (m.group(1).strip("[]"), int(m.group(2))) if m else (None, None)


def parse_hysteria2(link):
    u = up.urlsplit(link)
    host, port = _hostport(u)
    port = port or 443
    if not host:
        raise LinkError("bad hysteria2 link")
    auth = up.unquote(u.username or "")
    if u.password is not None:
        auth += ":" + up.unquote(u.password)
    q = _query(u)
    tls = {"serverName": q.get("sni") or host, "alpn": ["h3"]}
    if q.get("pinSHA256"):
        tls["pinnedPeerCertSha256"] = ",".join(x.replace(":", "").lower() for x in q["pinSHA256"].split(",") if x)
    hs = {"version": 2, "auth": auth}
    if q.get("mport"):
        hs["udphop"] = {"port": q["mport"], "interval": 30}
    ss = {"network": "hysteria", "security": "tls", "tlsSettings": tls, "hysteriaSettings": hs}
    if (q.get("obfs") or "").lower() == "salamander":
        ss["finalmask"] = {"udp": [{"type": "salamander", "settings": {"password": q.get("obfs-password", "")}}]}
    ob = {"protocol": "hysteria", "settings": {"version": 2, "address": host, "port": port},
          "streamSettings": ss}
    name = up.unquote(u.fragment) or "%s:%s" % (host, port)
    return _result(name, "Hysteria2", host, port, "hysteria", "tls", ob)


def _sb_tls(q, host, alpn_default=None):
    tls = {"enabled": True, "server_name": q.get("sni") or q.get("peer") or host}
    alpn = q.get("alpn")
    if alpn:
        tls["alpn"] = [a for a in alpn.split(",") if a]
    elif alpn_default:
        tls["alpn"] = alpn_default
    if (q.get("insecure") or q.get("allow_insecure") or q.get("allowInsecure") or "0") in ("1", "true"):
        tls["insecure"] = True
    if q.get("fp") and q["fp"] not in ("none", ""):
        tls["utls"] = {"enabled": True, "fingerprint": q["fp"]}
    return tls


def _sb_result(name, proto, host, port, net, sb):
    """Link that needs the sing-box helper: Xray sees a socks outbound; "_sb" is what sing-box runs."""
    ob = {"protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": 1}]}, "_sb": sb}
    return _result(name, proto, host, port, net, "tls", ob)


def parse_tuic(link):
    u = up.urlsplit(link)
    host, port = _hostport(u)
    if not (host and port and u.username):
        raise LinkError("bad tuic link")
    q = _query(u)
    sb = {"type": "tuic", "server": host, "server_port": port, "uuid": up.unquote(u.username),
          "password": up.unquote(u.password or ""),
          "congestion_control": q.get("congestion_control") or q.get("congestion-controller") or "bbr",
          "udp_relay_mode": q.get("udp_relay_mode") or q.get("udp-relay-mode") or "native",
          "tls": _sb_tls(q, host, ["h3"])}
    if (q.get("zero_rtt_handshake") or q.get("reduce_rtt") or "0") in ("1", "true"):
        sb["zero_rtt_handshake"] = True
    return _sb_result(up.unquote(u.fragment) or "%s:%s" % (host, port), "TUIC", host, port, "udp", sb)


def parse_hysteria1(link):
    u = up.urlsplit(link)
    host, port = _hostport(u)
    if not (host and port):
        raise LinkError("bad hysteria link")
    q = _query(u)
    if (q.get("protocol") or "udp").lower() != "udp":
        raise LinkError("hysteria faketcp / wechat-video are not supported")

    def mbps(v, d):
        try:
            return int(float(str(v).lower().replace("mbps", "").strip()))
        except ValueError:
            return d
    sb = {"type": "hysteria", "server": host, "server_port": port,
          "up_mbps": mbps(q.get("upmbps") or q.get("up"), 50), "down_mbps": mbps(q.get("downmbps") or q.get("down"), 100),
          "tls": _sb_tls(q, host, ["h3"])}
    auth = q.get("auth") or q.get("auth_str") or up.unquote(u.username or "")
    if auth:
        sb["auth_str"] = auth
    if q.get("obfsParam") or q.get("obfs"):
        sb["obfs"] = q.get("obfsParam") or q.get("obfs")
    return _sb_result(up.unquote(u.fragment) or "%s:%s" % (host, port), "Hysteria", host, port, "udp", sb)


def parse_anytls(link):
    u = up.urlsplit(link)
    host, port = _hostport(u)
    if not (host and port and u.username is not None):
        raise LinkError("bad anytls link")
    q = _query(u)
    pw = up.unquote(u.username)
    if u.password:
        pw += ":" + up.unquote(u.password)
    sb = {"type": "anytls", "server": host, "server_port": port, "password": pw, "tls": _sb_tls(q, host)}
    return _sb_result(up.unquote(u.fragment) or "%s:%s" % (host, port), "AnyTLS", host, port, "tcp", sb)


def parse_wireguard(link):
    u = up.urlsplit(link)
    host, port = _hostport(u)
    if not (host and port and u.username):
        raise LinkError("bad wireguard link")
    q = _query(u)
    pub = q.get("publickey") or q.get("publicKey") or q.get("peer_public_key") or ""
    if not pub:
        raise LinkError("wireguard link without a public key")
    peer = {"publicKey": pub, "endpoint": "%s:%d" % (host if ":" not in host else "[%s]" % host, port),
            "allowedIPs": ["0.0.0.0/0", "::/0"]}
    if q.get("presharedkey") or q.get("psk"):
        peer["preSharedKey"] = q.get("presharedkey") or q.get("psk")
    st = {"secretKey": up.unquote(u.username),
          "address": [a for a in (q.get("address") or q.get("ip") or "10.0.0.2/32").split(",") if a],
          "peers": [peer], "mtu": int(q.get("mtu") or 1280)}
    if q.get("reserved"):
        try:
            st["reserved"] = [int(x) for x in q["reserved"].split(",")][:3]
        except ValueError:
            pass
    ob = {"protocol": "wireguard", "settings": st}
    name = up.unquote(u.fragment) or "%s:%s" % (host, port)
    return _result(name, "WireGuard", host, port, "udp", "none", ob)


def parse_socks(link):
    u = up.urlsplit(link)
    host, port = _hostport(u)
    if not (host and port):
        raise LinkError("bad socks link")
    user = pw = ""
    if u.username:
        user = up.unquote(u.username)
        if u.password is None and ":" not in user:
            try:
                user = _b64decode(user).decode("utf-8")
            except Exception:
                pass
        if u.password is not None:
            pw = up.unquote(u.password)
        elif ":" in user:
            user, pw = user.split(":", 1)
    srv = {"address": host, "port": port}
    if user:
        srv["users"] = [{"user": user, "pass": pw}]
    ob = {"protocol": "socks", "settings": {"servers": [srv]}}
    name = up.unquote(u.fragment) or "%s:%s" % (host, port)
    return _result(name, "SOCKS", host, port, "tcp", "none", ob)


_PROXY_PROTOS = ("vless", "vmess", "trojan", "shadowsocks", "hysteria", "wireguard", "socks", "http")


def _summarize_outbound(ob):
    st = ob.get("settings", {})
    node = (st.get("vnext") or st.get("servers") or [None])[0]
    if node:
        return node.get("address", ""), int(node.get("port", 0) or 0)
    if ob.get("protocol") == "wireguard":
        ep = ((st.get("peers") or [{}])[0]).get("endpoint", "")
        h, _, p = ep.rpartition(":")
        return h.strip("[]"), int(p) if p.isdigit() else 0
    return st.get("address", ""), int(st.get("port", 0) or 0)


def xjson_link(ob, name):
    ob = {k: v for k, v in ob.items() if k not in ("tag", "mux", "sendThrough")}
    raw = json.dumps({"ob": ob, "name": name}, separators=(",", ":")).encode("utf-8")
    return "xjson://" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def parse_xjson(link):
    try:
        d = json.loads(_b64decode(link[len("xjson://"):]).decode("utf-8"))
        ob, name = d["ob"], d.get("name") or ""
    except Exception:
        raise LinkError("bad json server")
    host, port = _summarize_outbound(ob)
    if not host:
        raise LinkError("bad json server")
    st = ob.get("streamSettings", {})
    net, sec = st.get("network", "tcp"), st.get("security", "none")
    return _result(name or "%s:%s" % (host, port), ob.get("protocol", "?").upper(), host, port, net, sec, ob)


def json_subscription(text):
    """Subscriptions that return Xray JSON configs (one per server). -> list of xjson:// links."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    items = data if isinstance(data, list) else [data]
    links = []
    for it in items:
        if not isinstance(it, dict):
            continue
        obs = it.get("outbounds") or ([it] if it.get("protocol") else [])
        pick = next((o for o in obs if isinstance(o, dict) and o.get("protocol") in _PROXY_PROTOS
                     and (o.get("tag") in (None, "", "proxy") or len(obs) == 1)), None)
        if pick is None:
            pick = next((o for o in obs if isinstance(o, dict) and o.get("protocol") in _PROXY_PROTOS), None)
        if pick is None:
            continue
        links.append(xjson_link(pick, it.get("remarks") or it.get("ps") or pick.get("tag") or ""))
    return links


def parse_link(link):
    link = link.strip()
    low = link.lower()
    if low.startswith("vless://"):
        return parse_vless(link)
    if low.startswith("vmess://"):
        return parse_vmess(link)
    if low.startswith("trojan://"):
        return parse_trojan(link)
    if low.startswith("ss://"):
        return parse_ss(link)
    if low.startswith(("hysteria2://", "hy2://")):
        return parse_hysteria2(link)
    if low.startswith("wireguard://"):
        return parse_wireguard(link)
    if low.startswith("tuic://"):
        return parse_tuic(link)
    if low.startswith("hysteria://"):
        return parse_hysteria1(link)
    if low.startswith("anytls://"):
        return parse_anytls(link)
    if low.startswith(("socks://", "socks5://")):
        return parse_socks(link)
    if low.startswith("xjson://"):
        return parse_xjson(link)
    raise LinkError("unsupported link")


def extract_links(text):
    """Return (supported_links, unsupported_count) found in free text."""
    links, skipped = [], 0
    for tok in text.replace(",", "\n").split():
        low = tok.lower()
        if low.startswith(SCHEMES):
            links.append(tok)
        elif low.startswith(UNSUPPORTED):
            skipped += 1
    return links, skipped


def decode_subscription(body):
    text = body.decode("utf-8", "replace").strip()
    if text[:1] in "[{":
        links = json_subscription(text)
        if links:
            return "\n".join(links)
    if any(s in text.lower() for s in SCHEMES + UNSUPPORTED):
        return text
    try:
        dec = _b64decode("".join(text.split())).decode("utf-8", "replace")
        if any(s in dec.lower() for s in SCHEMES + UNSUPPORTED):
            return dec
    except Exception:
        pass
    return text


def _userinfo(header):
    out = {}
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if v.strip().isdigit():
            out[k.strip().lower()] = int(v.strip())
    return out


UAS = ("Happ/2.7.0", "v2rayN/7.10.4", "ZGate/1.0 (v2rayN compatible)", "v2rayNG/1.9.46", "Streisand/1.6.0",
       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36")


def fetch_subscription(url, timeout=20):
    """Download a subscription. Returns dict(title, links, skipped, used, total, expire).
    Some providers answer only to known client User-Agents, so several are tried."""
    last = "no response"
    for ua in UAS:
        headers = {"User-Agent": ua, "Accept": "*/*"}
        if HWID:                       # panels that limit devices expect these (Happ-style headers)
            headers.update({"x-hwid": HWID, "x-device-os": "Windows", "x-ver-os": "10",
                            "x-device-model": "PC", "x-app-version": "1.0"})
        req = urllib.request.Request(url.strip(), headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read()
                hdr = r.headers
        except urllib.error.HTTPError as e:
            last = "HTTP %s" % e.code
            continue
        except Exception as e:
            last = str(getattr(e, "reason", e))[:80]
            continue
        links, skipped = extract_links(decode_subscription(body))
        if not links and not skipped:
            last = "reply had no servers (%d bytes)" % len(body)
            continue
        title = hdr.get("profile-title", "") or ""
        if title.lower().startswith("base64:"):
            try:
                title = _b64decode(title[7:]).decode("utf-8")
            except Exception:
                title = ""
        ui = _userinfo(hdr.get("subscription-userinfo", ""))
        try:
            interval = int(float(hdr.get("profile-update-interval", "0") or 0) * 3600)
        except ValueError:
            interval = 0
        return {"title": title, "links": links, "skipped": skipped, "interval": interval,
                "used": ui.get("upload", 0) + ui.get("download", 0),
                "total": ui.get("total", 0), "expire": ui.get("expire", 0)}
    raise LinkError(last)
