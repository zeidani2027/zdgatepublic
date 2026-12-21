# Zdgate

A Windows VPN/proxy client with its own dark and light interface. It runs the [Xray](https://github.com/XTLS/Xray-core) core, imports subscriptions and config links, tests servers, and switches automatically when the connection drops.

## Features

- **Import** (the `+` button): subscription URL, clipboard, QR code (screen or image file), manual input, copy JSON.
- **Protocols:** VLESS, VMess, Trojan, Shadowsocks over TCP, WS, gRPC, HTTPUpgrade, XHTTP, H2, mKCP with TLS or Reality. Hysteria/TUIC links are skipped.
- **Subscriptions:** reads server lists (plain or base64) plus traffic and expiry info (`subscription-userinfo`).
- **Test ping:** every group has its own *Test* button; servers are tested through the real core, hundreds in seconds.
- **Free configs:** `+` → *Free configs (big list)* turns a pasted list of hundreds of configs into its own group (*رایگان یک*, *رایگان دو*, ...), tests it at once, sorts by ping and lets you tick all dead configs and delete them.
- **Smart pilot:** while connected, the whole group is re-tested every 10 s (including the active server). When a clearly better server exists, or the current one dies, new connections are moved to it instantly through the core's API - no restart, no gap.
- **Modes:** *System proxy* (sets the Windows proxy for you) or *Proxy only* (SOCKS `127.0.0.1:10808`, HTTP `127.0.0.1:10809`).
- **Look:** dark theme by default, light theme in *Settings* (the gear icon). Custom title bar with minimize, maximize and close buttons, draggable and resizable from every edge. If it misbehaves on your PC, turn on *Use the standard Windows title bar* in Settings and restart.
- **Failover log:** every timeout, test and server switch is listed under the server list; the card marked *NEXT IN LINE* is where Zdgate will jump if the current server fails.
- **Live traffic:** download/upload speed and totals in KB, updated twice a second (whole PC network adapter).
- Optional bypass for `.ir` sites and Iranian IPs.

Settings and servers are stored in `%APPDATA%\ZGate\zvpn.json`.

## Install

Download `Zdgate-Setup.exe` from the [Releases](../../releases) page. The installer includes the Xray core.

## Build the installer on GitHub

```
git tag v1.0.0
git push origin v1.0.0
```

GitHub Actions downloads Xray, builds `Zdgate.exe` (PyInstaller) and `Zdgate-Setup.exe` (Inno Setup) and attaches the installer to a Release. The workflow can also be started by hand from the *Actions* tab.

## Run from source

1. Download `Xray-windows-64.zip` from the Xray-core releases and unzip it into a `core` folder next to `zvpn.py`.
2. Install and run:

```
pip install -r requirements.txt
python zgate.py        # Qt interface (falls back to Tk if Qt is missing)
python zgate.py --classic   # the older Tk interface
```

## Notes

- Not supported yet: TUN (full-tunnel) mode.
- Subscription links contain a private token. Do not share them or commit them to GitHub.


## v1.2 additions
- **Qt interface** (PySide6) with Persian (RTL) / English switch, dark and light themes.
- **TUN mode** (Settings): routes the whole system through the VPN using tun2socks + wintun (needs administrator rights; off by default). *Repair network* undoes any leftover routes.
- **Subscription management**: edit name / link, per-subscription auto-update interval, clipboard link detection, `vless://` `vmess://` `trojan://` `ss://` links open in Zdgate.
- CI runs a headless smoke test of the Qt window and uploads screenshots (`ui-screenshots`). If it fails, the build automatically uses the classic Tk interface.

## v1.3 compatibility
- Protocols: VLESS, VMess, Trojan, Shadowsocks, **Hysteria2** (incl. salamander obfuscation and port hopping), **WireGuard**, **SOCKS**, and subscriptions that return Xray JSON configs.
- Links that ask for `allowInsecure` (removed from current Xray) are served by pinning the certificate the server presents.
- Subscriptions are fetched with several client identities (Happ, v2rayN, v2rayNG, ...) and a stable device id (HWID headers); the panel's update interval is honoured.
- **Auto compatibility** (Settings): when a server does not answer, Zdgate tries TLS fragmenting, other browser fingerprints, other ALPN and mux, and remembers the variant that works.
- Not supported (needs a different core): TUIC, Hysteria v1, AnyTLS, ShadowsocksR.

## v1.4 — speed, stability, interface
- Speed: DNS-over-HTTPS fallback with cache, core pre-warm, real download speed probes (slow server → automatic switch), hot standby server.
- Stability: kill switch (soft), watchdog for the core, sleep/network-change recovery, server quarantine, failover in ~4 s.
- Interface: smooth state transitions, search + filters (Ctrl+F), statistics page (Ctrl+I), keyboard shortcuts, live tray status, first-run tutorial, HiDPI scale checks in CI.

## v1.5 — more protocols (sing-box helper core)
TUIC v5, AnyTLS and Hysteria 1 links are now supported. They run through a small `sing-box` helper
(`core/sing-box.exe`, downloaded by the workflow) that Xray talks to over a local SOCKS port, so testing,
speed probes, failover and traffic counters work the same for every protocol.
Not supported (no core can run them here): SSR, NaiveProxy (needs cronet), Mieru, Juicity.

## Share - share VPN internet (new)

Left sidebar, under **About**, there is a box with an on/off switch. It shares the unfiltered (VPN) internet
with other devices through a second adapter, e.g. a USB Wi-Fi dongle.

* **Input** = the adapter that brings the internet in (LAN or Wi-Fi). **Output** = the adapter that shares it
  (a Wi-Fi adapter makes a hotspot, a LAN port shares over a cable). Press *Scan adapters* on the Share page to
  list them; the app picks sensible defaults.
* Needs **TUN mode** and **administrator rights**. Turning the switch on enables TUN for you. If the VPN is off,
  sharing waits and starts by itself when the VPN connects, and stops when it disconnects.
* The hotspot name / password / band are editable. Windows decides which Wi-Fi adapter hosts a hotspot; if it
  picks another one than you chose, the event log shows a warning.
* Code: `sharing.py`. Check without Windows: `python share_test.py`.

### Hotspot engine (Share page)
* **Automatic (default):** the *own engine* first, the Windows Mobile Hotspot if it cannot start (the event log says why).
* **Own engine:** the access point is made with the Windows hosted network when the driver supports it, otherwise with
  Wi-Fi Direct "legacy access point" mode (`wfd.py`, a small hidden PowerShell process holds it). Addresses come from
  `dhcpd.py`, DNS from `dnsproxy.py` (through the VPN core) and the shared devices' traffic is routed straight into the
  TUN tunnel. Windows Internet Connection Sharing is never involved.
* **Windows hotspot:** Mobile Hotspot (needed for "same adapter mode"). If Windows answers "Wi-Fi device off" the
  radios are switched on and, if needed, the other Wi-Fi cards are switched off until sharing stops.
* The PowerShell scripts were syntax-checked with PowerShell 7's parser; everything else is covered by
  `python run_all_tests.py` (no Windows needed).

## Connection report (servers list)
Press **Report** on a group header (or right-click a server → *Connection report for this server*). Zdgate checks step by step - system and cores, this PC's network (internet, TLS, DNS, clock), then for each server DNS, direct TCP/TLS, a test through the real core and alternative variants - and writes OK / WARN / FAIL lines in a live window. When it ends the whole report is copied and also saved as `connection-report.txt` in `%APPDATA%\ZGate`. UUIDs, passwords and keys are masked; server addresses are not.
