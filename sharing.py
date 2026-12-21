"""Share the VPN internet with other devices (Windows).

Idea
  * One adapter brings the internet in (LAN cable, Wi-Fi, USB phone ...): the INPUT.
  * Zdgate's TUN adapter carries everything through the VPN (TUN mode must be on).
  * A second adapter (normally a USB Wi-Fi dongle) shares that tunnel with other devices: the OUTPUT.
    Devices that join it reach the internet through the VPN, with no VPN app of their own.

How the output is shared
  * Output is a Wi-Fi adapter  -> a hotspot is started and Windows Internet Connection Sharing (ICS)
    is pointed at the TUN adapter.  Method 1 is the Windows Mobile Hotspot (WinRT) run on the TUN
    connection profile; method 2 is the old "hosted network" plus ICS (TUN -> hosted adapter).
  * Output is a LAN adapter    -> ICS only (TUN -> that adapter); a router / PC on the cable gets the VPN.

Windows does not let a program choose which Wi-Fi radio hosts a hotspot.  After the start the MAC of
the virtual hotspot adapter is compared with the real adapters, and the person is told if Windows
used another adapter than the one that was picked.

Everything here needs administrator rights (TUN mode already does).  A small state file lets the next
start undo anything a crash left behind.
"""
import base64
import json
import os
import re
import secrets
import string
import subprocess
import threading
import time

import dhcpd
import dnsproxy
import tun as tunmod
import wfd
from engine import DATA_DIR, IS_WIN

STATE = os.path.join(DATA_DIR, "share-state.json")
_FLAGS = 0x08000000 if IS_WIN else 0          # CREATE_NO_WINDOW
BANDS = ("auto", "low", "high")               # any / 2.4 GHz / 5 GHz
_BAND_NUM = {"auto": 0, "low": 1, "high": 2}


class Cancelled(Exception):
    """The person switched sharing off while it was still starting."""


class ShareError(Exception):
    """A failure that has a translated message: key is an i18n key, kw its placeholders."""

    def __init__(self, key, **kw):
        super().__init__(key)
        self.key, self.kw = key, kw


# ---------------------------------------------------------------------------- running PowerShell
def _ps(script, timeout=45):
    """Run a PowerShell script. Returns (exit code, stdout, stderr)."""
    if not IS_WIN:
        return 1, "", "not windows"
    pre = "try{[Console]::OutputEncoding=[System.Text.Encoding]::UTF8}catch{};$ProgressPreference='SilentlyContinue';"
    enc = base64.b64encode((pre + script).encode("utf-16-le")).decode("ascii")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                            "-OutputFormat", "Text", "-EncodedCommand", enc], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           stdin=subprocess.DEVNULL, timeout=timeout, creationflags=_FLAGS)
        return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")
    except Exception as e:                                      # noqa: BLE001
        return 1, "", str(e)


def _run(args, timeout=20):
    if not IS_WIN:
        return 1, ""
    try:
        r = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                           timeout=timeout, creationflags=_FLAGS)
        return r.returncode, r.stdout.decode("utf-8", "replace")
    except Exception as e:                                      # noqa: BLE001
        return 1, str(e)


def clean_err(s):
    """PowerShell prints errors as CLIXML when its output is piped; turn that back into a sentence."""
    s = s or ""
    if "CLIXML" in s or "<S S=" in s:
        s = " ".join(re.findall(r'<S S="Error">(.*?)</S>', s, re.S))
    s = re.sub(r"_x000[DA]_", " ", s)
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"\s+", " ", s).strip()[-240:]


START_CODES = {                       # TetheringOperationStatus of the Windows Mobile Hotspot API
    1: "Windows gave no reason (code 1)",
    2: "the mobile broadband device is off (code 2)",
    3: "the Wi-Fi device is off or cannot host a hotspot (code 3)",
    4: "the operator check timed out (code 4)",
    5: "the operator check failed (code 5)",
    6: "another hotspot operation is still running (code 6)",
    7: "the Bluetooth device is off (code 7)",
    8: "the connection has limited connectivity (code 8)",
}


def _why(r, e="", o=""):
    """Short reason from a script's JSON answer, or from what it printed."""
    if r.get("msg"):
        return ("%s: " % r["step"] if r.get("step") else "") + clean_err(str(r["msg"]))
    if r.get("why"):
        w = str(r["why"])
        m = re.match(r"start code (\d+)", w)
        return START_CODES.get(int(m.group(1)), w) if m else w
    return clean_err(e or o) or "no answer"


def q(s):
    """PowerShell single-quoted string literal."""
    return "'" + str(s).replace("'", "''") + "'"


def last_json(text):
    """The last JSON object / array printed by a script, or None."""
    for line in reversed((text or "").strip().splitlines()):
        line = line.strip()
        if line[:1] in "[{":
            try:
                return json.loads(line)
            except ValueError:
                continue
    return None


# ---------------------------------------------------------------------------- scanning adapters
PS_SCAN = r"""
$ErrorActionPreference='SilentlyContinue'
$def = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | ForEach-Object { $_.InterfaceIndex })
$out = foreach ($a in Get-NetAdapter) {
  $c = Get-NetIPConfiguration -InterfaceIndex $a.ifIndex
  $n = Get-NetConnectionProfile -InterfaceIndex $a.ifIndex
  [pscustomobject]@{
    name=[string]$a.Name; desc=[string]$a.InterfaceDescription; mac=[string]$a.MacAddress;
    index=[int]$a.ifIndex; guid=[string]$a.InterfaceGuid; status=[string]$a.Status;
    media=[string]$a.PhysicalMediaType; virtual=[bool]$a.Virtual; hw=[bool]$a.HardwareInterface;
    speed=[string]$a.LinkSpeed;
    ipv4=(@($c.IPv4Address | ForEach-Object { $_.IPAddress }) -join ',');
    gw=(@($c.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ',');
    net=[string]$n.Name; default=[bool]($def -contains $a.ifIndex)
  }
}
ConvertTo-Json -InputObject @($out) -Compress
"""

PS_SCAN_WMI = r"""
$ErrorActionPreference='SilentlyContinue'
$cfg = @{}
foreach ($c in Get-CimInstance Win32_NetworkAdapterConfiguration) { $cfg[[int]$c.InterfaceIndex] = $c }
$out = foreach ($a in (Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.NetConnectionID })) {
  $c = $cfg[[int]$a.InterfaceIndex]
  $st = switch ([int]$a.NetConnectionStatus) { 2 {'Up'} 5 {'Disabled'} 4 {'Not Present'} default {'Disconnected'} }
  $ip = @($c.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
  $gw = @($c.DefaultIPGateway | Where-Object { $_ })
  [pscustomobject]@{
    name=[string]$a.NetConnectionID; desc=[string]$a.Name; mac=([string]$a.MACAddress -replace ':','-');
    index=[int]$a.InterfaceIndex; guid=[string]$a.GUID; status=$st; media=''; virtual=(-not [bool]$a.PhysicalAdapter);
    hw=[bool]$a.PhysicalAdapter; speed=''; ipv4=($ip -join ','); gw=($gw -join ','); net='';
    default=[bool]($gw.Count -gt 0)
  }
}
ConvertTo-Json -InputObject @($out) -Compress
"""

LAST_SCAN = {"method": "", "err": "", "raw": ""}      # what the last scan did (for the diagnostic report)

_VPN_RE = re.compile(r"wintun|tap-windows|wireguard|openvpn|tun2socks|zgatetun|\bvpn\b|tailscale|zerotier", re.I)
_VIRT_RE = re.compile(r"wi-?fi direct|hosted network|virtual adapter|hyper-v|vmware|virtualbox|vethernet|"
                      r"bluetooth|loopback|npcap|pseudo|wan miniport|isatap|teredo|6to4|kernel debug|"
                      r"host-only|docker|wsl", re.I)
_WIFI_RE = re.compile(r"wi-?fi|wireless|wlan|802\.11", re.I)
_MOBILE_RE = re.compile(r"wwan|mobile broadband|cellular|\blte\b|\b5g\b|rndis|remote ndis|tether", re.I)
_ETH_RE = re.compile(r"ethernet|gbe|gigabit|\blan\b|realtek pcie|family controller", re.I)


def classify(a):
    """wifi | ethernet | mobile | vpn | virtual | other"""
    text = "%s %s" % (a.get("desc", ""), a.get("name", ""))
    media = a.get("media", "")
    if a.get("name") == tunmod.NAME or _VPN_RE.search(text):
        return "vpn"
    if _VIRT_RE.search(text):
        return "virtual"
    if a.get("virtual") and not a.get("hw"):
        return "virtual"
    if "802.11" in media or _WIFI_RE.search(text):
        return "wifi"
    if _MOBILE_RE.search(text):
        return "mobile"
    if "802.3" in media or _ETH_RE.search(text) or a.get("hw"):
        return "ethernet"
    return "other"


def _norm_adapter(d):
    a = {"name": str(d.get("name") or ""), "desc": str(d.get("desc") or ""), "mac": str(d.get("mac") or ""),
         "index": int(d.get("index") or 0), "guid": str(d.get("guid") or ""),
         "status": str(d.get("status") or ""), "media": str(d.get("media") or ""),
         "virtual": bool(d.get("virtual")), "hw": bool(d.get("hw")), "speed": str(d.get("speed") or ""),
         "ipv4": [x for x in str(d.get("ipv4") or "").split(",") if x],
         "gw": [x for x in str(d.get("gw") or "").split(",") if x and x != "0.0.0.0"],
         "net": str(d.get("net") or ""), "default": bool(d.get("default"))}
    a["kind"] = classify(a)
    a["usb"] = bool(re.search(r"\busb\b", a["desc"], re.I))
    a["up"] = a["status"].lower() == "up"
    a["internet"] = a["up"] and (bool(a["gw"]) or (a["default"] and bool(a["ipv4"]))) \
        and a["kind"] in ("wifi", "ethernet", "mobile", "other")
    return a


def scan_adapters(ps=None):
    """All network adapters with a guessed kind.  Tries PowerShell (NetAdapter), then WMI, then psutil."""
    ps = ps or _ps
    LAST_SCAN.update(method="", err="", raw="")
    ads = []
    for method, script in (("powershell", PS_SCAN), ("wmi", PS_SCAN_WMI)):
        code, out, err = ps(script, 45)
        data = last_json(out)
        if isinstance(data, dict):
            data = [data]
        ads = [_norm_adapter(d) for d in (data or []) if isinstance(d, dict) and d.get("name")]
        LAST_SCAN["raw"] = (out or "")[-1500:]
        if ads:
            LAST_SCAN["method"] = method
            break
        LAST_SCAN["err"] = ((err or out or "").strip()[-300:]) or "no output (code %s)" % code
    if not ads:
        ads = _scan_psutil()
        LAST_SCAN["method"] = "psutil" if ads else "none"
    ads.sort(key=lambda a: (not a["internet"], not a["default"], a["kind"], a["name"].lower()))
    return ads


def _scan_psutil():
    """Fallback without PowerShell: names and addresses only."""
    try:
        import psutil
        import socket
        st, ad = psutil.net_if_stats(), psutil.net_if_addrs()
    except Exception:                                           # noqa: BLE001
        return []
    res = []
    for name, addrs in ad.items():
        if name.lower().startswith("lo"):
            continue
        ip = [x.address for x in addrs if x.family == socket.AF_INET]
        mac = next((x.address for x in addrs if getattr(x.family, "name", "") in ("AF_LINK", "AF_PACKET")), "")
        up = bool(st.get(name) and st[name].isup)
        res.append(_norm_adapter({"name": name, "desc": name, "mac": mac, "status": "Up" if up else "Disconnected",
                                  "ipv4": ",".join(ip), "gw": "", "hw": True}))
    return res


def inputs(ads, all_=False):
    """Adapters that can bring the internet in (all_: every adapter that is up, in case one is misjudged)."""
    if all_:
        return [a for a in ads if a["kind"] != "vpn" and a["up"]]
    return [a for a in ads if a["internet"]]


def outputs(ads, input_name="", all_=False):
    """Adapters that can share the VPN (a Wi-Fi radio for a hotspot, or a LAN port)."""
    kinds = ("wifi", "ethernet", "other") if not all_ else ("wifi", "ethernet", "other", "mobile", "virtual")
    return [a for a in ads if a["kind"] in kinds and a["name"] != input_name
            and a["status"].lower() not in ("not present", "")]


def suggest(ads):
    """(input name, output name) the program would pick on its own."""
    ins = inputs(ads)
    inp = next((a for a in ins if a["default"]), ins[0] if ins else None)
    nm = inp["name"] if inp else ""
    outs = outputs(ads, nm)
    best = None
    for a in outs:                  # prefer an idle USB Wi-Fi dongle, then any Wi-Fi, then a LAN port
        score = (a["kind"] == "wifi") * 4 + a["usb"] * 2 + (not a["internet"]) * 1
        if best is None or score > best[0]:
            best = (score, a)
    return nm, (best[1]["name"] if best else "")


def find(ads, name):
    return next((a for a in ads if a["name"] == name), None)


# ---------------------------------------------------------------------------- hotspot host detection
def _mac_key(m):
    h = re.sub(r"[^0-9a-f]", "", (m or "").lower())
    if len(h) != 12:
        return None
    return "%02x" % (int(h[:2], 16) & ~0x02) + h[2:]          # ignore the 'locally administered' bit


def host_of_virtual(ads):
    """The real Wi-Fi adapter that carries the running hotspot (judged by the virtual adapter's MAC)."""
    virt = [a for a in ads if re.search(r"wi-?fi direct virtual|hosted network virtual", a["desc"], re.I)
            and a["up"]]
    for v in virt:
        k = _mac_key(v["mac"])
        if not k:
            continue
        for a in ads:
            if a["kind"] == "wifi" and a is not v and _mac_key(a["mac"]) == k:
                return a
    return None


def virtual_adapter(ads, hosted_only=False):
    pat = r"hosted network virtual" if hosted_only else r"hosted network virtual|wi-?fi direct virtual"
    return next((a for a in ads if re.search(pat, a["desc"], re.I) and a["up"]), None)


def hosted_info():
    """('netsh wlan show drivers' text, [(adapter, supports hosted network: True / False / None)])."""
    code, out = _run(["netsh", "wlan", "show", "drivers"], 25)
    res = []
    for block in re.split(r"(?im)^\s*Interface name\s*:", out or "")[1:]:
        m = re.search(r"hosted network supported\s*:\s*(\w+)", block, re.I)
        res.append((block.splitlines()[0].strip(), None if not m else m.group(1).strip().lower() == "yes"))
    if not res:
        m = re.search(r"hosted network supported\s*:\s*(\w+)", out or "", re.I)
        if m:
            res.append(("", m.group(1).strip().lower() == "yes"))
    return out or "", res


def hosted_supported():
    """True / False when Windows says whether a Wi-Fi driver can make a hosted network, None when it does not say."""
    known = [ok for _n, ok in hosted_info()[1] if ok is not None]
    return any(known) if known else None


def pick_subnet(ads):
    """Start of an unused /24 for the own hotspot, e.g. '192.168.138.'."""
    used = [ip for a in ads for ip in a["ipv4"]]
    for n in range(138, 160):
        pre = "192.168.%d." % n
        if not any(ip.startswith(pre) for ip in used):
            return pre
    return "10.138.7."


_MAC_RE = re.compile(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")


def hosted_macs(text):
    """Every MAC address in the output of 'netsh wlan show hostednetwork' (its own BSSID and the devices')."""
    seen, out = set(), []
    for m in _MAC_RE.findall(text or ""):
        b = bytes.fromhex(re.sub(r"[:-]", "", m))
        if b not in seen:
            seen.add(b)
            out.append(b)
    return out


def count_clients(text):
    """Devices on the hosted network: all MACs but the hotspot's own."""
    return max(0, len(hosted_macs(text)) - 1)


# ---------------------------------------------------------------------------- PowerShell snippets
PS_WINRT = r"""
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asOp = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and
  $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
$asAct = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and
  $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
function AwaitOp($op, $type) { $t = $asOp.MakeGenericMethod($type).Invoke($null, @($op)); [void]$t.Wait(60000); $t.Result }
function AwaitAct($a) { $t = $asAct.Invoke($null, @($a)); [void]$t.Wait(60000) }
[void][Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
[void][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
$resT = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
function ProfileOf($guid) {
  foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
    if ($p.NetworkAdapter -and ('{' + $p.NetworkAdapter.NetworkAdapterId + '}') -eq $guid) { return $p }
  }
  return $null
}
"""

PS_HOTSPOT_START = PS_WINRT + r"""
$TRY_TUN = %(try_tun)d
$prof = $null; $via = 'input'; $whyTun = ''
if ($TRY_TUN -eq 1) {      # share the tunnel itself: Windows then sends the shared devices' traffic through the VPN
  for ($i = 0; $i -lt %(wait)d -and -not $prof; $i++) {
    $prof = ProfileOf %(tun)s
    if (-not $prof) { Start-Sleep -Seconds 1 }
  }
  if ($prof) { $via = 'tunnel' } else { $whyTun = 'Windows has no network profile for the tunnel adapter' }
}
if (-not $prof) { $prof = ProfileOf %(guid)s }
if (-not $prof) {          # the picked input has no profile: take any connection that has internet (not the tunnel)
  foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
    if ($p.NetworkAdapter -and [int]$p.GetNetworkConnectivityLevel() -eq 3 -and
        ('{' + $p.NetworkAdapter.NetworkAdapterId + '}') -ne %(tun)s) { $prof = $p; break }
  }
}
if (-not $prof) { Write-Output '{"ok":false,"why":"no internet connection profile to share"}'; exit 0 }
$mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($prof)
if ([int]$mgr.TetheringOperationalState -eq 1) { [void](AwaitOp $mgr.StopTetheringAsync() $resT) }
$cfg = $mgr.GetCurrentAccessPointConfiguration()
$cfg.Ssid = %(ssid)s
$cfg.Passphrase = %(pw)s
try { $cfg.Band = [Windows.Networking.NetworkOperators.TetheringWiFiBand]%(band)d } catch {}
AwaitAct $mgr.ConfigureAccessPointAsync($cfg)
$r = AwaitOp $mgr.StartTetheringAsync() $resT
if ([int]$r.Status -ne 0) {
  $m = [string]$r.AdditionalErrorMessage
  Write-Output ('{"ok":false,"via":"' + $via + '","why":"start code ' + [int]$r.Status + '","msg":' + (ConvertTo-Json -InputObject $m -Compress) + '}')
  exit 0
}
Write-Output ('{"ok":true,"via":"' + $via + '","why_tun":"' + $whyTun + '","clients":' + [int]$mgr.ClientCount + ',"max":' + [int]$mgr.MaxClientCount + '}')
"""

PS_RADIOS = PS_WINRT + r"""
try {
  [void][Windows.Devices.Radios.Radio,Windows.System.Devices,ContentType=WindowsRuntime]
  [void][Windows.Devices.Radios.RadioAccessStatus,Windows.System.Devices,ContentType=WindowsRuntime]
  [void](AwaitOp ([Windows.Devices.Radios.Radio]::RequestAccessAsync()) ([Windows.Devices.Radios.RadioAccessStatus]))
  $list = AwaitOp ([Windows.Devices.Radios.Radio]::GetRadiosAsync()) ([System.Collections.Generic.IReadOnlyList[Windows.Devices.Radios.Radio]])
  $out = @()
  foreach ($r in $list) {
    if ([string]$r.Kind -ne 'WiFi') { continue }
    $before = [string]$r.State
    if ($before -ne 'On') { try { [void](AwaitOp ($r.SetStateAsync('On')) ([Windows.Devices.Radios.RadioAccessStatus])) } catch {} }
    $out += [pscustomobject]@{ name = [string]$r.Name; before = $before; after = [string]$r.State }
  }
  Write-Output ('{"ok":true,"radios":' + (ConvertTo-Json -InputObject @($out) -Compress) + '}')
} catch {
  Write-Output ('{"ok":false,"msg":' + (ConvertTo-Json -InputObject ([string]$_.Exception.Message) -Compress) + '}')
}
"""

PS_HOTSPOT_DIAG = PS_WINRT + r"""
$o = [ordered]@{}
try {
  [void][Windows.Devices.Radios.Radio,Windows.System.Devices,ContentType=WindowsRuntime]
  $list = AwaitOp ([Windows.Devices.Radios.Radio]::GetRadiosAsync()) ([System.Collections.Generic.IReadOnlyList[Windows.Devices.Radios.Radio]])
  $o.radios = @($list | Where-Object { [string]$_.Kind -eq 'WiFi' } | ForEach-Object { [string]$_.Name + '=' + [string]$_.State })
} catch { $o.radios_err = [string]$_.Exception.Message }
try {
  $p = ProfileOf %(guid)s
  if ($p) { $o.capability = [string][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::GetTetheringCapabilityFromConnectionProfile($p) }
} catch { $o.capability_err = [string]$_.Exception.Message }
Write-Output (ConvertTo-Json -InputObject $o -Compress)
"""

PS_ADAPTERS = r"""
$ErrorActionPreference='SilentlyContinue'
foreach ($n in @(%(names)s)) { %(op)s-NetAdapter -Name $n -Confirm:$false }
Write-Output '{"ok":true}'
"""

PS_HOTSPOT_STATE = PS_WINRT + r"""
$best = $null
foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
  try {
    $m = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($p)
    if ([int]$m.TetheringOperationalState -eq 1) { $best = $m; break }
  } catch {}
}
if ($best) { Write-Output ('{"on":true,"clients":' + [int]$best.ClientCount + ',"max":' + [int]$best.MaxClientCount + '}') }
else { Write-Output '{"on":false,"clients":0,"max":0}' }
"""

PS_HOTSPOT_STOP = PS_WINRT + r"""
foreach ($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()) {
  try {
    $m = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager]::CreateFromConnectionProfile($p)
    if ([int]$m.TetheringOperationalState -eq 1) { [void](AwaitOp $m.StopTetheringAsync() $resT) }
  } catch {}
}
Write-Output '{"ok":true}'
"""

PS_ICS_ENABLE = r"""
$ErrorActionPreference='Stop'
$step='service'
try {
  $svc = Get-Service SharedAccess
  if ($svc.StartType -eq 'Disabled') { Set-Service SharedAccess -StartupType Manual }
  if ($svc.Status -ne 'Running') { Start-Service SharedAccess }
  $step='find'
  $m = New-Object -ComObject HNetCfg.HNetShare
  $pub = $null; $prv = $null; $all = @()
  foreach ($c in $m.EnumEveryConnection) {
    $p = $m.NetConnectionProps.Invoke($c)
    $all += ,@($c, $p.Name)
    if ($p.Name -eq %(pub)s) { $pub = $c }
    if ($p.Name -eq %(prv)s) { $prv = $c }
  }
  if (-not $pub) { Write-Output '{"ok":false,"why":"ICS does not list the input connection"}'; exit 0 }
  if (-not $prv) { Write-Output '{"ok":false,"why":"ICS does not list the output connection"}'; exit 0 }
  function Cfg($c) { $m.INetSharingConfigurationForINetConnection.Invoke($c) }
  function Off($c) { try { $x = Cfg $c; if ($x.SharingEnabled) { $x.DisableSharing() } } catch {} }
  $step='clear'
  Off $pub; Off $prv
  $step='public'
  try { (Cfg $pub).EnableSharing(0) } catch { foreach ($e in $all) { Off $e[0] }; (Cfg $pub).EnableSharing(0) }
  $step='private'
  (Cfg $prv).EnableSharing(1)
  Write-Output '{"ok":true}'
} catch {
  $msg = [string]$_.Exception.Message + ' [0x' + ('{0:X8}' -f [int]$_.Exception.HResult) + ']'
  Write-Output ('{"ok":false,"step":"' + $step + '","msg":' + (ConvertTo-Json -InputObject $msg -Compress) + '}')
}
"""

PS_ICS_DISABLE = r"""
$ErrorActionPreference='SilentlyContinue'
$m = New-Object -ComObject HNetCfg.HNetShare
$names = @(%(names)s)
foreach ($c in $m.EnumEveryConnection) {
  $p = $m.NetConnectionProps.Invoke($c)
  if ($names -contains $p.Name) {
    $x = $m.INetSharingConfigurationForINetConnection.Invoke($c)
    if ($x.SharingEnabled) { $x.DisableSharing() }
  }
}
Write-Output '{"ok":true}'
"""

# Traffic of the shared devices is routed (not translated) into the tunnel: Windows must forward between
# the hotspot adapter and the tunnel adapter.
PS_IP_CONFIG = r"""
$ErrorActionPreference='Stop'
$step='find'
try {
  $a = $null
  for ($i = 0; $i -lt 10 -and -not $a; $i++) {
    $a = Get-NetAdapter -Name %(name)s -ErrorAction SilentlyContinue
    if (-not $a) { Start-Sleep -Seconds 1 }
  }
  if (-not $a) { throw 'the hotspot adapter is not there' }
  $step='address'
  Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  try { Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -Dhcp Disabled -Forwarding Enabled -DadTransmits 0 }
  catch { Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -Dhcp Disabled -Forwarding Enabled }
  [void](New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress %(ip)s -PrefixLength 24)
  $step='ready'
  $ready = $false
  for ($i = 0; $i -lt 20 -and -not $ready; $i++) {
    $ready = [bool](Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 | Where-Object { $_.IPAddress -eq %(ip)s -and [string]$_.AddressState -eq 'Preferred' })
    if (-not $ready) { Start-Sleep -Milliseconds 500 }
  }
  if (-not $ready) { throw 'the address did not become usable' }
  Write-Output '{"ok":true}'
} catch {
  Write-Output ('{"ok":false,"step":"' + $step + '","msg":' + (ConvertTo-Json -InputObject ([string]$_.Exception.Message) -Compress) + '}')
}
"""

PS_FORWARD = r"""
$ErrorActionPreference='SilentlyContinue'
foreach ($n in @(%(names)s)) { Set-NetIPInterface -InterfaceAlias $n -AddressFamily IPv4 -Forwarding Enabled }
Write-Output '{"ok":true}'
"""

# The Windows sharing DNS proxy asks the DNS servers of the input connection.  Those are normally the ISP's
# (often poisoned), so they are pointed at public resolvers - reached through the tunnel - while sharing runs.
PS_DNS_PIN = r"""
$ErrorActionPreference='Stop'
try {
  $a = Get-NetAdapter -Name %(name)s
  $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $a.InterfaceGuid
  $static = [bool]((Get-ItemProperty -Path $key -Name NameServer -ErrorAction SilentlyContinue).NameServer)
  $old = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses)
  Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses ('1.1.1.1','8.8.8.8')
  Clear-DnsClientCache
  Write-Output ('{"ok":true,"static":' + $static.ToString().ToLower() + ',"old":' + (ConvertTo-Json -InputObject @($old) -Compress) + '}')
} catch {
  Write-Output ('{"ok":false,"msg":' + (ConvertTo-Json -InputObject ([string]$_.Exception.Message) -Compress) + '}')
}
"""

PS_DNS_CHECK = r"""
$ErrorActionPreference='SilentlyContinue'
$a = Get-NetAdapter -Name %(name)s
$d = ''
if ($a) { $d = (@((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses) -join '/') }
Write-Output ('{"dns":"' + $d + '"}')
"""

PS_DNS_RESTORE = r"""
$ErrorActionPreference='Stop'
try {
  $a = Get-NetAdapter -Name %(name)s -ErrorAction SilentlyContinue
  if ($a) {
    if (%(static)s) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @(%(old)s) }
    else { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses }
    Clear-DnsClientCache
  }
  Write-Output '{"ok":true}'
} catch {
  Write-Output ('{"ok":false,"msg":' + (ConvertTo-Json -InputObject ([string]$_.Exception.Message) -Compress) + '}')
}
"""


PS_PNP = r"""
$ErrorActionPreference='SilentlyContinue'
$d = @(Get-PnpDevice -Class Net | ForEach-Object { [pscustomobject]@{ n=[string]$_.FriendlyName; s=[string]$_.Status; p=[string]$_.Present } })
ConvertTo-Json -InputObject $d -Compress
"""


def pnp_lines(ps=None):
    """Every network device Windows knows about, with its health (a dongle may be seen but have a broken driver)."""
    code, o, e = (ps or _ps)(PS_PNP, 30)
    data = last_json(o)
    if isinstance(data, dict):
        data = [data]
    return ["%s | %s%s" % (d.get("n", "?"), d.get("s", "?"), "" if str(d.get("p", "True")).lower() != "false" else " | not present")
            for d in (data or []) if isinstance(d, dict)]


def hotspot_diag(ps, guid):
    """What Windows says about Wi-Fi radios and whether this connection may be shared: {'radios': [...], 'capability': ...}."""
    try:
        code, o, e = ps(PS_HOTSPOT_DIAG % {"guid": q(guid or "")}, 60)
        return last_json(o) or {"error": _why({}, e, o)}
    except Exception as ex:                                     # noqa: BLE001
        return {"error": str(ex)[:120]}


def report(ads, admin=None, pnp=None, hosted=None, diag=None):
    """Plain text for the person to send when something does not work."""
    lines = ["Zdgate sharing report", "scan method: %s" % (LAST_SCAN.get("method") or "-"),
             "admin: %s" % (tunmod.is_admin() if admin is None else admin)]
    if LAST_SCAN.get("err"):
        lines.append("scan error: %s" % LAST_SCAN["err"])
    for a in ads:
        lines.append("- %s | %s | kind=%s | %s | usb=%s | ip=%s | gw=%s | default=%s | mac=%s | profile=%s" % (
            a["name"], a["desc"], a["kind"], a["status"], a["usb"], ",".join(a["ipv4"]),
            ",".join(a["gw"]), a["default"], a["mac"], a.get("net") or "-"))
    if not ads:
        lines.append("raw: %s" % (LAST_SCAN.get("raw") or "").strip()[-600:])
    if pnp is not None:
        lines.append("Windows network devices (name | status):")
        lines += ["  " + x for x in pnp] or ["  (could not read the list)"]
    if diag is not None:
        lines.append("Wi-Fi radios (Windows): %s" % (", ".join(diag.get("radios") or []) or diag.get("radios_err") or diag.get("error") or "?"))
        lines.append("Mobile Hotspot may share the input connection: %s" % (diag.get("capability") or diag.get("capability_err") or "?"))
    if hosted is not None:
        lines.append("Hosted network support (needed for the own engine):")
        lines += ["  %s | %s" % (n or "(adapter)", {True: "supported", False: "NOT supported", None: "not stated"}[ok])
                  for n, ok in hosted] or ["  (Windows did not say)"]
    if sum(1 for a in ads if a["kind"] == "wifi") < 2:
        lines.append("note: only %d Wi-Fi adapter is visible to Windows" % sum(1 for a in ads if a["kind"] == "wifi"))
    return "\n".join(lines)


def new_ssid():
    return "Zdgate-" + secrets.token_hex(2).upper()


def new_password(n=10):
    alpha = string.ascii_letters + string.digits
    return "".join(secrets.choice(alpha) for _ in range(n))


def check_credentials(ssid, pw):
    if not ssid or len(ssid.encode("utf-8")) > 32:
        raise ShareError("sh_e_ssid")
    if not (8 <= len(pw) <= 63) or any(ord(ch) < 32 or ord(ch) > 126 for ch in pw):
        raise ShareError("sh_e_pass")


# ---------------------------------------------------------------------------- the controller
class Sharing:
    """Owns the sharing state of one running program.  All slow work runs in background threads."""

    def __init__(self, backend, ps=None):
        self.b = backend
        self.ps = ps or _ps
        self.state = "off"             # off | waiting | starting | on | error
        self.err = None                # (i18n key, kwargs) of the last problem
        self.clients = 0
        self.method = ""               # hotspot | hosted | lan
        self.host = ""                 # name of the adapter Windows really used for the hotspot
        self.adapters = []             # result of the last scan
        self.scanning = False
        self.scanned = False           # a scan has finished at least once
        self._lock = threading.RLock()
        self._busy = threading.Lock()   # one start / stop at a time
        self._gen = 0                   # bumped whenever sharing is switched off: a start in progress then gives up
        self._mon_stop = None
        self._pub = self._prv = ""
        self._dns = None               # DNS of the input adapter before it was pinned
        self._same = False             # same-adapter mode of the running share
        self.via = ""                  # what the hotspot shares: tunnel | input
        self.via_why = ""              # why the tunnel could not be shared (when it could not)
        self._relay = None             # manual-proxy relay on the hotspot address
        self.proxy_addr = None         # (address, port) a shared device can use as a manual proxy
        self._seen_last = 0
        self._dhcp = None              # own engine: the address server for the shared devices
        self.hot_ip = ""               # own engine: the PC's address on the hotspot
        self._quiet_cycles = 0
        self._dhcp_warned = False
        self._disabled = []            # Wi-Fi adapters switched off for the hotspot start (and switched on again at stop)
        self._wfd = None               # the Wi-Fi Direct access point of the own engine (a helper process)
        self.ap_kind = ""              # own engine: 'hosted' or 'wfd'
        self._engine_override = ""     # set when the own engine gave up and the Windows hotspot must be used
        self._engine_mode = ""         # engine choice of the running start
        self._macs, self._macs_at = set(), 0.0
        self._proxy = None             # DNS helper for the shared devices

    # ---- small helpers
    @property
    def cfg(self):
        return self.b.cfg

    def _set(self, state, err=None):
        self.state = state
        self.err = err
        self.b.notify("share")

    def event(self, key, level="info", **kw):
        self.b.event(key, level, **kw)

    def preferred_input(self):
        """Input adapter the TUN routes should use (only while sharing is wanted)."""
        return self.cfg.get("share_in") or "" if self.cfg.get("share_on") else ""

    def ensure_credentials(self):
        changed = False
        if not self.cfg.get("share_ssid"):
            self.cfg["share_ssid"], changed = new_ssid(), True
        if not self.cfg.get("share_pass"):
            self.cfg["share_pass"], changed = new_password(), True
        if self.cfg.get("share_band") not in BANDS:
            self.cfg["share_band"], changed = "auto", True
        if changed:
            self.b.save()

    # ---- scanning (UI asks for it; runs off the UI thread)
    def scan(self, done=None):
        def work():
            self.scanning = True
            self.b.notify("share")
            try:
                self.adapters = scan_adapters(self.ps)
                cin, cout = self.cfg.get("share_in", ""), self.cfg.get("share_out", "")
                names = {a["name"] for a in self.adapters}
                auto_in, auto_out = suggest(self.adapters)
                changed = False
                if cin not in names:                         # nothing chosen yet, or the adapter is gone
                    self.cfg["share_in"], changed = auto_in, True
                    cin = auto_in
                if not self.cfg.get("share_same") and (cout not in names or cout == cin):
                    self.cfg["share_out"], changed = suggest_out(self.adapters, cin), True
                if changed:
                    self.b.save()
            finally:
                self.scanning = False
                self.scanned = True
                self.b.notify("share")
                if done:
                    done()
        threading.Thread(target=work, daemon=True).start()

    # ---- user switch
    def request(self, on):
        """The on/off switch.  Switching off never blocks the window and cancels a start that is still running."""
        if self.state == "stopping":                           # a stop is running: wait for it, ignore the click
            self.b.notify("share")
            return
        if on and self.cfg.get("share_on") and self.state in ("on", "starting"):
            self.b.notify("share")                             # already running: a second "on" must not start it twice
            return
        self._gen += 1
        self._engine_override = ""                            # a new click tries the own engine again
        self.cfg["share_on"] = bool(on)
        self.b.save()
        if not on:
            self._set("stopping")
            threading.Thread(target=self._stop_bg, daemon=True).start()
            return
        if not IS_WIN:
            self._set("error", ("sh_e_win", {}))
            return
        if self.b.state == "on":
            self.start()
        else:
            self._set("waiting")                               # starts by itself once the VPN is up

    def cancel(self):
        """Make a start in progress give up (the VPN is going away)."""
        self._gen += 1

    def _stop_bg(self):
        with self._busy:                                       # waits for a start that is giving up
            try:
                self.stop()
            finally:
                self._set("off")

    def on_vpn_up(self):
        if self.cfg.get("share_on"):
            self.start()

    def on_vpn_down(self):
        """The VPN is going away: release the sharing first, but keep the wish to share."""
        self.stop()
        self._set("waiting" if self.cfg.get("share_on") else "off")

    # ---- start
    def start(self):
        threading.Thread(target=self._start_worker, args=(self._gen,), daemon=True).start()

    def _start_worker(self, gen=None):
        gen = self._gen if gen is None else gen                 # the switch position when the start was asked for
        if not self._busy.acquire(blocking=False):
            return
        try:
            if gen != self._gen or not self.cfg.get("share_on"):
                return                                          # switched off before it even began
            self._set("starting")
            self._start(gen)
        except Cancelled:
            self.stop(quiet=True)                               # whatever was started is taken down again
        except (ShareError, Exception) as e:                    # noqa: BLE001
            if gen != self._gen:                                # failed because it was being switched off
                self.stop(quiet=True)
            elif isinstance(e, ShareError):
                self._fail(e.key, **e.kw)
            else:
                self._fail("sh_e_start", err=str(e)[:160])
        finally:
            self._busy.release()

    def _check(self, gen):
        if gen != self._gen:
            raise Cancelled()

    def _fail(self, key, **kw):
        self.stop(quiet=True)
        self._set("error", (key, kw))
        self.event("e_share_fail", "warn", err=_plain(key, kw))

    def _start(self, gen=None):
        gen = self._gen if gen is None else gen
        if not IS_WIN:
            raise ShareError("sh_e_win")
        if not tunmod.is_admin():
            raise ShareError("sh_e_admin")
        if not self.cfg.get("tun") or not self.b.tun.up_ok:
            raise ShareError("sh_e_tun")
        self.ensure_credentials()
        ssid, pw = self.cfg["share_ssid"], self.cfg["share_pass"]
        ads = scan_adapters(self.ps)
        self.adapters = ads
        self._check(gen)
        if self.method or self._dhcp or self._proxy or self._relay:
            self.stop(quiet=True)                              # never run on top of what an earlier start left behind
        self._check(gen)
        self._same = bool(self.cfg.get("share_same"))        # one Wi-Fi adapter receives and shares
        inp = find(ads, self.cfg.get("share_in", ""))
        if not inp or not inp["internet"]:
            raise ShareError("sh_e_no_in")
        if self._same:
            if inp["kind"] != "wifi":
                raise ShareError("sh_e_same_wifi")
            out = inp
        else:
            out = find(ads, self.cfg.get("share_out", ""))
            if not out:
                raise ShareError("sh_e_no_out")
            if out["name"] == inp["name"]:
                raise ShareError("sh_e_same")
        tun_ad = find(ads, tunmod.NAME)
        if not tun_ad:
            raise ShareError("sh_e_tun")
        if self.b.tun.gw and self.b.tun.gw not in inp["gw"]:
            self.event("e_share_input_differs", "warn", name=inp["name"])
        self._pub = inp["name"]                      # Windows sharing takes the real input as its public side
        self._check(gen)
        pre_ok = self._net_ok(5)                     # did the VPN carry traffic before the hotspot touched anything?
        self._quiet_cycles, self._dhcp_warned = 0, False
        if out["kind"] == "wifi":
            check_credentials(ssid, pw)
            eng = self._engine_override or self.cfg.get("share_engine", "auto")
            self._engine_mode = eng
            if eng in ("own", "auto"):
                try:
                    self._start_own(inp, tun_ad, out, ssid, pw, gen)
                except ShareError as e:
                    if e.key not in ("sh_e_own_driver", "sh_e_hotspot", "sh_e_own_ip", "sh_e_dhcp", "sh_e_wfd"):
                        raise
                    # the own engine cannot run on this PC: use the Windows hotspot instead and say why
                    self.b.log("share: own engine failed (%s), using the Windows hotspot" % _plain(e.key, e.kw))
                    self.stop(quiet=True)
                    self._check(gen)
                    self._pub = inp["name"]
                    self.event("e_share_own_fallback", "warn", why=_plain(e.key, e.kw)[:140])
                    self._start_wifi(inp, tun_ad, out, ssid, pw, gen)
            else:
                self._start_wifi(inp, tun_ad, out, ssid, pw, gen)
        else:
            self._start_lan(inp, tun_ad, out)
        self._check(gen)                                       # switched off while it was starting: do not say "on"
        self._settle(gen, pre_ok)
        self._save_state()
        self.clients = 0
        self._set("on")
        self.event("e_share_on", "ok", name=out["name"] if not self.host else self.host)
        self._monitor()

    def _net_ok(self, timeout=4):
        """True when a request through the VPN (the core's local proxy) works."""
        try:
            from engine import http_ping
            return http_ping(self.b.ports()[1], timeout) is not None
        except Exception:                                       # noqa: BLE001
            return False

    def _settle(self, gen, pre_ok):
        """Starting a hotspot can make the Wi-Fi reconnect.  Wait until the routes are right and the VPN carries traffic
        again.  If it did before and does not come back, undo the sharing (ShareError -> everything is taken down)
        instead of leaving the whole PC without internet."""
        if not pre_ok:
            return                                              # it was dead before sharing: not caused by it
        deadline = time.time() + 30
        while True:
            self._check(gen)
            try:
                if self.b.tun.fix_routes():
                    self.b.log("share: the tunnel / server routes were repaired after the hotspot started")
                    self.event("e_share_routes", "warn")
            except Exception:                                   # noqa: BLE001
                pass
            if self._net_ok(4):
                return
            if time.time() >= deadline:
                raise ShareError("sh_e_cut")
            time.sleep(2.0)

    def _hotspot_attempts(self, inp, tun_ad, ssid, pw, order):
        """The Windows Mobile Hotspot, once per entry of order (True: on the tunnel's profile first).  -> (answer, errors)."""
        band = _BAND_NUM.get(self.cfg.get("share_band"), 0)
        errs, r = [], {}
        for try_tun in order:
            script = PS_HOTSPOT_START % {"guid": q(inp["guid"]), "tun": q(tun_ad["guid"]), "ssid": q(ssid),
                                         "pw": q(pw), "band": band, "try_tun": 1 if try_tun else 0,
                                         "wait": 2 if try_tun else 0}
            code, o, e = self.ps(script, 150)
            r = last_json(o) or {}
            if r.get("ok"):
                break
            errs.append(("Mobile Hotspot (tunnel): " if try_tun else "Mobile Hotspot: ") + _why(r, e, o))
            self.b.log("share: %s" % errs[-1])
        return r, errs

    def _radios_on(self):
        """Switch every Wi-Fi radio on.  True when at least one was off."""
        code, o, e = self.ps(PS_RADIOS, 60)
        r = last_json(o) or {}
        changed = [x for x in (r.get("radios") or []) if x.get("before") != "On" and x.get("after") == "On"]
        self.b.log("share: Wi-Fi radios: %s" % (r.get("radios") if r.get("ok") else _why(r, e, o)))
        return bool(changed)

    def _wifi_present(self):
        return [a for a in scan_adapters(self.ps) if a["kind"] == "wifi" and a["status"].lower() not in ("not present", "disabled", "")]

    def _others_off(self, keep, protect=""):
        """Switch off every Wi-Fi adapter but `keep`, so that Windows can only use that one for the hotspot.
        `protect` (the adapter the internet comes in on) is never switched off."""
        names = [a["name"] for a in self._wifi_present() if a["name"] != keep and a["name"] != protect]
        if not names:
            return False
        self._disabled = names
        self._save_state()                                      # written first: a crash must still be able to switch them on again
        self.ps(PS_ADAPTERS % {"op": "Disable", "names": ",".join(q(n) for n in names)}, 90)
        time.sleep(3.0)
        return True

    def _others_on(self):
        if self._disabled:
            names, self._disabled = self._disabled, []
            self.ps(PS_ADAPTERS % {"op": "Enable", "names": ",".join(q(n) for n in names)}, 90)

    def _start_wifi(self, inp, tun_ad, out, ssid, pw, gen=None):
        gen = self._gen if gen is None else gen
        order = [True, False] if self.cfg.get("share_src", "tunnel") == "tunnel" else [False]
        same = getattr(self, "_same", False)
        keep = self._host_card(inp, out, same)
        r, errs = {}, []
        if same and inp["kind"] == "wifi" and self._others_off(inp["name"]):       # same adapter mode: only that card may host
            self._check(gen)
        r, errs = self._hotspot_attempts(inp, tun_ad, ssid, pw, order)
        if not r.get("ok") and any("code 3" in x for x in errs):                   # "Wi-Fi device off": switch the radios on, once more
            self._check(gen)
            if self._radios_on():
                self.event("e_share_radios_on", "info")
                r, more = self._hotspot_attempts(inp, tun_ad, ssid, pw, [False])
                errs += more
        if not r.get("ok") and not self._disabled and keep and not same:
            # Windows may have picked a card that cannot host (a USB dongle): let the built-in card do it, the others are
            # switched off until sharing stops
            self._check(gen)
            if self._others_off(keep, protect=inp["name"]):
                r, more = self._hotspot_attempts(inp, tun_ad, ssid, pw, [False])
                errs += more
                if r.get("ok"):
                    self.event("e_share_builtin", "warn", name=keep)
                else:
                    self._others_on()                            # it did not help: give the other cards back
        if r.get("ok"):
            self.method = "hotspot"
            self.via = r.get("via") or "input"
            if self.via == "tunnel":
                self.via_why = ""
                self.event("e_share_via_tunnel", "info")
            else:
                why = r.get("why_tun") or (errs[0].split(": ", 1)[-1] if errs else "")
                self.via_why = why if len(order) > 1 else ""
                self.event("e_share_via_input", "info", why=(self.via_why or "-"))
        else:
            if same:                                           # the old hosted network cannot share and connect at once
                self._others_on()
                raise ShareError("sh_e_same_fail", err=errs[-1])
            self.b.log("share: trying hosted network")
            try:
                self._start_hosted(ssid, pw)
            except ShareError as ex:
                errs.append("Hosted network: " + str(ex.kw.get("err", ex.key)))
                raise ShareError("sh_e_hotspot", err=" | ".join(errs))
            self.via = "input"
        self._check(gen)
        virt = self._wait_virtual()
        if not virt:
            raise ShareError("sh_e_hotspot", err="no hotspot adapter appeared")
        self._check(gen)
        self._prv = virt["name"]
        if self.method == "hosted":
            self._ics(inp["name"], self._prv)
        self._tunnel(tun_ad, inp)
        if not same:
            self._check_host(out)

    def _start_hosted(self, ssid, pw):
        code, o = _run(["netsh", "wlan", "set", "hostednetwork", "mode=allow", "ssid=" + ssid, "key=" + pw,
                        "keyUsage=temporary"])
        if code != 0:
            raise ShareError("sh_e_hotspot", err=clean_err(o)[-160:])
        code, o = _run(["netsh", "wlan", "start", "hostednetwork"], 30)
        if code != 0:
            raise ShareError("sh_e_hotspot", err=clean_err(o)[-160:])
        self.method = "hosted"

    def _start_own(self, inp, tun_ad, out, ssid, pw, gen):
        """The hotspot Zdgate makes itself: Windows hosted network + an address server of our own.  Windows sharing is
        not involved, so the traffic of the shared devices is routed straight into the VPN tunnel."""
        self.method, self.via = "own", "own"                    # from now on a clean-up is the own engine's (no Windows sharing)
        self.ps(PS_HOTSPOT_STOP, 60)                           # a running Mobile Hotspot would block the hosted network
        self._check(gen)
        virt = self._make_ap(ssid, pw, gen, inp, out)
        self._prv = virt["name"]
        ip = pick_subnet(scan_adapters(self.ps)) + "1"
        code, o, e = self.ps(PS_IP_CONFIG % {"name": q(virt["name"]), "ip": q(ip)}, 90)
        r = last_json(o) or {}
        if not r.get("ok"):
            raise ShareError("sh_e_own_ip", err=_why(r, e, o))
        self._check(gen)
        dhcp = dhcpd.DhcpServer(ip, dns=ip)
        for _ in range(10):                                    # the address may need a moment before a socket can use it
            if dhcp.start():
                break
            time.sleep(0.5)
        else:
            raise ShareError("sh_e_dhcp", err=dhcp.err)
        self._dhcp, self.hot_ip = dhcp, ip
        self._tunnel(tun_ad, inp, own_ip=ip)
        self._check(gen)
        self._check_host(out)
        self.event("e_share_own_on", "info", ip=ip)
        self.event("e_share_ap_wfd" if self.ap_kind == "wfd" else "e_share_ap_hosted", "info")

    def _host_card(self, inp, out, same=False):
        """The Wi-Fi card that hosts when Windows cannot use the chosen output (a USB dongle): the input card in
        same-adapter mode or when the input is Wi-Fi, otherwise the built-in card.  Hosting on the card that brings the
        internet in can make it reconnect: _settle() repairs the routes afterwards, or undoes the sharing."""
        if inp["kind"] == "wifi":
            return inp["name"]
        return next((a["name"] for a in self._wifi_present() if not a["usb"] and a["name"] != inp["name"]), "")

    def _make_ap(self, ssid, pw, gen, inp, out=None):
        """The access point of the own engine.  Hosted network when the driver can do it, Wi-Fi Direct otherwise (the
        built-in cards usually can only do that).  Returns the hotspot adapter (the scan entry)."""
        sup = hosted_supported()
        errs = []
        if sup is not False:                                   # True, or not stated: the old hosted network first
            try:
                self._start_hosted(ssid, pw)
                self.method, self.ap_kind = "own", "hosted"
                self._check(gen)
                virt = self._wait_virtual(hosted_only=True)
                if virt:
                    return virt
                errs.append("Hosted network: no hotspot adapter appeared")
                _run(["netsh", "wlan", "stop", "hostednetwork"], 20)
            except ShareError as ex:
                errs.append("Hosted network: " + str(ex.kw.get("err", ex.key)))
                _run(["netsh", "wlan", "stop", "hostednetwork"], 20)
            self._check(gen)
        before = {a["name"] for a in scan_adapters(self.ps) if re.search(r"wi-?fi direct virtual", a["desc"], re.I) and a["up"]}
        ap = wfd.WfdAp()
        if not ap.start(ssid, pw):
            errs.append("Wi-Fi Direct: " + ap.err)
            keep = self._host_card(inp, out, getattr(self, "_same", False))
            retry = None
            if keep and not self._disabled:
                # Windows may have picked a card that cannot do it (a USB dongle): leave only the built-in card, try again
                self._check(gen)
                if self._others_off(keep, protect=inp["name"]):
                    retry = wfd.WfdAp()
                    if retry.start(ssid, pw):
                        self.event("e_share_builtin", "warn", name=keep)
                    else:
                        errs.append("Wi-Fi Direct (other Wi-Fi cards off): " + retry.err)
                        self._others_on()
                        retry = None
            if retry is None:
                raise ShareError("sh_e_wfd", err=" | ".join(errs))
            ap = retry
        self._wfd, self.ap_kind = ap, "wfd"
        self._check(gen)
        virt = self._wait_wfd_adapter(before)
        if not virt:
            raise ShareError("sh_e_wfd", err=" | ".join(errs + ["Wi-Fi Direct: no hotspot adapter appeared"]))
        return virt

    def _wait_wfd_adapter(self, before):
        """The Wi-Fi Direct virtual adapter that carries the new access point (a new one, or one without an address)."""
        time.sleep(1.0)
        for _ in range(12):
            ads = scan_adapters(self.ps)
            cand = [a for a in ads if re.search(r"wi-?fi direct virtual", a["desc"], re.I) and a["up"]]
            new = [a for a in cand if a["name"] not in before]
            pick = (new or [a for a in cand if not a["ipv4"] or all(i.startswith("169.254.") for i in a["ipv4"])] or cand or [None])[0]
            if pick:
                return pick
            time.sleep(0.8)
        return None

    def _wait_virtual(self, hosted_only=False):
        time.sleep(1.5)
        for _ in range(8):
            virt = virtual_adapter(scan_adapters(self.ps), hosted_only)
            if virt:
                return virt
            time.sleep(0.8)
        return None

    def _start_lan(self, inp, tun_ad, out):
        self.method = "lan"
        self._prv = out["name"]
        self._ics(inp["name"], out["name"])
        self._tunnel(tun_ad, inp)

    def _ics(self, pub, prv):
        code, o, e = self.ps(PS_ICS_ENABLE % {"pub": q(pub), "prv": q(prv)}, 60)
        r = last_json(o) or {}
        if not r.get("ok"):
            raise ShareError("sh_e_ics", err=_why(r, e, o))

    def _tunnel(self, tun_ad, inp, own_ip=""):
        """Send what the shared devices send into the VPN: allow forwarding, fix DNS for them, keep the routes."""
        self.b.tun.shared_prefix = "192.168.137."                 # Windows' sharing network; refined below
        self.b.tun.shared_seen, self.b.tun.shared_last = 0, 0.0
        names = [n for n in (tun_ad["name"], self._prv) if n]
        self.ps(PS_FORWARD % {"names": ",".join(q(n) for n in names)}, 30)
        self._keep_routes()
        helper_ok = self._start_dns_helper(own_ip or None)
        if own_ip and not helper_ok and self._dhcp is not None:
            self._dhcp.dns = "1.1.1.1"                         # no helper: devices ask a public resolver through the VPN
            self.event("e_share_dns_direct", "warn")
        _run(["ipconfig", "/flushdns"], 15)
        if not self.cfg.get("share_dns", False):               # changing the input adapter's DNS is optional
            return
        code, o, e = self.ps(PS_DNS_PIN % {"name": q(inp["name"])}, 30)
        r = last_json(o) or {}
        if r.get("ok"):
            self._dns = {"name": inp["name"], "static": bool(r.get("static")), "old": list(r.get("old") or [])}
        else:
            self.b.log("share: DNS was not changed (%s)" % _why(r, e, o))
            self.event("e_share_dns", "warn")

    def _keep_routes(self):
        """Starting a hotspot can disturb routes: the tunnel's must stay.  True when they had to be restored."""
        if self.b.tun.fix_routes():
            self.b.log("share: the tunnel routes had been removed and were restored")
            self.event("e_share_routes", "warn")
            return True
        return False

    def _start_dns_helper(self, ip=None):
        """Manual-proxy relay and DNS helper on the hotspot address.  True when the DNS helper runs."""
        ip = ip or ""
        for _ in range(0 if ip else 8):                        # the hotspot adapter gets its address a moment later
            ad = find(scan_adapters(self.ps), self._prv)
            if ad and ad["ipv4"]:
                ip = ad["ipv4"][0]
                break
            time.sleep(0.8)
        if not ip:
            self.event("e_share_dns_helper", "warn")
            return False
        self.b.tun.shared_prefix = ip.rsplit(".", 1)[0] + "."
        http_port = self.b.ports()[1]
        relay = dnsproxy.TcpRelay(ip, http_port, http_port)
        if relay.start():
            self._relay = relay
            self.proxy_addr = (ip, relay.port)
        else:
            self.b.log("share: manual proxy relay not started (%s)" % relay.err)
        helper = dnsproxy.DnsProxy(ip, self.b.ports()[0])
        if helper.start():
            self._proxy = helper
            return True
        self.b.log("share: DNS helper not started (%s)" % helper.err)
        if self.via not in ("tunnel", "own"):                  # sharing the tunnel: Windows' own DNS already goes through it
            self.event("e_share_dns_helper", "warn")
        return False

    def _check_host(self, out):
        """Tell the person which adapter really hosts the hotspot."""
        self.host = ""
        for _ in range(6):
            host = host_of_virtual(scan_adapters(self.ps))
            if host:
                self.host = host["name"]
                break
            time.sleep(0.8)
        if self.host and self.host != out["name"]:
            self.event("e_share_wrong", "warn", name=self.host, want=out["name"])

    # ---- monitor: client count, and notice a hotspot that was switched off from outside
    def _monitor(self):
        if self._mon_stop:
            self._mon_stop.set()
        stop = self._mon_stop = threading.Event()

        def loop():
            bad = 0
            while not stop.wait(8.0):
                if self.state != "on":
                    return
                if not self.b.tun.up_ok:
                    return
                self._keep_routes()
                if self.method == "own":
                    self._dhcp_watch()
                seen = self.b.tun.shared_seen
                if seen != self._seen_last:
                    self._seen_last = seen
                    self.b.notify("share")
                if self.method == "hotspot":
                    code, o, _e = self.ps(PS_HOTSPOT_STATE, 40)
                    r = last_json(o)
                    if r is None:
                        continue
                    if not r.get("on"):
                        bad += 1
                        if bad >= 2:
                            self.stop(quiet=True)
                            self._set("error", ("sh_e_dropped", {}))
                            self.event("e_share_fail", "warn", err=_plain("sh_e_dropped", {}))
                            return
                        continue
                    bad = 0
                    n = int(r.get("clients") or 0)
                else:
                    n = self._count_hosted()
                if n != self.clients:
                    self.clients = n
                    self.b.notify("share")
        threading.Thread(target=loop, daemon=True).start()

    def _count_hosted(self):
        code, o = _run(["netsh", "wlan", "show", "hostednetwork"], 15)
        n = count_clients(o)
        if self._dhcp is not None:
            n = max(n, self._dhcp.lease_count())
        return n

    def _restart_bg(self):
        """Take the own engine down and start again (now with the Windows hotspot)."""
        with self._busy:
            self.stop(quiet=True)
        if self.cfg.get("share_on"):
            self.start()

    def _client_macs(self):
        """MACs of the devices on the hosted network (cached for two seconds)."""
        now = time.time()
        if now - self._macs_at >= 2.0:
            code, o = _run(["netsh", "wlan", "show", "hostednetwork"], 15)
            self._macs, self._macs_at = set(hosted_macs(o)), now
        return self._macs

    def _dhcp_watch(self):
        """Devices joined but none asked for an address: Windows may not hand broadcasts to a socket bound to one
        address.  Listen on every address instead (only the hotspot's own devices are answered)."""
        with self._lock:                                        # stop() holds this lock too: no server is left running after it
            d = self._dhcp
            if d is None or self.method != "own" or self.state != "on":
                return
            if not (self.clients > 0 and d.seen == 0):
                self._quiet_cycles = 0
                return
            self._quiet_cycles += 1
            if self._quiet_cycles >= 2 and not d.bind_any:
                d.stop()
                nd = dhcpd.DhcpServer(d.ip, dns=d.dns, bind_any=True, allow=self._client_macs)
                if nd.start():
                    self._dhcp = nd
                    self.event("e_share_dhcp_any", "info")
                else:                                          # could not: put the first one back
                    self.b.log("share: address server on every address failed (%s)" % nd.err)
                    back = dhcpd.DhcpServer(d.ip, dns=d.dns)
                    if back.start():
                        self._dhcp = back
                self._quiet_cycles = 0
            elif self._quiet_cycles >= 4 and d.bind_any and not self._dhcp_warned:
                self._dhcp_warned = True
                if self._engine_mode == "auto" and self._engine_override != "windows":
                    self._engine_override = "windows"
                    self.event("e_share_own_fallback", "warn", why="devices joined but never asked for an address")
                    threading.Thread(target=self._restart_bg, daemon=True).start()
                else:
                    self.event("e_share_no_dhcp", "warn")

    # ---- stop / crash recovery
    def stop(self, quiet=False):
        with self._lock:
            if self._mon_stop:
                self._mon_stop.set()
                self._mon_stop = None
            method, pub, prv, dns = self.method, self._pub, self._prv, self._dns
            if not (method or pub or prv or self._disabled or os.path.isfile(STATE)):
                return
            if self._proxy is not None:
                self._proxy.stop()
                self._proxy = None
            if self._relay is not None:
                self._relay.stop()
                self._relay = None
            if self._dhcp is not None:
                self._dhcp.stop()
                self._dhcp = None
            if self._wfd is not None:
                self._wfd.stop()
                self._wfd = None
            self.hot_ip = self.ap_kind = ""
            self.proxy_addr = None
            self.b.tun.shared_prefix = ""
            disabled, self._disabled = self._disabled, []
            clean = _undo(self.ps, method, pub, prv, dns, disabled)
            _run(["ipconfig", "/flushdns"], 15)               # no fake answer may outlive the sharing
            try:
                self.b.tun.fix_routes()
            except Exception:                                   # noqa: BLE001
                pass
            self.method = self.host = self._pub = self._prv = self.via = ""
            self._dns = None
            self.clients = 0
            if clean:
                try:
                    os.remove(STATE)
                except OSError:
                    pass
            else:                                               # keep the note, so the next admin start can finish it
                self._save_state_dns(dns, pub, prv)
                self.event("e_share_dirty", "warn")
        if not quiet:
            self.event("e_share_off", "info")
        self.b.notify("share")

    def _save_state_dns(self, dns, pub, prv):
        try:
            with open(STATE, "w", encoding="utf-8") as f:
                json.dump({"method": "", "pub": pub, "prv": prv, "dns": dns, "disabled": self._disabled}, f)
        except OSError:
            pass

    def _save_state(self):
        try:
            with open(STATE, "w", encoding="utf-8") as f:
                json.dump({"method": self.method, "pub": self._pub, "prv": self._prv, "dns": self._dns,
                           "disabled": self._disabled}, f)
        except OSError:
            pass

    def cleanup_stale(self):
        """Call at start-up: undo sharing a crash left behind."""
        if not IS_WIN or not os.path.isfile(STATE):
            return
        if not tunmod.is_admin():
            self.event("e_share_dirty", "warn")                  # needs administrator rights to put things back
            return
        try:
            with open(STATE, "r", encoding="utf-8") as f:
                st = json.load(f)
        except Exception:                                       # noqa: BLE001
            st = {}
        if _undo(self.ps, st.get("method", ""), st.get("pub", ""), st.get("prv", ""), st.get("dns"), st.get("disabled")):
            try:
                os.remove(STATE)
            except OSError:
                pass

    # ---- text for the UI
    def check_leftovers(self):
        """Some time after the program starts: say so when an older run left something behind that can disturb the VPN."""
        try:
            if not IS_WIN or self.state in ("on", "starting"):
                return
            name = self.cfg.get("share_in")
            if name and not self.cfg.get("share_dns"):
                code, o, e = self.ps(PS_DNS_CHECK % {"name": q(name)}, 30)
                if (last_json(o) or {}).get("dns") == "1.1.1.1/8.8.8.8":
                    self.event("e_dns_leftover", "warn", name=name)
            code, o, e = self.ps(PS_HOTSPOT_STATE, 40)
            if (last_json(o) or {}).get("on"):
                self.event("e_hotspot_leftover", "warn")
        except Exception:                                       # noqa: BLE001  a check must never disturb the program
            pass

    def reset_dns(self, name):
        """Put the DNS of an adapter back to automatic (what Windows does when nothing is set by hand)."""
        code, o, e = self.ps(PS_DNS_RESTORE % {"name": q(name), "static": "$false", "old": ""}, 30)
        return bool((last_json(o) or {}).get("ok"))

    def traffic(self):
        """(connections of shared devices that went through the VPN, seconds since the last one or None)."""
        tn = self.b.tun
        if getattr(tn, "log_level", "warn") != "info":
            return None, None                                   # tun2socks was started quiet: no counting until a reconnect
        n = int(getattr(tn, "shared_seen", 0))
        return n, (int(time.time() - tn.shared_last) if n and tn.shared_last else None)

    def status(self):
        """(i18n key, kwargs, level) describing the current state."""
        s = self.state
        if s == "on":
            return ("sh_st_on_n", {"n": self.clients}, "ok")
        if s == "starting":
            return ("sh_st_starting", {}, "warn")
        if s == "stopping":
            return ("sh_st_stopping", {}, "warn")
        if s == "waiting":
            return ("sh_st_waiting", {}, "warn")
        if s == "error":
            return (self.err[0], self.err[1], "bad") if self.err else ("sh_st_error", {}, "bad")
        return ("sh_st_off", {}, "muted")


def suggest_out(ads, input_name):
    outs = outputs(ads, input_name)
    best = None
    for a in outs:
        score = (a["kind"] == "wifi") * 4 + a["usb"] * 2 + (not a["internet"]) * 1
        if best is None or score > best[0]:
            best = (score, a)
    return best[1]["name"] if best else ""


def _plain(key, kw):
    """Text for the event log in English / Persian is made by the UI; the log keeps the key and numbers."""
    try:
        import i18n
        return i18n.tr(key, **kw)
    except Exception:                                           # noqa: BLE001
        return key


def _undo(ps, method, pub, prv, dns=None, disabled=None):
    """Undo sharing.  True when nothing is left behind (the DNS of the input adapter is back as it was)."""
    names = [n for n in (pub, prv, tunmod.NAME) if n]
    if method in ("hotspot", ""):
        ps(PS_HOTSPOT_STOP, 60)
    if method in ("hosted", "own", ""):
        _run(["netsh", "wlan", "stop", "hostednetwork"], 20)
    if method in ("own", ""):                                   # the firewall holes made for the address server and helpers
        for rule in (dhcpd.RULE, dnsproxy.RULE, dnsproxy.TcpRelay.NAME):
            dnsproxy._fw(["delete", "rule", "name=%s" % rule])
    if method != "own":                                         # the own engine never touches Windows sharing
        ps(PS_ICS_DISABLE % {"names": ",".join(q(n) for n in names)}, 40)
    if disabled:                                                # Wi-Fi adapters that were switched off for the hotspot
        ps(PS_ADAPTERS % {"op": "Enable", "names": ",".join(q(n) for n in disabled)}, 90)
    if dns:
        old = [x for x in dns.get("old", []) if x]
        code, o, e = ps(PS_DNS_RESTORE % {"name": q(dns["name"]), "static": "$true" if dns.get("static") and old else "$false",
                                          "old": ",".join(q(x) for x in old)}, 30)
        return bool((last_json(o) or {}).get("ok"))
    return True


# ---------------------------------------------------------------------------- connection test
PS_PROBE = r"""
$ErrorActionPreference='SilentlyContinue'
$o = [ordered]@{}
$r = Find-NetRoute -RemoteIPAddress 93.184.216.34 | Where-Object { $_.NextHop } | Select-Object -First 1
$o.route = [string]($r.InterfaceAlias + ' via ' + $r.NextHop)
$r2 = Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object { $_.NextHop } | Select-Object -First 1
$o.route_cf = [string]($r2.InterfaceAlias + ' via ' + $r2.NextHop)
%(hot)s
$o.fwd = @(Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.Forwarding -eq 'Enabled' } | ForEach-Object { $_.InterfaceAlias })
$o.sa = [string](Get-Service SharedAccess).Status
$o.profiles = @([Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles() | ForEach-Object { $_.ProfileName + ' [' + $_.NetworkAdapter.NetworkAdapterId + '] level=' + [int]$_.GetNetworkConnectivityLevel() })
$o.region = [string][System.Globalization.RegionInfo]::CurrentRegion.TwoLetterISORegionName
$o.dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.InterfaceAlias + '=' + ($_.ServerAddresses -join '/') })
$ics = @()
$m = New-Object -ComObject HNetCfg.HNetShare
foreach ($c in $m.EnumEveryConnection) {
  $p = $m.NetConnectionProps.Invoke($c); $x = $m.INetSharingConfigurationForINetConnection.Invoke($c)
  if ($x.SharingEnabled) { $ics += ($p.Name + ':' + $(if ([int]$x.SharingConnectionType -eq 0) {'public'} else {'private'})) }
}
$o.ics = $ics
ConvertTo-Json -InputObject $o -Compress
"""
PS_PROBE_HOT = "$h = Find-NetRoute -LocalIPAddress %s -RemoteIPAddress 93.184.216.34 | Where-Object { $_.NextHop } | Select-Object -First 1\n$o.hot_route = [string]($h.InterfaceAlias + ' via ' + $h.NextHop)"


def _trace_text(body):
    d = dict(ln.split("=", 1) for ln in body.splitlines() if "=" in ln)
    return d.get("ip", "?"), d.get("loc", "?")


def _http_trace(src=None, sock=None, timeout=8):
    """Exit address seen by Cloudflare (an IP literal, so no DNS is involved).  -> 'ip loc' or 'FAILED (...)'."""
    import http.client
    import ssl
    last = ""
    for host in ("1.1.1.1", "1.0.0.1"):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE                     # only the exit address is read, nothing secret
            if sock is not None:
                raw = sock(host)
                tls = ctx.wrap_socket(raw, server_hostname=host)
                tls.settimeout(timeout)
                tls.sendall(("GET /cdn-cgi/trace HTTP/1.0\r\nHost: %s\r\n\r\n" % host).encode())
                data = b""
                while len(data) < 4000:
                    part = tls.recv(2000)
                    if not part:
                        break
                    data += part
                tls.close()
                body = data.decode("utf-8", "replace")
            else:
                conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx,
                                                   source_address=(src, 0) if src else None)
                conn.request("GET", "/cdn-cgi/trace")
                body = conn.getresponse().read(4000).decode("utf-8", "replace")
            ip, loc = _trace_text(body)
            if ip != "?":
                return "%s (%s)" % (ip, loc)
            last = "no answer"
        except Exception as e:                                  # noqa: BLE001
            last = str(e)[:70]
    return "FAILED (%s)" % last


def _socks_connect(port, host, dport, timeout=8):
    import socket
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        raise OSError("socks handshake refused")
    ip = socket.inet_aton(host)
    s.sendall(b"\x05\x01\x00\x01" + ip + dport.to_bytes(2, "big"))
    rep = s.recv(10)
    if len(rep) < 2 or rep[1] != 0:
        raise OSError("socks connect refused (code %s)" % (rep[1] if len(rep) > 1 else "?"))
    return s


def _dns_packet(name):
    import random
    import struct
    tid = random.randrange(65536)
    body = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return tid, struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0) + body + struct.pack(">HH", 1, 1)


def _dns_first_a(data):
    """First IPv4 address in a DNS answer, or '' (small parser, enough for plain A answers)."""
    import struct
    try:
        qd, an = struct.unpack(">HH", data[4:8])
        pos = 12

        def skip(p):
            while True:
                n = data[p]
                if n == 0:
                    return p + 1
                if n & 0xC0 == 0xC0:
                    return p + 2
                p += 1 + n
        for _ in range(qd):
            pos = skip(pos) + 4
        for _ in range(an):
            pos = skip(pos)
            typ, _cls, _ttl, ln = struct.unpack(">HHIH", data[pos:pos + 10])
            pos += 10
            if typ == 1 and ln == 4:
                return ".".join(str(x) for x in data[pos:pos + 4])
            pos += ln
    except Exception:                                           # noqa: BLE001
        pass
    return ""


def _dns_udp(server, name, timeout=3.0):
    import socket
    tid, pkt = _dns_packet(name)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(timeout)
    try:
        u.sendto(pkt, (server, 53))
        data, _ = u.recvfrom(1500)
        return _dns_first_a(data) or "no A record"
    except Exception as e:                                      # noqa: BLE001
        return "FAILED (%s)" % (str(e)[:40] or type(e).__name__)
    finally:
        u.close()


def _dns_socks_udp(port, name, timeout=4.0):
    """A DNS question sent through the core's SOCKS UDP support (this is what the TUN adapter relies on)."""
    import socket
    try:
        ctl = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        ctl.sendall(b"\x05\x01\x00")
        if ctl.recv(2) != b"\x05\x00":
            return "FAILED (handshake)"
        ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        rep = ctl.recv(10)
        if len(rep) < 10 or rep[1] != 0:
            return "FAILED (UDP not allowed by the core)"
        bport = int.from_bytes(rep[8:10], "big")
        tid, pkt = _dns_packet(name)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(timeout)
        u.sendto(b"\x00\x00\x00\x01" + socket.inet_aton("1.1.1.1") + (53).to_bytes(2, "big") + pkt, ("127.0.0.1", bport))
        data, _ = u.recvfrom(2000)
        u.close()
        ctl.close()
        return _dns_first_a(data[10:]) or "no A record"
    except Exception as e:                                      # noqa: BLE001
        return "FAILED (%s)" % (str(e)[:40] or type(e).__name__)


def _poisoned(ip):
    return bool(re.match(r"^(10\.|127\.|0\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", ip or ""))


def probe(b, ps=None):
    """Find out where the VPN path breaks.  Returns a text report that ends with a short verdict."""
    ps = ps or _ps
    sh = b.share
    port = b.ports()[0]
    ads = scan_adapters(ps)
    phys = find(ads, b.cfg.get("share_in", ""))
    hot = next((a for a in ads if a["name"] == sh._prv), None) if sh._prv else None
    hot_ip = (hot["ipv4"][0] if hot and hot["ipv4"] else "")
    L = ["Zdgate connection test", "VPN state: %s | TUN on: %s | sharing: %s (%s, hotspot shares: %s)" % (
        b.state, b.tun.up_ok, sh.state, sh.method or "-", sh.via or "-")]
    if sh.via_why:
        L.append("the tunnel could not be shared because: %s" % sh.via_why)
    if sh.proxy_addr:
        L.append("manual proxy for shared devices: %s:%s (HTTP)" % sh.proxy_addr)
    dh = sh._dhcp
    if dh is not None:
        L.append("own engine: address server on %s | devices with an address: %d | answers sent: %d | DNS handed out: %s%s" % (
            dh.ip, dh.lease_count(), dh.seen, dh.dns, " | listening on every address (device filter)" if dh.bind_any else ""))
    t_socks = _http_trace(sock=lambda h: _socks_connect(port, h, 443))
    t_def = _http_trace()
    t_phys = _http_trace(src=phys["ipv4"][0]) if phys and phys["ipv4"] else "n/a"
    t_hot = _http_trace(src=hot_ip) if hot_ip else "n/a"
    L += ["1. exit IP through the VPN core directly (SOCKS): %s" % t_socks,
          "2. exit IP of this PC (normal route): %s" % t_def,
          "3. exit IP from the input adapter's address: %s" % t_phys,
          "4. exit IP from the hotspot address %s: %s" % (hot_ip or "-", t_hot)]
    dom = "twitter.com"
    d_sys = ""
    try:
        import socket
        d_sys = socket.gethostbyname(dom)
    except Exception as e:                                      # noqa: BLE001
        d_sys = "FAILED (%s)" % str(e)[:40]
    d_cf = _dns_udp("1.1.1.1", dom)
    d_ics = _dns_udp(hot_ip, dom) if hot_ip else "n/a"
    d_su = _dns_socks_udp(port, dom)
    L += ["DNS %s: system=%s | 1.1.1.1=%s | hotspot DNS=%s | via core UDP=%s" % (dom, d_sys, d_cf, d_ics, d_su)]
    hot_ps = PS_PROBE_HOT % hot_ip if hot_ip else ""
    code, o, e = ps(PS_PROBE % {"hot": hot_ps}, 40)
    r = last_json(o) or {}
    routes_ok = tunmod._route_present(tunmod.GW) if b.tun.up_ok else True
    L += ["TUN routes (0.0.0.0/1 + 128.0.0.0/1): %s" % ("present" if routes_ok else "MISSING"),
          "route to an ordinary address: %s | to 1.1.1.1: %s" % (r.get("route") or "?", r.get("route_cf") or "?"), "route from hotspot address: %s" % (r.get("hot_route") or "n/a"),
          "forwarding on: %s" % ", ".join(r.get("fwd") or []), "sharing service: %s" % (r.get("sa") or "?"),
          "Windows sharing: %s" % (", ".join(r.get("ics") or []) or "none"),
          "Windows connection profiles: %s" % ("; ".join(r.get("profiles") or []) or "?"),
          "DNS servers: %s" % "; ".join(r.get("dns") or [])]
    seen, ago = sh.traffic()
    if sh.state == "on" and seen is None:
        L.append("connections of shared devices that entered the tunnel: not counted (reconnect the VPN once while sharing is on)")
    elif sh.state == "on":
        L.append("connections of shared devices that entered the tunnel: %d%s (all connections: %d)" % (
            seen, (" - last %ds ago" % ago) if ago is not None else "", getattr(b.tun, "conn_total", 0)))
    # ---- verdict
    v = []
    ok_socks = not t_socks.startswith("FAILED")
    ip_of = lambda t: t.split(" ")[0]                           # noqa: E731
    if b.tun.up_ok and not routes_ok:
        v.append("TUN is on but its routes are missing, so nothing goes through the tunnel (this is why the VPN looks on but does nothing).")
    if not ok_socks:
        v.append("The VPN itself does not reach the internet (test 1 failed: %s)." % t_socks[8:80])
    else:
        if t_def.startswith("FAILED"):
            v.append("This PC has no internet through TUN while the VPN core works (test 2 failed): TUN routing or DNS is broken.")
        elif ip_of(t_def) != ip_of(t_socks):
            v.append("This PC's traffic leaves WITHOUT the VPN (test 2 differs from test 1): the TUN routes are not catching it.")
        if hot_ip:
            if t_hot.startswith("FAILED"):
                v.append("Traffic from the hotspot address cannot get out (test 4 failed): forwarding into the tunnel is blocked.")
            elif ip_of(t_hot) != ip_of(t_socks):
                home = (r.get("region") or "").upper()
                if home and t_hot.endswith("(%s)" % home) and not t_socks.endswith("(%s)" % home):
                    v.append("Traffic from the hotspot address leaves WITHOUT the VPN (test 4 exits in your own country, %s)." % home)
                else:
                    L.append("note: test 4 left through another address than test 1 (%s vs %s); that is normal when the VPN has several exits." % (ip_of(t_hot), ip_of(t_socks)))
    if d_su.startswith("FAILED"):
        v.append("The VPN core does not carry UDP, so DNS through TUN cannot work (UDP test failed).")
    ref = d_su if not d_su.startswith("FAILED") else d_cf          # the answer that went through the VPN is the reference
    for label, val in (("this PC", d_sys), ("1.1.1.1 asked directly", d_cf), ("the hotspot DNS", d_ics)):
        if _poisoned(val) and ref and not _poisoned(ref):
            v.append("DNS is poisoned for %s (%s): blocked sites resolve to a fake address, so they cannot open." % (label, val))
    for entry in (r.get("dns") or []):
        nm, _, val = entry.partition("=")
        if nm == (b.cfg.get("share_in") or "") and val == "1.1.1.1/8.8.8.8" and not b.cfg.get("share_dns"):
            v.append('The DNS of "%s" is 1.1.1.1 / 8.8.8.8. If you did not set that yourself it is left over from an older Zdgate; '
                     'undo it with (administrator): netsh interface ip set dns name="%s" source=dhcp' % (nm, nm))
    if hot_ip and d_ics.startswith("FAILED"):
        v.append("Nothing answers DNS at the hotspot address %s: shared devices cannot look up names." % hot_ip)
    if sh.state == "on" and dh is not None and sh.clients > 0 and dh.seen == 0:
        v.append("Devices joined the hotspot but none asked the address server for an address, so they cannot get online. "
                 "Windows may not deliver the requests on this adapter; try the Windows engine.")
    if sh.state == "on" and seen == 0:
        v.append("No connection from a shared device has entered the tunnel yet. Browse something on the device and run this test "
                 "again. If the device has internet but this stays 0, Windows sends its traffic around the VPN - use the manual proxy.")
    if not v:
        v.append("No problem found on this PC. If a phone still cannot open blocked sites, tell which of the four tests above differ.")
    return "\n".join(L + ["", "VERDICT:"] + ["- " + x for x in v])


def stop_all_sharing(ps=None):
    """Panic button (used by 'Repair network'): undo what a crashed run may have left."""
    if not IS_WIN:
        return
    st = {}
    try:
        with open(STATE, "r", encoding="utf-8") as f:
            st = json.load(f)
    except Exception:                                           # noqa: BLE001
        pass
    if _undo(ps or _ps, "", st.get("pub", ""), st.get("prv", ""), st.get("dns"), st.get("disabled")):
        try:
            os.remove(STATE)
        except OSError:
            pass
