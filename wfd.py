"""A Wi-Fi hotspot made with Wi-Fi Direct "legacy access point" mode (what the Windows Mobile Hotspot is built on),
but WITHOUT Windows Internet Connection Sharing.

Windows keeps this kind of access point alive only while the program that made it runs, so a small hidden PowerShell
process holds it.  Closing its input (or stopping it) ends the hotspot, and so does the end of Zdgate: nothing is left
behind when the program crashes.  Addresses, DNS and routing are done by Zdgate itself (own engine), which is what lets
the traffic of the shared devices go straight into the VPN tunnel.
"""
import base64
import json
import subprocess
import threading
import time

from engine import IS_WIN

_FLAGS = 0x08000000 if IS_WIN else 0          # CREATE_NO_WINDOW


def q(s):
    return "'" + str(s).replace("'", "''") + "'"


# The helper prints one JSON line when the access point is up (or why it is not), then waits until its input is closed.
PS_HELPER = r"""
$ErrorActionPreference = 'Stop'
function Say($o) { [Console]::Out.WriteLine((ConvertTo-Json -InputObject $o -Compress)); [Console]::Out.Flush() }
try {
  [void][Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisher,Windows.Devices.WiFiDirect,ContentType=WindowsRuntime]
  [void][Windows.Security.Credentials.PasswordCredential,Windows.Security.Credentials,ContentType=WindowsRuntime]
  $p = New-Object Windows.Devices.WiFiDirect.WiFiDirectAdvertisementPublisher
  $p.Advertisement.IsAutonomousGroupOwnerEnabled = $true
  $ls = $p.Advertisement.LegacySettings
  $ls.IsEnabled = $true
  $ls.Ssid = %(ssid)s
  $c = New-Object Windows.Security.Credentials.PasswordCredential
  $c.Password = %(pw)s
  $ls.Passphrase = $c
  $p.Start()
  $st = ''
  for ($i = 0; $i -lt 60; $i++) {
    $st = [string]$p.Status
    if ($st -eq 'Started' -or $st -eq 'Aborted' -or $st -eq 'Stopped') { break }
    Start-Sleep -Milliseconds 250
  }
  if ($st -ne 'Started') { Say @{ ok = $false; status = $st; msg = 'the access point did not start (status ' + $st + ')' }; exit 0 }
  Say @{ ok = $true; status = $st }
  while ($true) {
    $line = [Console]::In.ReadLine()
    if ($line -eq $null -or $line -eq 'stop') { break }
  }
  $p.Stop()
} catch {
  Say @{ ok = $false; msg = [string]$_.Exception.Message }
}
"""


def _command(script):
    enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc]


class WfdAp:
    """One Wi-Fi Direct legacy access point."""

    def __init__(self, popen=None):
        self._popen = popen or self._real_popen
        self.proc = None
        self.err = ""
        self.lines = []

    @staticmethod
    def _real_popen(script):
        return subprocess.Popen(_command(script), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                creationflags=_FLAGS)

    def start(self, ssid, pw, timeout=40.0):
        """True when the access point is up.  False: self.err says why."""
        script = PS_HELPER % {"ssid": q(ssid), "pw": q(pw)}
        try:
            self.proc = self._popen(script)
        except OSError as e:
            self.err = str(e)
            return False
        box = {}
        done = threading.Event()

        def read():
            try:
                for raw in iter(self.proc.stdout.readline, b""):
                    line = raw.decode("utf-8", "replace").strip()
                    if not line:
                        continue
                    self.lines.append(line)
                    if line[:1] == "{" and "result" not in box:
                        try:
                            box["result"] = json.loads(line)
                        except ValueError:
                            continue
                        done.set()
            except Exception:                                   # noqa: BLE001
                pass
            done.set()                                          # the process ended without an answer
        threading.Thread(target=read, daemon=True).start()
        done.wait(timeout)
        res = box.get("result")
        if res and res.get("ok"):
            return True
        if res:
            self.err = str(res.get("msg") or res.get("status") or "the access point did not start")
        else:
            tail = " | ".join(self.lines[-3:])[-200:]
            code = self.proc.poll() if self.proc else None
            self.err = tail or ("the helper ended with code %s and no answer" % code if code is not None else "no answer from Windows in %ds" % timeout)
        self.stop(wait=0.5)                                     # it never answered: do not wait for it
        return False

    @property
    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def stop(self, wait=5.0):
        p, self.proc = self.proc, None
        if p is None:
            return
        try:
            p.stdin.write(b"stop\n")
            p.stdin.flush()
            p.stdin.close()
        except Exception:                                       # noqa: BLE001
            pass
        t0 = time.time()
        while p.poll() is None and time.time() - t0 < wait:      # it stops the access point itself
            time.sleep(0.1)
        if p.poll() is None:
            try:
                p.kill()
            except Exception:                                   # noqa: BLE001
                pass
