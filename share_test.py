"""Headless check of the internet-sharing feature with fake Windows adapters. Writes shots/share-*.png"""
import json, os, sys, tempfile, time

os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ["ZGATE_NO_SINGLE"] = "1"
tmp = tempfile.mkdtemp()
os.environ["APPDATA"] = tmp
os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import i18n
import sharing
assert not i18n.check("backend.py", "zgate.py", "sharing.py")

FAKE = [
    dict(name="Wi-Fi", desc="Intel(R) Wi-Fi 6 AX201 160MHz", mac="AA-BB-CC-00-11-22", index=5, guid="{G1}", status="Up",
         media="Native 802.11", virtual=False, hw=True, ipv4="192.168.1.20", gw="192.168.1.1", net="Home", default=True),
    dict(name="Ethernet", desc="Realtek PCIe GbE Family Controller", mac="10-20-30-40-50-60", index=6, guid="{G2}",
         status="Up", media="802.3", virtual=False, hw=True, ipv4="10.0.0.5", gw="10.0.0.1", net="Net", default=False),
    dict(name="Wi-Fi 2", desc="Realtek 8811CU Wireless LAN 802.11ac USB NIC", mac="00-E0-4C-11-22-33", index=9, guid="{G3}",
         status="Disconnected", media="Native 802.11", virtual=False, hw=True, ipv4="", gw="", net="", default=False),
    dict(name="ZGateTun", desc="Wintun Userspace Tunnel", mac="", index=12, guid="{G4}", status="Up", media="Unspecified",
         virtual=True, hw=False, ipv4="198.18.0.2", gw="198.18.0.1", net="Unidentified network", default=True),
    dict(name="Local Area Connection* 10", desc="Microsoft Wi-Fi Direct Virtual Adapter #2", mac="02-E0-4C-11-22-33",
         index=14, guid="{G5}", status="Up", media="Native 802.11", virtual=True, hw=False, ipv4="", gw="", net="", default=False),
    dict(name="vEthernet (WSL)", desc="Hyper-V Virtual Ethernet Adapter", mac="00-15-5D-01-02-03", index=20, guid="{G6}",
         status="Up", media="802.3", virtual=True, hw=False, ipv4="172.20.0.1", gw="", net="", default=False),
    dict(name="Bluetooth Network Connection", desc="Bluetooth Device (Personal Area Network)", mac="11-11-11-11-11-11",
         index=21, guid="{G7}", status="Disconnected", media="802.3", virtual=False, hw=True, ipv4="", gw="", net="", default=False),
]
calls = []
def fake_ps(script, timeout=45):
    calls.append(script)
    if "Get-NetAdapter" in script:
        return 0, json.dumps(FAKE), ""
    return 1, "", "no"

# ---- scanning / classification
ads = sharing.scan_adapters(fake_ps)
kinds = {a["name"]: a["kind"] for a in ads}
assert kinds == {"Wi-Fi": "wifi", "Ethernet": "ethernet", "Wi-Fi 2": "wifi", "ZGateTun": "vpn",
                 "Local Area Connection* 10": "virtual", "vEthernet (WSL)": "virtual",
                 "Bluetooth Network Connection": "virtual"}, kinds
assert [a["name"] for a in sharing.inputs(ads)][0] == "Wi-Fi"
assert {a["name"] for a in sharing.inputs(ads)} == {"Wi-Fi", "Ethernet"}
assert {a["name"] for a in sharing.outputs(ads, "Wi-Fi")} == {"Ethernet", "Wi-Fi 2"}
assert sharing.suggest(ads) == ("Wi-Fi", "Wi-Fi 2"), sharing.suggest(ads)
assert find_usb if (find_usb := sharing.find(ads, "Wi-Fi 2")["usb"]) else False
host = sharing.host_of_virtual(ads)
assert host and host["name"] == "Wi-Fi 2", host          # virtual MAC 02-E0.. belongs to the dongle
# single-object JSON (PowerShell prints one object without a list)
one = sharing.scan_adapters(lambda s, t=0: (0, json.dumps(FAKE[0]), ""))
assert len(one) == 1
# fallback: PowerShell NetAdapter fails, WMI answers
def wmi_only(script, timeout=45):
    if "Get-NetAdapter" in script:
        return 1, "", "Get-NetAdapter : not recognized"
    return 0, json.dumps(FAKE), ""
w = sharing.scan_adapters(wmi_only)
assert len(w) == len(FAKE) and sharing.LAST_SCAN["method"] == "wmi", sharing.LAST_SCAN
# everything fails: psutil fallback never raises, report still builds
none = sharing.scan_adapters(lambda s, t=0: (1, "", "boom"))
assert "scan method" in sharing.report(none) and sharing.LAST_SCAN["err"]
assert "Wi-Fi 2" in sharing.report(ads) and "kind=wifi" in sharing.report(ads)
assert {a["name"] for a in sharing.inputs(ads, True)} >= {"Wi-Fi", "Ethernet"}
# the report names every Windows network device and warns when only one Wi-Fi adapter is visible
pnp_ps = lambda s, t=0: (0, json.dumps([{"n": "Intel(R) Wi-Fi 6 AX201 160MHz", "s": "OK", "p": "True"},
                                         {"n": "Realtek RTL8188FTV Wireless LAN 802.11n USB 2.0 Network Adapter", "s": "Error", "p": "True"}]), "")
lines = sharing.pnp_lines(pnp_ps)
assert lines[1] == "Realtek RTL8188FTV Wireless LAN 802.11n USB 2.0 Network Adapter | Error", lines
rep1 = sharing.report([a for a in ads if a["name"] != "Wi-Fi 2" and a["kind"] != "virtual"], pnp=lines)
assert "RTL8188FTV" in rep1 and "| Error" in rep1 and "only 1 Wi-Fi adapter is visible" in rep1, rep1
assert "could not read" in sharing.report(ads, pnp=[])
# credentials
for ssid, pw, ok in (("Home", "12345678", True), ("", "12345678", False), ("x", "short", False),
                     ("x", "pässword12", False), ("a" * 33, "12345678", False)):
    try:
        sharing.check_credentials(ssid, pw); got = True
    except sharing.ShareError:
        got = False
    assert got == ok, (ssid, pw)
assert sharing.q("it's") == "'it''s'"
assert 8 <= len(sharing.new_password()) <= 63 and sharing.new_ssid().startswith("Zdgate-")

# ---- UI
from PySide6.QtWidgets import QApplication
from PySide6.QtGui import QIcon
import zgate
from backend import Backend
app = QApplication([])
shown = []
zgate.ReportDialog.exec = lambda self: (shown.append(self), 0)[1]      # no blocking window in the test
b = Backend()
b.cfg["onboarded"] = True
b.share.ps = fake_ps
b.share.adapters = ads
b.cfg["share_in"], b.cfg["share_out"] = sharing.suggest(ads)
win = zgate.MainWindow(b, QIcon())
b.notify_cb = lambda k: win.bridge.sig.emit(k)
win.show()
def pump(n=4):
    for _ in range(n):
        app.processEvents(); time.sleep(0.05)
os.makedirs("shots", exist_ok=True)
for lang in ("fa", "en"):
    for theme in ("dark", "light"):
        b.cfg["lang"], b.cfg["theme"] = lang, theme
        win.build(); pump()
        assert win.stack.count() == 6
        win.goto(5); pump()
        assert win.sh_in.count() == 2 and win.sh_out.count() == 2, (win.sh_in.count(), win.sh_out.count())
        assert win.sh_in.currentData() == "Wi-Fi" and win.sh_out.currentData() == "Wi-Fi 2"
        win.grab().save("shots/share-%s-%s.png" % (lang, theme))
        # sidebar box sits directly below the About button
        sb = win.sidebar
        assert sb.share_box.geometry().top() >= sb.nav[-1].geometry().bottom()
b.cfg["lang"], b.cfg["theme"] = "fa", "dark"; win.build(); pump(); win.goto(5)

# choosing the input removes it from the output list; both are saved
win.share_pick("in", "Ethernet"); pump()
assert "Ethernet" not in [win.sh_out.itemData(i) for i in range(win.sh_out.count())]
assert b.cfg["share_in"] == "Ethernet"
win.share_pick("in", "Wi-Fi"); pump()

assert win.sidebar.share_box.title.text() == i18n.tr("sh_box_title") == "Share"
# switch on while the VPN is off -> waits; off -> off
b.cfg["tun"] = True
sharing.IS_WIN = True          # pretend: the real Windows calls are all faked or fail safely
import tun; tun.available = lambda: True
win.share_toggle(True); pump()
assert b.cfg["share_on"] and b.share.state == "waiting", b.share.state
assert b.share.preferred_input() == "Wi-Fi"
win.grab().save("shots/share-waiting.png")
win.share_toggle(False); pump()
for _ in range(60):
    if b.share.state == "off": break
    pump(1)
assert not b.cfg["share_on"] and b.share.state == "off"

# start without admin / TUN gives a readable error and never touches Windows
b.cfg["share_on"] = True
b.share._start_worker(); pump()
assert b.share.state == "error" and b.share.err[0] in ("sh_e_win", "sh_e_admin", "sh_e_tun"), b.share.err
win.fill_share(); pump()
assert i18n.tr(b.share.err[0]) in win.sh_status.text()
win.grab().save("shots/share-error.png")
# on state text
b.share.state, b.share.clients, b.share.err = "on", 2, None
win.fill_share(); pump()
assert "2" in win.sh_status.text()
win.grab().save("shots/share-on.png")
b.share.state = "off"; b.cfg["share_on"] = False

# credentials: bad ones are refused and reverted, good ones saved
win.sh_pass.setText("abc"); win.share_creds(True)
assert b.cfg["share_pass"] != "abc" and win.sh_pass.text() == "abc"      # refused, text kept for fixing
assert win.sh_msg.text() == i18n.tr("sh_e_pass")
win.sh_pass.setText("goodpass99"); win.share_creds(True)
assert b.cfg["share_pass"] == "goodpass99" and win.sh_msg.text() == i18n.tr("sh_saved")
assert win.sh_pass.echoMode() == zgate.QLineEdit.EchoMode.Normal
win.share_newpass(); assert b.cfg["share_pass"] != "goodpass99"
win.share_band(1); assert b.cfg["share_band"] == "low"
# same-adapter mode: its own checkbox; inputs are Wi-Fi only, the output is fixed to the input, nothing else is lost
b.cfg["share_out"] = "Wi-Fi 2"
win.sh_same.setChecked(True); pump()
assert b.cfg["share_same"] is True and b.cfg["share_out"] == "Wi-Fi 2"
assert [win.sh_in.itemData(i) for i in range(win.sh_in.count())] == ["Wi-Fi"], [win.sh_in.itemData(i) for i in range(win.sh_in.count())]
assert not win.sh_out.isEnabled() and win.sh_out.itemText(0) == i18n.tr("sh_same_out")
assert not win.sh_band.isEnabled() and "Wi-Fi → VPN → Wi-Fi" in win.sh_flow.text()
assert "Wi-Fi → VPN → Wi-Fi" in win.sidebar.share_box.flow.text() if hasattr(win.sidebar.share_box, "flow") else True
win.grab().save("shots/share-same.png")
win.sh_same.setChecked(False); pump()
assert b.cfg["share_same"] is False and win.sh_out.isEnabled() and win.sh_out.currentData() == "Wi-Fi 2"
win.sh_all.setChecked(True); pump()
assert win.sh_out.count() >= 3, win.sh_out.count()
QApplication.clipboard().clear()
win.sh_rep_btn.click()
for _ in range(60):
    pump(1)
    if "Wi-Fi 2" in QApplication.clipboard().text(): break
assert "Wi-Fi 2" in QApplication.clipboard().text() and win.sh_rep_btn.isEnabled()
# the report window: text is selectable, copied on open, can be saved to a file
rd = shown[-1]
assert "Wi-Fi 2" in rd.edit.toPlainText() and rd.edit.isReadOnly() and "Wi-Fi 2" in QApplication.clipboard().text()
QApplication.clipboard().clear(); rd.copy_btn.click()
assert "Wi-Fi 2" in QApplication.clipboard().text() and rd.msg.text() == i18n.tr("rep_copied")
import tempfile as _tf
target = os.path.join(_tf.mkdtemp(), "r.txt")
zgate.QFileDialog.getSaveFileName = staticmethod(lambda *a, **k: (target, "Text (*.txt)"))
rd.save(); assert open(target, encoding="utf-8").read() == rd.text and rd.msg.text() == i18n.tr("rep_saved")
# the other windows use it too: connection test, TUN test, activity log
shown.clear()
win.probe_report("a\nVERDICT:\n- something is wrong"); assert shown[-1].edit.toPlainText().startswith("a") and "something is wrong" in shown[-1].findChildren(zgate.QLabel)[0].text()
win.tun_report("tun text"); assert shown[-1].text == "tun text" and "tun text" in QApplication.clipboard().text()
win.copy_log(); assert len(shown) == 3
# the hotspot engine: a choice with its own hint; the tunnel choice only belongs to the Windows engine
assert win.sh_engine.currentData() == "auto" and win.sh_src.isEnabled() and b.cfg["share_engine"] == "auto"      # the default
win.sh_engine.setCurrentIndex(2); win.share_engine(2); pump()
assert b.cfg["share_engine"] == "own" and not win.sh_src.isEnabled()
win.share_engine(1); assert b.cfg["share_engine"] == "windows" and win.sh_src.isEnabled()
win.share_engine(0); assert b.cfg["share_engine"] == "auto" and win.sh_src.isEnabled()
# "check hosted-network support" asks Windows and shows the answer in the report window
import sharing as _sh
_sh._run = lambda a, t=20: (0, "Interface name: Wi-Fi\n Hosted network supported  : No\nInterface name: Wi-Fi 2\n Hosted network supported  : Yes\n")
shown.clear(); win.share_driver()
for _ in range(60):
    pump(1)
    if shown: break
assert shown and "Wi-Fi 2: supported" in shown[-1].text and "Wi-Fi: NOT supported" in shown[-1].text and win.sh_drv_btn.isEnabled()
assert i18n.tr("sh_driver_yes") in shown[-1].findChildren(zgate.QLabel)[0].text()
_sh._run = lambda a, t=20: (0, "Interface name: Wi-Fi\n Hosted network supported  : No\n")
shown.clear(); win.share_driver()
for _ in range(60):
    pump(1)
    if shown: break
assert i18n.tr("sh_driver_no") in shown[-1].findChildren(zgate.QLabel)[0].text()
# the DNS button asks first; only "yes" changes anything
import sharing as _s2
asked = []; resets = []
zgate.QMessageBox.question = staticmethod(lambda *a, **k: (asked.append(a[2]), zgate.QMessageBox.StandardButton.No)[1])
b.share.reset_dns = lambda name: resets.append(name) or True
win.share_dns_reset(); assert asked and "Wi-Fi" in asked[-1] and not resets
zgate.QMessageBox.question = staticmethod(lambda *a, **k: zgate.QMessageBox.StandardButton.Yes)
win.share_dns_reset()
for _ in range(60):
    pump(1)
    if resets: break
assert resets == ["Wi-Fi"]
# tun2socks started quiet: the traffic line says what to do instead of showing a wrong count
b.share.state = "on"; b.tun.log_level = "warn"; win.refresh_share(); pump()
assert win.sh_traffic.text() == i18n.tr("sh_traffic_off")
b.tun.log_level = "info"; b.tun.shared_seen = 4; b.tun.shared_last = __import__("time").time(); win.refresh_share(); pump()
assert "4" in win.sh_traffic.text()
b.share.state = "off"
print("share ok")
