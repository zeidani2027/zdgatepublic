"""The Report pill / menu opens a live window that fills line by line and ends with the whole report copied."""
import os, sys, tempfile, time
os.environ["QT_QPA_PLATFORM"] = "offscreen"; os.environ["ZGATE_NO_SINGLE"] = "1"
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from PySide6.QtWidgets import QApplication
from PySide6.QtGui import QIcon
import zgate
from backend import Backend

UID = "11111111-2222-3333-4444-555555555555"
L = lambda i, n: "vless://%s@127.0.0.2:%d?type=tcp&security=none&encryption=none#%s" % (UID, 1 + i, n)
app = QApplication([])
b = Backend()
links = [L(i, "srv%d" % i) for i in range(3)]
b.cfg["groups"] = [{"id": "s1", "name": "Sub", "url": "https://example.test/sub", "interval": 60, "links": links}]
win = zgate.MainWindow(b, QIcon(os.path.join(os.path.dirname(os.path.abspath(__file__)), "zvpn.ico")))
b.notify_cb = lambda k: win.bridge.sig.emit(k)
win.show()
win.conn_report(b.real_links(b.find_group("s1")))
win.conn_report(links)                                   # second press while running: ignored, no second window
dlg = win._live
t = time.time()
while win._rep_running and time.time() - t < 120:
    app.processEvents(); time.sleep(0.05)
app.processEvents()
assert not win._rep_running, "report did not finish"
assert "END OF REPORT" in dlg.text and "3.3  srv2" in dlg.text, dlg.text[-500:]
assert dlg.edit.toPlainText().strip() == dlg.text.strip()
assert QApplication.clipboard().text() == dlg.text, "whole report copied at the end"
assert UID not in dlg.text
dlg.close(); app.processEvents()
assert not win._rep_cancel.is_set(), "closing the window does not stop the checks"
# the pill exists in the group header
from zgate import ServerDelegate
from PySide6.QtCore import QRect
keys = [k for k, _t, _r in ServerDelegate(win).pills(QRect(0, 0, 900, 36), b.find_group("s1"))]
assert "report" in keys, keys
win.conn_report(links)
d2 = win._live; d2.close(); app.processEvents()                  # closed at once: the report goes on
t = time.time()
while win._rep_running and time.time() - t < 120:
    app.processEvents(); time.sleep(0.05)
app.processEvents()
assert "END OF REPORT" in d2.text and d2.isVisible(), "finished although closed, and shown again"
print("connreport ui ok")
