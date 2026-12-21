"""The step by step connection report: runs every step, names the failures, masks secrets."""
import os, socket, ssl, subprocess, sys, tempfile, threading, time
tmp = tempfile.mkdtemp(); os.environ["APPDATA"] = tmp; os.environ["XDG_DATA_HOME"] = tmp
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import connreport
from backend import Backend

# a local TLS server (self-signed), a closed port, an unresolvable name, a TCP server that never answers TLS
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", tmp + "/k.pem", "-out", tmp + "/c.pem",
                "-days", "2", "-subj", "/CN=test.example"], check=True, capture_output=True)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(tmp + "/c.pem", tmp + "/k.pem")
tls = socket.socket(); tls.bind(("127.0.0.2", 0)); tls.listen(5); TP = tls.getsockname()[1]
def serve():
    while True:
        try:
            c, _ = tls.accept()
        except OSError:
            return
        try:
            ctx.wrap_socket(c, server_side=True).close()
        except Exception:
            pass
threading.Thread(target=serve, daemon=True).start()
silent = socket.socket(); silent.bind(("127.0.0.2", 0)); silent.listen(5); SP = silent.getsockname()[1]
cl = socket.socket(); cl.bind(("127.0.0.2", 0)); CP = cl.getsockname()[1]; cl.close()

U = "11111111-2222-3333-4444-555555555555"
links = [
    "vless://%s@127.0.0.2:%d?security=tls&sni=test.example&type=tcp#tls-ok" % (U, TP),
    "vless://%s@127.0.0.2:%d?security=none&type=tcp#closed" % (U, CP),
    "vless://%s@no-such-host.invalid:443?security=tls&type=tcp#nodns" % U,
    "vless://%s@127.0.0.2:%d?security=tls&sni=x.example&type=tcp#silent" % (U, SP),
]
b = Backend()
out = []
txt = connreport.run(b, links, emit=out.append, app_version="test")
assert out and "\n".join(out) == txt, "every line is emitted as it is written"
for must in ("STEP 1", "STEP 2", "STEP 3", "STEP 4", "3.1  tls-ok", "3.2  closed", "3.3  nodns", "3.4  silent", "END OF REPORT",
             "VERDICT: PORT_CLOSED", "VERDICT: CORE_UNAVAILABLE", "VERDICT: DNS", "TLSv1.3", "cert issuer=test.example"):
    assert must in txt, must
assert "TLS_CUT" in txt or "TCP_TIMEOUT" in txt, "the silent server is named"
assert U not in txt and "11111111-2222" not in txt, "UUID must be masked"
assert "uuid=111..." in txt
rep = os.path.join(connreport.engine.DATA_DIR, "connection-report.txt")
assert os.path.isfile(rep) and open(rep, encoding="utf-8").read().strip() == txt.strip(), "also written to disk"
# cancel stops early but still ends the report
ev = threading.Event(); ev.set()
t2 = connreport.run(b, links, cancel=ev, app_version="test")
assert "END OF REPORT" in t2 or "stopped" in t2
# scrub / mask helpers
assert connreport.mask("abcdefgh") == "abc...(8)" and connreport.mask("") == ""
assert "<uuid>" in connreport.scrub("x " + U) and "<key>" in connreport.scrub("k " + "A" * 45)
print("connreport ok")
