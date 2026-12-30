"""Runs every test of the program one after another and says which one failed.  python run_all_tests.py"""
import os, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ORDER = ["i18n.py", "smoke_test.py", "tun_test.py", "dhcp_test.py", "leftover_test.py", "dns_test.py", "probe_test.py", "share_flow_test.py",
         "wfd_test.py", "own_test.py", "hotspot_fail_test.py", "share_test.py", "scroll_test.py", "connreport_test.py", "connreport_ui_test.py", "route_guard_test.py", "dns_fallback_test.py", "ping_debug_test.py", "record_test.py", "switch_mode_test.py", "flat_outbound_test.py", "revive_test.py", "snapshot_test.py"]
failed = []
for name in ORDER:
    t0 = time.time()
    args = [sys.executable, name] + (["backend.py", "zgate.py", "sharing.py", "dhcpd.py", "dnsproxy.py", "tun.py", "connreport.py"] if name == "i18n.py" else [])
    r = subprocess.run(args, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600,
                       env=dict(os.environ, QT_QPA_PLATFORM="offscreen", ZGATE_NO_SINGLE="1"))
    ok = r.returncode == 0
    print("%-22s %s  (%.1fs)" % (name, "ok" if ok else "FAILED", time.time() - t0))
    if not ok:
        failed.append(name)
        print(r.stdout.decode("utf-8", "replace")[-1500:])
sys.exit(1 if failed else 0)
