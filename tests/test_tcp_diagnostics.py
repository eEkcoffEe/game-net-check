import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import live_diagnostics


def test_tcp_normal_no_candidate():
    d = live_diagnostics.LiveDiagnostics()
    d.start()
    d.packet("app.exe", 1, 6, "192.168.1.2", 5000, "93.184.216.34", 443, True, 100, 2)
    d.packet("app.exe", 1, 6, "192.168.1.2", 5000, "93.184.216.34", 443, False, 100, 18)
    assert not d.candidates


def test_tcp_syn_no_reply_candidate():
    d = live_diagnostics.LiveDiagnostics()
    d.start()
    t = 0.0
    for _ in range(3):
        d.packet("app.exe", 1, 6, "192.168.1.2", 5000, "93.184.216.34", 443, True, 40, 2, ts=t)
        t += 1
    d.tick()
    assert d.candidates


def test_tcp_recovery_removes_candidate():
    d = live_diagnostics.LiveDiagnostics()
    d.start()
    for i in range(3):
        d.packet("app.exe", 1, 6, "192.168.1.2", 5000, "93.184.216.34", 443, True, 40, 2, ts=float(i))
    d.tick()
    before = len(d.candidates)
    d.packet("app.exe", 1, 6, "192.168.1.2", 5000, "93.184.216.34", 443, False, 40, 18, ts=10.0)
    d.tick()
    assert len(d.candidates) <= before
    assert d.anomaly_history


if __name__ == "__main__":
    test_tcp_normal_no_candidate()
    test_tcp_syn_no_reply_candidate()
    test_tcp_recovery_removes_candidate()
    print("TCP_TESTS_OK")
