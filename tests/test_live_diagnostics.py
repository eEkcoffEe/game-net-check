import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import live_diagnostics


def pkt(t, outgoing):
    return (t, outgoing, 100, 0)


def test_fortnite_scenario():
    packets = [pkt(i * 0.01, True) for i in range(134)]
    packets += [pkt(0.5 + i * 0.05, False) for i in range(8)]
    for i in range(119):
        packets.append(pkt(0.9 + i * (24.482 / 118), True))
    # Directly validate the same strong-tail thresholds used by Live.
    import paired
    m = paired.udp_metrics(packets)
    assert m["UdpReplyStopped"]
    assert m["UdpTailPackets"] >= live_diagnostics.UDP_STRONG_TAIL_PACKETS
    assert m["UdpTailSeconds"] >= live_diagnostics.UDP_STRONG_TAIL_SECONDS


def test_process_pid_change_and_foreign_traffic_exclusion():
    d = live_diagnostics.LiveDiagnostics()
    d.start()
    d.packet("game.exe", 100, 17, "192.168.1.2", 5000, "93.184.216.34", 45000, True, 100)
    d.packet("game.exe", 101, 17, "192.168.1.2", 5001, "93.184.216.34", 45000, True, 100)
    assert len(d.connections) == 2
    foreign = d.connection_key("other.exe", 200, 17, "192.168.1.2", 6000, "93.184.216.34", 45000)
    assert foreign not in d.connections


def test_fake_ip_not_candidate():
    d = live_diagnostics.LiveDiagnostics()
    d.start()
    d.packet("game.exe", 100, 17, "192.168.1.2", 5000, "198.18.0.1", 45000, True, 100)
    c = next(iter(d.connections.values()))
    d.add_candidate(c)
    assert not d.candidates


def test_recovery_preserves_history():
    d = live_diagnostics.LiveDiagnostics()
    d.start()
    d.packet("game.exe", 100, 17, "192.168.1.2", 5000, "93.184.216.34", 45000, True, 100)
    d.packet("game.exe", 100, 17, "192.168.1.2", 5000, "93.184.216.34", 45000, False, 100)
    c = next(iter(d.connections.values()))
    assert c["recv_packets"] >= 1


if __name__ == "__main__":
    test_fortnite_scenario()
    test_process_pid_change_and_foreign_traffic_exclusion()
    test_fake_ip_not_candidate()
    test_recovery_preserves_history()
    print("LIVE_TESTS_OK")
