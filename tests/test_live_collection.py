import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import live_app
from live_diagnostics import LiveDiagnostics


def reset():
    live_app.OWNERSHIP_TABLE.clear()
    live_app.STATE.update({"process": "game.exe", "pid": 100, "local_ip": "192.168.1.2", "interface": ""})
    live_app.COLLECTOR_STATUS["npcap"]["packets"] = 0
    live_app.COLLECTOR_STATUS["npcap"]["lost"] = 0
    live_app.DIAG = LiveDiagnostics()
    live_app.DIAG.start()


def etw(pid, process, local_port=5000, remote_ip="93.184.216.34", remote_port=45000):
    live_app.handle_etw({
        "pid": pid, "process": process, "protocol": 17, "local_ip": "192.168.1.2",
        "local_port": local_port, "remote_ip": remote_ip, "remote_port": remote_port,
        "direction": "outbound", "time": 100.0,
    })


def test_two_processes_and_selected_process():
    reset()
    etw(100, "game.exe")
    etw(200, "other.exe", 5001)
    assert live_app.ownership_key(17, "192.168.1.2", 5000, "93.184.216.34", 45000) in live_app.OWNERSHIP_TABLE
    assert live_app.ownership_key(17, "192.168.1.2", 5001, "93.184.216.34", 45000) in live_app.OWNERSHIP_TABLE
    assert live_app.handle_npcap_packet("192.168.1.2", 17, 5000, "93.184.216.34", 45000, True, 100)
    assert not live_app.handle_npcap_packet("192.168.1.2", 17, 5001, "93.184.216.34", 45000, True, 100)


def test_etw_does_not_add_packets_and_npcap_counts_once():
    reset()
    etw(100, "game.exe")
    assert not live_app.DIAG.connections
    assert live_app.handle_npcap_packet("192.168.1.2", 17, 5000, "93.184.216.34", 45000, True, 100)
    assert len(live_app.DIAG.connections) == 1
    c = next(iter(live_app.DIAG.connections.values()))
    assert c["sent_packets"] == 1
    assert live_app.COLLECTOR_STATUS["npcap"]["packets"] == 1


def test_packet_direction_preserved():
    reset()
    etw(100, "game.exe")
    live_app.handle_npcap_packet("192.168.1.2", 17, 5000, "93.184.216.34", 45000, True, 100)
    live_app.handle_npcap_packet("192.168.1.2", 17, 5000, "93.184.216.34", 45000, False, 80)
    c = next(iter(live_app.DIAG.connections.values()))
    assert c["sent_packets"] == 1
    assert c["recv_packets"] == 1
    assert c["sent_bytes"] == 100
    assert c["recv_bytes"] == 80


def test_stop_and_restart():
    reset()
    live_app.DIAG.stop()
    assert not live_app.DIAG.running
    live_app.DIAG.start()
    assert live_app.DIAG.running
    live_app.DIAG.stop()
    live_app.DIAG.start()
    assert live_app.DIAG.running


def test_interface_selection_by_ip():
    class Interface:
        def __init__(self, ip, name):
            self.ip = ip
            self.ips = {4: [ip]}
            self.name = name

    class Conf:
        ifaces = {
            "wifi": Interface("192.168.10.185", "wifi"),
            "loopback": Interface("127.0.0.1", "loopback"),
        }

    iface = live_app.find_interface_for_ip(Conf(), "192.168.10.185")
    assert iface.name == "wifi"


def test_ambiguous_interface_selection():
    class Interface:
        def __init__(self, ip, name):
            self.ip = ip
            self.ips = {4: [ip]}
            self.name = name

    class Conf:
        ifaces = {
            "one": Interface("192.168.10.185", "one"),
            "two": Interface("192.168.10.185", "two"),
        }

    try:
        live_app.find_interface_for_ip(Conf(), "192.168.10.185")
        assert False
    except RuntimeError:
        pass


if __name__ == "__main__":
    test_two_processes_and_selected_process()
    test_etw_does_not_add_packets_and_npcap_counts_once()
    test_packet_direction_preserved()
    test_stop_and_restart()
    test_interface_selection_by_ip()
    test_ambiguous_interface_selection()
    print("LIVE_COLLECTION_TESTS_OK")
