"""Live diagnostic state built around the project's proven UDP/TCP metrics."""
from __future__ import annotations

import ipaddress
import time
from collections import defaultdict

import paired


UDP_MIN_SENT = paired.UDP_MIN_SENT
UDP_MIN_SPAN = paired.UDP_MIN_SPAN
UDP_MIN_TAIL_PACKETS = paired.UDP_MIN_TAIL_PACKETS
UDP_MIN_TAIL_SECONDS = paired.UDP_MIN_TAIL_SECONDS
UDP_MAX_REPLY_RATIO = paired.UDP_MAX_REPLY_RATIO
UDP_MIN_REPEAT_ATTEMPTS = paired.UDP_MIN_REPEAT_ATTEMPTS
UDP_STRONG_TAIL_PACKETS = paired.UDP_STRONG_TAIL_PACKETS
UDP_STRONG_TAIL_SECONDS = paired.UDP_STRONG_TAIL_SECONDS


def fake_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a in ipaddress.ip_network("198.18.0.0/15")
    except ValueError:
        return False


class LiveDiagnostics:
    def __init__(self):
        self.connections = {}
        self.history = []
        self.candidates = {}
        self.events = []
        self.started_at = None
        self.running = False

    def log(self, kind, message, data=None):
        item = {"time": time.time(), "kind": kind, "message": message, "data": data or {}}
        self.events.append(item)
        if len(self.events) > 500:
            del self.events[:100]
        return item

    def start(self):
        self.running = True
        self.started_at = time.time()
        self.log("monitor", "Мониторинг запущен")

    def stop(self):
        self.running = False
        self.log("monitor", "Мониторинг остановлен")

    def clear(self):
        self.connections.clear()
        self.history.clear()
        self.candidates.clear()
        self.events.clear()

    def connection_key(self, process, pid, proto, local_ip, local_port, remote_ip, remote_port):
        return "|".join(map(str, (process, pid, proto, local_ip, local_port, remote_ip, remote_port)))

    def packet(self, process, pid, proto, local_ip, local_port, remote_ip, remote_port, outgoing, size, flags=0, ts=None):
        if not self.running:
            return
        ts = ts or time.time()
        key = self.connection_key(process, pid, proto, local_ip, local_port, remote_ip, remote_port)
        c = self.connections.setdefault(key, {
            "key": key, "process": process, "pid": pid, "protocol": "TCP" if proto == 6 else "UDP",
            "local_ip": local_ip, "local_port": local_port, "remote_ip": remote_ip, "remote_port": remote_port,
            "domain": "", "domain_source": "", "packets": [], "sent_packets": 0, "recv_packets": 0,
            "sent_bytes": 0, "recv_bytes": 0, "last_reply": None, "status": "Мониторинг",
            "finding": "", "recommendation": "", "candidate": False,
        })
        c["packets"].append((ts, outgoing, size, flags))
        c["packets"] = c["packets"][-2000:]
        if outgoing:
            c["sent_packets"] += 1
            c["sent_bytes"] += size
        else:
            c["recv_packets"] += 1
            c["recv_bytes"] += size
            c["last_reply"] = ts
        self.recalculate(key)

    def recalculate(self, key):
        c = self.connections[key]
        proto = 6 if c["protocol"] == "TCP" else 17
        packets = c["packets"]
        m = paired.metrics(proto, packets)
        c["status"] = m["Status"]
        c["finding"] = m["Status"]
        c["sent_packets"] = m["Sent"]
        c["recv_packets"] = m["Received"]
        c["sent_bytes"] = sum(p[2] for p in packets if p[1])
        c["recv_bytes"] = sum(p[2] for p in packets if not p[1])
        c["reply_ratio"] = round((m["Received"] / m["Sent"]) if m["Sent"] else 0.0, 3)
        c["needs_attention"] = bool(m["NeedsAttention"])
        strong_udp = (
            proto == 17 and m["UdpReplyStopped"]
            and m["UdpTailPackets"] >= UDP_STRONG_TAIL_PACKETS
            and m["UdpTailSeconds"] >= UDP_STRONG_TAIL_SECONDS
        )
        c["candidate"] = bool(m["ProxyIssue"]) or strong_udp
        if c["candidate"]:
            c["recommendation"] = "Сравнить подключение напрямую и через прокси"
            self.add_candidate(c)

    def add_candidate(self, c):
        if fake_ip(c["remote_ip"]) or ipaddress.ip_address(c["remote_ip"]).is_private:
            c["candidate"] = False
            return
        ident = c["domain"] or c["remote_ip"] + "/32"
        if ident not in self.candidates:
            self.candidates[ident] = {"value": ident, "reason": c["finding"], "connections": [c["key"]],
                                      "recommendation": c["recommendation"]}
            self.log("candidate", "Добавлен кандидат для проверки прокси", {"value": ident})
        elif c["key"] not in self.candidates[ident]["connections"]:
            self.candidates[ident]["connections"].append(c["key"])

    def snapshot(self):
        now = time.time()
        duration = max(0, int(now - self.started_at)) if self.started_at and self.running else 0
        conns = list(self.connections.values())
        tcp = sum(c["protocol"] == "TCP" for c in conns)
        udp = sum(c["protocol"] == "UDP" for c in conns)
        return {
            "running": self.running,
            "duration": duration,
            "connections": conns,
            "events": list(reversed(self.events[-200:])),
            "candidates": list(self.candidates.values()),
            "stats": {
                "total": len(conns), "tcp": tcp, "udp": udp,
                "problems": sum(c["needs_attention"] for c in conns),
                "proxy": len(self.candidates),
            },
        }
