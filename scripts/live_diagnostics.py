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

TCP_CONNECT_WAIT = 5
TCP_SYN_WAIT = 5
TCP_ESTABLISH_WAIT = 5
TCP_SYN_WAIT_SECONDS = 5
TCP_MIN_SYN = 2
TCP_MIN_SYN_WITHOUT_REPLY = 2
TCP_MIN_UNANSWERED_SYN = 2
TCP_TLS_WAIT = 10
TCP_CLIENTHELLO_TIMEOUT = 10
TCP_TLS_CLIENTHELLO_TIMEOUT = 10
TCP_TLS_WAIT_SECONDS = 10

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
        self.anomaly_history = []
        self.candidates = {}
        self.events = []
        self.dns_cache = {}
        self.started_at = None
        self.running = False

    def log(self, kind, message, data=None):
        data = data or {}
        if self.events and self.events[-1]["kind"] == kind and self.events[-1]["message"] == message and self.events[-1]["data"] == data:
            return self.events[-1]
        item = {"time": time.time(), "kind": kind, "message": message, "data": data}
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
        self.anomaly_history.clear()
        self.candidates.clear()
        self.events.clear()

    def connection_key(self, process, pid, proto, local_ip, local_port, remote_ip, remote_port):
        return "|".join(map(str, (process, pid, proto, local_ip, local_port, remote_ip, remote_port)))

    def packet(self, process, pid, proto, local_ip, local_port, remote_ip, remote_port, outgoing, size, flags=0, ts=None, tls_sni=None):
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
        if tls_sni:
            c["domain"] = tls_sni
            c["domain_source"] = "TLS SNI"
        self.recalculate(key, now=ts)

    def recalculate(self, key, now=None):
        c = self.connections[key]
        if now is None:
            now = time.time()
        self.apply_dns_cache(c, now)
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
        c["udp_suspicious"] = bool(m["UdpSuspicious"])
        c["udp_asymmetric"] = bool(m["UdpAsymmetric"])
        c["udp_reply_stopped"] = bool(m["UdpReplyStopped"])
        c["udp_tail_packets"] = int(m["UdpTailPackets"])
        c["udp_tail_seconds"] = float(m["UdpTailSeconds"])
        strong_udp = (
            proto == 17 and m["UdpReplyStopped"]
            and m["UdpTailPackets"] >= UDP_STRONG_TAIL_PACKETS
            and m["UdpTailSeconds"] >= UDP_STRONG_TAIL_SECONDS
        )
        if proto == 6:
            syn_packets = [p for p in packets if p[1] and bool(p[3] & 2) and not bool(p[3] & 16)]
            synack_or_rst = any((not p[1]) and (bool(p[3] & 2) and bool(p[3] & 16) or bool(p[3] & 4)) for p in packets)
            first_syn = min((p[0] for p in syn_packets), default=None)
            # now used
            elapsed = (now - first_syn) if first_syn is not None else 0
            tcp_candidate = (len(syn_packets) >= TCP_MIN_SYN and first_syn is not None and elapsed >= TCP_SYN_WAIT and not synack_or_rst)
        else:
            tcp_candidate = False
        c["candidate"] = bool(strong_udp or tcp_candidate)
        if c["udp_suspicious"] or c["udp_asymmetric"] or c["udp_reply_stopped"] or strong_udp:
            self.record_anomaly(c)
        if c["candidate"]:
            c["recommendation"] = "Сравнить подключение напрямую и через прокси"
            self.record_anomaly(c)
            self.add_candidate(c)
        else:
            c["recommendation"] = ""
        self.recalculate_udp_repeated()
        self.reconcile_candidates()

    def reconcile_candidates(self):
        for ident, candidate in list(self.candidates.items()):
            keys = set(candidate["connections"])
            if not any(c["key"] in keys and c.get("candidate") for c in self.connections.values()):
                del self.candidates[ident]

    def tick(self):
        for key in list(self.connections):
            self.recalculate(key, now=time.time())
        return self.snapshot()

    def recalculate_all(self):
        return self.tick()
    def record_anomaly(self, c):
        kinds = []
        if c.get("udp_suspicious"): kinds.append("UdpSuspicious")
        if c.get("udp_asymmetric"): kinds.append("UdpAsymmetric")
        if c.get("udp_reply_stopped"): kinds.append("UdpReplyStopped")
        ident = (c["process"], c["pid"], c["protocol"], c["remote_ip"], c["remote_port"], tuple(kinds))
        if any(x.get("_ident") == ident and abs(x["time"] - time.time()) < 2 for x in self.anomaly_history):
            return
        item = {"time": time.time(), "process": c["process"], "pid": c["pid"], "remote_ip": c["remote_ip"],
                "remote_port": c["remote_port"], "kinds": kinds, "finding": c["finding"], "_ident": ident}
        self.anomaly_history.append(item)
        if len(self.anomaly_history) > 500:
            del self.anomaly_history[:100]

    def recalculate_udp_repeated(self):
        udp = [c for c in self.connections.values() if c["protocol"] == "UDP" and c.get("udp_suspicious")]
        groups = {}
        for c in udp:
            ident = (c["process"].lower(), c["remote_ip"], str(c["remote_port"]))
            groups.setdefault(ident, []).append(c)
        repeated_keys = set()
        for ident, conns in groups.items():
            if len({str(c["local_port"]) for c in conns}) >= UDP_MIN_REPEAT_ATTEMPTS:
                repeated_keys.update(c["key"] for c in conns)
        for c in udp:
            if c["key"] in repeated_keys:
                c["candidate"] = True
                c["recommendation"] = "Сравнить подключение напрямую и через прокси"
                suffix = "Повторные подозрительные UDP-подключения"
                if suffix not in c["finding"]:
                    c["finding"] = c["finding"] + ("; " if c["finding"] else "") + suffix
                self.add_candidate(c)

        for ident, candidate in list(self.candidates.items()):
            keys = set(candidate["connections"])
            if not any(c["key"] in keys and c.get("candidate") for c in self.connections.values()):
                del self.candidates[ident]

    def add_candidate(self, c):
        has_domain = bool(c.get("domain")) and c.get("domain_source") in ("DNS", "TLS SNI")
        if fake_ip(c["remote_ip"]):
            if not has_domain:
                c["candidate"] = False
                return
        else:
            try:
                if ipaddress.ip_address(c["remote_ip"]).is_private:
                    c["candidate"] = False
                    return
            except ValueError:
                c["candidate"] = False
                return
        ident = c["remote_ip"] + "/32"
        if ident not in self.candidates:
            self.candidates[ident] = {
                "value": c["domain"] or ident, "ip": ident, "domain": c["domain"] or "", "domain_source": c.get("domain_source", ""),
                "reason": c["finding"], "recommendation": c["recommendation"], "connections": [c["key"]],
            }
            self.log("candidate", "Добавлен кандидат для проверки прокси", {"value": ident})
        else:
            cand = self.candidates[ident]
            if c["key"] not in cand["connections"]:
                cand["connections"].append(c["key"])
            cand["value"] = c["domain"] or ident
            cand["domain"] = c.get("domain", "")
            cand["domain_source"] = c.get("domain_source", "")
            cand["reason"] = c["finding"]
            cand["recommendation"] = c["recommendation"]

    def apply_dns_cache(self, c, now=None):
        if c.get("domain_source") == "TLS SNI":
            return
        now = now or time.time()
        entry = self.dns_cache.get(c["remote_ip"], {})
        for d in list(entry):
            if entry[d] <= now:
                del entry[d]
        domains = [d for d, exp in entry.items() if exp > now]
        if len(domains) == 1:
            c["domain"] = domains[0]
            c["domain_source"] = "DNS"
        elif len(domains) > 1:
            c["domain"] = ""
            c["domain_source"] = "DNS (ambiguous)"
        else:
            if str(c.get("domain_source", "")).startswith("DNS"):
                c["domain"] = ""
                c["domain_source"] = ""

    def observe_dns(self, domain, ip, ttl=300, now=None):
        now = now or time.time()
        if isinstance(domain, bytes):
            domain = domain.decode('utf-8', 'ignore')
        domain = str(domain).rstrip('.').lower()
        entry = self.dns_cache.setdefault(ip, {})
        for d in list(entry):
            if entry[d] <= now:
                del entry[d]
        ttl_val = 300 if ttl is None else int(ttl)
        entry[domain] = now + (ttl_val if ttl_val > 0 else 0)
        for c in self.connections.values():
            if c["remote_ip"] == ip:
                self.apply_dns_cache(c, now)
        domains = [d for d, exp in entry.items() if exp > now]
        chosen = domains[0] if len(domains) == 1 else ""
        return chosen

    def observe_tls_sni(self, key, name):
        c = self.connections.get(key)
        if not c:
            return
        if isinstance(name, (list, tuple)):
            name = name[0] if name else ""
        name = str(name).strip().lower().rstrip(".")
        if name:
            c["domain"] = name
            c["domain_source"] = "TLS SNI"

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
            "anomaly_history": [ {k:v for k,v in x.items() if k != "_ident"} for x in self.anomaly_history ],
            "stats": {
                "total": len(conns), "tcp": tcp, "udp": udp,
                "problems": sum(c["needs_attention"] for c in conns),
                "proxy": len(self.candidates),
            },
        }
