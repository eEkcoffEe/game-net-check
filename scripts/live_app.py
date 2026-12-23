from __future__ import annotations

import asyncio
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil
from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from live_diagnostics import LiveDiagnostics


ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "web"
APP = FastAPI(title="GameNetCheck Live")
APP.mount("/static", StaticFiles(directory=str(STATIC)), name="static")
DIAG = LiveDiagnostics()
COLLECTOR_STATUS = {
    "etw": {"state": "РѕСЃС‚Р°РЅРѕРІР»РµРЅ", "detail": "ETW-СЃР±РѕСЂС‰РёРє РЅРµ Р·Р°РїСѓС‰РµРЅ", "events": 0, "lost": 0},
    "npcap": {"state": "РѕСЃС‚Р°РЅРѕРІР»РµРЅ", "detail": "Npcap-Р·Р°С…РІР°С‚ РЅРµ Р·Р°РїСѓС‰РµРЅ", "packets": 0, "lost": 0},
}
STATE = {"process": "", "pid": None, "local_ip": "", "interface": ""}
STOP = threading.Event()
THREADS = []
ETW_PROCESS = None
NPCAP_SNIFFER = None
OWNERSHIP_TABLE = {}
MONITORING_ACTIVE = False


def ownership_key(proto, local_ip, local_port, remote_ip, remote_port):
    return (int(proto), str(local_ip), int(local_port), str(remote_ip), int(remote_port))


def find_interface_for_ip(conf, local_ip):
    matches = [
        iface for iface in conf.ifaces.values()
        if getattr(iface, "ip", None) == local_ip
        or local_ip in getattr(iface, "ips", {}).get(4, [])
    ]
    if len(matches) != 1:
        raise RuntimeError(f"РќРµ РЅР°Р№РґРµРЅ РѕРґРЅРѕР·РЅР°С‡РЅС‹Р№ РёРЅС‚РµСЂС„РµР№СЃ РґР»СЏ {local_ip}")
    return matches[0]


def local_ips():
    result = []
    for family, addresses in psutil.net_if_addrs().items():
        for address in addresses:
            if address.family == socket.AF_INET and not address.address.startswith("127."):
                result.append(address.address)
    return sorted(set(result))


def processes():
    rows = []
    seen = set()
    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            info = proc.info
            name = info.get("name") or ""
            if name and name.lower() not in seen:
                seen.add(name.lower())
                rows.append({"pid": info["pid"], "name": name, "exe": info.get("exe") or ""})
        except (psutil.Error, OSError):
            pass
    return sorted(rows, key=lambda r: r["name"].lower())


@APP.get("/")
def index():
    path = STATIC / "index.html"
    if not path.exists():
        raise HTTPException(404, "РРЅС‚РµСЂС„РµР№СЃ РЅРµ РЅР°Р№РґРµРЅ")
    return FileResponse(path)


@APP.get("/api/processes")
def api_processes():
    return processes()


@APP.get("/api/local-ips")
def api_local_ips():
    return {"ips": local_ips()}


@APP.get("/api/status")
def api_status():
    snapshot = DIAG.snapshot()
    snapshot["collectors"] = COLLECTOR_STATUS
    snapshot["state"] = STATE
    snapshot["admin"] = os.geteuid() == 0 if hasattr(os, "geteuid") else None
    return snapshot


@APP.post("/api/start")
async def api_start(payload: dict):
    global MONITORING_ACTIVE
    if MONITORING_ACTIVE or DIAG.running:
        raise HTTPException(409, "РњРѕРЅРёС‚РѕСЂРёРЅРі СѓР¶Рµ Р·Р°РїСѓС‰РµРЅ")
    process = (payload.get("process") or "").strip()
    pid = payload.get("pid")
    local_ip = (payload.get("local_ip") or "").strip()
    if not process and not pid:
        raise HTTPException(400, "Р’С‹Р±РµСЂРёС‚Рµ РїСЂРѕС†РµСЃСЃ РёР»Рё СѓРєР°Р¶РёС‚Рµ РёРјСЏ EXE")
    if not local_ip:
        raise HTTPException(400, "Р’С‹Р±РµСЂРёС‚Рµ Р»РѕРєР°Р»СЊРЅС‹Р№ IP")
    if local_ip not in local_ips():
        raise HTTPException(400, "Р›РѕРєР°Р»СЊРЅС‹Р№ IP РЅРµРґРѕСЃС‚СѓРїРµРЅ")
    STATE.update({"process": process, "pid": pid, "local_ip": local_ip})
    resolved_pid = resolve_pid()
    if resolved_pid is not None:
        STATE["pid"] = resolved_pid
    STOP.clear()
    OWNERSHIP_TABLE.clear()
    MONITORING_ACTIVE = True
    DIAG.start()
    start_collectors()
    DIAG.log("monitor", f"РњРѕРЅРёС‚РѕСЂРёРЅРі {process or pid} РЅР° {local_ip}")
    return {"ok": True}


@APP.post("/api/stop")
def api_stop():
    global MONITORING_ACTIVE
    STOP.set()
    DIAG.stop()
    stop_collectors()
    MONITORING_ACTIVE = False
    DIAG.log("monitor", "РњРѕРЅРёС‚РѕСЂРёРЅРі РѕСЃС‚Р°РЅРѕРІР»РµРЅ РїРѕР»СЊР·РѕРІР°С‚РµР»РµРј")
    return {"ok": True}


@APP.post("/api/clear")
def api_clear():
    DIAG.clear()
    return {"ok": True}


@APP.post("/api/shutdown")
def api_shutdown():
    STOP.set()
    stop_collectors()
    DIAG.stop()

    def exit_later():
        time.sleep(0.5)
        os._exit(0)

    threading.Thread(target=exit_later, daemon=True).start()
    return {"ok": True}


@APP.get("/api/candidates/podkop")
def podkop_candidates():
    values = sorted({item["value"] for item in DIAG.candidates.values()})
    return Response("\n".join(values) + ("\n" if values else ""), media_type="text/plain",
                    headers={"Content-Disposition": "attachment; filename=podkop-candidates.txt"})


@APP.get("/events")
async def events():
    async def stream():
        while True:
            DIAG.tick()
            yield f"data: {json.dumps(DIAG.snapshot(), ensure_ascii=False, default=str)}\n\n"
            await asyncio.sleep(1)
    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def is_admin():
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def resolve_pid():
    if STATE["pid"]:
        try:
            psutil.Process(int(STATE["pid"]))
            return int(STATE["pid"])
        except (psutil.Error, ValueError):
            STATE["pid"] = None
    name = STATE["process"].lower()
    matches = []
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            if proc.info["name"].lower() == name:
                matches.append(proc.info["pid"])
        except (psutil.Error, OSError, AttributeError):
            pass
    if len(matches) == 1:
        STATE["pid"] = matches[0]
    elif len(matches) > 1:
        STATE["pid"] = None
    return STATE["pid"]


def process_for_tuple(local_ip, local_port, proto):
    pid = resolve_pid()
    if not pid:
        return None, None
    try:
        proc = psutil.Process(pid)
        for conn in proc.connections(kind="inet"):
            if conn.laddr and conn.laddr.port == int(local_port) and conn.laddr.ip in ("0.0.0.0", local_ip):
                kind = "tcp" if proto == 6 else "udp"
                if conn.type == (socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM):
                    return pid, proc.name()
    except (psutil.Error, OSError, ValueError):
        pass
    return pid, None


def start_collectors():
    if os.name == "nt":
        start_etw()
        start_npcap()
    else:
        COLLECTOR_STATUS["etw"]["state"] = "РЅРµРґРѕСЃС‚СѓРїРµРЅ"
        COLLECTOR_STATUS["etw"]["detail"] = "Live-СЃР±РѕСЂС‰РёРєРё РґРѕСЃС‚СѓРїРЅС‹ РІ Windows"
        COLLECTOR_STATUS["npcap"]["state"] = "РЅРµРґРѕСЃС‚СѓРїРµРЅ"
        COLLECTOR_STATUS["npcap"]["detail"] = "Live-СЃР±РѕСЂС‰РёРєРё РґРѕСЃС‚СѓРїРЅС‹ РІ Windows"


def start_etw():
    exe = ROOT / "collectors" / "EtwCollector.exe"
    if not exe.exists():
        exe = ROOT / "collectors" / "bin" / "Release" / "net8.0" / "EtwCollector.exe"
    if not exe.exists():
        COLLECTOR_STATUS["etw"]["state"] = "РЅРµ РЅР°Р№РґРµРЅ"
        COLLECTOR_STATUS["etw"]["detail"] = "РќРµ СЃРѕР±СЂР°РЅ EtwCollector.exe"
        DIAG.log("collector_error", "ETW-СЃР±РѕСЂС‰РёРє РЅРµ РЅР°Р№РґРµРЅ", {"path": str(exe)})
        return
    def run():
        global ETW_PROCESS
        try:
            ETW_PROCESS = subprocess.Popen([str(exe)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           text=True, cwd=str(exe.parent))
            COLLECTOR_STATUS["etw"]["state"] = "СЂР°Р±РѕС‚Р°РµС‚"
            COLLECTOR_STATUS["etw"]["detail"] = "ETW-СЃРѕР±С‹С‚РёСЏ РїРѕР»СѓС‡Р°СЋС‚СЃСЏ"
            for line in ETW_PROCESS.stdout:
                if STOP.is_set():
                    break
                try:
                    handle_etw(json.loads(line))
                except json.JSONDecodeError:
                    pass
        except Exception as exc:
            COLLECTOR_STATUS["etw"]["state"] = "РѕС€РёР±РєР°"
            COLLECTOR_STATUS["etw"]["detail"] = str(exc)
            DIAG.log("collector_error", "РћС€РёР±РєР° Р·Р°РїСѓСЃРєР° ETW-СЃР±РѕСЂС‰РёРєР°", {"error": str(exc)})
    t = threading.Thread(target=run, daemon=True, name="etw")
    t.start()
    THREADS.append(t)


def handle_etw(event):
    """ETW only establishes packet ownership; it never feeds diagnostics directly."""
    COLLECTOR_STATUS["etw"]["events"] += 1
    pid = int(event.get("pid") or 0)
    process = event.get("process") or ""
    if not pid:
        return
    proto = int(event.get("protocol") or (6 if event.get("tcp") else 17))
    local_ip = str(event.get("local_ip") or "")
    if STATE["local_ip"] and local_ip and local_ip != STATE["local_ip"]:
        return
    direction = event.get("direction") or "outbound"
    local_port = int(event.get("local_port") or 0)
    remote_ip = str(event.get("remote_ip") or "")
    remote_port = int(event.get("remote_port") or 0)
    if direction == "inbound":
        # Recv events are normalized to local endpoint by the collector.
        pass
    key = ownership_key(proto, local_ip or STATE["local_ip"], local_port, remote_ip, remote_port)
    timestamp = float(event.get("time") or time.time())
    OWNERSHIP_TABLE[key] = {"pid": pid, "process": process, "timestamp": timestamp}


def handle_npcap_packet(local_ip, proto, local_port, remote_ip, remote_port, outgoing, size, flags=0, ts=None):
    """Apply Npcap packet only when ETW confirms an owner."""
    now = time.time()
    for table_key, owner in list(OWNERSHIP_TABLE.items()):
        owner_time = float(owner["timestamp"])
        if owner_time > 1000000 and now - owner_time > 30:
            del OWNERSHIP_TABLE[table_key]
    key = ownership_key(proto, local_ip, local_port, remote_ip, remote_port)
    owner = OWNERSHIP_TABLE.get(key)
    if not owner:
        COLLECTOR_STATUS["npcap"]["lost"] += 1
        return False
    pid = int(owner["pid"])
    selected_pid = STATE["pid"]
    if selected_pid is not None and pid != int(selected_pid):
        return False
    COLLECTOR_STATUS["npcap"]["packets"] += 1
    DIAG.packet(owner["process"] or STATE["process"], pid, proto, local_ip, local_port,
                remote_ip, remote_port, outgoing, size, flags, ts or time.time())
    return True


def start_npcap():
    try:
        from scapy.all import conf
        from scapy.arch.windows import get_windows_if_list
        conf.use_pcap = True
        get_windows_if_list()
    except Exception as exc:
        COLLECTOR_STATUS["npcap"]["state"] = "РЅРµ РЅР°Р№РґРµРЅ"
        COLLECTOR_STATUS["npcap"]["detail"] = f"Npcap РёР»Рё Scapy РЅРµРґРѕСЃС‚СѓРїРЅС‹: {exc}"
        DIAG.log("collector_error", "Npcap РЅРµРґРѕСЃС‚СѓРїРµРЅ", {"error": str(exc)})
        return
    def run():
        global NPCAP_SNIFFER
        try:
            from scapy.all import IP, TCP, UDP, AsyncSniffer
            from scapy.all import conf
            local_ip = STATE["local_ip"]
            iface = find_interface_for_ip(conf, local_ip)
            STATE["interface"] = iface.name
            adapter_name = getattr(iface, "description", None) or iface.name
            COLLECTOR_STATUS["npcap"]["state"] = "СЂР°Р±РѕС‚Р°РµС‚"
            COLLECTOR_STATUS["npcap"]["detail"] = f"Npcap-Р·Р°С…РІР°С‚ РїРѕР»СѓС‡РµРЅ: {adapter_name}"
            DIAG.log("collector", "Р’С‹Р±СЂР°РЅ РёРЅС‚РµСЂС„РµР№СЃ Npcap", {"interface": adapter_name, "ip": local_ip})
            def packet(packet):
                if STOP.is_set():
                    return
                if IP not in packet:
                    return
                ip = packet[IP]
                if TCP in packet:
                    tcp = packet[TCP]
                    proto, sport, dport = 6, tcp.sport, tcp.dport
                    payload = len(bytes(tcp.payload))
                    flags = int(tcp.flags)
                elif UDP in packet:
                    udp = packet[UDP]
                    proto, sport, dport = 17, udp.sport, udp.dport
                    payload = len(bytes(udp.payload))
                    flags = 0
                    try:
                        from scapy.all import DNS
                        if DNS in packet and getattr(packet[DNS], "qr", 0) == 1:
                            qname = ""
                            if getattr(packet[DNS], "qd", None) is not None:
                                qname = str(packet[DNS].qd.qname).rstrip(".").lower()
                            answers = [packet[DNS].an[i] for i in range(getattr(packet[DNS], "ancount", 0))]
                            ttls = [getattr(rr, "ttl", 300) for rr in answers] or [300]
                            min_ttl = min(ttls) if ttls else 300
                            for rr in answers:
                                if getattr(rr, "type", None) == 1:
                                    domain = qname if qname else str(rr.rrname).rstrip(".").lower()
                                    DIAG.observe_dns(domain, str(rr.rdata), min_ttl, time.time())
                    except Exception:
                        pass
                else:
                    return
                local_ip = STATE["local_ip"]
                if ip.src == local_ip:
                    outgoing, local_port, remote_ip, remote_port = True, sport, ip.dst, dport
                elif ip.dst == local_ip:
                    outgoing, local_port, remote_ip, remote_port = False, dport, ip.src, sport
                else:
                    return
                handle_npcap_packet(local_ip, proto, local_port, remote_ip, remote_port, outgoing,
                                    payload or len(bytes(packet)), flags)
                if proto == 6 and outgoing:
                    try:
                        import sys
                        sys.path.insert(0, str(ROOT / "scripts"))
                        from names import clienthello_names
                        raw = bytes(packet[TCP].payload) if (TCP in packet) else b""
                        if raw:
                            names = clienthello_names(raw)
                            if names:
                                key = ownership_key(proto, local_ip, local_port, remote_ip, remote_port)
                                DIAG.observe_tls_sni(key, names[0])
                    except Exception:
                        pass
            NPCAP_SNIFFER = AsyncSniffer(iface=iface, filter=f"host {STATE['local_ip']}",
                                         prn=packet, store=False)
            NPCAP_SNIFFER.start()
        except Exception as exc:
            COLLECTOR_STATUS["npcap"]["state"] = "РѕС€РёР±РєР°"
            COLLECTOR_STATUS["npcap"]["detail"] = str(exc)
            DIAG.log("collector_error", "РћС€РёР±РєР° Р·Р°С…РІР°С‚Р° Npcap", {"error": str(exc)})
    t = threading.Thread(target=run, daemon=True, name="npcap")
    t.start()
    THREADS.append(t)


def stop_collectors():
    global ETW_PROCESS, NPCAP_SNIFFER, THREADS
    if NPCAP_SNIFFER is not None:
        try:
            NPCAP_SNIFFER.stop()
        except Exception:
            pass
    NPCAP_SNIFFER = None
    if ETW_PROCESS and ETW_PROCESS.poll() is None:
        ETW_PROCESS.terminate()
        try:
            ETW_PROCESS.wait(timeout=3)
        except subprocess.TimeoutExpired:
            ETW_PROCESS.kill()
            ETW_PROCESS.wait(timeout=3)
    ETW_PROCESS = None
    for thread in THREADS:
        if thread is not threading.current_thread():
            thread.join(timeout=2)
    THREADS = []
    COLLECTOR_STATUS["etw"]["state"] = "РѕСЃС‚Р°РЅРѕРІР»РµРЅ"
    COLLECTOR_STATUS["npcap"]["state"] = "РѕСЃС‚Р°РЅРѕРІР»РµРЅ"


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(APP, host="127.0.0.1", port=8765, log_level="info")
