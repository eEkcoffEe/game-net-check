let snapshot = { connections: [], candidates: [], events: [], stats: {}, collectors: {} };

const $ = (selector) => document.querySelector(selector);

async function api(path, options) {
    const response = await fetch(path, options);
    if (!response.ok) {
        const text = await response.text();
        throw new Error(`${response.status} ${response.statusText}${text ? `: ${text}` : ""}`);
    }
    return response.headers.get("content-type")?.includes("json")
        ? response.json()
        : response.text();
}

function showLoadError(message) {
    const element = $("#load-error");
    if (element) {
        element.textContent = `Ошибка загрузки данных: ${message}`;
    }
}

function clearLoadError() {
    const element = $("#load-error");
    if (element) {
        element.textContent = "";
    }
}

async function loadProcesses() {
    const processes = await api("/api/processes");
    const select = $("#process");
    select.replaceChildren(new Option("Выберите процесс", ""));
    processes.forEach((process) => {
        select.add(new Option(`${process.name} (${process.pid})`, process.name));
    });
}

async function loadLocalIps() {
    const result = await api("/api/local-ips");
    const select = $("#ip");
    select.replaceChildren();
    (result.ips || []).forEach((ip) => select.add(new Option(ip, ip)));
}

async function refresh() {
    try {
        snapshot = await api("/api/status");
        clearLoadError();
        render();
    } catch (error) {
        showLoadError(`GET /api/status: ${error.message}`);
    }
}

async function init() {
    const results = await Promise.allSettled([loadProcesses(), loadLocalIps(), refresh()]);
    results.forEach((result, index) => {
        if (result.status === "fulfilled") {
            return;
        }
        const paths = ["GET /api/processes", "GET /api/local-ips", "GET /api/status"];
        showLoadError(`${paths[index]}: ${result.reason.message}`);
    });
}

function esc(value) {
    return String(value ?? "").replace(/[&<>"']/g, (character) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
    })[character]);
}

function fmt(value) {
    const date = new Date((value || 0) * 1000);
    return value ? date.toLocaleTimeString() : "";
}

function isPublicIpv4(ip) {
    const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/32$/.exec(String(ip));
    if (!match) return false;
    const octets = match.slice(1, 5).map(Number);
    if (octets.some((value) => value < 0 || value > 255)) return false;
    const [a, b, c, d] = octets;
    if (a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) || (a === 198 && b === 18) || (a === 100 && b >= 64 && b <= 127) ||
        a >= 224) return false;
    return true;
}

function candidateIp(candidate) {
    const ip = candidate.ip || candidate.value;
    return /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/32$/.test(ip) ? ip : null;
}

function candidateDomains(candidate) {
    const source = candidate.domain_source || "";
    const domain = candidate.domain || "";
    if (source !== "DNS" && source !== "TLS SNI") return [];
    if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(domain)) return [];
    return [domain];
}

function render() {
    const tableWrap = $(".tablewrap");
    const tableScroll = tableWrap ? { top: tableWrap.scrollTop, left: tableWrap.scrollLeft } : null;
    syncControls();
    const stats = snapshot.stats || {};
    ["total", "tcp", "udp", "problems", "proxy"].forEach((key) => {
        $("#" + key).textContent = stats[key] || 0;
    });

    const query = ($("#search").value || "").toLowerCase();
    const filter = $("#filter").value;
    const rows = (snapshot.connections || []).filter((connection) => {
        if (filter === "problem" && !connection.needs_attention) return false;
        if (filter === "proxy" && !connection.candidate) return false;
        if (filter === "tcp" && connection.protocol !== "TCP") return false;
        if (filter === "udp" && connection.protocol !== "UDP") return false;
        return !query ||
            (connection.remote_ip || "").includes(query) ||
            (connection.domain || "").toLowerCase().includes(query);
    });

    $("#rows").innerHTML = rows.map((connection) => `
        <tr class="${connection.needs_attention ? "problem" : ""}">
            <td>${esc(connection.process)}</td><td>${esc(connection.pid)}</td><td>${esc(connection.protocol)}</td>
            <td>${esc(connection.domain || "—")}<br><small>${esc(connection.domain_source || "")}</small></td>
            <td>${esc(connection.remote_ip)}</td><td>${esc(connection.remote_port)}</td><td>${esc(connection.local_port)}</td>
            <td>${esc(connection.sent_packets)}</td><td>${esc(connection.recv_packets)}</td>
            <td>${Math.round((connection.reply_ratio || 0) * 100)}</td>
            <td>${esc(connection.sent_bytes)} / ${esc(connection.recv_bytes)}</td><td>${fmt(connection.last_reply)}</td>
            <td>${esc(connection.status)}</td><td>${esc(connection.finding)}</td><td>${esc(connection.recommendation)}</td>
        </tr>`).join("");

    $("#candidates").innerHTML = (snapshot.candidates || []).map((candidate) => {
        const ip = candidateIp(candidate) || candidate.value || "—";
        const domain = candidate.domain || "—";
        const source = candidate.domain_source || "—";
        return `<div><b>${esc(ip)}</b> · домен: ${esc(domain)}<br><small>источник: ${esc(source)} · причина: ${esc(candidate.reason)}<br><small>${esc(candidate.recommendation)} · соединений: ${(candidate.connections || []).length}</small></small></div>`;
    }).join("") || "Нет кандидатов";

    $("#events").innerHTML = (snapshot.events || []).map((event) =>
        `<div class="event">${fmt(event.time)} [${esc(event.kind)}] ${esc(event.message)}</div>`
    ).join("");

    const collectors = snapshot.collectors || {};
    const duration = snapshot.duration || 0;
    const npcapInterface = collectors.npcap?.detail?.startsWith("Npcap-захват получен:")
        ? ` · ${collectors.npcap.detail}`
        : "";
    $("#status").textContent =
        `ETW: ${collectors.etw?.state || "—"} · Npcap: ${collectors.npcap?.state || "—"}${npcapInterface} · ` +
        `${String(Math.floor(duration / 60)).padStart(2, "0")}:${String(duration % 60).padStart(2, "0")}`;
    if (tableWrap && tableScroll) {
        tableWrap.scrollTop = tableScroll.top;
        tableWrap.scrollLeft = tableScroll.left;
    }
}

function syncControls() {
    const running = snapshot.running === true;
    $("#process").disabled = running;
    $("#manual").disabled = running;
    $("#ip").disabled = running;
    $("#start").disabled = running;
    $("#stop").disabled = !running;
}

function bindEvents() {
    $("#start").onclick = async () => {
        let process = $("#process").value;
        const manual = $("#manual").value.trim();
        let pid = null;
        if (/^\d+$/.test(manual)) {
            pid = Number(manual);
        } else if (manual) {
            process = manual;
        }
        try {
            await api("/api/start", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ process, pid, local_ip: $("#ip").value }),
            });
            await refresh();
        } catch (error) {
            showLoadError(error.message);
        }
    };
    $("#stop").onclick = () => api("/api/stop", { method: "POST" }).then(refresh).catch((error) => showLoadError(error.message));
    $("#clear").onclick = () => api("/api/clear", { method: "POST" }).then(refresh).catch((error) => showLoadError(error.message));
    $("#theme").onclick = () => document.body.classList.toggle("dark");
    $("#filter").onchange = render;
    $("#search").oninput = render;

    function uniqueLines(values) {
        return [...new Set(values.filter((value) => String(value).trim() !== ""))];
    }

    function copyToClipboard(text) {
        if (navigator.clipboard && window.isSecureContext) {
            return navigator.clipboard.writeText(text);
        }
        return new Promise((resolve, reject) => {
            const textarea = document.createElement("textarea");
            textarea.value = text;
            textarea.setAttribute("readonly", "");
            textarea.style.position = "fixed";
            textarea.style.left = "-9999px";
            document.body.appendChild(textarea);
            textarea.select();
            try {
                const ok = document.execCommand("copy");
                document.body.removeChild(textarea);
                ok ? resolve() : reject(new Error("execCommand copy failed"));
            } catch (error) {
                document.body.removeChild(textarea);
                reject(error);
            }
        });
    }

    function showCopyToast(message) {
        let toast = $("#copy-toast");
        if (!toast) {
            toast = document.createElement("div");
            toast.id = "copy-toast";
            toast.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:9999;background:#111827;color:white;padding:10px 14px;border-radius:8px;font-size:13px;box-shadow:0 4px 12px rgba(0,0,0,.25)";
            document.body.appendChild(toast);
        }
        toast.textContent = message;
        toast.style.display = "block";
        clearTimeout(showCopyToast.timer);
        showCopyToast.timer = setTimeout(() => { toast.style.display = "none"; }, 2500);
    }

    async function copyWithToast(values, kind) {
        const lines = uniqueLines(values);
        if (!lines.length) {
            showCopyToast(kind === "ip" ? "Нет IP для копирования" : "Нет доменов для копирования");
            return;
        }
        try {
            await copyToClipboard(lines.join("\n"));
            showCopyToast(kind === "ip" ? `Скопировано IP: ${lines.length}` : `Скопировано доменов: ${lines.length}`);
        } catch (error) {
            showCopyToast("Не удалось скопировать: " + error.message);
        }
    }

    $("#copyIP").onclick = () => copyWithToast((snapshot.candidates || [])
        .map((candidate) => candidateIp(candidate))
        .filter((ip) => isPublicIpv4(ip)), "ip");
    $("#copyDomains").onclick = () => copyWithToast((snapshot.candidates || [])
        .map((candidate) => candidateDomains(candidate))
        .reduce((all, values) => all.concat(values), []), "domains");
    $("#download").onclick = () => {
        const lines = uniqueLines((snapshot.candidates || [])
            .map((candidate) => candidateIp(candidate))
            .filter((ip) => isPublicIpv4(ip))
            .map((ip) => ip + "/32")
            .concat((snapshot.candidates || [])
                .map((candidate) => candidateDomains(candidate))
                .reduce((all, values) => all.concat(values), [])));
        const blob = new Blob([lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "podkop-candidates.txt";
        link.click();
        URL.revokeObjectURL(url);
    };
}

function boot() {
    bindEvents();
    init();
    window.setInterval(refresh, 1000);
}

if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
} else {
    boot();
}
