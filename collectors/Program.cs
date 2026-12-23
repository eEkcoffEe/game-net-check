using System.Text.Json;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

var sessionName = "GameNetCheck-Live";
using var session = new TraceEventSession(sessionName);
Console.CancelKeyPress += (_, e) => { e.Cancel = true; session.Stop(); };

session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
using var source = session.Source;
source.Kernel.TcpIpConnect += data => Emit("tcp", "connect", "outbound", data.ProcessID, data.saddr.ToString(), data.sport, data.daddr.ToString(), data.dport, data.size, 0, data.TimeStamp);
source.Kernel.TcpIpSend += data => Emit("tcp", "tcp", "outbound", data.ProcessID, data.saddr.ToString(), data.sport, data.daddr.ToString(), data.dport, data.size, 0, data.TimeStamp);
source.Kernel.TcpIpRecv += data => Emit("tcp", "tcp", "inbound", data.ProcessID, data.daddr.ToString(), data.dport, data.saddr.ToString(), data.sport, data.size, 0, data.TimeStamp);
source.Kernel.TcpIpDisconnect += data => Emit("tcp", "disconnect", "outbound", data.ProcessID, data.saddr.ToString(), data.sport, data.daddr.ToString(), data.dport, data.size, 0, data.TimeStamp);
source.Kernel.UdpIpSend += data => Emit("udp", "udp", "outbound", data.ProcessID, data.saddr.ToString(), data.sport, data.daddr.ToString(), data.dport, data.size, 0, data.TimeStamp);
source.Kernel.UdpIpRecv += data => Emit("udp", "udp", "inbound", data.ProcessID, data.daddr.ToString(), data.dport, data.saddr.ToString(), data.sport, data.size, 0, data.TimeStamp);

source.Process();

static void Emit(string protocol, string eventType, string direction, int pid, string localIp, int localPort, string remoteIp, int remotePort, int bytesSent, int flags, DateTime timestamp)
{
    var name = "";
    try { name = System.Diagnostics.Process.GetProcessById(pid).ProcessName + ".exe"; } catch { }
    var result = new
    {
        protocol = protocol == "tcp" ? 6 : 17,
        event_type = eventType,
        direction,
        pid,
        process = name,
        local_ip = localIp,
        local_port = localPort,
        remote_ip = remoteIp,
        remote_port = remotePort,
        bytes = bytesSent,
        flags,
        time = new DateTimeOffset(timestamp.ToUniversalTime()).ToUnixTimeMilliseconds() / 1000.0
    };
    Console.WriteLine(JsonSerializer.Serialize(result));
}
