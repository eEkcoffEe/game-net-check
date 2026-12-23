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
Action<long, string, string, int, string, int, int, int> emit = (time, tcpOrUdp, proc, pid, localIp, localPort, remotePort, bytesSent) => { };
source.Kernel.TcpIpConnect += data => Emit("tcp", data.ProcessID, data.saddr.ToString(), data.sport, data.daddr.ToString(), data.dport, data.size, 0, data.TimeStampRelativeMSec);
source.Kernel.TcpIpSend += data => Emit("tcp", data.ProcessID, data.saddr.ToString(), data.sport, data.daddr.ToString(), data.dport, data.size, 0, data.TimeStampRelativeMSec);
source.Kernel.TcpIpRecv += data => Emit("tcp", data.ProcessID, data.daddr.ToString(), data.dport, data.saddr.ToString(), data.sport, data.size, 0, data.TimeStampRelativeMSec);
source.Kernel.TcpIpDisconnect += data => Emit("tcp", data.ProcessID, data.saddr.ToString(), data.sport, data.daddr.ToString(), data.dport, data.size, 4, data.TimeStampRelativeMSec);
source.Kernel.UdpIpSend += data => Emit("udp", data.ProcessID, data.saddr.ToString(), data.sport, data.daddr.ToString(), data.dport, data.size, 0, data.TimeStampRelativeMSec);
source.Kernel.UdpIpRecv += data => Emit("udp", data.ProcessID, data.daddr.ToString(), data.dport, data.saddr.ToString(), data.sport, data.size, 0, data.TimeStampRelativeMSec);

source.Process();

static void Emit(string protocol, int pid, string localIp, int localPort, string remoteIp, int remotePort, int bytesSent, int flags, double relativeSeconds)
{
    var name = "";
    try { name = System.Diagnostics.Process.GetProcessById(pid).ProcessName + ".exe"; } catch { }
    var result = new
    {
        protocol = protocol == "tcp" ? 6 : 17,
        pid,
        process = name,
        local_ip = localIp,
        local_port = localPort,
        remote_ip = remoteIp,
        remote_port = remotePort,
        bytes = bytesSent,
        flags,
        time = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0 + relativeSeconds / 1000.0
    };
    Console.WriteLine(JsonSerializer.Serialize(result));
}
