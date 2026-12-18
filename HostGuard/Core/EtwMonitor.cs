using System;
using System.Collections.Concurrent;
using System.IO;
using System.Threading;
using HostGuard.Core.Native;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;

namespace HostGuard.Core
{
    /// <summary>
    /// Real-time kernel events via ETW: every process start and every outgoing TCP connection,
    /// including ones that live for less than a second (which polling would miss).
    /// </summary>
    public sealed class EtwMonitor : IDisposable
    {
        private const string SessionName = "HostGuard-Kernel";
        private TraceEventSession? _session;
        private Thread? _thread;
        private readonly ConcurrentDictionary<int, string> _names = new();

        public event Action<ProcessInfo>? ProcessStarted;
        public event Action<ConnectionInfo>? Connected;

        public bool Active { get; private set; }
        public string Error { get; private set; } = "";
        public long ProcessEvents;
        public long ConnectEvents;

        public void Start()
        {
            try
            {
                if (!(TraceEventSession.IsElevated() ?? false)) { Error = "Needs administrator rights."; return; }
                _session = new TraceEventSession(SessionName) { StopOnDispose = true };
                _session.EnableKernelProvider(KernelTraceEventParser.Keywords.Process | KernelTraceEventParser.Keywords.NetworkTCPIP);

                var k = _session.Source.Kernel;
                k.ProcessStart += OnProcessStart;
                k.ProcessStop += d => _names.TryRemove(d.ProcessID, out _);
                k.TcpIpConnect += d => OnConnect(d.ProcessID, d.daddr.ToString(), d.dport, d.saddr.ToString(), d.sport, "TCP");
                k.TcpIpConnectIPV6 += d => OnConnect(d.ProcessID, d.daddr.ToString(), d.dport, d.saddr.ToString(), d.sport, "TCPv6");

                _thread = new Thread(() =>
                {
                    try { _session.Source.Process(); }
                    catch (Exception ex) { Error = ex.Message; }
                    Active = false;
                }) { IsBackground = true, Name = "HostGuard ETW" };
                _thread.Start();
                Active = true;
            }
            catch (Exception ex)
            {
                Error = ex.Message;
                Active = false;
            }
        }

        private string NameOf(int pid)
        {
            if (_names.TryGetValue(pid, out var n)) return n;
            var p = ProcessPath.Get(pid);
            if (p == null) return "";
            n = Path.GetFileName(p);
            _names[pid] = n;
            return n;
        }

        private void OnProcessStart(ProcessTraceData d)
        {
            Interlocked.Increment(ref ProcessEvents);
            try
            {
                var path = ProcessPath.Get(d.ProcessID);
                var name = path != null ? Path.GetFileName(path) : d.ImageFileName;
                _names[d.ProcessID] = name;
                var info = new ProcessInfo
                {
                    Pid = d.ProcessID,
                    ParentPid = d.ParentID,
                    Name = name,
                    Path = path,
                    CommandLine = d.CommandLine,
                    ParentName = NameOf(d.ParentID)
                };
                ProcessStarted?.Invoke(info);
            }
            catch { }
        }

        private void OnConnect(int pid, string remote, int rport, string local, int lport, string proto)
        {
            Interlocked.Increment(ref ConnectEvents);
            try
            {
                if (!IpTables.IsExternal(remote)) return;
                var path = ProcessPath.Get(pid);
                Connected?.Invoke(new ConnectionInfo
                {
                    Protocol = proto, Pid = pid, RemoteAddress = remote, RemotePort = rport,
                    LocalAddress = local, LocalPort = lport, State = "ESTABLISHED",
                    ProcessName = path != null ? Path.GetFileName(path) : NameOf(pid),
                    ProcessPath = path, IsExternal = true
                });
            }
            catch { }
        }

        public void Dispose()
        {
            try { _session?.Stop(); } catch { }
            try { _session?.Dispose(); } catch { }
            _session = null;
            Active = false;
        }
    }
}
