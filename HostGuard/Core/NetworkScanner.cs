using System;
using System.Collections.Generic;
using System.Diagnostics;
using HostGuard.Core.Native;

namespace HostGuard.Core
{
    public sealed class NetworkScanner
    {
        // Ports commonly used by RATs / backdoors / C2 frameworks / IRC bots.
        private static readonly HashSet<int> BadPorts = new()
        {
            4444, 4445, 1337, 31337, 6666, 6667, 6668, 6669, 5555, 12345, 27374, 20000, 9001, 9030, 1604, 3460, 8808, 7777
        };

        public List<ConnectionInfo> Snapshot(IReadOnlyDictionary<int, ProcessInfo> processes)
        {
            var list = IpTables.GetAll();
            foreach (var c in list)
            {
                if (processes.TryGetValue(c.Pid, out var p)) { c.ProcessName = p.Name; c.ProcessPath = p.Path; }
                else
                {
                    try { using var pr = Process.GetProcessById(c.Pid); c.ProcessName = pr.ProcessName + ".exe"; } catch { c.ProcessName = c.Pid == 4 ? "System" : "?"; }
                }
                c.IsExternal = IpTables.IsExternal(c.RemoteAddress);
            }
            return list;
        }

        public List<Finding> Analyze(ConnectionInfo c, ProcessInfo? proc)
        {
            var findings = new List<Finding>();
            var notes = new List<string>();
            var worst = Severity.Info;
            void Add(Severity s, string title, string why, string key)
            {
                notes.Add(why);
                if (s > worst) worst = s;
                findings.Add(new Finding
                {
                    Severity = s, Category = "Network", Title = title,
                    Description = $"{why}\n\nProcess: {c.ProcessName} (PID {c.Pid})\nPath: {c.ProcessPath}\n" +
                                  $"Local: {c.LocalAddress}:{c.LocalPort}\nRemote: {c.RemoteAddress}:{c.RemotePort}\nState: {c.State}" +
                                  (string.IsNullOrEmpty(c.Reputation) ? "" : $"\nReputation: {c.Reputation}"),
                    FilePath = c.ProcessPath, ProcessId = c.Pid, RemoteAddress = c.RemoteAddress, Key = key
                });
            }

            bool listening = c.State == "LISTEN";
            bool external = c.IsExternal;

            if (external && (BadPorts.Contains(c.RemotePort)))
                Add(Severity.Critical, $"Connection to backdoor port {c.RemotePort}", $"{c.ProcessName} is connected to {c.RemoteAddress}:{c.RemotePort}, a port commonly used by remote-access trojans.", $"net|{c.ProcessName}|badport|{c.RemoteAddress}:{c.RemotePort}");

            if (listening && BadPorts.Contains(c.LocalPort))
                Add(Severity.Critical, $"Listening on backdoor port {c.LocalPort}", $"{c.ProcessName} is accepting connections on port {c.LocalPort}, often used by backdoors.", $"net|{c.ProcessName}|listenbad|{c.LocalPort}");

            if (proc != null && external && c.State == "ESTABLISHED")
            {
                if (!proc.Signed && FileAnalyzer.IsUserWritableLocation(proc.Path))
                    Add(Severity.Critical, $"Unsigned program from user folder talks to internet: {c.ProcessName}",
                        "An unsigned program running from Temp/AppData/Downloads has an internet connection. This is how many trojans and info-stealers send data out.",
                        $"net|{proc.Path}|unsigned-out|{c.RemoteAddress}");
                else if (!proc.Signed && !string.IsNullOrEmpty(proc.Path))
                    Add(Severity.Info, $"Unsigned program online: {c.ProcessName}", "An unsigned program has an internet connection.", $"net|{proc.Path}|unsigned-online");

                if (proc.Name.Equals("powershell.exe", StringComparison.OrdinalIgnoreCase) || proc.Name.Equals("mshta.exe", StringComparison.OrdinalIgnoreCase) ||
                    proc.Name.Equals("wscript.exe", StringComparison.OrdinalIgnoreCase) || proc.Name.Equals("cscript.exe", StringComparison.OrdinalIgnoreCase) ||
                    proc.Name.Equals("rundll32.exe", StringComparison.OrdinalIgnoreCase) || proc.Name.Equals("regsvr32.exe", StringComparison.OrdinalIgnoreCase))
                    Add(Severity.Suspicious, $"Script host connected to internet: {c.ProcessName}",
                        $"{c.ProcessName} is talking to {c.RemoteAddress}:{c.RemotePort}. Script hosts are often abused to download malware.",
                        $"net|{c.ProcessName}|script-online|{c.RemoteAddress}");
            }

            if (listening && !c.LocalAddress.StartsWith("127.") && c.LocalAddress != "::1" && c.Protocol.StartsWith("TCP"))
                Add(Severity.Info, $"Open port {c.LocalPort} ({c.ProcessName})", $"{c.ProcessName} accepts incoming connections on TCP port {c.LocalPort}.", $"net|listen|{c.ProcessName}|{c.LocalPort}");

            c.Risk = worst;
            c.Notes = string.Join(" | ", notes);
            return findings;
        }

        /// <summary>Adds a finding from IP reputation (AbuseIPDB) if the score is high.</summary>
        public Finding? ReputationFinding(ConnectionInfo c, int score)
        {
            if (score < 25) return null;
            var sev = score >= 75 ? Severity.Critical : Severity.Suspicious;
            if (sev > c.Risk) c.Risk = sev;
            return new Finding
            {
                Severity = sev, Category = "Network",
                Title = $"Connection to reported malicious IP {c.RemoteAddress}",
                Description = $"{c.ProcessName} is connected to {c.RemoteAddress}:{c.RemotePort}.\nAbuseIPDB: {c.Reputation}\n\nPath: {c.ProcessPath}",
                FilePath = c.ProcessPath, ProcessId = c.Pid, RemoteAddress = c.RemoteAddress,
                Key = $"net|rep|{c.ProcessName}|{c.RemoteAddress}"
            };
        }
    }
}
