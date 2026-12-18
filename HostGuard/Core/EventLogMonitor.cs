using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using HostGuard.Core.Native;

namespace HostGuard.Core
{
    public sealed class SecurityEvent
    {
        public DateTime Time { get; init; }
        public string Log { get; init; } = "";
        public int EventId { get; init; }
        public string Summary { get; init; } = "";
        public Severity Risk { get; init; }
        public string TimeText => Time.ToString("yyyy-MM-dd HH:mm:ss");
    }

    /// <summary>
    /// Watches Windows event logs in real time: failed logins (brute force), RDP logins, new users/admins,
    /// new services, cleared logs, Defender detections/tampering and suspicious PowerShell script blocks.
    /// </summary>
    public sealed class EventLogMonitor : IDisposable
    {
        private readonly Action<Finding> _submit;
        private readonly Action<SecurityEvent> _record;
        private readonly List<EventLogWatcher> _watchers = new();
        private readonly Dictionary<string, List<DateTime>> _failures = new();
        private readonly object _gate = new();
        public List<string> ActiveLogs { get; } = new();
        public List<string> FailedLogs { get; } = new();

        private static string StatePath => Path.Combine(Settings.DataDir, "eventlog_state.json");

        private static readonly (string log, string xpath)[] Subscriptions =
        {
            ("Security", "*[System[(EventID=4625 or EventID=4624 or EventID=4720 or EventID=4732 or EventID=4728 or EventID=4756 or EventID=1102)]]"),
            ("System", "*[System[(EventID=7045 or EventID=104)]]"),
            ("Microsoft-Windows-Windows Defender/Operational", "*[System[(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012)]]"),
            ("Microsoft-Windows-PowerShell/Operational", "*[System[(EventID=4104)]]"),
        };

        public EventLogMonitor(Action<Finding> submit, Action<SecurityEvent> record)
        {
            _submit = submit;
            _record = record;
        }

        public void Start()
        {
            var lastCheck = LoadLastCheck();
            foreach (var (log, xpath) in Subscriptions)
            {
                try
                {
                    // 1) catch up on what happened while HostGuard was not running (max 24h)
                    var since = DateTime.Now - lastCheck;
                    var ms = (long)Math.Min(since.TotalMilliseconds, TimeSpan.FromHours(24).TotalMilliseconds);
                    if (ms > 1000)
                    {
                        var hist = xpath.Insert(xpath.Length - 2, $" and TimeCreated[timediff(@SystemTime) <= {ms}]");
                        using var reader = new EventLogReader(new EventLogQuery(log, PathType.LogName, hist));
                        int n = 0;
                        for (EventRecord? r = reader.ReadEvent(); r != null && n < 5000; r = reader.ReadEvent(), n++)
                            using (r) Handle(log, r);
                    }

                    // 2) live subscription
                    var w = new EventLogWatcher(new EventLogQuery(log, PathType.LogName, xpath));
                    w.EventRecordWritten += (_, e) =>
                    {
                        if (e.EventRecord == null) return;
                        try { using (e.EventRecord) Handle(log, e.EventRecord); } catch { }
                    };
                    w.Enabled = true;
                    _watchers.Add(w);
                    ActiveLogs.Add(log);
                }
                catch { FailedLogs.Add(log); }
            }
            SaveLastCheck();
        }

        public void SaveLastCheck()
        {
            try { File.WriteAllText(StatePath, JsonSerializer.Serialize(DateTime.Now)); } catch { }
        }

        private static DateTime LoadLastCheck()
        {
            try { if (File.Exists(StatePath)) return JsonSerializer.Deserialize<DateTime>(File.ReadAllText(StatePath)); } catch { }
            return DateTime.Now.AddHours(-24);
        }

        private static Dictionary<string, string> Data(EventRecord r)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                var x = XElement.Parse(r.ToXml());
                XNamespace ns = x.Name.Namespace;
                var ed = x.Element(ns + "EventData");
                if (ed == null) return d;
                int i = 0;
                foreach (var el in ed.Elements(ns + "Data"))
                {
                    var name = (string?)el.Attribute("Name") ?? $"Param{++i}";
                    d[name] = el.Value;
                }
            }
            catch { }
            return d;
        }

        private static string G(Dictionary<string, string> d, string k) => d.TryGetValue(k, out var v) ? v : "";

        private void Emit(string log, EventRecord r, Severity sev, string title, string why, string key, string? path = null, string? ip = null, int? pid = null)
        {
            var time = r.TimeCreated ?? DateTime.Now;
            _record(new SecurityEvent { Time = time, Log = log.Split('/')[0].Replace("Microsoft-Windows-", ""), EventId = r.Id, Summary = title, Risk = sev });
            _submit(new Finding
            {
                Time = time, Severity = sev, Category = "EventLog", Title = title,
                Description = $"{why}\n\nLog: {log}\nEvent ID: {r.Id}\nTime: {time:yyyy-MM-dd HH:mm:ss}",
                FilePath = path, RemoteAddress = ip, ProcessId = pid, Key = key
            });
        }

        private void Handle(string log, EventRecord r)
        {
            var d = Data(r);
            var t = r.TimeCreated ?? DateTime.Now;
            switch (log, r.Id)
            {
                case ("Security", 4625):
                {
                    var user = G(d, "TargetUserName");
                    var ip = G(d, "IpAddress");
                    var src = string.IsNullOrEmpty(ip) || ip == "-" ? "local" : ip;
                    int count;
                    lock (_gate)
                    {
                        if (!_failures.TryGetValue(src, out var l)) _failures[src] = l = new List<DateTime>();
                        l.Add(t);
                        l.RemoveAll(x => x < t.AddMinutes(-10));
                        count = l.Count;
                    }
                    _record(new SecurityEvent { Time = t, Log = "Security", EventId = 4625, Summary = $"Failed login for '{user}' from {src}", Risk = Severity.Info });
                    if (count >= 5)
                    {
                        bool external = IpTables.IsExternal(src);
                        Emit(log, r, Severity.Critical, $"Password guessing attack: {count} failed logins from {src}",
                            $"{count} failed login attempts in 10 minutes from {src} (last user tried: '{user}').\n" +
                            (external ? "The source is on the INTERNET - your PC is exposed (RDP/SMB open?). Block this IP and disable Remote Desktop if you don't use it."
                                      : "Someone (or something) on this PC/network is guessing passwords."),
                            $"evt|bruteforce|{src}|{t:yyyyMMddHH}", ip: external ? src : null);
                    }
                    break;
                }
                case ("Security", 4624):
                {
                    var type = G(d, "LogonType");
                    var ip = G(d, "IpAddress");
                    var user = G(d, "TargetUserName");
                    if (type == "10")
                        Emit(log, r, Severity.Suspicious, $"Remote Desktop login: {user} from {ip}",
                            $"User '{user}' logged in to this PC via Remote Desktop from {ip}. If this was not you, change the password and disable Remote Desktop.",
                            $"evt|rdp|{user}|{ip}", ip: ip);
                    else if (type == "3" && IpTables.IsExternal(ip))
                        Emit(log, r, Severity.Critical, $"Network login from the internet: {user} from {ip}",
                            $"User '{user}' logged in over the network from internet address {ip}. This should almost never happen on a home PC.",
                            $"evt|netlogon|{user}|{ip}", ip: ip);
                    break;
                }
                case ("Security", 4720):
                    Emit(log, r, Severity.Critical, $"New user account created: {G(d, "TargetUserName")}",
                        $"Account '{G(d, "TargetUserName")}' was created by '{G(d, "SubjectUserName")}'. Attackers create hidden accounts to keep access.",
                        $"evt|newuser|{G(d, "TargetUserName")}");
                    break;
                case ("Security", 4732):
                case ("Security", 4728):
                case ("Security", 4756):
                {
                    var group = G(d, "TargetUserName");
                    var sid = G(d, "TargetSid");
                    bool admin = sid == "S-1-5-32-544" || group.Contains("Admin", StringComparison.OrdinalIgnoreCase) || group.Contains("Yönetici", StringComparison.OrdinalIgnoreCase);
                    var member = G(d, "MemberName");
                    if (member == "-" || member.Length == 0) member = G(d, "MemberSid");
                    Emit(log, r, admin ? Severity.Critical : Severity.Info, $"User added to group '{group}'",
                        $"'{member}' was added to group '{group}' by '{G(d, "SubjectUserName")}'." + (admin ? " This gives full control of the PC." : ""),
                        $"evt|group|{group}|{member}");
                    break;
                }
                case ("Security", 1102):
                case ("System", 104):
                    Emit(log, r, Severity.Critical, $"Event log was cleared ({log})",
                        "Someone cleared a Windows event log. Attackers do this to hide their tracks.",
                        $"evt|cleared|{log}|{t:yyyyMMddHHmm}");
                    break;
                case ("System", 7045):
                {
                    var name = G(d, "ServiceName");
                    var image = G(d, "ImagePath");
                    var target = PersistenceScanner.ExtractPath(image);
                    var (signed, signer) = Authenticode.Check(target);
                    bool scripty = Regex.IsMatch(image, @"(?i)(powershell|cmd(\.exe)?\s*/c|mshta|wscript|cscript|rundll32|%comspec%|-enc\s|http)");
                    bool userDir = FileAnalyzer.IsUserWritableLocation(target);
                    var sev = scripty || (userDir && !signed) ? Severity.Critical : signed ? Severity.Info : Severity.Suspicious;
                    Emit(log, r, sev, $"New service installed: {name}",
                        $"A new Windows service was installed.\nName: {name}\nCommand: {image}\nStart type: {G(d, "StartType")}\nAccount: {G(d, "AccountName")}\nSigned: {(signed ? signer : "NO")}" +
                        (scripty ? "\n\nThe service runs a shell/script - a common technique of attack tools (e.g. PsExec, Metasploit)." : ""),
                        $"evt|service|{name}|{image}", path: target);
                    break;
                }
                case ("Microsoft-Windows-Windows Defender/Operational", 1116):
                case ("Microsoft-Windows-Windows Defender/Operational", 1117):
                {
                    var threat = G(d, "Threat Name");
                    var path = G(d, "Path");
                    var action = G(d, "Action Name");
                    Emit(log, r, Severity.Critical, $"Defender detected malware: {threat}",
                        $"Microsoft Defender found '{threat}'.\nFile: {path}\nAction: {(string.IsNullOrEmpty(action) ? "pending" : action)}\nSeverity: {G(d, "Severity Name")}",
                        $"evt|defender|{threat}|{path}");
                    break;
                }
                case ("Microsoft-Windows-Windows Defender/Operational", 5001):
                case ("Microsoft-Windows-Windows Defender/Operational", 5010):
                case ("Microsoft-Windows-Windows Defender/Operational", 5012):
                    Emit(log, r, Severity.Critical, "Defender protection was turned off",
                        "Real-time protection or scanning of Microsoft Defender was disabled. Malware often does this first. Turn it back on in Windows Security unless you did this yourself.",
                        $"evt|defoff|{r.Id}|{t:yyyyMMddHH}");
                    break;
                case ("Microsoft-Windows-Windows Defender/Operational", 5007):
                {
                    var nv = G(d, "New Value");
                    if (nv.Contains("Exclusions", StringComparison.OrdinalIgnoreCase))
                        Emit(log, r, Severity.Critical, "Defender exclusion added",
                            $"An exclusion was added to Microsoft Defender: {nv}\nMalware adds exclusions so it is never scanned.",
                            $"evt|defexcl|{nv}");
                    break;
                }
                case ("Microsoft-Windows-PowerShell/Operational", 4104):
                {
                    var text = G(d, "ScriptBlockText");
                    if (string.IsNullOrEmpty(text)) break;
                    var hits = ProcessScanner.CommandRules.Where(x => x.rx.IsMatch(text)).ToList();
                    bool warned = r.Level == 3; // PowerShell itself flags suspicious script blocks as Warning
                    if (hits.Count == 0 && !warned) break;
                    var sev = hits.Any(h => h.sev == Severity.Critical) ? Severity.Critical : Severity.Suspicious;
                    var snippet = text.Length > 700 ? text[..700] + " ..." : text;
                    Emit(log, r, sev, "Suspicious PowerShell script executed",
                        (hits.Count > 0 ? string.Join("\n", hits.Select(h => "• " + h.why)) : "• PowerShell flagged this script block as suspicious") +
                        $"\n\nScript:\n{snippet}\n\nPowerShell PID: {r.ProcessId}",
                        $"evt|ps|{Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)))[..16]}",
                        pid: r.ProcessId);
                    break;
                }
            }
        }

        public void Dispose()
        {
            foreach (var w in _watchers) { try { w.Enabled = false; w.Dispose(); } catch { } }
            _watchers.Clear();
            SaveLastCheck();
        }
    }
}
