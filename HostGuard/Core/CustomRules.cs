using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace HostGuard.Core
{
    public enum RuleTarget { Process, Connection, File }
    public enum RuleAction { Alert, Kill, Block, KillAndBlock, Quarantine }

    /// <summary>A user-defined detection rule. Empty fields match anything; all non-empty fields must match.</summary>
    public sealed class CustomRule
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
        public string Name { get; set; } = "New rule";
        public bool Enabled { get; set; } = true;
        [JsonConverter(typeof(JsonStringEnumConverter))] public RuleTarget Target { get; set; } = RuleTarget.Process;
        [JsonConverter(typeof(JsonStringEnumConverter))] public Severity Severity { get; set; } = Severity.Suspicious;
        [JsonConverter(typeof(JsonStringEnumConverter))] public RuleAction Action { get; set; } = RuleAction.Alert;

        /// <summary>Regex on the process / file name (e.g. ^(nc|ncat)\.exe$).</summary>
        public string NameRegex { get; set; } = "";
        public string PathRegex { get; set; } = "";
        public string CommandLineRegex { get; set; } = "";
        public string ParentRegex { get; set; } = "";
        /// <summary>Regex on remote IP (connections).</summary>
        public string RemoteAddressRegex { get; set; } = "";
        /// <summary>Comma separated remote ports, e.g. "4444,5555" (connections).</summary>
        public string RemotePorts { get; set; } = "";
        /// <summary>Only match unsigned programs.</summary>
        public bool UnsignedOnly { get; set; }
        public string Description { get; set; } = "";

        [JsonIgnore] public string Summary => $"{Target} · {Action} · {Severity}";

        private static readonly Dictionary<string, Regex?> Cache = new();

        private static bool M(string pattern, string? value)
        {
            if (string.IsNullOrWhiteSpace(pattern)) return true;
            Regex? rx;
            lock (Cache)
            {
                if (!Cache.TryGetValue(pattern, out rx))
                {
                    try { rx = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200)); }
                    catch { rx = null; }
                    Cache[pattern] = rx;
                }
            }
            if (rx == null) return false;
            try { return rx.IsMatch(value ?? ""); } catch { return false; }
        }

        public bool HasCondition =>
            !string.IsNullOrWhiteSpace(NameRegex) || !string.IsNullOrWhiteSpace(PathRegex) || !string.IsNullOrWhiteSpace(CommandLineRegex) ||
            !string.IsNullOrWhiteSpace(ParentRegex) || !string.IsNullOrWhiteSpace(RemoteAddressRegex) || !string.IsNullOrWhiteSpace(RemotePorts) || UnsignedOnly;

        public static string? ValidateRegex(string pattern)
        {
            if (string.IsNullOrWhiteSpace(pattern)) return null;
            try { _ = new Regex(pattern); return null; } catch (Exception ex) { return ex.Message; }
        }

        public bool Matches(ProcessInfo p) =>
            Target == RuleTarget.Process && HasCondition &&
            M(NameRegex, p.Name) && M(PathRegex, p.Path) && M(CommandLineRegex, p.CommandLine) && M(ParentRegex, p.ParentName) &&
            (!UnsignedOnly || !p.Signed);

        public bool Matches(ConnectionInfo c, ProcessInfo? p)
        {
            if (Target != RuleTarget.Connection || !HasCondition) return false;
            if (!string.IsNullOrWhiteSpace(RemotePorts))
            {
                var ports = RemotePorts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (!ports.Contains(c.RemotePort.ToString())) return false;
            }
            return M(NameRegex, c.ProcessName) && M(PathRegex, c.ProcessPath) && M(RemoteAddressRegex, c.RemoteAddress) &&
                   M(CommandLineRegex, p?.CommandLine) && M(ParentRegex, p?.ParentName) &&
                   (!UnsignedOnly || p == null || !p.Signed);
        }

        public bool Matches(string filePath, bool signed) =>
            Target == RuleTarget.File && HasCondition &&
            M(NameRegex, Path.GetFileName(filePath)) && M(PathRegex, filePath) && (!UnsignedOnly || !signed);
    }

    public sealed class CustomRuleSet
    {
        private static string FilePath => Path.Combine(Settings.DataDir, "custom_rules.json");
        private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };

        public List<CustomRule> Rules { get; set; } = new();

        // Never auto-kill these: it would crash Windows.
        private static readonly HashSet<string> Protected = new(StringComparer.OrdinalIgnoreCase)
        {
            "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
            "explorer.exe", "dwm.exe", "fontdrvhost.exe", "msmpeng.exe", "hostguard.exe"
        };

        public static CustomRuleSet Load()
        {
            try
            {
                if (File.Exists(FilePath))
                {
                    var r = JsonSerializer.Deserialize<CustomRuleSet>(File.ReadAllText(FilePath), Opts);
                    if (r != null) return r;
                }
            }
            catch { }
            var d = Defaults();
            d.Save();
            return d;
        }

        public void Save()
        {
            try { Directory.CreateDirectory(Settings.DataDir); File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Opts)); } catch { }
        }

        private static CustomRuleSet Defaults() => new()
        {
            Rules =
            {
                new CustomRule
                {
                    Id = "remote-tools", Name = "Remote access tool started", Target = RuleTarget.Process, Severity = Severity.Suspicious,
                    NameRegex = @"^(anydesk|teamviewer|tv_w32|tv_x64|rustdesk|ultraviewer|screenconnect\.client|connectwisecontrol\.client|supremo|aa_v3|ammyy|remoteutilities|rutserv|rfusclient|splashtop.*|logmein.*|quickassist)\.exe$",
                    Description = "Remote control software. Scammers ('tech support', 'bank', 'police') ask victims to install these. If someone you don't know asked you to run it, close it now."
                },
                new CustomRule
                {
                    Id = "hack-tools", Name = "Hacking / admin attack tool started", Target = RuleTarget.Process, Severity = Severity.Critical,
                    NameRegex = @"^(nc|nc64|ncat|psexec|psexec64|paexec|procdump|procdump64|lazagne|rubeus|sharphound|chisel|ngrok|plink)\.exe$",
                    Description = "A tool often used by attackers for remote shells, credential dumping or tunnelling."
                },
                new CustomRule
                {
                    Id = "lsass-dump", Name = "Memory dump of LSASS (password theft)", Target = RuleTarget.Process, Severity = Severity.Critical, Action = RuleAction.Kill,
                    CommandLineRegex = @"(lsass|comsvcs(\.dll)?.*minidump|-ma\s+\d+)",
                    NameRegex = @"^(procdump|procdump64|rundll32|taskmgr|powershell|pwsh|cmd)\.exe$",
                    Description = "Something tried to dump the LSASS process, which holds Windows passwords. Automatically killed."
                },
                new CustomRule
                {
                    Id = "miners", Name = "Crypto miner", Target = RuleTarget.Process, Severity = Severity.Critical, Action = RuleAction.KillAndBlock,
                    NameRegex = @"^(xmrig|xmr-stak|nbminer|t-rex|lolminer|phoenixminer|gminer|nanominer|ccminer)\.exe$",
                    Description = "Crypto-mining software. Malware installs these to use your PC for profit. Automatically killed and blocked."
                },
                new CustomRule
                {
                    Id = "miner-cmdline", Name = "Crypto miner (hidden under another name)", Target = RuleTarget.Process, Severity = Severity.Critical, Action = RuleAction.KillAndBlock,
                    CommandLineRegex = @"stratum\+(tcp|ssl|tls)://|--donate-level|-o\s+\S*pool\S*:\d+",
                    Description = "A program started with crypto-mining pool arguments. Automatically killed and blocked."
                },
                new CustomRule
                {
                    Id = "miner-ports", Name = "Connection to crypto-mining pool port", Target = RuleTarget.Connection, Severity = Severity.Suspicious,
                    RemotePorts = "3333,5555,7777,14444,45700",
                    Description = "Connection to a port typically used by mining pools."
                },
                new CustomRule
                {
                    Id = "tor", Name = "Tor network connection", Target = RuleTarget.Connection, Severity = Severity.Suspicious,
                    RemotePorts = "9001,9030,9050,9150",
                    Description = "Connection on a Tor port. Malware uses Tor to hide its command server."
                },
                new CustomRule
                {
                    Id = "unsigned-download-exe", Name = "Unsigned program downloaded", Target = RuleTarget.File, Severity = Severity.Info, Enabled = false,
                    PathRegex = @"\\Downloads\\.*\.(exe|msi|scr)$", UnsignedOnly = true,
                    Description = "Example: a new unsigned program appeared in Downloads."
                },
            }
        };

        public List<(CustomRule rule, Finding finding)> EvaluateProcess(ProcessInfo p) =>
            Rules.Where(r => r.Enabled && r.Matches(p)).Select(r => (r, Make(r, $"Process: {p.Name} (PID {p.Pid})\nParent: {p.ParentName}\nPath: {p.Path}\nCommand: {p.CommandLine}", p.Path, p.Pid, null, $"{p.Path ?? p.Name}"))).ToList();

        public List<(CustomRule rule, Finding finding)> EvaluateConnection(ConnectionInfo c, ProcessInfo? p) =>
            Rules.Where(r => r.Enabled && r.Matches(c, p)).Select(r => (r, Make(r, $"Process: {c.ProcessName} (PID {c.Pid})\nPath: {c.ProcessPath}\nRemote: {c.RemoteAddress}:{c.RemotePort}", c.ProcessPath, c.Pid, c.RemoteAddress, $"{c.ProcessName}|{c.RemoteAddress}:{c.RemotePort}"))).ToList();

        public List<(CustomRule rule, Finding finding)> EvaluateFile(string path, bool signed) =>
            Rules.Where(r => r.Enabled && r.Matches(path, signed)).Select(r => (r, Make(r, $"File: {path}", path, null, null, path))).ToList();

        private static Finding Make(CustomRule r, string details, string? path, int? pid, string? ip, string keyPart) => new()
        {
            Severity = r.Severity, Category = "Rule", Title = $"{r.Name}",
            Description = (string.IsNullOrWhiteSpace(r.Description) ? "" : r.Description + "\n\n") + details + $"\n\nCustom rule: {r.Name} ({r.Id}) · action: {r.Action}",
            FilePath = path, ProcessId = pid, RemoteAddress = ip, Key = $"rule|{r.Id}|{keyPart}"
        };

        /// <summary>Executes the automatic action of a rule. Returns a description of what was done.</summary>
        public static string Execute(CustomRule r, Finding f, string? processName)
        {
            if (r.Action == RuleAction.Alert) return "";
            var done = new List<string>();
            bool protectedProc = processName != null && Protected.Contains(processName);
            if ((r.Action is RuleAction.Kill or RuleAction.KillAndBlock) && f.ProcessId is int pid)
                done.Add(protectedProc ? $"Not killed: {processName} is a critical Windows process." : ResponseActions.KillProcess(pid));
            if ((r.Action is RuleAction.Block or RuleAction.KillAndBlock))
            {
                if (!string.IsNullOrEmpty(f.FilePath) && !protectedProc) done.Add(ResponseActions.BlockProgram(f.FilePath!));
                else if (!string.IsNullOrEmpty(f.RemoteAddress)) done.Add(ResponseActions.BlockIp(f.RemoteAddress!));
            }
            if (r.Action == RuleAction.Quarantine && !string.IsNullOrEmpty(f.FilePath) && !protectedProc)
                done.Add(ResponseActions.Quarantine(f.FilePath!));
            return string.Join(" ", done);
        }
    }
}
