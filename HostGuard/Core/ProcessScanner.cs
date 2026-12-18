using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using HostGuard.Core.Native;

namespace HostGuard.Core
{
    public sealed class ProcessScanner
    {
        private static readonly string Sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System).ToLowerInvariant();
        private static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant();

        // System process names that must live in System32 (masquerading check).
        private static readonly HashSet<string> CoreSystemNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe",
            "wininit.exe", "taskhostw.exe", "spoolsv.exe", "dllhost.exe", "conhost.exe", "rundll32.exe"
        };

        // Apps that normally should not spawn shells/script hosts.
        private static readonly HashSet<string> DocumentApps = new(StringComparer.OrdinalIgnoreCase)
        {
            "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe",
            "acrord32.exe", "acrobat.exe", "foxitpdfreader.exe", "wordpad.exe"
        };

        private static readonly HashSet<string> ShellsAndLolbins = new(StringComparer.OrdinalIgnoreCase)
        {
            "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
            "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe"
        };

        public static readonly (Regex rx, string why, Severity sev)[] CommandRules =
        {
            (new Regex(@"(?i)\s-(e|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{20,}"), "PowerShell with encoded (hidden) command", Severity.Critical),
            (new Regex(@"(?i)(downloadstring|downloadfile|invoke-webrequest|iwr\s|wget\s|curl\s.*http|start-bitstransfer)"), "Downloads content from the internet", Severity.Suspicious),
            (new Regex(@"(?i)(iex\s*\(|invoke-expression|frombase64string)"), "Executes dynamically decoded code", Severity.Critical),
            (new Regex(@"(?i)-(w|windowstyle)\s+h(idden)?"), "Runs with a hidden window", Severity.Suspicious),
            (new Regex(@"(?i)(-nop\b|-noprofile).*(-ep|-executionpolicy)\s+bypass|(-ep|-executionpolicy)\s+bypass"), "Bypasses PowerShell execution policy", Severity.Suspicious),
            (new Regex(@"(?i)certutil.*(-urlcache|-decode)"), "certutil used to download/decode (LOLBin abuse)", Severity.Critical),
            (new Regex(@"(?i)(mshta|regsvr32).*(http|javascript:|vbscript:|scrobj)"), "Script host loading remote/inline code", Severity.Critical),
            (new Regex(@"(?i)vssadmin.*delete\s+shadows|wbadmin.*delete|bcdedit.*recoveryenabled\s+no"), "Deleting backups/shadow copies (ransomware behaviour)", Severity.Critical),
            (new Regex(@"(?i)(add-mppreference.*exclusion|set-mppreference.*disable)"), "Tampering with Windows Defender", Severity.Critical),
            (new Regex(@"(?i)reg(\.exe)?\s+add.*\\currentversion\\run"), "Adds itself to startup via reg.exe", Severity.Suspicious),
        };

        private static readonly Regex EncArg = new(@"(?i)\s-(e|en|enc|enco|encod|encode|encodedcommand)\s+([A-Za-z0-9+/=]{20,})");

        /// <summary>Decodes a PowerShell -EncodedCommand payload so the user can see what it really does.</summary>
        private static string DecodePowerShell(string? cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return "";
            var m = EncArg.Match(cmd);
            if (!m.Success) return "";
            try
            {
                var text = System.Text.Encoding.Unicode.GetString(Convert.FromBase64String(m.Groups[2].Value));
                if (text.Length > 800) text = text[..800] + " ...";
                return "\n\nDecoded command:\n" + text;
            }
            catch { return ""; }
        }

        public List<ProcessInfo> Snapshot()
        {
            var list = new List<ProcessInfo>();
            try
            {
                using var searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine FROM Win32_Process");
                foreach (ManagementObject mo in searcher.Get())
                {
                    using (mo)
                    {
                        var path = mo["ExecutablePath"] as string;
                        if (path != null && path.StartsWith(@"\\?\")) path = path.Substring(4);
                        list.Add(new ProcessInfo
                        {
                            Pid = Convert.ToInt32(mo["ProcessId"]),
                            ParentPid = Convert.ToInt32(mo["ParentProcessId"]),
                            Name = mo["Name"] as string ?? "",
                            Path = path,
                            CommandLine = mo["CommandLine"] as string
                        });
                    }
                }
            }
            catch { }
            var byPid = list.ToDictionary(p => p.Pid, p => p);
            foreach (var p in list)
                p.ParentName = byPid.TryGetValue(p.ParentPid, out var parent) ? parent.Name : "";
            return list;
        }

        /// <summary>Analyzes one process and returns the findings for it (also sets Risk/Notes on the object).</summary>
        public List<Finding> Analyze(ProcessInfo p)
        {
            var findings = new List<Finding>();
            var notes = new List<string>();
            var worst = Severity.Info;
            void Add(Severity s, string title, string why)
            {
                notes.Add(why);
                if (s > worst) worst = s;
                findings.Add(new Finding
                {
                    Severity = s, Category = "Process", Title = title,
                    Description = $"{why}\n\nProcess: {p.Name} (PID {p.Pid})\nParent: {p.ParentName} (PID {p.ParentPid})\nPath: {p.Path}\nCommand: {p.CommandLine}" + DecodePowerShell(p.CommandLine),
                    FilePath = p.Path, ProcessId = p.Pid,
                    Key = $"proc|{p.Path ?? p.Name}|{why}|parent:{p.ParentName}"
                });
            }

            if (p.Pid <= 4) return findings; // System / Idle

            if (!string.IsNullOrEmpty(p.Path))
            {
                var (signed, signer) = Authenticode.Check(p.Path);
                p.Signed = signed; p.Signer = signer;
                var lower = p.Path.ToLowerInvariant();

                if (CoreSystemNames.Contains(p.Name) && !lower.StartsWith(Sys32) && !lower.StartsWith(WinDir + @"\syswow64"))
                    Add(Severity.Critical, $"Fake system process: {p.Name}", $"'{p.Name}' is a Windows system name but runs from an unusual folder. Malware often disguises itself this way.");

                if (!signed && FileAnalyzer.IsUserWritableLocation(p.Path))
                    Add(Severity.Suspicious, $"Unsigned program running from user folder: {p.Name}", "An unsigned program is running from Temp/AppData/Downloads/Public. Legitimate software is usually signed and installed in Program Files.");
                else if (!signed && !lower.StartsWith(WinDir))
                    Add(Severity.Info, $"Unsigned program: {p.Name}", "This program has no valid digital signature.");
            }

            if (DocumentApps.Contains(p.ParentName) && ShellsAndLolbins.Contains(p.Name))
                Add(Severity.Critical, $"{p.ParentName} started {p.Name}", $"A document application ({p.ParentName}) launched a shell/script host ({p.Name}). This is typical of malicious macros or exploit documents.");

            if (!string.IsNullOrEmpty(p.CommandLine))
            {
                foreach (var (rx, why, sev) in CommandRules)
                    if (rx.IsMatch(p.CommandLine))
                        Add(sev, $"Suspicious command: {p.Name}", why + ".");
            }

            p.Risk = worst;
            p.Notes = string.Join(" | ", notes.Distinct());
            return findings;
        }
    }
}
