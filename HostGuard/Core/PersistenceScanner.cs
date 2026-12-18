using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using HostGuard.Core.Native;
using Microsoft.Win32;

namespace HostGuard.Core
{
    /// <summary>Enumerates everything that starts automatically (autoruns).</summary>
    public sealed class PersistenceScanner
    {
        private static readonly string WinDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant();

        private static readonly Regex ScriptyCommand = new(
            @"(?i)(powershell|pwsh|wscript|cscript|mshta|cmd(\.exe)?\s+/c|rundll32|regsvr32|certutil|bitsadmin|\.vbs|\.js\b|\.hta|\.ps1|frombase64|-enc\s|http[s]?://)");

        public List<PersistenceEntry> Snapshot()
        {
            var list = new List<PersistenceEntry>();
            ReadRunKeys(list);
            ReadStartupFolders(list);
            ReadServices(list);
            ReadScheduledTasks(list);
            foreach (var e in list) Evaluate(e);
            return list;
        }

        public List<Finding> ToFindings(PersistenceEntry e, bool isNew)
        {
            var findings = new List<Finding>();
            var sev = e.Risk;
            string title;
            if (isNew)
            {
                if (sev < Severity.Suspicious) sev = Severity.Suspicious;
                title = $"New startup item: {e.Name}";
            }
            else
            {
                if (sev == Severity.Info) return findings;
                title = $"Risky startup item: {e.Name}";
            }
            findings.Add(new Finding
            {
                Severity = sev, Category = "Startup", Title = title,
                Description = (isNew ? "Something just registered itself to start automatically with Windows. Malware does this to survive reboots.\n\n" : "") +
                              $"{e.Notes}\n\nType: {e.Kind}\nLocation: {e.Location}\nCommand: {e.Command}\nSigner: {(e.Signed ? e.Signer : "NOT SIGNED")}",
                FilePath = e.TargetPath, Key = "persist|" + e.Key
            });
            return findings;
        }

        private static void Evaluate(PersistenceEntry e)
        {
            e.TargetPath = ExtractPath(e.Command);
            var notes = new List<string>();
            int score = 0;
            if (e.TargetPath != null && File.Exists(e.TargetPath))
            {
                var (signed, signer) = Authenticode.Check(e.TargetPath);
                e.Signed = signed; e.Signer = signer;
                if (!signed) { score += 1; notes.Add("Target is not signed."); }
                if (!signed && FileAnalyzer.IsUserWritableLocation(e.TargetPath)) { score += 2; notes.Add("Unsigned file in a user-writable folder."); }
            }
            else if (e.TargetPath != null && e.Kind != "Service")
            {
                notes.Add("Target file does not exist (broken or deleted entry).");
            }
            if (ScriptyCommand.IsMatch(e.Command))
            {
                // Microsoft's own tasks use script hosts legitimately; only flag outside Windows-signed entries.
                if (!(e.Signed && e.Signer.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) && e.Location.StartsWith(@"\Microsoft\")))
                { score += 2; notes.Add("Starts a script host / downloads / encoded command."); }
            }
            e.Risk = score >= 3 ? Severity.Critical : score >= 2 ? Severity.Suspicious : Severity.Info;
            e.Notes = string.Join(" ", notes);
        }

        public static string? ExtractPath(string command)
        {
            if (string.IsNullOrWhiteSpace(command)) return null;
            var cmd = Environment.ExpandEnvironmentVariables(command.Trim());
            if (cmd.StartsWith(@"\??\")) cmd = cmd.Substring(4);
            if (cmd.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) cmd = WinDir + cmd.Substring(11);

            string first;
            if (cmd.StartsWith("\""))
            {
                int end = cmd.IndexOf('"', 1);
                first = end > 0 ? cmd.Substring(1, end - 1) : cmd.Trim('"');
            }
            else
            {
                var m = Regex.Match(cmd, @"^(.+?\.(exe|com|bat|cmd|scr|dll|vbs|js|ps1|lnk|hta))(\s|,|$)", RegexOptions.IgnoreCase);
                first = m.Success ? m.Groups[1].Value : cmd.Split(' ')[0];
            }

            // rundll32 x.dll,Entry -> the dll is what matters
            var fname = Path.GetFileName(first).ToLowerInvariant();
            if (fname is "rundll32.exe" or "rundll32")
            {
                var m = Regex.Match(cmd, @"rundll32(\.exe)?""?\s+(/\w+\s+)*""?([^,""]+)", RegexOptions.IgnoreCase);
                if (m.Success) first = m.Groups[3].Value.Trim();
            }

            if (!Path.IsPathRooted(first))
            {
                var inSys = Path.Combine(Environment.SystemDirectory, first);
                if (File.Exists(inSys)) return inSys;
                if (File.Exists(inSys + ".exe")) return inSys + ".exe";
                return null;
            }
            return first;
        }

        private static void ReadRunKeys(List<PersistenceEntry> list)
        {
            var keys = new (RegistryKey root, string path)[]
            {
                (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
                (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
                (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
                (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
                (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
                (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
                (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
            };
            foreach (var (root, path) in keys)
            {
                try
                {
                    using var k = root.OpenSubKey(path);
                    if (k == null) continue;
                    foreach (var name in k.GetValueNames())
                    {
                        var val = k.GetValue(name)?.ToString() ?? "";
                        list.Add(new PersistenceEntry
                        {
                            Kind = "Registry Run", Name = string.IsNullOrEmpty(name) ? "(default)" : name,
                            Location = $"{(root == Registry.LocalMachine ? "HKLM" : "HKCU")}\\{path}", Command = val
                        });
                    }
                }
                catch { }
            }

            // Winlogon hijacks
            try
            {
                using var w = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
                if (w != null)
                {
                    var shell = w.GetValue("Shell")?.ToString() ?? "";
                    if (!string.Equals(shell.Trim(), "explorer.exe", StringComparison.OrdinalIgnoreCase))
                        list.Add(new PersistenceEntry { Kind = "Winlogon", Name = "Shell", Location = @"HKLM\...\Winlogon", Command = shell });
                    var userinit = w.GetValue("Userinit")?.ToString() ?? "";
                    var clean = userinit.Trim().TrimEnd(',');
                    if (!clean.EndsWith(@"system32\userinit.exe", StringComparison.OrdinalIgnoreCase))
                        list.Add(new PersistenceEntry { Kind = "Winlogon", Name = "Userinit", Location = @"HKLM\...\Winlogon", Command = userinit });
                }
            }
            catch { }
        }

        private static void ReadStartupFolders(List<PersistenceEntry> list)
        {
            foreach (var dir in new[]
                     {
                         Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                         Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
                     })
            {
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    foreach (var f in Directory.GetFiles(dir))
                    {
                        if (Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                        var cmd = (f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ? ResolveShortcut(f) : null) ?? "\"" + f + "\"";
                        list.Add(new PersistenceEntry { Kind = "Startup Folder", Name = Path.GetFileName(f), Location = dir, Command = cmd });
                    }
                }
                catch { }
            }
        }

        private static string? ResolveShortcut(string lnk)
        {
            try
            {
                var t = Type.GetTypeFromProgID("WScript.Shell");
                if (t == null) return null;
                dynamic shell = Activator.CreateInstance(t)!;
                dynamic sc = shell.CreateShortcut(lnk);
                string target = sc.TargetPath;
                string args = sc.Arguments;
                if (string.IsNullOrEmpty(target)) return null;
                return string.IsNullOrEmpty(args) ? $"\"{target}\"" : $"\"{target}\" {args}";
            }
            catch { return null; }
        }

        private static void ReadServices(List<PersistenceEntry> list)
        {
            try
            {
                using var s = new ManagementObjectSearcher("SELECT Name, DisplayName, PathName, StartMode FROM Win32_Service");
                foreach (ManagementObject mo in s.Get())
                {
                    using (mo)
                    {
                        var mode = mo["StartMode"] as string ?? "";
                        if (!mode.Equals("Auto", StringComparison.OrdinalIgnoreCase)) continue;
                        list.Add(new PersistenceEntry
                        {
                            Kind = "Service", Name = $"{mo["DisplayName"]} ({mo["Name"]})",
                            Location = "Services", Command = mo["PathName"] as string ?? ""
                        });
                    }
                }
            }
            catch { }
        }

        private static void ReadScheduledTasks(List<PersistenceEntry> list)
        {
            try
            {
                var t = Type.GetTypeFromProgID("Schedule.Service");
                if (t == null) return;
                dynamic svc = Activator.CreateInstance(t)!;
                svc.Connect();
                Walk(svc.GetFolder("\\"), list, 0);
            }
            catch { }
        }

        private static void Walk(dynamic folder, List<PersistenceEntry> list, int depth)
        {
            if (depth > 8) return;
            try
            {
                dynamic tasks = folder.GetTasks(1); // include hidden
                foreach (dynamic task in tasks)
                {
                    try
                    {
                        if (!(bool)task.Enabled) continue;
                        dynamic actions = task.Definition.Actions;
                        foreach (dynamic a in actions)
                        {
                            if ((int)a.Type != 0) continue; // exec actions only
                            string path = a.Path ?? "";
                            string args = a.Arguments ?? "";
                            string cmd = path.Contains(' ') && !path.StartsWith("\"") ? $"\"{path}\" {args}" : $"{path} {args}";
                            list.Add(new PersistenceEntry
                            {
                                Kind = "Scheduled Task", Name = (string)task.Name, Location = (string)task.Path, Command = cmd.Trim()
                            });
                        }
                    }
                    catch { }
                }
                foreach (dynamic sub in folder.GetFolders(0)) Walk(sub, list, depth + 1);
            }
            catch { }
        }
    }
}
