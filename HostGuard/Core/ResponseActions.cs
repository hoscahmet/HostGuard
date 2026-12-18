using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace HostGuard.Core
{
    /// <summary>Actions the user can take on an alert.</summary>
    public static class ResponseActions
    {
        public static string QuarantineDir => Path.Combine(Settings.DataDir, "Quarantine");

        public static string KillProcess(int pid)
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                var name = p.ProcessName;
                p.Kill(entireProcessTree: true);
                return $"Process {name} (PID {pid}) terminated.";
            }
            catch (ArgumentException) { return $"Process {pid} is no longer running."; }
            catch (Exception ex) { return $"Could not terminate PID {pid}: {ex.Message}"; }
        }

        private static (int code, string output) Netsh(params string[] args)
        {
            var psi = new ProcessStartInfo("netsh.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(15000);
            return (p.ExitCode, output.Trim());
        }

        /// <summary>Blocks all inbound and outbound network traffic for a program via Windows Firewall.</summary>
        public static string BlockProgram(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return "Program path unknown - cannot block.";
            var name = "HostGuard Block - " + Path.GetFileName(path);
            try
            {
                var o = Netsh("advfirewall", "firewall", "add", "rule", $"name={name}", "dir=out", "action=block", $"program={path}", "enable=yes");
                var i = Netsh("advfirewall", "firewall", "add", "rule", $"name={name}", "dir=in", "action=block", $"program={path}", "enable=yes");
                return o.code == 0 && i.code == 0 ? $"Internet access blocked for {Path.GetFileName(path)}." : $"Firewall error: {o.output} {i.output}";
            }
            catch (Exception ex) { return "Firewall error: " + ex.Message; }
        }

        public static string BlockIp(string ip)
        {
            if (!System.Net.IPAddress.TryParse(ip, out _)) return "Invalid IP.";
            var name = "HostGuard Block IP - " + ip;
            try
            {
                var o = Netsh("advfirewall", "firewall", "add", "rule", $"name={name}", "dir=out", "action=block", $"remoteip={ip}", "enable=yes");
                var i = Netsh("advfirewall", "firewall", "add", "rule", $"name={name}", "dir=in", "action=block", $"remoteip={ip}", "enable=yes");
                return o.code == 0 && i.code == 0 ? $"IP {ip} blocked." : $"Firewall error: {o.output} {i.output}";
            }
            catch (Exception ex) { return "Firewall error: " + ex.Message; }
        }

        /// <summary>Kills any process running the file, then moves it into the quarantine folder (renamed, not executable).</summary>
        public static string Quarantine(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return "File not found.";
            var lower = path.ToLowerInvariant();
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows).ToLowerInvariant();
            if (lower.StartsWith(win + "\\")) return "Refusing to quarantine a file inside the Windows folder (could break the system).";
            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    try
                    {
                        if (string.Equals(p.MainModule?.FileName, path, StringComparison.OrdinalIgnoreCase)) p.Kill(true);
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
                System.Threading.Thread.Sleep(500);

                Directory.CreateDirectory(QuarantineDir);
                var id = DateTime.Now.ToString("yyyyMMdd_HHmmss") + "_" + Guid.NewGuid().ToString("N")[..6];
                var dest = Path.Combine(QuarantineDir, id + "_" + Path.GetFileName(path) + ".quarantine");
                File.Move(path, dest);
                File.WriteAllText(dest + ".json", JsonSerializer.Serialize(new { OriginalPath = path, QuarantinedAt = DateTime.Now }));
                return $"{Path.GetFileName(path)} moved to quarantine.";
            }
            catch (Exception ex) { return "Quarantine failed: " + ex.Message; }
        }

        public static string Restore(string quarantinedFile)
        {
            try
            {
                var meta = quarantinedFile + ".json";
                using var doc = JsonDocument.Parse(File.ReadAllText(meta));
                var original = doc.RootElement.GetProperty("OriginalPath").GetString()!;
                Directory.CreateDirectory(Path.GetDirectoryName(original)!);
                File.Move(quarantinedFile, original);
                File.Delete(meta);
                return $"Restored to {original}.";
            }
            catch (Exception ex) { return "Restore failed: " + ex.Message; }
        }

        public static string[] ListQuarantine()
        {
            try { return Directory.Exists(QuarantineDir) ? Directory.GetFiles(QuarantineDir, "*.quarantine").OrderByDescending(f => f).ToArray() : Array.Empty<string>(); }
            catch { return Array.Empty<string>(); }
        }
    }
}
