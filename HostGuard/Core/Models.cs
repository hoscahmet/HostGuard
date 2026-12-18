using System;

namespace HostGuard.Core
{
    public enum Severity { Info = 0, Suspicious = 1, Critical = 2 }

    public enum Sensitivity { Low = 0, Medium = 1, Paranoid = 2 }

    /// <summary>A single detection produced by a scanner.</summary>
    public sealed class Finding
    {
        public DateTime Time { get; init; } = DateTime.Now;
        public Severity Severity { get; init; }
        public string Category { get; init; } = "";      // Process, Network, Startup, File
        public string Title { get; init; } = "";
        public string Description { get; init; } = "";
        public string? FilePath { get; init; }
        public int? ProcessId { get; init; }
        public string? RemoteAddress { get; init; }

        /// <summary>Stable identity used for de-duplication, baseline and whitelist.</summary>
        public string Key { get; init; } = "";

        /// <summary>Logged in the alert list only: no popup, no notification, no score impact (e.g. started by a trusted app).</summary>
        public bool Quiet { get; init; }

        public string SeverityText => Severity.ToString().ToUpperInvariant();
        public string TimeText => Time.ToString("yyyy-MM-dd HH:mm:ss");
    }

    public sealed class ProcessInfo
    {
        public int Pid { get; init; }
        public int ParentPid { get; init; }
        public string Name { get; init; } = "";
        public string? Path { get; init; }
        public string? CommandLine { get; init; }
        public string ParentName { get; set; } = "";
        public string Signer { get; set; } = "";
        public bool Signed { get; set; }
        public Severity Risk { get; set; }
        public string Notes { get; set; } = "";
    }

    public sealed class ConnectionInfo
    {
        public string Protocol { get; init; } = "TCP";
        public string LocalAddress { get; init; } = "";
        public int LocalPort { get; init; }
        public string RemoteAddress { get; init; } = "";
        public int RemotePort { get; init; }
        public string State { get; init; } = "";
        public int Pid { get; init; }
        public string ProcessName { get; set; } = "";
        public string? ProcessPath { get; set; }
        public bool IsExternal { get; set; }
        public string Reputation { get; set; } = "";
        public Severity Risk { get; set; }
        public string Notes { get; set; } = "";

        public string Key => $"{Protocol}|{ProcessName}|{RemoteAddress}|{RemotePort}|{State}";
    }

    public sealed class PersistenceEntry
    {
        public string Kind { get; init; } = "";        // Registry Run, Startup Folder, Service, Scheduled Task
        public string Name { get; init; } = "";
        public string Location { get; init; } = "";
        public string Command { get; init; } = "";
        public string? TargetPath { get; set; }
        public bool Signed { get; set; }
        public string Signer { get; set; } = "";
        public Severity Risk { get; set; }
        public string Notes { get; set; } = "";

        public string Key => $"{Kind}|{Location}|{Name}|{Command}";
    }

    public sealed class FileReport
    {
        public string Path { get; init; } = "";
        public long Size { get; set; }
        public string Sha256 { get; set; } = "";
        public bool Exists { get; set; }
        public bool IsExecutable { get; set; }
        public bool Signed { get; set; }
        public string Signer { get; set; } = "";
        public double Entropy { get; set; }
        public string VirusTotal { get; set; } = "not checked";
        public int VtMalicious { get; set; } = -1;
        public Severity Risk { get; set; }
        public System.Collections.Generic.List<string> Reasons { get; } = new();
        public System.Collections.Generic.List<string> YaraMatches { get; } = new();
        public string FileName => System.IO.Path.GetFileName(Path);
        public string ReasonText => string.Join(" | ", Reasons);
    }
}
