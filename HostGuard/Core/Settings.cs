using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace HostGuard.Core
{
    public sealed class Settings
    {
        public static string DataDir { get; } =
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "HostGuard");

        private static string FilePath => Path.Combine(DataDir, "settings.json");

        [JsonConverter(typeof(ProtectedStringConverter))]
        public string VirusTotalApiKey { get; set; } = "";
        [JsonConverter(typeof(ProtectedStringConverter))]
        public string AbuseIpDbApiKey { get; set; } = "";
        public bool OnlineLookups { get; set; } = true;

        [JsonConverter(typeof(JsonStringEnumConverter))]
        public Sensitivity Sensitivity { get; set; } = Sensitivity.Medium;

        public DateTime FirstRun { get; set; } = DateTime.Now;
        public int LearningDays { get; set; } = 3;
        public int ScanIntervalSeconds { get; set; } = 5;
        public bool CriticalPopup { get; set; } = true;
        public bool SoundOnCritical { get; set; } = true;

        // v2
        public bool TelegramEnabled { get; set; }
        [JsonConverter(typeof(ProtectedStringConverter))]
        public string TelegramBotToken { get; set; } = "";
        public string TelegramChatId { get; set; } = "";
        [JsonConverter(typeof(JsonStringEnumConverter))]
        public Severity TelegramMinSeverity { get; set; } = Severity.Critical;
        public bool YaraEnabled { get; set; } = true;
        public bool EtwEnabled { get; set; } = true;
        public bool EventLogEnabled { get; set; } = true;

        // v3: e-mail alerts
        public bool EmailEnabled { get; set; }
        public string SmtpHost { get; set; } = "smtp.gmail.com";
        public int SmtpPort { get; set; } = 587;
        public bool SmtpSsl { get; set; } = true;
        public string SmtpUser { get; set; } = "";
        [JsonConverter(typeof(ProtectedStringConverter))]
        public string SmtpPassword { get; set; } = "";
        public string EmailTo { get; set; } = "";
        [JsonConverter(typeof(JsonStringEnumConverter))]
        public Severity EmailMinSeverity { get; set; } = Severity.Critical;

        // v3: scheduled scan + reports
        public bool ScheduledScanEnabled { get; set; } = true;
        public string ScheduledScanTime { get; set; } = "13:00";
        public bool ScheduledScanFull { get; set; }   // false = quick scan folders, true = all fixed drives
        public DateTime LastScheduledScan { get; set; } = DateTime.MinValue;
        public bool ReportAfterScheduledScan { get; set; } = true;

        /// <summary>
        /// Apps whose child processes are trusted ("name.exe|Signer"). Both the name and the digital signer must match,
        /// so malware cannot simply rename itself to a trusted name.
        /// </summary>
        public List<string> TrustedParents { get; set; } = new();

        /// <summary>Finding keys or file paths the user trusts.</summary>
        public HashSet<string> Whitelist { get; set; } = new(StringComparer.OrdinalIgnoreCase);

        [JsonIgnore]
        public bool InLearningMode => DateTime.Now < FirstRun.AddDays(LearningDays);

        private static readonly JsonSerializerOptions Opts = new() { WriteIndented = true };
        private static readonly object Gate = new();

        public static Settings Load()
        {
            try
            {
                Directory.CreateDirectory(DataDir);
                SecureDataDir();
                if (File.Exists(FilePath))
                {
                    var s = JsonSerializer.Deserialize<Settings>(File.ReadAllText(FilePath), Opts);
                    if (s != null)
                    {
                        s.Whitelist = new HashSet<string>(s.Whitelist, StringComparer.OrdinalIgnoreCase);
                        s.Save(); // re-saves older plain-text secrets in encrypted form
                        return s;
                    }
                }
            }
            catch { }
            var fresh = new Settings();
            fresh.Save();
            return fresh;
        }

        /// <summary>
        /// Tamper protection: only SYSTEM and Administrators may change HostGuard's data
        /// (so non-elevated malware cannot add itself to the trusted list or delete alerts). Users keep read access.
        /// </summary>
        private static void SecureDataDir()
        {
            try
            {
                var di = new DirectoryInfo(DataDir);
                var sec = new System.Security.AccessControl.DirectorySecurity();
                sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
                var inherit = System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit;
                var none = System.Security.AccessControl.PropagationFlags.None;
                var allow = System.Security.AccessControl.AccessControlType.Allow;
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null),
                    System.Security.AccessControl.FileSystemRights.FullControl, inherit, none, allow));
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null),
                    System.Security.AccessControl.FileSystemRights.FullControl, inherit, none, allow));
                sec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
                    new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinUsersSid, null),
                    System.Security.AccessControl.FileSystemRights.ReadAndExecute, inherit, none, allow));
                di.SetAccessControl(sec);
            }
            catch { /* not elevated - leave as is */ }
        }

        public void Save()
        {
            lock (Gate)
            {
                try
                {
                    Directory.CreateDirectory(DataDir);
                    File.WriteAllText(FilePath, JsonSerializer.Serialize(this, Opts));
                }
                catch { }
            }
        }
    }
}
