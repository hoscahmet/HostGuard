using System;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using HostGuard.Core.Native;

namespace HostGuard.Core
{
    /// <summary>Static analysis of a single file: hash, signature, entropy, location and (optionally) VirusTotal.</summary>
    public sealed class FileAnalyzer
    {
        private readonly ThreatIntel _intel;
        private readonly ConcurrentDictionary<string, string> _hashCache = new(StringComparer.OrdinalIgnoreCase);

        public FileAnalyzer(ThreatIntel intel) { _intel = intel; }

        /// <summary>YARA rules used for every file analysis (null = disabled).</summary>
        public Core.Yara.YaraEngine? Yara { get; set; }

        /// <summary>Scans a whole folder (offline: signature, heuristics, YARA). Reports every scanned file through progress.</summary>
        public async Task<System.Collections.Generic.List<FileReport>> ScanFolderAsync(string dir, IProgress<(int scanned, string current)>? progress, System.Threading.CancellationToken ct, bool allFiles = false)
        {
            var results = new System.Collections.Generic.List<FileReport>();
            int scanned = 0;
            var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var f in Directory.EnumerateFiles(dir, "*", opts))
            {
                if (ct.IsCancellationRequested) break;
                if (!allFiles && !IsRisky(f) && !LooksLikePe(f)) continue;
                try
                {
                    if (new FileInfo(f).Length > 200L * 1024 * 1024) continue;
                    var r = await AnalyzeAsync(f, online: false);
                    if (r.Risk >= Severity.Suspicious) results.Add(r);
                }
                catch { }
                scanned++;
                if (scanned % 10 == 0) progress?.Report((scanned, f));
            }
            progress?.Report((scanned, "done"));
            return results;
        }

        private static bool LooksLikePe(string path)
        {
            var ext = Path.GetExtension(path);
            if (ext.Length > 0 && ext.Length <= 5 && !ext.Equals(".tmp", StringComparison.OrdinalIgnoreCase) && !ext.Equals(".dat", StringComparison.OrdinalIgnoreCase) && !ext.Equals(".bin", StringComparison.OrdinalIgnoreCase)) return false;
            return HasPeHeader(path);
        }

        public static readonly string[] ExecutableExt =
            { ".exe", ".dll", ".scr", ".com", ".pif", ".sys", ".msi", ".cpl", ".ocx", ".winmd", ".pyd", ".node", ".mui", ".ax", ".efi", ".drv", ".xll", ".acm", ".tsp", ".mun" };

        public static readonly string[] ScriptExt =
            { ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd", ".lnk", ".jar", ".iso", ".img", ".reg" };

        public static bool IsRisky(string path)
        {
            var ext = Path.GetExtension(path).ToLowerInvariant();
            return ExecutableExt.Contains(ext) || ScriptExt.Contains(ext);
        }

        /// <summary>User-writable locations malware loves to run from.</summary>
        public static bool IsUserWritableLocation(string? path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            var p = path.ToLowerInvariant();
            return p.Contains(@"\appdata\local\temp\") || p.Contains(@"\windows\temp\") ||
                   p.Contains(@"\downloads\") || p.Contains(@"\users\public\") ||
                   p.Contains(@"\appdata\roaming\") && !p.Contains(@"\microsoft\") ||
                   p.Contains(@"\$recycle.bin\") || p.Contains(@"\programdata\") && p.Count(c => c == '\\') <= 2;
        }

        public string? Sha256(string path)
        {
            try
            {
                var key = path + "|" + File.GetLastWriteTimeUtc(path).Ticks;
                if (_hashCache.TryGetValue(key, out var h)) return h;
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var hash = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
                _hashCache[key] = hash;
                return hash;
            }
            catch { return null; }
        }

        public static double Entropy(string path, int maxBytes = 4 * 1024 * 1024)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var buf = new byte[Math.Min(maxBytes, (int)Math.Min(fs.Length, int.MaxValue))];
                int read = fs.Read(buf, 0, buf.Length);
                if (read == 0) return 0;
                var counts = new long[256];
                for (int i = 0; i < read; i++) counts[buf[i]]++;
                double e = 0;
                foreach (var c in counts)
                {
                    if (c == 0) continue;
                    double p = (double)c / read;
                    e -= p * Math.Log2(p);
                }
                return e;
            }
            catch { return 0; }
        }

        private static bool HasPeHeader(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                return fs.ReadByte() == 'M' && fs.ReadByte() == 'Z';
            }
            catch { return false; }
        }

        public async Task<FileReport> AnalyzeAsync(string path, bool online)
        {
            var r = new FileReport { Path = path };
            if (!File.Exists(path)) { r.Reasons.Add("File not found."); return r; }
            r.Exists = true;
            try { r.Size = new FileInfo(path).Length; } catch { }

            r.Sha256 = Sha256(path) ?? "";
            r.IsExecutable = HasPeHeader(path);
            var (signed, signer) = Authenticode.Check(path);
            r.Signed = signed; r.Signer = signer;
            r.Entropy = Math.Round(Entropy(path), 2);

            var name = Path.GetFileName(path).ToLowerInvariant();
            var ext = Path.GetExtension(path).ToLowerInvariant();
            int score = 0;

            if (r.IsExecutable && !ExecutableExt.Contains(ext))
            {
                score += 3; r.Reasons.Add($"Executable disguised with '{ext}' extension.");
            }
            var parts = name.Split('.');
            if (parts.Length >= 3 && (ExecutableExt.Contains("." + parts[^1]) || ScriptExt.Contains("." + parts[^1])) &&
                new[] { "pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "mp4", "zip" }.Contains(parts[^2]))
            {
                score += 3; r.Reasons.Add("Double extension (e.g. invoice.pdf.exe) - classic trick.");
            }
            if (name.Contains('\u202E')) { score += 3; r.Reasons.Add("Right-to-left override character in file name."); }

            if (r.IsExecutable)
            {
                if (!signed) { score += 1; r.Reasons.Add("Not digitally signed."); }
                if (r.Entropy > 7.2) { score += 1; r.Reasons.Add($"Very high entropy ({r.Entropy}) - likely packed/encrypted."); }
                if (!signed && IsUserWritableLocation(path)) { score += 1; r.Reasons.Add("Unsigned and located in a user-writable folder."); }
            }
            else if (ScriptExt.Contains(ext))
            {
                score += 1; r.Reasons.Add("Script/shortcut file - can run commands.");
            }

            if (Yara != null && r.Size <= Core.Yara.YaraEngine.MaxScanBytes * 4L)
            {
                foreach (var m in Yara.ScanFile(path))
                {
                    r.YaraMatches.Add(m.ToString());
                    if (m.Severity == Severity.Critical) score += 5;
                    else if (m.Severity == Severity.Suspicious) score += 3;
                    r.Reasons.Add($"YARA rule {m.Rule}: {m.Description}");
                }
            }

            if (online && !string.IsNullOrEmpty(r.Sha256) && _intel.HasVirusTotal)
            {
                var vt = await _intel.LookupHashAsync(r.Sha256);
                if (vt != null)
                {
                    r.VtMalicious = vt.Value.malicious;
                    r.VirusTotal = vt.Value.summary;
                    if (vt.Value.malicious >= 3) { score += 5; r.Reasons.Add($"VirusTotal: {vt.Value.malicious} engines flag this file as malicious."); }
                    else if (vt.Value.malicious > 0) { score += 2; r.Reasons.Add($"VirusTotal: {vt.Value.malicious} engine(s) flag this file."); }
                }
            }

            // unsigned + user folder alone (=2) is common for portable tools/launchers, so it stays Info
            r.Risk = score >= 4 ? Severity.Critical : score >= 3 ? Severity.Suspicious : Severity.Info;
            if (r.Reasons.Count == 0) r.Reasons.Add("Nothing suspicious found.");
            return r;
        }
    }
}
