using System;
using System.Collections.Concurrent;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace HostGuard.Core
{
    /// <summary>Optional online lookups: VirusTotal (file hashes) and AbuseIPDB (IP reputation).</summary>
    public sealed class ThreatIntel
    {
        private readonly Settings _settings;
        private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
        private readonly ConcurrentDictionary<string, (int malicious, string summary)?> _vtCache = new();
        private readonly ConcurrentDictionary<string, (int score, string summary)?> _ipCache = new();
        private readonly SemaphoreSlim _vtGate = new(1, 1);
        private DateTime _lastVt = DateTime.MinValue;

        public ThreatIntel(Settings settings)
        {
            _settings = settings;
            _http.DefaultRequestHeaders.UserAgent.ParseAdd("HostGuard/1.0");
        }

        public bool HasVirusTotal => _settings.OnlineLookups && !string.IsNullOrWhiteSpace(_settings.VirusTotalApiKey);
        public bool HasAbuseIpDb => _settings.OnlineLookups && !string.IsNullOrWhiteSpace(_settings.AbuseIpDbApiKey);

        /// <summary>Returns (malicious engine count, summary) or null if unknown / unavailable.</summary>
        public async Task<(int malicious, string summary)?> LookupHashAsync(string sha256)
        {
            if (!HasVirusTotal) return null;
            if (_vtCache.TryGetValue(sha256, out var cached)) return cached;

            await _vtGate.WaitAsync();
            try
            {
                // Free API: 4 requests / minute.
                var wait = _lastVt.AddSeconds(15) - DateTime.Now;
                if (wait > TimeSpan.Zero) await Task.Delay(wait);
                _lastVt = DateTime.Now;

                using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{sha256}");
                req.Headers.Add("x-apikey", _settings.VirusTotalApiKey.Trim());
                using var resp = await _http.SendAsync(req);
                if (resp.StatusCode == System.Net.HttpStatusCode.NotFound)
                {
                    var unknown = ((int malicious, string summary)?)(0, "Unknown to VirusTotal");
                    _vtCache[sha256] = unknown;
                    return unknown;
                }
                if (!resp.IsSuccessStatusCode) return null;

                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                var stats = doc.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats");
                int mal = stats.GetProperty("malicious").GetInt32();
                int sus = stats.GetProperty("suspicious").GetInt32();
                int total = 0;
                foreach (var p in stats.EnumerateObject()) total += p.Value.GetInt32();
                var result = ((int malicious, string summary)?)(mal, $"{mal} malicious, {sus} suspicious / {total} engines");
                _vtCache[sha256] = result;
                return result;
            }
            catch { return null; }
            finally { _vtGate.Release(); }
        }

        /// <summary>Returns (abuse confidence 0-100, summary) or null.</summary>
        public async Task<(int score, string summary)?> LookupIpAsync(string ip)
        {
            if (!HasAbuseIpDb) return null;
            if (_ipCache.TryGetValue(ip, out var cached)) return cached;
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get,
                    $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays=90");
                req.Headers.Add("Key", _settings.AbuseIpDbApiKey.Trim());
                req.Headers.Add("Accept", "application/json");
                using var resp = await _http.SendAsync(req);
                if (!resp.IsSuccessStatusCode) return null;
                using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync());
                var d = doc.RootElement.GetProperty("data");
                int score = d.GetProperty("abuseConfidenceScore").GetInt32();
                string country = d.TryGetProperty("countryCode", out var cc) && cc.ValueKind == JsonValueKind.String ? cc.GetString()! : "??";
                string isp = d.TryGetProperty("isp", out var i) && i.ValueKind == JsonValueKind.String ? i.GetString()! : "";
                int reports = d.TryGetProperty("totalReports", out var tr) ? tr.GetInt32() : 0;
                var result = ((int score, string summary)?)(score, $"{country} | {isp} | abuse {score}% ({reports} reports)");
                _ipCache[ip] = result;
                return result;
            }
            catch { return null; }
        }
    }
}
