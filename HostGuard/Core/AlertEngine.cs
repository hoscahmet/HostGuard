using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace HostGuard.Core
{
    /// <summary>
    /// Decides which findings become alerts: whitelist, de-duplication, learning-mode baseline and sensitivity.
    /// </summary>
    public sealed class AlertEngine
    {
        private readonly Settings _settings;
        private readonly HashSet<string> _baseline;
        private readonly HashSet<string> _alerted = new(StringComparer.OrdinalIgnoreCase);
        private readonly object _gate = new();
        private bool _baselineDirty;

        private static string BaselinePath => Path.Combine(Settings.DataDir, "baseline.json");
        private static string HistoryPath => Path.Combine(Settings.DataDir, "alerts.jsonl");

        public event Action<Finding>? AlertRaised;

        public AlertEngine(Settings settings)
        {
            _settings = settings;
            _baseline = LoadBaseline();
        }

        public bool IsTrusted(Finding f) =>
            _settings.Whitelist.Contains(f.Key) || (!string.IsNullOrEmpty(f.FilePath) && _settings.Whitelist.Contains(f.FilePath!));

        public void Submit(Finding f)
        {
            lock (_gate)
            {
                if (IsTrusted(f)) return;
                if (_alerted.Contains(f.Key)) return;

                if (f.Quiet)
                {
                    // logged for visibility only - never silenced by baseline/sensitivity, never notifies
                    _alerted.Add(f.Key);
                    AppendHistory(f);
                    goto raise;
                }

                // The user's own rules are never silenced by learning mode / baseline.
                if (f.Severity < Severity.Critical && f.Category != "Rule")
                {
                    if (_baseline.Contains(f.Key)) return;
                    if (_settings.InLearningMode)
                    {
                        _baseline.Add(f.Key);
                        _baselineDirty = true;
                        return;
                    }
                }

                var threshold = _settings.Sensitivity switch
                {
                    Sensitivity.Low => Severity.Critical,
                    Sensitivity.Medium => Severity.Suspicious,
                    _ => Severity.Info
                };
                if (f.Severity < threshold) return;

                _alerted.Add(f.Key);
                AppendHistory(f);
            }
            raise:
            AlertRaised?.Invoke(f);
        }

        public void Trust(Finding f, bool trustFile)
        {
            _settings.Whitelist.Add(f.Key);
            if (trustFile && !string.IsNullOrEmpty(f.FilePath)) _settings.Whitelist.Add(f.FilePath!);
            _settings.Save();
        }

        /// <summary>Lets an alert fire again later (e.g. after the user dismissed it and it re-occurs after restart).</summary>
        public void ResetAlerted() { lock (_gate) _alerted.Clear(); }

        public void ResetBaseline()
        {
            lock (_gate) { _baseline.Clear(); _baselineDirty = true; }
            FlushBaseline();
        }

        public void FlushBaseline()
        {
            string[] snapshot;
            lock (_gate)
            {
                if (!_baselineDirty) return;
                snapshot = new string[_baseline.Count];
                _baseline.CopyTo(snapshot);
                _baselineDirty = false;
            }
            try
            {
                Directory.CreateDirectory(Settings.DataDir);
                File.WriteAllText(BaselinePath, JsonSerializer.Serialize(snapshot));
            }
            catch { }
        }

        public int BaselineCount { get { lock (_gate) return _baseline.Count; } }

        private static HashSet<string> LoadBaseline()
        {
            try
            {
                if (File.Exists(BaselinePath))
                {
                    var arr = JsonSerializer.Deserialize<string[]>(File.ReadAllText(BaselinePath));
                    if (arr != null) return new HashSet<string>(arr, StringComparer.OrdinalIgnoreCase);
                }
            }
            catch { }
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }

        private static void AppendHistory(Finding f)
        {
            try
            {
                Directory.CreateDirectory(Settings.DataDir);
                File.AppendAllText(HistoryPath, JsonSerializer.Serialize(f) + Environment.NewLine);
            }
            catch { }
        }

        public static List<Finding> LoadHistory(int max = 500)
        {
            var list = new List<Finding>();
            try
            {
                if (!File.Exists(HistoryPath)) return list;
                var lines = File.ReadAllLines(HistoryPath);
                for (int i = Math.Max(0, lines.Length - max); i < lines.Length; i++)
                {
                    try
                    {
                        var f = JsonSerializer.Deserialize<Finding>(lines[i]);
                        if (f != null) list.Add(f);
                    }
                    catch { }
                }
            }
            catch { }
            list.Reverse();
            return list;
        }
    }
}
