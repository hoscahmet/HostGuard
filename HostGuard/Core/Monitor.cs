using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace HostGuard.Core
{
    /// <summary>Background loop: polls processes / connections / autoruns and watches risky folders.</summary>
    public sealed class SecurityMonitor : IDisposable
    {
        public Settings Settings { get; }
        public AlertEngine Alerts { get; }
        public ThreatIntel Intel { get; }
        public FileAnalyzer Files { get; }

        private readonly ProcessScanner _proc = new();
        private readonly NetworkScanner _net = new();
        private readonly PersistenceScanner _persist = new();
        private readonly List<FileSystemWatcher> _watchers = new();
        private CancellationTokenSource? _cts;

        private readonly Dictionary<int, string> _seenPids = new();           // pid -> path (detect pid reuse)
        private readonly HashSet<string> _seenConnections = new();
        private readonly HashSet<string> _ipLookups = new();
        private HashSet<string>? _persistKeys;
        private int _tick;
        private readonly SemaphoreSlim _scanGate = new(1, 1);

        // Latest snapshots for the UI (replaced atomically).
        public IReadOnlyList<ProcessInfo> Processes { get; private set; } = Array.Empty<ProcessInfo>();
        public IReadOnlyList<ConnectionInfo> Connections { get; private set; } = Array.Empty<ConnectionInfo>();
        public IReadOnlyList<PersistenceEntry> Startup { get; private set; } = Array.Empty<PersistenceEntry>();
        public DateTime LastScan { get; private set; }
        public bool Running => _cts != null;

        public event Action? SnapshotUpdated;
        public event Action<string>? Status;

        public SecurityMonitor()
        {
            Settings = Settings.Load();
            Intel = new ThreatIntel(Settings);
            Files = new FileAnalyzer(Intel);
            Alerts = new AlertEngine(Settings);
            Telegram = new TelegramNotifier(Settings);
            Alerts.AlertRaised += Telegram.Notify;
            Email = new EmailNotifier(Settings);
            Alerts.AlertRaised += Email.Notify;
            CustomRules = CustomRuleSet.Load();
            // Never alert on ourselves (e.g. our own auto-start task).
            if (Environment.ProcessPath != null && Settings.Whitelist.Add(Environment.ProcessPath)) Settings.Save();
            ReloadYara();
        }

        // ---------------- v3 components ----------------

        public EmailNotifier Email { get; }
        public CustomRuleSet CustomRules { get; set; }
        public IReadOnlyList<FileReport> LastScanResults { get; set; } = Array.Empty<FileReport>();
        public string LastScanSummary { get; set; } = "No scan yet.";
        public bool ScheduledScanRunning { get; private set; }
        public event Action<string>? ScheduledScanProgress;

        private readonly HashSet<string> _ruleActions = new();

        // ---------------- Trusted parent apps ----------------

        private readonly Dictionary<int, (string name, int ppid, string? path)> _tree = new();

        // Too generic to ever be a "trusted parent" - trusting them would trust almost everything.
        private static readonly HashSet<string> NeverTrustParents = new(StringComparer.OrdinalIgnoreCase)
        {
            "explorer.exe", "svchost.exe", "services.exe", "wininit.exe", "winlogon.exe", "userinit.exe", "smss.exe", "csrss.exe",
            "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe", "wsl.exe", "conhost.exe", "openconsole.exe", "windowsterminal.exe",
            "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "dllhost.exe", "taskhostw.exe", "taskeng.exe",
            "runtimebroker.exe", "sihost.exe", "wmiprvse.exe", "msiexec.exe"
        };

        private void TrackProcess(int pid, int ppid, string name, string? path)
        {
            lock (_tree)
            {
                if (_tree.Count > 30000) _tree.Clear();
                _tree[pid] = (name, ppid, path);
            }
        }

        private string? MatchTrusted(string name, string? path)
        {
            if (Settings.TrustedParents.Count == 0 || string.IsNullOrEmpty(path)) return null;
            foreach (var entry in Settings.TrustedParents.ToList())
            {
                var parts = entry.Split('|');
                if (parts.Length != 2 || !parts[0].Equals(name, StringComparison.OrdinalIgnoreCase)) continue;
                var (signed, signer) = Native.Authenticode.Check(path);
                if (signed && signer == parts[1]) return $"{name} (signed by {signer})";
            }
            return null;
        }

        /// <summary>Returns a description of the trusted app this process descends from, or null.</summary>
        public string? TrustedAncestor(int? pid, bool includeSelf = false)
        {
            if (pid == null || Settings.TrustedParents.Count == 0) return null;
            int cur = pid.Value;
            for (int depth = 0; depth < 8; depth++)
            {
                (string name, int ppid, string? path) e;
                lock (_tree) { if (!_tree.TryGetValue(cur, out e)) return null; }
                if (depth > 0 || includeSelf)
                {
                    var t = MatchTrusted(e.name, e.path ?? Native.ProcessPath.Get(cur));
                    if (t != null) return t;
                }
                if (e.ppid == cur || e.ppid <= 4) return null;
                cur = e.ppid;
            }
            return null;
        }

        /// <summary>Finds the app that really started a process (skipping shells), to offer it as a trusted parent.</summary>
        public (string name, string signer, string path)? SuggestTrustedParent(int pid, bool includeSelf = false)
        {
            int cur = pid;
            for (int depth = 0; depth < 8; depth++)
            {
                (string name, int ppid, string? path) e;
                lock (_tree) { if (!_tree.TryGetValue(cur, out e)) return null; }
                if ((depth > 0 || includeSelf) && !NeverTrustParents.Contains(e.name))
                {
                    var path = e.path ?? Native.ProcessPath.Get(cur);
                    if (path == null) return null;
                    var (signed, signer) = Native.Authenticode.Check(path);
                    return signed ? (e.name, signer, path) : null;
                }
                if (e.ppid == cur || e.ppid <= 4) return null;
                cur = e.ppid;
            }
            return null;
        }

        private static Finding Quietly(Finding f, string trustedBy) => new()
        {
            Time = f.Time, Severity = Severity.Info, Category = f.Category, Quiet = true,
            Title = f.Title + $"  [started by trusted app {trustedBy.Split(' ')[0]}]",
            Description = f.Description + $"\n\nOriginal severity: {f.SeverityText}. Logged quietly because it was started by a trusted app: {trustedBy}. " +
                          "Remove it from Settings → Trusted parent apps if you no longer want this.",
            FilePath = f.FilePath, ProcessId = f.ProcessId, RemoteAddress = f.RemoteAddress, Key = f.Key + "|quiet"
        };

        /// <summary>Submits a process-related finding, downgraded to a quiet log entry if a trusted app started it.</summary>
        private void SubmitProc(Finding f)
        {
            if (f.Severity > Severity.Info && TrustedAncestor(f.ProcessId) is string t) Alerts.Submit(Quietly(f, t));
            else Alerts.Submit(f);
        }

        /// <summary>Used by the event-log monitor for PowerShell script blocks.</summary>
        private Finding Adjust(Finding f) => f.Severity > Severity.Info && TrustedAncestor(f.ProcessId) is string t ? Quietly(f, t) : f;

        private void ApplyRules(List<(CustomRule rule, Finding finding)> hits, string? processName)
        {
            foreach (var (rule, f) in hits)
            {
                if (Alerts.IsTrusted(f)) continue;
                string result = "";
                lock (_ruleActions)
                {
                    var actKey = $"{rule.Id}|{f.ProcessId}|{f.FilePath}|{f.RemoteAddress}";
                    if (!_ruleActions.Add(actKey)) continue;
                    if (_ruleActions.Count > 5000) _ruleActions.Clear();
                }
                try { result = CustomRuleSet.Execute(rule, f, processName); } catch (Exception ex) { result = "Action failed: " + ex.Message; }
                Alerts.Submit(string.IsNullOrEmpty(result) ? f : new Finding
                {
                    Time = f.Time, Severity = f.Severity, Category = f.Category, Title = f.Title + " (auto-action taken)",
                    Description = f.Description + "\n\nAUTOMATIC ACTION: " + result,
                    FilePath = f.FilePath, ProcessId = f.ProcessId, RemoteAddress = f.RemoteAddress, Key = f.Key
                });
            }
        }

        public static string[] QuickScanFolders()
        {
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return new[]
            {
                Path.Combine(profile, "Downloads"),
                Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
                Path.GetTempPath(),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments)) ?? "",
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"),
            }.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }

        public static string[] FullScanFolders() =>
            DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.RootDirectory.FullName).ToArray();

        private void CheckSchedule()
        {
            if (!Settings.ScheduledScanEnabled || ScheduledScanRunning) return;
            if (!TimeSpan.TryParse(Settings.ScheduledScanTime, out var at)) return;
            var now = DateTime.Now;
            if (now.TimeOfDay < at || Settings.LastScheduledScan.Date >= now.Date) return;
            Settings.LastScheduledScan = now;
            Settings.Save();
            _ = RunScheduledScanAsync();
        }

        public async Task RunScheduledScanAsync()
        {
            if (ScheduledScanRunning) return;
            ScheduledScanRunning = true;
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var results = new List<FileReport>();
            int total = 0;
            try
            {
                var dirs = Settings.ScheduledScanFull ? FullScanFolders() : QuickScanFolders();
                foreach (var d in dirs)
                {
                    var baseCount = total;
                    var progress = new Progress<(int scanned, string current)>(p =>
                    {
                        total = baseCount + p.scanned;
                        ScheduledScanProgress?.Invoke($"Scheduled scan: {total} files · {results.Count} flagged · {p.current}");
                    });
                    results.AddRange(await Task.Run(() => Files.ScanFolderAsync(d, progress, _cts?.Token ?? CancellationToken.None)));
                }
                LastScanResults = results.OrderByDescending(r => r.Risk).ToList();
                int crit = results.Count(r => r.Risk == Severity.Critical);
                LastScanSummary = $"Scheduled {(Settings.ScheduledScanFull ? "full" : "quick")} scan {DateTime.Now:yyyy-MM-dd HH:mm}: {total} files in {sw.Elapsed.TotalMinutes:F1} min, {results.Count} flagged ({crit} critical).";
                ScheduledScanProgress?.Invoke(LastScanSummary);
                if (results.Count > 0)
                    Alerts.Submit(new Finding
                    {
                        Severity = crit > 0 ? Severity.Critical : Severity.Suspicious, Category = "File",
                        Title = $"Scheduled scan found {results.Count} suspicious file(s)",
                        Description = LastScanSummary + "\n\n" + string.Join("\n", results.Take(20).Select(r => $"[{r.Risk}] {r.Path}\n   {r.ReasonText}")),
                        Key = $"schedscan|{DateTime.Now:yyyyMMdd}"
                    });
                if (Settings.ReportAfterScheduledScan) ReportGenerator.Generate(this, open: false);
            }
            catch (Exception ex) { ScheduledScanProgress?.Invoke("Scheduled scan failed: " + ex.Message); }
            finally { ScheduledScanRunning = false; }
        }

        // ---------------- v2 components ----------------

        public TelegramNotifier Telegram { get; }
        public Yara.YaraEngine? Yara { get; private set; }
        public EtwMonitor? Etw { get; private set; }
        public EventLogMonitor? EventLogs { get; private set; }

        private readonly LinkedList<SecurityEvent> _events = new();
        public IReadOnlyList<SecurityEvent> Events { get { lock (_events) return _events.ToList(); } }
        public event Action? EventsUpdated;

        public void ReloadYara()
        {
            Yara = Settings.YaraEnabled ? Core.Yara.YaraEngine.LoadDefault() : null;
            Files.Yara = Yara;
        }

        private void RecordEvent(SecurityEvent e)
        {
            lock (_events)
            {
                _events.AddFirst(e);
                while (_events.Count > 1000) _events.RemoveLast();
            }
            EventsUpdated?.Invoke();
        }

        private void StartV2()
        {
            if (Settings.EventLogEnabled)
            {
                try
                {
                    EventLogs = new EventLogMonitor(f => Alerts.Submit(Adjust(f)), RecordEvent);
                    EventLogs.Start();
                }
                catch (Exception ex) { Status?.Invoke("Event log monitor failed: " + ex.Message); }
            }
            if (Settings.EtwEnabled)
            {
                Etw = new EtwMonitor();
                Etw.ProcessStarted += OnEtwProcess;
                Etw.Connected += OnEtwConnect;
                Etw.Start();
            }
        }

        private void OnEtwProcess(ProcessInfo p)
        {
            TrackProcess(p.Pid, p.ParentPid, p.Name, p.Path);
            foreach (var f in _proc.Analyze(p)) SubmitProc(f);
            ApplyRules(CustomRules.EvaluateProcess(p), p.Name);

            // A brand-new unsigned program from a user folder: scan it with YARA right away.
            if (Yara != null && !p.Signed && !string.IsNullOrEmpty(p.Path) && FileAnalyzer.IsUserWritableLocation(p.Path))
            {
                var path = p.Path!;
                var pid = p.Pid;
                _ = Task.Run(() =>
                {
                    foreach (var m in Yara.ScanFile(path))
                    {
                        if (m.Severity == Severity.Info) continue;
                        Alerts.Submit(new Finding
                        {
                            Severity = m.Severity, Category = "File", Title = $"Malware rule matched on started program: {Path.GetFileName(path)}",
                            Description = $"YARA rule '{m.Rule}' matched: {m.Description}\nMatched strings: {string.Join(", ", m.MatchedStrings)}\n\nPath: {path}\nPID: {pid}",
                            FilePath = path, ProcessId = pid, Key = $"yara|{path}|{m.Rule}"
                        });
                    }
                });
            }
        }

        private void OnEtwConnect(ConnectionInfo c)
        {
            ProcessInfo? proc = null;
            if (!string.IsNullOrEmpty(c.ProcessPath))
            {
                var (signed, signer) = Native.Authenticode.Check(c.ProcessPath);
                proc = new ProcessInfo { Pid = c.Pid, Name = c.ProcessName, Path = c.ProcessPath, Signed = signed, Signer = signer };
            }
            foreach (var f in _net.Analyze(c, proc)) { if (f.Title.StartsWith("Script host")) SubmitProc(f); else Alerts.Submit(f); }
            ApplyRules(CustomRules.EvaluateConnection(c, proc), c.ProcessName);
            LookupIp(c);
        }

        private void LookupIp(ConnectionInfo c)
        {
            if (!(c.IsExternal && c.State == "ESTABLISHED" && Intel.HasAbuseIpDb)) return;
            lock (_ipLookups) { if (!_ipLookups.Add(c.RemoteAddress)) return; }
            _ = Task.Run(async () =>
            {
                var rep = await Intel.LookupIpAsync(c.RemoteAddress);
                if (rep == null) return;
                c.Reputation = rep.Value.summary;
                var f = _net.ReputationFinding(c, rep.Value.score);
                if (f != null) Alerts.Submit(f);
            });
        }

        public void Start()
        {
            if (_cts != null) return;
            _cts = new CancellationTokenSource();
            StartWatchers();
            StartV2();
            var token = _cts.Token;
            Task.Run(async () =>
            {
                while (!token.IsCancellationRequested)
                {
                    try { await ScanAsync(full: _tick % 12 == 0); }
                    catch (Exception ex) { Status?.Invoke("Scan error: " + ex.Message); }
                    try { CheckSchedule(); } catch { }
                    _tick++;
                    try { await Task.Delay(TimeSpan.FromSeconds(Math.Max(2, Settings.ScanIntervalSeconds)), token); } catch { }
                }
            }, token);
        }

        public void Stop()
        {
            _cts?.Cancel();
            _cts = null;
            foreach (var w in _watchers) w.Dispose();
            _watchers.Clear();
            Etw?.Dispose(); Etw = null;
            EventLogs?.Dispose(); EventLogs = null;
            Alerts.FlushBaseline();
        }

        public Task ScanNowAsync() => ScanAsync(full: true);

        private async Task ScanAsync(bool full)
        {
            if (!await _scanGate.WaitAsync(0)) return;
            try
            {
                Status?.Invoke(full ? "Full scan..." : "Monitoring");

                // ---- Processes ----
                var procs = _proc.Snapshot();
                foreach (var p in procs) TrackProcess(p.Pid, p.ParentPid, p.Name, p.Path);
                var alive = new HashSet<int>();
                foreach (var p in procs)
                {
                    alive.Add(p.Pid);
                    var key = p.Path ?? p.Name;
                    if (_seenPids.TryGetValue(p.Pid, out var prev) && prev == key)
                    {
                        // carry over analysis from previous snapshot
                        var old = Processes.FirstOrDefault(x => x.Pid == p.Pid);
                        if (old != null) { p.Signed = old.Signed; p.Signer = old.Signer; p.Risk = old.Risk; p.Notes = old.Notes; }
                        continue;
                    }
                    _seenPids[p.Pid] = key;
                    foreach (var f in _proc.Analyze(p)) SubmitProc(f);
                    ApplyRules(CustomRules.EvaluateProcess(p), p.Name);
                }
                foreach (var dead in _seenPids.Keys.Where(k => !alive.Contains(k)).ToList()) _seenPids.Remove(dead);
                Processes = procs;
                var byPid = procs.ToDictionary(p => p.Pid);

                // ---- Network ----
                var conns = _net.Snapshot(byPid);
                var oldConns = new Dictionary<string, ConnectionInfo>();
                foreach (var oc in Connections) oldConns.TryAdd(oc.Key + "|" + oc.Pid + "|" + oc.LocalPort, oc);
                foreach (var c in conns)
                {
                    byPid.TryGetValue(c.Pid, out var proc);
                    var ck = c.Key + "|" + c.Pid + "|" + c.LocalPort;
                    if (oldConns.TryGetValue(ck, out var old)) { c.Risk = old.Risk; c.Notes = old.Notes; c.Reputation = old.Reputation; }
                    if (_seenConnections.Add(ck))
                    {
                        foreach (var f in _net.Analyze(c, proc)) { if (f.Title.StartsWith("Script host")) SubmitProc(f); else Alerts.Submit(f); }
                        if (c.State != "LISTEN") ApplyRules(CustomRules.EvaluateConnection(c, proc), c.ProcessName);
                    }

                    LookupIp(c);
                }
                if (_seenConnections.Count > 20000) _seenConnections.Clear();
                Connections = conns;

                // ---- Startup / persistence ----
                if (full || _persistKeys == null)
                {
                    var entries = _persist.Snapshot();
                    bool first = _persistKeys == null;
                    var keys = new HashSet<string>(entries.Select(e => e.Key));
                    foreach (var e in entries)
                    {
                        bool isNew = !first && !_persistKeys!.Contains(e.Key);
                        foreach (var f in _persist.ToFindings(e, isNew)) Alerts.Submit(f);
                    }
                    _persistKeys = keys;
                    Startup = entries;
                    Alerts.FlushBaseline();
                }

                LastScan = DateTime.Now;
                Status?.Invoke(Settings.InLearningMode ? $"Learning mode (until {Settings.FirstRun.AddDays(Settings.LearningDays):dd MMM})" : "Protected - monitoring");
                SnapshotUpdated?.Invoke();
            }
            finally { _scanGate.Release(); }
        }

        // ---------------- File watchers ----------------

        private void StartWatchers()
        {
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var targets = new List<(string dir, string kind)>
            {
                (Path.Combine(profile, "Downloads"), "Downloads"),
                (Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "Desktop"),
                (Environment.GetFolderPath(Environment.SpecialFolder.Startup), "Startup"),
                (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), "Startup"),
            };
            foreach (var (dir, kind) in targets)
            {
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    var w = new FileSystemWatcher(dir) { IncludeSubdirectories = kind == "Downloads", EnableRaisingEvents = false };
                    w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite;
                    w.Created += (_, e) => OnFile(e.FullPath, kind);
                    w.Renamed += (_, e) => OnFile(e.FullPath, kind);
                    w.EnableRaisingEvents = true;
                    _watchers.Add(w);
                }
                catch { }
            }
        }

        private readonly HashSet<string> _recentFiles = new(StringComparer.OrdinalIgnoreCase);

        private void OnFile(string path, string kind)
        {
            if (!FileAnalyzer.IsRisky(path)) return;
            lock (_recentFiles) { if (!_recentFiles.Add(path)) return; }
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(2500); // let the download/write finish
                    if (!File.Exists(path)) return;
                    var r = await Files.AnalyzeAsync(path, Settings.OnlineLookups);
                    var name = Path.GetFileName(path);
                    Severity sev = kind == "Startup" ? (r.Risk == Severity.Critical ? Severity.Critical : Severity.Suspicious) : r.Risk;
                    string title = kind == "Startup" ? $"File added to Startup folder: {name}" : $"New file in {kind}: {name}";
                    Alerts.Submit(new Finding
                    {
                        Severity = sev, Category = "File", Title = title,
                        Description = string.Join("\n", r.Reasons) + $"\n\nPath: {path}\nSHA256: {r.Sha256}\nSigned: {(r.Signed ? r.Signer : "no")}\nVirusTotal: {r.VirusTotal}",
                        FilePath = path, Key = $"file|{path}|{r.Sha256}"
                    });
                    ApplyRules(CustomRules.EvaluateFile(path, r.Signed), null);
                }
                catch { }
                finally
                {
                    await Task.Delay(30000);
                    lock (_recentFiles) _recentFiles.Remove(path);
                }
            });
        }

        public void Dispose() => Stop();
    }
}
