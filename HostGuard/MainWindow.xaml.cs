using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using HostGuard.Core;
using HostGuard.UI;

namespace HostGuard
{
    public partial class MainWindow : Window
    {
        private bool _forceClose;
        private FileReport? _lastFileReport;
        private SecurityMonitor M => App.Monitor;

        public MainWindow()
        {
            InitializeComponent();
            var icon = App.MakeIcon(System.Drawing.Color.FromArgb(0x3B, 0x82, 0xF6));
            LogoImg.Source = Imaging.CreateBitmapSourceFromHIcon(icon.Handle, Int32Rect.Empty, BitmapSizeOptions.FromEmptyOptions());
            Icon = LogoImg.Source;

            M.SnapshotUpdated += OnSnapshot;
            M.EventsUpdated += OnEvents;
            M.ScheduledScanProgress += OnSchedProgress;
            App.AlertItems.CollectionChanged += (_, _) => { RefreshAlerts(); RefreshDashboard(); };
            Closed += (_, _) => { M.SnapshotUpdated -= OnSnapshot; M.EventsUpdated -= OnEvents; M.ScheduledScanProgress -= OnSchedProgress; };

            LoadSettingsUi();
            RefreshAlerts();
            RefreshDashboard();
            RefreshGrids();
        }

        public void ForceClose() { _forceClose = true; Close(); }

        protected override void OnClosing(CancelEventArgs e)
        {
            // Closing the window keeps protection running in the tray.
            if (!_forceClose) { e.Cancel = true; Hide(); }
            base.OnClosing(e);
        }

        private void OnSnapshot() => Dispatcher.BeginInvoke(() => { RefreshDashboard(); RefreshGrids(fromSnapshot: true); });

        private void OnSchedProgress(string s) => Dispatcher.BeginInvoke(() => SchedInfo.Text = s);

        private int _eventsPending;
        private void OnEvents()
        {
            // coalesce bursts of events into one UI refresh
            if (System.Threading.Interlocked.Exchange(ref _eventsPending, 1) == 1) return;
            Dispatcher.BeginInvoke(async () =>
            {
                await Task.Delay(500);
                _eventsPending = 0;
                if (Tabs.SelectedItem == EventsTab) RefreshGrids();
            });
        }

        public void SetStatus(string s)
        {
            if (!string.IsNullOrEmpty(s)) StatusText.Text = s + (M.LastScan == default ? "" : $"  ·  last scan {M.LastScan:HH:mm:ss}");
            var worst = App.WorstActive();
            StatusDot.Fill = (Brush)FindResource(worst == Severity.Critical ? "Bad" : worst == Severity.Suspicious ? "Warn" : "Good");
        }

        public void ShowAlertsTab() => Tabs.SelectedItem = AlertsTab;

        private void Tabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (e.Source != Tabs) return;
            if (Tabs.SelectedItem == QuarTab) RefreshQuarantine();
            if (Tabs.SelectedItem == RulesTab) RefreshRules();
            if (Tabs.SelectedItem == ReportsTab) RefreshReports();
            RefreshGrids();
        }

        // ================= Dashboard =================

        public void RefreshDashboard()
        {
            var active = App.AlertItems.Where(a => a.IsActive).ToList();
            int crit = active.Count(a => a.Risk == Severity.Critical);
            int sus = active.Count(a => a.Risk == Severity.Suspicious);
            int info = active.Count - crit - sus;
            int score = Math.Max(0, 100 - crit * 25 - sus * 8 - info * 1);
            ScoreText.Text = score.ToString();
            ScoreText.Foreground = (Brush)FindResource(score >= 85 ? "Good" : score >= 60 ? "Warn" : "Bad");
            ScoreHint.Text = crit > 0 ? "Critical threats need your attention!" : sus > 0 ? "Some suspicious activity to review." : "No active threats detected.";
            AlertCountText.Text = active.Count.ToString();
            AlertBreakdown.Text = $"{crit} critical · {sus} suspicious · {info} info";

            var procs = M.Processes;
            ProcCountText.Text = procs.Count == 0 ? "-" : procs.Count.ToString();
            ProcRiskText.Text = $"{procs.Count(p => p.Risk >= Severity.Suspicious)} risky · {procs.Count(p => !p.Signed && p.Path != null)} unsigned";
            var ext = M.Connections.Where(c => c.IsExternal && c.State == "ESTABLISHED").ToList();
            NetCountText.Text = M.Connections.Count == 0 ? "-" : ext.Count.ToString();
            NetRiskText.Text = $"{ext.Select(c => c.ProcessName).Distinct().Count()} programs online · {M.Connections.Count(c => c.Risk >= Severity.Suspicious)} risky";
            StartCountText.Text = M.Startup.Count == 0 ? "-" : M.Startup.Count.ToString();
            StartRiskText.Text = $"{M.Startup.Count(s => s.Risk >= Severity.Suspicious)} risky · {M.Startup.Count(s => !s.Signed)} unsigned";

            if (M.Settings.InLearningMode)
            {
                LearningBanner.Visibility = Visibility.Visible;
                LearningText.Text = $"Learning mode is on until {M.Settings.FirstRun.AddDays(M.Settings.LearningDays):dd MMM HH:mm}. HostGuard is learning what is normal on this PC; " +
                                    "only CRITICAL threats raise alerts during this time. You can end it in Settings.";
            }
            else LearningBanner.Visibility = Visibility.Collapsed;
            OnlineBanner.Visibility = (M.Intel.HasVirusTotal || M.Intel.HasAbuseIpDb) ? Visibility.Collapsed : Visibility.Visible;

            static string Mark(bool ok) => ok ? "● ON " : "○ OFF";
            var etw = M.Etw;
            EngEtw.Text = $"{Mark(etw?.Active == true)}  Real-time (ETW)" + (etw?.Active == true ? $" · {etw.ProcessEvents} proc / {etw.ConnectEvents} conn events" : etw != null && etw.Error.Length > 0 ? $" · {etw.Error}" : "");
            var logs = M.EventLogs;
            EngLog.Text = $"{Mark(logs != null && logs.ActiveLogs.Count > 0)}  Event logs" + (logs != null ? $" · {logs.ActiveLogs.Count} watched" + (logs.FailedLogs.Count > 0 ? $", {logs.FailedLogs.Count} unavailable" : "") : "");
            EngYara.Text = $"{Mark(M.Yara != null)}  YARA" + (M.Yara != null ? $" · {M.Yara.Rules.Count} rules" : "");
            EngTg.Text = $"{Mark(M.Telegram.Configured)}  Phone alerts (Telegram)";
            EngOnline.Text = $"{Mark(M.Intel.HasVirusTotal || M.Intel.HasAbuseIpDb)}  Online lookups" +
                             (M.Intel.HasVirusTotal ? " · VirusTotal" : "") + (M.Intel.HasAbuseIpDb ? " · AbuseIPDB" : "");
            foreach (var tb in new[] { EngEtw, EngLog, EngYara, EngTg, EngOnline })
                tb.Foreground = (Brush)FindResource(tb.Text.StartsWith("●") ? "Text" : "Muted");

            var recent = App.AlertItems.Take(8).ToList();
            RecentAlerts.ItemsSource = recent;
            NoAlertsText.Visibility = recent.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
            SetStatus(StatusText.Text.Split("  ·  ")[0]);
        }

        private async void ScanNow_Click(object sender, RoutedEventArgs e)
        {
            var b = (Button)sender;
            b.IsEnabled = false;
            StatusText.Text = "Full scan...";
            try { await M.ScanNowAsync(); } finally { b.IsEnabled = true; }
        }

        // ================= Grids =================

        /// <summary>Replaces the items while keeping the user's sort order and selection.</summary>
        private static void Rebind<T>(DataGrid grid, IEnumerable<T> items, Func<T, string> id)
        {
            var sorts = grid.Items.SortDescriptions.ToList();
            var sortCols = grid.Columns.Select(c => c.SortDirection).ToList();
            var selected = grid.SelectedItem is T s ? id(s) : null;
            var list = items.ToList();
            grid.ItemsSource = list;
            foreach (var sd in sorts) grid.Items.SortDescriptions.Add(sd);
            for (int i = 0; i < grid.Columns.Count; i++) grid.Columns[i].SortDirection = sortCols[i];
            if (selected != null) grid.SelectedItem = list.FirstOrDefault(x => id(x) == selected);
        }

        private void RefreshGrids(bool fromSnapshot = false)
        {
            if (Tabs.SelectedItem == ProcTab && ProcTreeMode.IsChecked == true)
            {
                // the tree is rebuilt only on demand, so expanding/selecting is not disturbed every few seconds
                if (!fromSnapshot) BuildTree();
            }
            else if (Tabs.SelectedItem == ProcTab)
            {
                var f = ProcFilter.Text.Trim();
                var q = M.Processes.AsEnumerable();
                if (f.Length > 0) q = q.Where(p => p.Name.Contains(f, StringComparison.OrdinalIgnoreCase) || (p.Path ?? "").Contains(f, StringComparison.OrdinalIgnoreCase) || p.Pid.ToString() == f);
                if (ProcRiskyOnly.IsChecked == true) q = q.Where(p => p.Risk >= Severity.Suspicious || (!p.Signed && p.Path != null));
                Rebind(ProcGrid, q.OrderByDescending(p => p.Risk).ThenBy(p => p.Name), p => p.Pid.ToString());
            }
            else if (Tabs.SelectedItem == NetTab)
            {
                var f = NetFilter.Text.Trim();
                var q = M.Connections.AsEnumerable();
                if (NetListenOnly.IsChecked == true) q = q.Where(c => c.State == "LISTEN");
                else if (NetExternalOnly.IsChecked == true) q = q.Where(c => c.IsExternal);
                if (f.Length > 0) q = q.Where(c => c.ProcessName.Contains(f, StringComparison.OrdinalIgnoreCase) || c.RemoteAddress.Contains(f) || c.LocalPort.ToString() == f || c.RemotePort.ToString() == f);
                Rebind(NetGrid, q.OrderByDescending(c => c.Risk).ThenBy(c => c.ProcessName), c => c.Key + c.Pid + c.LocalPort);
            }
            else if (Tabs.SelectedItem == StartTab)
            {
                var f = StartFilter.Text.Trim();
                var q = M.Startup.AsEnumerable();
                if (StartHideMs.IsChecked == true) q = q.Where(s => !(s.Signed && s.Signer.Contains("Microsoft", StringComparison.OrdinalIgnoreCase)));
                if (f.Length > 0) q = q.Where(s => s.Name.Contains(f, StringComparison.OrdinalIgnoreCase) || s.Command.Contains(f, StringComparison.OrdinalIgnoreCase));
                Rebind(StartGrid, q.OrderByDescending(s => s.Risk).ThenBy(s => s.Kind).ThenBy(s => s.Name), s => s.Key);
            }
            else if (Tabs.SelectedItem == EventsTab)
            {
                var q = M.Events.AsEnumerable();
                if (EvtHideInfo.IsChecked == true) q = q.Where(e => !(e.EventId == 4625 && e.Risk == Severity.Info));
                Rebind(EventsGrid, q, e => e.TimeText + e.EventId + e.Summary);
                var logs = M.EventLogs;
                EvtStatus.Text = logs == null ? "Event log monitoring is off." :
                    $"Watching: {string.Join(", ", logs.ActiveLogs.Select(l => l.Replace("Microsoft-Windows-", "").Split('/')[0]))}" +
                    (logs.FailedLogs.Count > 0 ? $"   (unavailable: {string.Join(", ", logs.FailedLogs.Select(l => l.Replace("Microsoft-Windows-", "").Split('/')[0]))})" : "");
            }
        }

        private void Filter_Changed(object sender, RoutedEventArgs e) => RefreshGrids();

        // ================= Alerts =================

        private void RefreshAlerts()
        {
            var sel = AlertsGrid.SelectedItem;
            var q = App.AlertItems.AsEnumerable();
            if (ActiveOnly.IsChecked == true) q = q.Where(a => a.IsActive);
            var list = q.ToList();
            AlertsGrid.ItemsSource = list;
            if (sel != null && list.Contains(sel)) AlertsGrid.SelectedItem = sel;
        }

        private void AlertFilter_Changed(object sender, RoutedEventArgs e) => RefreshAlerts();

        private AlertItem? SelectedAlert => AlertsGrid.SelectedItem as AlertItem;

        private void AlertsGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            var a = SelectedAlert;
            ActionResult.Text = "";
            if (a == null) { DetailTitle.Text = "Select an alert"; DetailText.Text = ""; DetailActions.IsEnabled = false; return; }
            DetailTitle.Text = $"[{a.SeverityText}] {a.Title}";
            DetailText.Text = $"Time: {a.Time}\nType: {a.Category}\nStatus: {a.Status}\n\n{a.Finding.Description}\n\nWhat to do:\n{Advice(a.Finding)}";
            DetailActions.IsEnabled = true;
        }

        private static string Advice(Finding f) => f.Severity switch
        {
            Severity.Critical => "• If you don't recognise this, Kill the process, Block its internet access and Quarantine the file.\n• Then run a full Microsoft Defender scan.\n• If you know and trust it, click Trust.",
            Severity.Suspicious => "• Check whether you installed/started this yourself.\n• Use 'Scan file' to check it (VirusTotal if a key is set).\n• Trust it if it is legitimate, otherwise block/quarantine.",
            _ => "• Informational. Review and mark resolved or trust it."
        };

        private void Act(Func<Finding, string> action)
        {
            var a = SelectedAlert;
            if (a == null) return;
            ActionResult.Text = action(a.Finding);
        }

        private void Kill_Click(object sender, RoutedEventArgs e) => Act(f =>
            f.ProcessId is int pid ? (Confirm($"Terminate process PID {pid}?") ? ResponseActions.KillProcess(pid) : "Cancelled.") : "This alert has no process.");

        private void BlockProgram_Click(object sender, RoutedEventArgs e) => Act(f =>
            string.IsNullOrEmpty(f.FilePath) ? "No program path for this alert." : ResponseActions.BlockProgram(f.FilePath!));

        private void BlockIp_Click(object sender, RoutedEventArgs e) => Act(f =>
            string.IsNullOrEmpty(f.RemoteAddress) ? "This alert has no remote IP." : ResponseActions.BlockIp(f.RemoteAddress!));

        private void Quarantine_Click(object sender, RoutedEventArgs e) => Act(f =>
        {
            if (string.IsNullOrEmpty(f.FilePath)) return "No file for this alert.";
            if (!Confirm($"Move this file to quarantine? Running copies will be terminated.\n\n{f.FilePath}")) return "Cancelled.";
            var r = ResponseActions.Quarantine(f.FilePath!);
            if (r.Contains("moved")) SelectedAlert!.Status = "Resolved";
            return r;
        });

        private void Trust_Click(object sender, RoutedEventArgs e)
        {
            var a = SelectedAlert;
            if (a == null) return;
            bool file = !string.IsNullOrEmpty(a.Finding.FilePath) &&
                        MessageBox.Show($"Trust this program for ALL future alerts?\n\n{a.Finding.FilePath}\n\nYes = trust the program, No = trust only this specific alert.",
                            "Trust", MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;
            M.Alerts.Trust(a.Finding, file);
            foreach (var x in App.AlertItems.Where(x => x.IsActive && (x.Finding.Key == a.Finding.Key || (file && x.Finding.FilePath == a.Finding.FilePath))))
                x.Status = "Trusted";
            ActionResult.Text = "Trusted. You will not be warned about this again.";
            AfterStatusChange();
        }

        private void TrustParent_Click(object sender, RoutedEventArgs e)
        {
            var a = SelectedAlert;
            if (a == null) return;
            if (a.Finding.ProcessId is not int pid) { ActionResult.Text = "This alert has no process, so there is no parent app to trust."; return; }
            var s = M.SuggestTrustedParent(pid);
            // the process may already have exited: fall back to the parent recorded in the alert
            if (s == null && ParentPidOf(a.Finding) is int ppid) s = M.SuggestTrustedParent(ppid, includeSelf: true);
            if (s == null)
            {
                ActionResult.Text = "No signed parent app found (it may have exited, be unsigned, or be a generic Windows process like explorer.exe, which can't be trusted).";
                return;
            }
            var (name, signer, path) = s.Value;
            if (!Confirm($"Trust everything started by this app?\n\n{name}\nSigned by: {signer}\n{path}\n\n" +
                         "Alerts for programs it starts will be logged quietly (no popup, no score impact) instead of alerting. " +
                         "YARA malware matches and your custom rules still alert normally.")) return;
            var entry = $"{name}|{signer}";
            if (!M.Settings.TrustedParents.Contains(entry)) M.Settings.TrustedParents.Add(entry);
            M.Settings.Save();
            int n = 0;
            foreach (var x in App.AlertItems.Where(x => x.IsActive && IsFromTrustedParent(x.Finding)))
            { x.Status = "Trusted"; n++; }
            ActionResult.Text = $"{name} is now a trusted parent app. {n} active alert(s) marked as trusted.";
            RefreshTrustedParents();
            AfterStatusChange();
        }

        private static int? ParentPidOf(Finding f)
        {
            var m = System.Text.RegularExpressions.Regex.Match(f.Description, @"Parent: .*\(PID (\d+)\)");
            return m.Success && int.TryParse(m.Groups[1].Value, out var p) ? p : null;
        }

        private bool IsFromTrustedParent(Finding f) =>
            (f.ProcessId is int p && M.TrustedAncestor(p) != null) ||
            (ParentPidOf(f) is int pp && M.TrustedAncestor(pp, includeSelf: true) != null);

        private void RefreshTrustedParents() =>
            TrustedParentList.ItemsSource = M.Settings.TrustedParents.Select(t => t.Replace("|", "   signed by: ")).ToList();

        private void RemoveTrustedParent_Click(object sender, RoutedEventArgs e)
        {
            if (TrustedParentList.SelectedIndex < 0) return;
            M.Settings.TrustedParents.RemoveAt(TrustedParentList.SelectedIndex);
            M.Settings.Save();
            RefreshTrustedParents();
        }

        private void Resolve_Click(object sender, RoutedEventArgs e)
        {
            if (SelectedAlert == null) return;
            SelectedAlert.Status = "Resolved";
            AfterStatusChange();
        }

        private void ResolveAll_Click(object sender, RoutedEventArgs e)
        {
            foreach (var a in App.AlertItems.Where(a => a.IsActive)) a.Status = "Resolved";
            AfterStatusChange();
        }

        private void AfterStatusChange()
        {
            RefreshAlerts();
            RefreshDashboard();
            App.Current.UpdateTray();
        }

        private async void ScanAlertFile_Click(object sender, RoutedEventArgs e)
        {
            var p = SelectedAlert?.Finding.FilePath;
            if (string.IsNullOrEmpty(p)) { ActionResult.Text = "No file for this alert."; return; }
            await ScanFile(p);
        }

        private static bool Confirm(string msg) =>
            MessageBox.Show(msg, "HostGuard", MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes;

        // ================= Grid actions =================

        private ProcessInfo? SelectedProcess =>
            ProcTreeMode.IsChecked == true ? (ProcTree.SelectedItem as ProcNode)?.Info : ProcGrid.SelectedItem as ProcessInfo;

        private void KillSelectedProc_Click(object sender, RoutedEventArgs e)
        {
            if (SelectedProcess is ProcessInfo p && Confirm($"Terminate {p.Name} (PID {p.Pid}) and its child processes?"))
                MessageBox.Show(ResponseActions.KillProcess(p.Pid), "HostGuard");
        }

        private async void ScanSelectedProc_Click(object sender, RoutedEventArgs e)
        {
            if (SelectedProcess is ProcessInfo p && !string.IsNullOrEmpty(p.Path)) await ScanFile(p.Path!);
        }

        // ================= Process tree =================

        private void ProcTreeMode_Click(object sender, RoutedEventArgs e)
        {
            bool tree = ProcTreeMode.IsChecked == true;
            ProcTree.Visibility = tree ? Visibility.Visible : Visibility.Collapsed;
            ProcGrid.Visibility = tree ? Visibility.Collapsed : Visibility.Visible;
            TreeRefreshBtn.Visibility = tree ? Visibility.Visible : Visibility.Collapsed;
            RefreshGrids();
        }

        private void ProcTreeRefresh_Click(object sender, RoutedEventArgs e) => BuildTree();

        private void BuildTree() =>
            ProcTree.ItemsSource = ProcNode.Build(M.Processes, ProcFilter.Text.Trim(), ProcRiskyOnly.IsChecked == true);

        // ================= Custom rules =================

        private CustomRule? _editingRule;

        private void RefreshRules()
        {
            var sel = RulesGrid.SelectedItem;
            RulesGrid.ItemsSource = null;
            RulesGrid.ItemsSource = M.CustomRules.Rules;
            if (sel != null && M.CustomRules.Rules.Contains(sel)) RulesGrid.SelectedItem = sel;
        }

        private void RulesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            _editingRule = RulesGrid.SelectedItem as CustomRule;
            RuleEditor.IsEnabled = _editingRule != null;
            RuleResult.Text = "";
            if (_editingRule == null) return;
            var r = _editingRule;
            REName.Text = r.Name; REEnabled.IsChecked = r.Enabled;
            RETarget.SelectedIndex = (int)r.Target; RESeverity.SelectedIndex = (int)r.Severity; REAction.SelectedIndex = (int)r.Action;
            RENameRx.Text = r.NameRegex; REPathRx.Text = r.PathRegex; RECmdRx.Text = r.CommandLineRegex; REParentRx.Text = r.ParentRegex;
            REIpRx.Text = r.RemoteAddressRegex; REPorts.Text = r.RemotePorts; REUnsigned.IsChecked = r.UnsignedOnly; REDesc.Text = r.Description;
        }

        private CustomRule? ReadEditor(out string? error)
        {
            error = null;
            foreach (var (label, box) in new[] { ("Name", RENameRx), ("Path", REPathRx), ("Command line", RECmdRx), ("Parent", REParentRx), ("Remote IP", REIpRx) })
            {
                var err = CustomRule.ValidateRegex(box.Text);
                if (err != null) { error = $"{label} regex is invalid: {err}"; return null; }
            }
            if (REPorts.Text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Any(p => !int.TryParse(p, out _)))
            { error = "Ports must be numbers separated by commas."; return null; }
            var r = new CustomRule
            {
                Id = _editingRule?.Id ?? Guid.NewGuid().ToString("N")[..8],
                Name = string.IsNullOrWhiteSpace(REName.Text) ? "Unnamed rule" : REName.Text.Trim(),
                Enabled = REEnabled.IsChecked == true,
                Target = (RuleTarget)Math.Max(0, RETarget.SelectedIndex),
                Severity = (Severity)Math.Max(0, RESeverity.SelectedIndex),
                Action = (RuleAction)Math.Max(0, REAction.SelectedIndex),
                NameRegex = RENameRx.Text.Trim(), PathRegex = REPathRx.Text.Trim(), CommandLineRegex = RECmdRx.Text.Trim(),
                ParentRegex = REParentRx.Text.Trim(), RemoteAddressRegex = REIpRx.Text.Trim(), RemotePorts = REPorts.Text.Trim(),
                UnsignedOnly = REUnsigned.IsChecked == true, Description = REDesc.Text.Trim()
            };
            if (!r.HasCondition) { error = "Fill in at least one condition (otherwise the rule would match everything)."; return null; }
            if (r.Action != RuleAction.Alert && r.Target == RuleTarget.Process && string.IsNullOrWhiteSpace(r.NameRegex) && string.IsNullOrWhiteSpace(r.PathRegex) && string.IsNullOrWhiteSpace(r.CommandLineRegex))
            { error = "Auto-actions on processes need a name, path or command-line condition, to avoid killing the wrong programs."; return null; }
            return r;
        }

        private void RuleNew_Click(object sender, RoutedEventArgs e)
        {
            var r = new CustomRule { Name = "New rule", Enabled = false, NameRegex = @"^example\.exe$" };
            M.CustomRules.Rules.Add(r);
            M.CustomRules.Save();
            RefreshRules();
            RulesGrid.SelectedItem = r;
            RulesGrid.ScrollIntoView(r);
        }

        private void RuleSave_Click(object sender, RoutedEventArgs e)
        {
            if (_editingRule == null) return;
            var r = ReadEditor(out var err);
            if (r == null) { RuleResult.Foreground = (Brush)FindResource("Bad"); RuleResult.Text = err; return; }
            if (r.Action != RuleAction.Alert && r.Enabled &&
                !Confirm($"This rule will automatically '{REAction.Text}' anything it matches, without asking. Save it?")) return;
            var idx = M.CustomRules.Rules.IndexOf(_editingRule);
            if (idx < 0) return;
            M.CustomRules.Rules[idx] = r;
            M.CustomRules.Save();
            _editingRule = r;
            RefreshRules();
            RulesGrid.SelectedItem = r;
            RuleResult.Foreground = (Brush)FindResource("Good");
            RuleResult.Text = "Saved. The rule is active immediately.";
        }

        private void RuleDelete_Click(object sender, RoutedEventArgs e)
        {
            if (RulesGrid.SelectedItem is not CustomRule r || !Confirm($"Delete rule '{r.Name}'?")) return;
            M.CustomRules.Rules.Remove(r);
            M.CustomRules.Save();
            RefreshRules();
        }

        private void RuleDefaults_Click(object sender, RoutedEventArgs e)
        {
            if (!Confirm("Add back any missing built-in rules? Your own rules are kept.")) return;
            var path = Path.Combine(Settings.DataDir, "custom_rules.json");
            var mine = M.CustomRules.Rules.ToList();
            try { File.Delete(path); } catch { }
            var defaults = CustomRuleSet.Load();
            foreach (var d in defaults.Rules.Where(d => mine.All(m => m.Id != d.Id))) mine.Add(d);
            M.CustomRules = new CustomRuleSet { Rules = mine };
            M.CustomRules.Save();
            RefreshRules();
        }

        private void RuleTest_Click(object sender, RoutedEventArgs e)
        {
            var r = ReadEditor(out var err);
            if (r == null) { RuleResult.Foreground = (Brush)FindResource("Bad"); RuleResult.Text = err; return; }
            r.Enabled = true;
            List<string> hits = r.Target switch
            {
                RuleTarget.Process => M.Processes.Where(r.Matches).Select(p => $"{p.Name} (PID {p.Pid})").ToList(),
                RuleTarget.Connection => M.Connections.Where(c => c.State != "LISTEN" && r.Matches(c, M.Processes.FirstOrDefault(p => p.Pid == c.Pid))).Select(c => $"{c.ProcessName} → {c.RemoteAddress}:{c.RemotePort}").Distinct().ToList(),
                _ => M.LastScanResults.Where(f => r.Matches(f.Path, f.Signed)).Select(f => f.FileName).ToList()
            };
            RuleResult.Foreground = (Brush)FindResource(hits.Count == 0 ? "Good" : "Warn");
            RuleResult.Text = hits.Count == 0 ? "No current " + r.Target.ToString().ToLowerInvariant() + " matches this rule." :
                $"Matches {hits.Count} right now (nothing was done - this is only a test):\n  " + string.Join("\n  ", hits.Take(10));
        }

        // ================= Reports =================

        private void RefreshReports() => ReportList.ItemsSource = ReportGenerator.List().Select(Path.GetFileName).ToList();

        private async Task MakeReport(int days)
        {
            ReportResult.Text = "Generating...";
            var (html, pdf) = await Task.Run(() => ReportGenerator.Generate(M, open: true, days: days));
            ReportResult.Text = pdf != null ? $"Saved: {Path.GetFileName(pdf)} (+ HTML)" : $"Saved: {Path.GetFileName(html)} (PDF needs Microsoft Edge; use Ctrl+P → Microsoft Print to PDF)";
            RefreshReports();
        }

        private async void Report7_Click(object sender, RoutedEventArgs e) => await MakeReport(7);
        private async void Report30_Click(object sender, RoutedEventArgs e) => await MakeReport(30);

        private void ReportOpen_Click(object sender, RoutedEventArgs e)
        {
            if (ReportList.SelectedItem is not string name) return;
            try { Process.Start(new ProcessStartInfo(Path.Combine(ReportGenerator.ReportsDir, name)) { UseShellExecute = true }); } catch { }
        }

        private void ReportFolder_Click(object sender, RoutedEventArgs e)
        {
            Directory.CreateDirectory(ReportGenerator.ReportsDir);
            Process.Start(new ProcessStartInfo("explorer.exe", ReportGenerator.ReportsDir) { UseShellExecute = true });
        }

        // ================= E-mail / schedule =================

        private void SaveMailUi()
        {
            var s = M.Settings;
            s.EmailEnabled = MailEnabled.IsChecked == true;
            s.SmtpHost = MailHost.Text.Trim();
            s.SmtpPort = int.TryParse(MailPort.Text.Trim(), out var port) ? port : 587;
            s.SmtpSsl = MailSsl.IsChecked == true;
            s.SmtpUser = MailUser.Text.Trim();
            s.SmtpPassword = MailPass.Password;
            s.EmailTo = MailTo.Text.Trim();
            s.EmailMinSeverity = (Severity)Math.Max(0, MailSev.SelectedIndex);
        }

        private async void MailTest_Click(object sender, RoutedEventArgs e)
        {
            SaveMailUi();
            if (string.IsNullOrWhiteSpace(M.Settings.EmailTo)) { MailResult.Text = "Enter a recipient address."; return; }
            MailResult.Text = "Sending...";
            var r = await M.Email.SendAsync("[HostGuard] Test e-mail", $"E-mail alerts from {Environment.MachineName} are working.\n\n-- HostGuard");
            MailResult.Text = r == "OK" ? "Sent! Check your inbox (and spam folder). Click 'Save settings' to keep it." : r;
        }

        private async void SchedRunNow_Click(object sender, RoutedEventArgs e)
        {
            if (M.ScheduledScanRunning) { SchedInfo.Text = "A scheduled scan is already running."; return; }
            SaveScheduleUi();
            SchedInfo.Text = "Starting...";
            await M.RunScheduledScanAsync();
        }

        private void SaveScheduleUi()
        {
            var s = M.Settings;
            s.ScheduledScanEnabled = SchedEnabled.IsChecked == true;
            if (TimeSpan.TryParse(SchedTime.Text.Trim(), out var t) && t < TimeSpan.FromDays(1)) s.ScheduledScanTime = t.ToString(@"hh\:mm");
            s.ScheduledScanFull = SchedType.SelectedIndex == 1;
            s.ReportAfterScheduledScan = SchedReport.IsChecked == true;
        }

        private void BlockSelectedIp_Click(object sender, RoutedEventArgs e)
        {
            if (NetGrid.SelectedItem is ConnectionInfo c && c.RemoteAddress != "*")
                MessageBox.Show(ResponseActions.BlockIp(c.RemoteAddress), "HostGuard");
        }

        private void BlockSelectedNetProgram_Click(object sender, RoutedEventArgs e)
        {
            if (NetGrid.SelectedItem is ConnectionInfo c && !string.IsNullOrEmpty(c.ProcessPath) && Confirm($"Block all internet access for {c.ProcessName}?"))
                MessageBox.Show(ResponseActions.BlockProgram(c.ProcessPath!), "HostGuard");
        }

        private void KillSelectedNet_Click(object sender, RoutedEventArgs e)
        {
            if (NetGrid.SelectedItem is ConnectionInfo c && Confirm($"Terminate {c.ProcessName} (PID {c.Pid})?"))
                MessageBox.Show(ResponseActions.KillProcess(c.Pid), "HostGuard");
        }

        private async void ScanSelectedStart_Click(object sender, RoutedEventArgs e)
        {
            if (StartGrid.SelectedItem is PersistenceEntry s && !string.IsNullOrEmpty(s.TargetPath)) await ScanFile(s.TargetPath!);
        }

        // ================= File scan =================

        private async Task ScanFile(string path)
        {
            Tabs.SelectedItem = FileTab;
            FileResult.Text = $"Scanning {path} ...";
            var r = await Task.Run(() => M.Files.AnalyzeAsync(path, M.Settings.OnlineLookups));
            ShowReport(r);
        }

        private void ShowReport(FileReport r)
        {
            _lastFileReport = r;
            FileResult.Text =
                $"RESULT:      {r.Risk.ToString().ToUpperInvariant()}\n\n" +
                $"File:        {r.Path}\n" +
                $"Size:        {r.Size:N0} bytes\n" +
                $"SHA256:      {r.Sha256}\n" +
                $"Executable:  {(r.IsExecutable ? "yes" : "no")}\n" +
                $"Signed:      {(r.Signed ? "yes - " + r.Signer : "NO")}\n" +
                $"Entropy:     {r.Entropy} / 8\n" +
                $"VirusTotal:  {(M.Intel.HasVirusTotal ? r.VirusTotal : "no API key (Settings)")}\n" +
                $"YARA:        {(M.Yara == null ? "disabled" : r.YaraMatches.Count == 0 ? "no rule matched" : string.Join("\n             ", r.YaraMatches))}\n\n" +
                "Findings:\n  • " + string.Join("\n  • ", r.Reasons) +
                (string.IsNullOrEmpty(r.Sha256) ? "" : $"\n\nLook it up manually: https://www.virustotal.com/gui/file/{r.Sha256}");
        }

        private async void BrowseFile_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new Microsoft.Win32.OpenFileDialog { Title = "Choose a file to scan" };
            if (dlg.ShowDialog(this) == true) await ScanFile(dlg.FileName);
        }

        private async void DropZone_Drop(object sender, DragEventArgs e)
        {
            if (e.Data.GetData(DataFormats.FileDrop) is not string[] files || files.Length == 0) return;
            if (Directory.Exists(files[0])) await ScanFolders(new[] { files[0] });
            else await ScanFile(files[0]);
        }

        private void QuarantineScanned_Click(object sender, RoutedEventArgs e)
        {
            var r = ScanGrid.SelectedItem as FileReport ?? _lastFileReport;
            if (r == null || !r.Exists) return;
            if (Confirm($"Move to quarantine?\n\n{r.Path}"))
                FileResult.Text += "\n\n" + ResponseActions.Quarantine(r.Path);
        }

        private System.Threading.CancellationTokenSource? _scanCts;
        private readonly System.Collections.ObjectModel.ObservableCollection<FileReport> _scanResults = new();

        private void ScanGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (ScanGrid.SelectedItem is FileReport r) ShowReport(r);
        }

        private async void QuickScan_Click(object sender, RoutedEventArgs e)
        {
            await ScanFolders(SecurityMonitor.QuickScanFolders());
        }

        private async void ScanFolder_Click(object sender, RoutedEventArgs e)
        {
            var dlg = new Microsoft.Win32.OpenFolderDialog { Title = "Choose a folder to scan" };
            if (dlg.ShowDialog(this) == true) await ScanFolders(new[] { dlg.FolderName });
        }

        private void CancelScan_Click(object sender, RoutedEventArgs e) => _scanCts?.Cancel();

        private async Task ScanFolders(string[] dirs)
        {
            if (_scanCts != null) return;
            Tabs.SelectedItem = FileTab;
            _scanCts = new System.Threading.CancellationTokenSource();
            CancelScanBtn.IsEnabled = true;
            _scanResults.Clear();
            ScanGrid.ItemsSource = _scanResults;
            FileResult.Text = "";
            var sw = Stopwatch.StartNew();
            int total = 0;
            try
            {
                foreach (var dir in dirs)
                {
                    if (_scanCts.IsCancellationRequested) break;
                    var baseCount = total;
                    var progress = new Progress<(int scanned, string current)>(p =>
                    {
                        total = baseCount + p.scanned;
                        ScanProgress.Text = $"Scanned {total} files · {_scanResults.Count} flagged · {p.current}";
                    });
                    var token = _scanCts.Token;
                    var found = await Task.Run(() => M.Files.ScanFolderAsync(dir, progress, token));
                    foreach (var r in found.OrderByDescending(r => r.Risk)) _scanResults.Add(r);
                }
            }
            catch (Exception ex) { FileResult.Text = "Scan error: " + ex.Message; }
            finally
            {
                bool cancelled = _scanCts.IsCancellationRequested;
                _scanCts = null;
                CancelScanBtn.IsEnabled = false;
                int crit = _scanResults.Count(r => r.Risk == Severity.Critical);
                ScanProgress.Text = $"{(cancelled ? "Cancelled" : "Finished")}: {total} files in {sw.Elapsed.TotalSeconds:F0}s · {_scanResults.Count} flagged ({crit} critical)." +
                                    (_scanResults.Count == 0 ? " Nothing suspicious found." : " Select a row for details.");
                M.LastScanResults = _scanResults.ToList();
                M.LastScanSummary = $"Manual scan {DateTime.Now:yyyy-MM-dd HH:mm}: {total} files, {_scanResults.Count} flagged ({crit} critical){(cancelled ? ", cancelled" : "")}.";
                if (crit > 0)
                    App.Monitor.Alerts.Submit(new Finding
                    {
                        Severity = Severity.Critical, Category = "File", Title = $"Scan found {crit} critical file(s)",
                        Description = string.Join("\n", _scanResults.Where(r => r.Risk == Severity.Critical).Take(20).Select(r => $"{r.Path}\n   {r.ReasonText}")),
                        Key = $"scan|{DateTime.Now:yyyyMMddHHmmss}"
                    });
            }
        }

        // ================= Quarantine =================

        private void RefreshQuarantine() => QuarList.ItemsSource = ResponseActions.ListQuarantine().Select(Path.GetFileName).ToList();

        private string? SelectedQuarantined => QuarList.SelectedItem is string s ? Path.Combine(ResponseActions.QuarantineDir, s) : null;

        private void Restore_Click(object sender, RoutedEventArgs e)
        {
            var q = SelectedQuarantined;
            if (q == null) return;
            if (!Confirm("Restore this file to its original location? Only do this if you are sure it is safe.")) return;
            QuarResult.Text = ResponseActions.Restore(q);
            RefreshQuarantine();
        }

        private void DeleteQuarantined_Click(object sender, RoutedEventArgs e)
        {
            var q = SelectedQuarantined;
            if (q == null) return;
            if (!Confirm("Permanently delete this file? This cannot be undone.")) return;
            try { File.Delete(q); File.Delete(q + ".json"); QuarResult.Text = "Deleted."; }
            catch (Exception ex) { QuarResult.Text = ex.Message; }
            RefreshQuarantine();
        }

        // ================= Settings =================

        private void LoadSettingsUi()
        {
            var s = M.Settings;
            OnlineCheck.IsChecked = s.OnlineLookups;
            VtKey.Password = s.VirusTotalApiKey;
            AbuseKey.Password = s.AbuseIpDbApiKey;
            SensCombo.SelectedIndex = (int)s.Sensitivity;
            PopupCheck.IsChecked = s.CriticalPopup;
            SoundCheck.IsChecked = s.SoundOnCritical;
            AutoStartCheck.IsChecked = AutoStart.IsEnabled();
            TgEnabled.IsChecked = s.TelegramEnabled;
            TgToken.Password = s.TelegramBotToken;
            TgChat.Text = s.TelegramChatId;
            TgSev.SelectedIndex = (int)s.TelegramMinSeverity;
            EtwCheck.IsChecked = s.EtwEnabled;
            EvtCheck.IsChecked = s.EventLogEnabled;
            YaraCheck.IsChecked = s.YaraEnabled;
            MailEnabled.IsChecked = s.EmailEnabled; MailHost.Text = s.SmtpHost; MailPort.Text = s.SmtpPort.ToString(); MailSsl.IsChecked = s.SmtpSsl;
            MailUser.Text = s.SmtpUser; MailPass.Password = s.SmtpPassword; MailTo.Text = s.EmailTo; MailSev.SelectedIndex = (int)s.EmailMinSeverity;
            SchedEnabled.IsChecked = s.ScheduledScanEnabled; SchedTime.Text = s.ScheduledScanTime; SchedType.SelectedIndex = s.ScheduledScanFull ? 1 : 0;
            SchedReport.IsChecked = s.ReportAfterScheduledScan;
            SchedInfo.Text = s.LastScheduledScan == DateTime.MinValue ? "Never run yet." : $"Last run: {s.LastScheduledScan:dd MMM yyyy HH:mm}. {M.LastScanSummary}";
            UpdateYaraInfo();
            RefreshTrustedParents();
            UpdateLearnInfo();
            DataDirText.Text = $"Data folder: {Settings.DataDir}";
        }

        private void UpdateLearnInfo()
        {
            var s = M.Settings;
            LearnInfo.Text = (s.InLearningMode
                ? $"ON until {s.FirstRun.AddDays(s.LearningDays):dd MMM yyyy HH:mm}. Non-critical activity is recorded as 'normal' without alerting."
                : "OFF. Anything new and suspicious raises an alert.") + $"  Known-normal items: {M.Alerts.BaselineCount}. Trusted items: {s.Whitelist.Count}.";
        }

        private void SaveSettings_Click(object sender, RoutedEventArgs e)
        {
            var s = M.Settings;
            s.OnlineLookups = OnlineCheck.IsChecked == true;
            s.VirusTotalApiKey = VtKey.Password.Trim();
            s.AbuseIpDbApiKey = AbuseKey.Password.Trim();
            s.Sensitivity = (Sensitivity)Math.Max(0, SensCombo.SelectedIndex);
            s.CriticalPopup = PopupCheck.IsChecked == true;
            s.SoundOnCritical = SoundCheck.IsChecked == true;
            SaveTelegramUi();
            SaveMailUi();
            SaveScheduleUi();
            s.EtwEnabled = EtwCheck.IsChecked == true;
            s.EventLogEnabled = EvtCheck.IsChecked == true;
            s.YaraEnabled = YaraCheck.IsChecked == true;
            s.Save();
            var autoMsg = AutoStart.Set(AutoStartCheck.IsChecked == true);
            SettingsResult.Text = "Saved. " + autoMsg;
            RefreshDashboard();
        }

        private void SaveTelegramUi()
        {
            var s = M.Settings;
            s.TelegramEnabled = TgEnabled.IsChecked == true;
            s.TelegramBotToken = TgToken.Password.Trim();
            s.TelegramChatId = TgChat.Text.Trim();
            s.TelegramMinSeverity = (Severity)Math.Max(0, TgSev.SelectedIndex);
        }

        private async void TgFind_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(TgToken.Password)) { TgResult.Text = "Paste the bot token first."; return; }
            TgResult.Text = "Looking...";
            var (id, msg) = await M.Telegram.DiscoverChatIdAsync(TgToken.Password);
            if (id != null) TgChat.Text = id;
            TgResult.Text = msg;
        }

        private async void TgTest_Click(object sender, RoutedEventArgs e)
        {
            SaveTelegramUi();
            if (string.IsNullOrWhiteSpace(M.Settings.TelegramBotToken) || string.IsNullOrWhiteSpace(M.Settings.TelegramChatId)) { TgResult.Text = "Token and chat ID are required."; return; }
            TgResult.Text = "Sending...";
            var r = await M.Telegram.SendAsync($"✅ <b>HostGuard test</b>\nPhone alerts from <b>{Environment.MachineName}</b> are working.");
            TgResult.Text = r == "OK" ? "Sent! Check your phone. Click 'Save settings' to keep it." : r;
        }

        private void UpdateYaraInfo()
        {
            var y = M.Yara;
            YaraInfo.Text = y == null ? "YARA is disabled." :
                $"{y.Rules.Count} rules loaded from {Core.Yara.YaraEngine.RulesDir}. Add your own .yar files there." +
                (y.Errors.Count > 0 ? $"\n{y.Errors.Count} rule(s) skipped (unsupported features):\n  " + string.Join("\n  ", y.Errors.Take(5)) : "");
        }

        private void OpenRules_Click(object sender, RoutedEventArgs e)
        {
            Directory.CreateDirectory(Core.Yara.YaraEngine.RulesDir);
            Process.Start(new ProcessStartInfo("explorer.exe", Core.Yara.YaraEngine.RulesDir) { UseShellExecute = true });
        }

        private void ReloadRules_Click(object sender, RoutedEventArgs e)
        {
            M.Settings.YaraEnabled = YaraCheck.IsChecked == true;
            M.ReloadYara();
            UpdateYaraInfo();
            RefreshDashboard();
        }

        private void EndLearning_Click(object sender, RoutedEventArgs e)
        {
            M.Settings.LearningDays = 0;
            M.Settings.Save();
            UpdateLearnInfo(); RefreshDashboard();
        }

        private void RestartLearning_Click(object sender, RoutedEventArgs e)
        {
            M.Settings.FirstRun = DateTime.Now;
            M.Settings.LearningDays = 3;
            M.Settings.Save();
            UpdateLearnInfo(); RefreshDashboard();
        }

        private void ClearWhitelist_Click(object sender, RoutedEventArgs e)
        {
            if (!Confirm("Remove all trusted items? You will be warned about them again.")) return;
            M.Settings.Whitelist.Clear();
            if (Environment.ProcessPath != null) M.Settings.Whitelist.Add(Environment.ProcessPath);
            M.Settings.Save();
            M.Alerts.ResetAlerted();
            UpdateLearnInfo();
        }
    }

    /// <summary>Runs HostGuard elevated at logon via a scheduled task (Run keys can't start admin apps).</summary>
    public static class AutoStart
    {
        private const string TaskName = "HostGuard";

        private static (int code, string output) Schtasks(params string[] args)
        {
            var psi = new ProcessStartInfo("schtasks.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var o = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit(10000);
            return (p.ExitCode, o.Trim());
        }

        public static bool IsEnabled()
        {
            try { return Schtasks("/query", "/tn", TaskName).code == 0; } catch { return false; }
        }

        public static string Set(bool enable)
        {
            try
            {
                if (enable)
                {
                    if (IsEnabled()) return "";
                    var exe = Environment.ProcessPath!;
                    var r = Schtasks("/create", "/tn", TaskName, "/tr", $"\"{exe}\" --minimized", "/sc", "onlogon", "/rl", "highest", "/f");
                    return r.code == 0 ? "Auto-start enabled." : "Auto-start failed: " + r.output;
                }
                if (!IsEnabled()) return "";
                var d = Schtasks("/delete", "/tn", TaskName, "/f");
                return d.code == 0 ? "Auto-start disabled." : "Could not disable auto-start: " + d.output;
            }
            catch (Exception ex) { return ex.Message; }
        }
    }
}
