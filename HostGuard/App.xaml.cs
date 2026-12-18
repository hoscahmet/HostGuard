using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Media;
using System.Threading;
using System.Windows;
using HostGuard.Core;
using HostGuard.UI;
using SD = System.Drawing;
using WF = System.Windows.Forms;

namespace HostGuard
{
    public partial class App : Application
    {
        public static SecurityMonitor Monitor { get; private set; } = null!;
        public static ObservableCollection<AlertItem> AlertItems { get; } = new();

        private Mutex? _single;
        private WF.NotifyIcon? _tray;
        private MainWindow? _main;
        private Severity? _trayState;
        private int _openPopups;
        private string _lastStatus = "";

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);
            _single = new Mutex(true, @"Global\HostGuard_SingleInstance", out bool created);
            if (!created)
            {
                MessageBox.Show("HostGuard is already running (see the tray icon).", "HostGuard");
                Shutdown();
                return;
            }

            DispatcherUnhandledException += (_, ex) => { ex.Handled = true; Log("UI error: " + ex.Exception.Message); };

            foreach (var f in AlertEngine.LoadHistory(300)) AlertItems.Add(new AlertItem(f, f.Quiet ? "Trusted" : "Past"));

            Monitor = new SecurityMonitor();
            Monitor.Alerts.AlertRaised += f => Dispatcher.BeginInvoke(() => OnAlert(f));
            Monitor.Status += s => Dispatcher.BeginInvoke(() => { _lastStatus = s; _main?.SetStatus(s); UpdateTray(); });

            CreateTray();
            bool minimized = e.Args.Any(a => a.Equals("--minimized", StringComparison.OrdinalIgnoreCase));
            if (!minimized) ShowMain();
            Monitor.Start();
        }

        public static void Log(string msg)
        {
            try { System.IO.File.AppendAllText(System.IO.Path.Combine(Settings.DataDir, "hostguard.log"), $"{DateTime.Now:s} {msg}{Environment.NewLine}"); } catch { }
        }

        // ---------------- Alerts ----------------

        private void OnAlert(Finding f)
        {
            if (f.Quiet)
            {
                // visible in the list, but not active: no popup, no notification, no score impact
                AlertItems.Insert(0, new AlertItem(f, "Trusted"));
                while (AlertItems.Count > 1000) AlertItems.RemoveAt(AlertItems.Count - 1);
                return;
            }
            var item = new AlertItem(f);
            AlertItems.Insert(0, item);
            while (AlertItems.Count > 1000) AlertItems.RemoveAt(AlertItems.Count - 1);
            UpdateTray();
            _main?.RefreshDashboard();

            var icon = f.Severity == Severity.Critical ? WF.ToolTipIcon.Error : f.Severity == Severity.Suspicious ? WF.ToolTipIcon.Warning : WF.ToolTipIcon.Info;
            var text = f.Description.Split('\n')[0];
            if (text.Length > 200) text = text[..200] + "...";
            _tray?.ShowBalloonTip(8000, $"{f.SeverityText}: {f.Title}", text, icon);

            if (f.Severity == Severity.Critical)
            {
                if (Monitor.Settings.SoundOnCritical) SystemSounds.Hand.Play();
                if (Monitor.Settings.CriticalPopup && _openPopups < 3)
                {
                    _openPopups++;
                    var w = new AlertWindow(item);
                    w.Closed += (_, _) => { _openPopups--; UpdateTray(); _main?.RefreshDashboard(); };
                    w.Show();
                    w.Activate();
                }
            }
        }

        public static Severity? WorstActive()
        {
            var active = AlertItems.Where(a => a.IsActive).ToList();
            if (active.Count == 0) return null;
            return active.Max(a => a.Risk);
        }

        // ---------------- Tray ----------------

        private void CreateTray()
        {
            _tray = new WF.NotifyIcon { Visible = true, Text = "HostGuard" };
            var menu = new WF.ContextMenuStrip();
            menu.Items.Add("Open HostGuard", null, (_, _) => Dispatcher.Invoke(ShowMain));
            menu.Items.Add("Scan now", null, async (_, _) => await Monitor.ScanNowAsync());
            menu.Items.Add("Alerts", null, (_, _) => Dispatcher.Invoke(() => { ShowMain(); _main?.ShowAlertsTab(); }));
            menu.Items.Add(new WF.ToolStripSeparator());
            menu.Items.Add("Exit (stop protection)", null, (_, _) => Dispatcher.Invoke(ExitApp));
            _tray.ContextMenuStrip = menu;
            _tray.DoubleClick += (_, _) => Dispatcher.Invoke(ShowMain);
            _tray.BalloonTipClicked += (_, _) => Dispatcher.Invoke(() => { ShowMain(); _main?.ShowAlertsTab(); });
            UpdateTray();
        }

        public void UpdateTray()
        {
            if (_tray == null) return;
            var worst = WorstActive();
            var stateKey = worst ?? (Severity)(-1);
            if (_trayState != stateKey)
            {
                _trayState = stateKey;
                var color = worst switch
                {
                    Severity.Critical => SD.Color.FromArgb(0xEF, 0x44, 0x44),
                    Severity.Suspicious => SD.Color.FromArgb(0xF5, 0x9E, 0x0B),
                    _ => SD.Color.FromArgb(0x22, 0xC5, 0x5E)
                };
                var old = _tray.Icon;
                _tray.Icon = MakeIcon(color);
                old?.Dispose();
            }
            var count = AlertItems.Count(a => a.IsActive);
            var tip = count == 0 ? "HostGuard - all clear" : $"HostGuard - {count} active alert(s)";
            if (!string.IsNullOrEmpty(_lastStatus)) tip += "\n" + _lastStatus;
            _tray.Text = tip.Length > 63 ? tip[..63] : tip;
        }

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool DestroyIcon(IntPtr handle);

        public static SD.Icon MakeIcon(SD.Color color)
        {
            using var bmp = new SD.Bitmap(32, 32);
            using (var g = SD.Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SD.Drawing2D.SmoothingMode.AntiAlias;
                g.Clear(SD.Color.Transparent);
                // shield shape
                var pts = new[]
                {
                    new SD.PointF(16, 2), new SD.PointF(29, 7), new SD.PointF(27, 19),
                    new SD.PointF(16, 30), new SD.PointF(5, 19), new SD.PointF(3, 7)
                };
                using var b = new SD.SolidBrush(color);
                g.FillPolygon(b, pts);
                using var pen = new SD.Pen(SD.Color.White, 2.5f);
                g.DrawLines(pen, new[] { new SD.PointF(10, 16), new SD.PointF(14.5f, 20.5f), new SD.PointF(22, 11) });
            }
            var h = bmp.GetHicon();
            var icon = (SD.Icon)SD.Icon.FromHandle(h).Clone();
            DestroyIcon(h);
            return icon;
        }

        // ---------------- Windows ----------------

        public void ShowMain()
        {
            if (_main == null)
            {
                _main = new MainWindow();
                _main.Closed += (_, _) => _main = null;
            }
            _main.Show();
            if (_main.WindowState == WindowState.Minimized) _main.WindowState = WindowState.Normal;
            _main.Activate();
            _main.SetStatus(_lastStatus);
        }

        public void ExitApp()
        {
            var r = MessageBox.Show("Stop HostGuard? Your PC will no longer be monitored.", "HostGuard", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (r != MessageBoxResult.Yes) return;
            Monitor.Stop();
            if (_tray != null) { _tray.Visible = false; _tray.Dispose(); }
            _main?.ForceClose();
            Shutdown();
        }

        protected override void OnExit(ExitEventArgs e)
        {
            try { Monitor?.Stop(); } catch { }
            _tray?.Dispose();
            _single?.Dispose();
            base.OnExit(e);
        }

        public static new App Current => (App)Application.Current;
    }
}
