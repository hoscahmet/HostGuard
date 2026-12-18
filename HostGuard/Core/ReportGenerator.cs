using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;

namespace HostGuard.Core
{
    /// <summary>Builds a self-contained HTML security report (and a PDF via Edge headless when available).</summary>
    public static class ReportGenerator
    {
        public static string ReportsDir => Path.Combine(Settings.DataDir, "Reports");

        private static string H(string? s) => WebUtility.HtmlEncode(s ?? "");

        private static string Badge(Severity s) => s switch
        {
            Severity.Critical => "<span class='b crit'>CRITICAL</span>",
            Severity.Suspicious => "<span class='b sus'>SUSPICIOUS</span>",
            _ => "<span class='b info'>INFO</span>"
        };

        public static string[] List()
        {
            try { return Directory.Exists(ReportsDir) ? Directory.GetFiles(ReportsDir, "*.*").Where(f => f.EndsWith(".html") || f.EndsWith(".pdf")).OrderByDescending(f => f).ToArray() : Array.Empty<string>(); }
            catch { return Array.Empty<string>(); }
        }

        /// <summary>Generates the report. Returns the HTML path (and the PDF path if it could be created).</summary>
        public static (string html, string? pdf) Generate(SecurityMonitor m, bool open, int days = 7, bool pdf = true)
        {
            Directory.CreateDirectory(ReportsDir);
            var now = DateTime.Now;
            var since = now.AddDays(-days);
            var alerts = AlertEngine.LoadHistory(5000).Where(a => a.Time >= since).ToList();
            int crit = alerts.Count(a => a.Severity == Severity.Critical);
            int sus = alerts.Count(a => a.Severity == Severity.Suspicious);
            int score = Math.Max(0, 100 - crit * 15 - sus * 4);
            var scoreClass = score >= 85 ? "good" : score >= 60 ? "warn" : "bad";

            var procs = m.Processes;
            var conns = m.Connections;
            var startup = m.Startup;
            var events = m.Events.Where(e => e.Risk >= Severity.Suspicious).Take(60).ToList();
            var ext = conns.Where(c => c.IsExternal && c.State == "ESTABLISHED").ToList();

            var sb = new StringBuilder();
            sb.Append($@"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>HostGuard report {now:yyyy-MM-dd}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;color:#1b1f2a;margin:0;background:#f4f6fa}}
.wrap{{max-width:1050px;margin:0 auto;padding:28px}}
header{{background:#0f1117;color:#fff;padding:26px 28px;border-radius:12px}}
header h1{{margin:0;font-size:26px}} header p{{margin:6px 0 0;color:#a9b0c2}}
.cards{{display:flex;flex-wrap:wrap;gap:12px;margin:18px 0}}
.card{{background:#fff;border:1px solid #e1e5ee;border-radius:10px;padding:14px 18px;min-width:150px;flex:1}}
.card .l{{font-size:11px;color:#6b7386;text-transform:uppercase;letter-spacing:.05em}} .card .v{{font-size:30px;font-weight:700}}
.good{{color:#16a34a}} .warn{{color:#d97706}} .bad{{color:#dc2626}}
h2{{font-size:18px;margin:28px 0 10px;border-bottom:2px solid #e1e5ee;padding-bottom:6px}}
table{{width:100%;border-collapse:collapse;background:#fff;font-size:12.5px;border:1px solid #e1e5ee}}
th{{background:#eef1f7;text-align:left;padding:7px 9px;color:#4b5366;font-weight:600}}
td{{padding:6px 9px;border-top:1px solid #eef0f5;vertical-align:top;word-break:break-word}}
.b{{font-size:10px;font-weight:700;padding:2px 6px;border-radius:4px;color:#fff;white-space:nowrap}}
.crit{{background:#dc2626}} .sus{{background:#d97706}} .info{{background:#3b82f6}}
.rec{{background:#fff;border-left:4px solid #3b82f6;padding:10px 14px;margin:8px 0;border-radius:6px}}
.rec.r{{border-color:#dc2626}} .rec.o{{border-color:#d97706}} .muted{{color:#6b7386}}
footer{{color:#8a91a3;font-size:12px;margin-top:30px}}
@media print{{body{{background:#fff}} .wrap{{padding:0}} header{{border-radius:0}} tr{{page-break-inside:avoid}}}}
</style></head><body><div class='wrap'>
<header><h1>🛡 HostGuard Security Report</h1>
<p>{H(Environment.MachineName)} · user {H(Environment.UserName)} · generated {now:dd MMM yyyy HH:mm} · period: last {days} days</p></header>
<div class='cards'>
<div class='card'><div class='l'>Security score</div><div class='v {scoreClass}'>{score}</div></div>
<div class='card'><div class='l'>Critical alerts</div><div class='v {(crit > 0 ? "bad" : "good")}'>{crit}</div></div>
<div class='card'><div class='l'>Suspicious alerts</div><div class='v {(sus > 0 ? "warn" : "good")}'>{sus}</div></div>
<div class='card'><div class='l'>Processes</div><div class='v'>{procs.Count}</div><div class='muted'>{procs.Count(p => !p.Signed && p.Path != null)} unsigned</div></div>
<div class='card'><div class='l'>Internet connections</div><div class='v'>{ext.Count}</div><div class='muted'>{ext.Select(c => c.ProcessName).Distinct().Count()} programs</div></div>
<div class='card'><div class='l'>Startup items</div><div class='v'>{startup.Count}</div><div class='muted'>{startup.Count(s => s.Risk >= Severity.Suspicious)} risky</div></div>
</div>");

            // Protection status
            sb.Append("<h2>Protection status</h2><table><tr><th>Component</th><th>Status</th></tr>");
            void Row(string a, bool ok, string extra = "") => sb.Append($"<tr><td>{H(a)}</td><td class='{(ok ? "good" : "warn")}'>{(ok ? "ON" : "OFF")} {H(extra)}</td></tr>");
            Row("Real-time kernel monitoring (ETW)", m.Etw?.Active == true, m.Etw?.Active == true ? $"· {m.Etw.ProcessEvents} process / {m.Etw.ConnectEvents} connection events" : m.Etw?.Error ?? "");
            Row("Windows event log monitoring", m.EventLogs?.ActiveLogs.Count > 0, m.EventLogs != null ? $"· {m.EventLogs.ActiveLogs.Count} logs" : "");
            Row("YARA malware rules", m.Yara != null, m.Yara != null ? $"· {m.Yara.Rules.Count} rules" : "");
            Row("Custom rules", m.CustomRules.Rules.Any(r => r.Enabled), $"· {m.CustomRules.Rules.Count(r => r.Enabled)} enabled");
            Row("VirusTotal file lookups", m.Intel.HasVirusTotal);
            Row("AbuseIPDB IP reputation", m.Intel.HasAbuseIpDb);
            Row("Phone alerts (Telegram)", m.Telegram.Configured);
            Row("E-mail alerts", m.Email.Configured);
            Row("Scheduled scan", m.Settings.ScheduledScanEnabled, m.Settings.ScheduledScanEnabled ? $"· daily {m.Settings.ScheduledScanTime} ({(m.Settings.ScheduledScanFull ? "full" : "quick")})" : "");
            sb.Append("</table>");

            // Recommendations
            sb.Append("<h2>Recommendations</h2>");
            var recs = new List<(string cls, string text)>();
            if (crit > 0) recs.Add(("r", $"{crit} critical alert(s) in this period. Review each one in HostGuard → Alerts. If you don't recognise the program, kill, block and quarantine it, then run a full Microsoft Defender scan."));
            if (alerts.Any(a => a.Category == "EventLog" && a.Title.Contains("Password guessing"))) recs.Add(("r", "Password-guessing attacks were detected. Use a strong password, and turn off Remote Desktop if you don't use it (Settings → System → Remote Desktop)."));
            if (alerts.Any(a => a.Title.StartsWith("Remote Desktop login"))) recs.Add(("o", "There were Remote Desktop logins. Make sure every one of them was you."));
            if (alerts.Any(a => a.Title.StartsWith("Defender detected"))) recs.Add(("r", "Microsoft Defender detected malware. Open Windows Security → Protection history and make sure every threat is removed."));
            if (alerts.Any(a => a.Title.Contains("Remote access tool"))) recs.Add(("o", "Remote-control software was started. If someone called you and asked you to install it, it is a scam. Uninstall it and change your bank and e-mail passwords."));
            if (m.LastScanResults.Any(r => r.Risk == Severity.Critical)) recs.Add(("r", "The last scan found critical files. Quarantine them from the Scan tab."));
            if (!m.Intel.HasVirusTotal) recs.Add(("", "Add a free VirusTotal API key (Settings) so files are checked against 70+ antivirus engines."));
            if (!m.Telegram.Configured && !m.Email.Configured) recs.Add(("", "Turn on phone (Telegram) or e-mail alerts, so you are warned even when you are not at the PC."));
            if (startup.Any(s => s.Risk >= Severity.Suspicious)) recs.Add(("o", "Some startup items look risky (see below). Remove the ones you don't recognise."));
            if (recs.Count == 0) recs.Add(("", "No action needed. Your PC looks healthy for this period."));
            foreach (var (cls, text) in recs) sb.Append($"<div class='rec {cls}'>{H(text)}</div>");

            // Alerts
            sb.Append($"<h2>Alerts ({alerts.Count})</h2>");
            var shown = alerts.Where(a => a.Severity >= Severity.Suspicious).Take(200).ToList();
            if (shown.Count == 0) sb.Append("<p class='muted'>No critical or suspicious alerts in this period.</p>");
            else
            {
                sb.Append("<table><tr><th>Time</th><th>Severity</th><th>Type</th><th>Alert</th><th>Details</th></tr>");
                foreach (var a in shown)
                {
                    var first = a.Description.Split('\n').FirstOrDefault() ?? "";
                    sb.Append($"<tr><td>{a.Time:dd.MM HH:mm}</td><td>{Badge(a.Severity)}</td><td>{H(a.Category)}</td><td>{H(a.Title)}</td><td>{H(first)}{(a.FilePath != null ? $"<br><span class='muted'>{H(a.FilePath)}</span>" : "")}</td></tr>");
                }
                sb.Append("</table>");
            }

            // Risky processes
            var rp = procs.Where(p => p.Risk >= Severity.Suspicious || (!p.Signed && p.Path != null)).OrderByDescending(p => p.Risk).Take(60).ToList();
            sb.Append($"<h2>Risky or unsigned running programs ({rp.Count})</h2>");
            if (rp.Count == 0) sb.Append("<p class='muted'>None.</p>");
            else
            {
                sb.Append("<table><tr><th>Risk</th><th>Program</th><th>PID</th><th>Parent</th><th>Path</th><th>Notes</th></tr>");
                foreach (var p in rp) sb.Append($"<tr><td>{Badge(p.Risk)}</td><td>{H(p.Name)}</td><td>{p.Pid}</td><td>{H(p.ParentName)}</td><td>{H(p.Path)}</td><td>{H(p.Notes)}</td></tr>");
                sb.Append("</table>");
            }

            // Internet connections by program
            sb.Append("<h2>Programs talking to the internet</h2>");
            var byProg = ext.GroupBy(c => c.ProcessName).OrderByDescending(g => g.Count()).Take(30).ToList();
            if (byProg.Count == 0) sb.Append("<p class='muted'>No active internet connections at report time.</p>");
            else
            {
                sb.Append("<table><tr><th>Program</th><th>Connections</th><th>Remote addresses</th><th>Path</th></tr>");
                foreach (var g in byProg)
                {
                    var ips = g.Select(c => $"{c.RemoteAddress}:{c.RemotePort}" + (string.IsNullOrEmpty(c.Reputation) ? "" : $" ({c.Reputation})")).Distinct().Take(8);
                    sb.Append($"<tr><td>{H(g.Key)}</td><td>{g.Count()}</td><td>{H(string.Join(", ", ips))}</td><td>{H(g.First().ProcessPath)}</td></tr>");
                }
                sb.Append("</table>");
            }
            var listen = conns.Where(c => c.State == "LISTEN" && c.Protocol.StartsWith("TCP") && !c.LocalAddress.StartsWith("127.") && c.LocalAddress != "::1")
                              .Select(c => $"{c.LocalPort} ({c.ProcessName})").Distinct().Take(60).ToList();
            sb.Append($"<p class='muted'>Open TCP ports: {H(listen.Count == 0 ? "none" : string.Join(", ", listen))}</p>");

            // Startup
            var rs = startup.Where(s => s.Risk >= Severity.Suspicious || !s.Signed).OrderByDescending(s => s.Risk).Take(60).ToList();
            sb.Append($"<h2>Startup items: risky or unsigned ({rs.Count})</h2>");
            if (rs.Count == 0) sb.Append("<p class='muted'>None.</p>");
            else
            {
                sb.Append("<table><tr><th>Risk</th><th>Type</th><th>Name</th><th>Command</th><th>Notes</th></tr>");
                foreach (var s in rs) sb.Append($"<tr><td>{Badge(s.Risk)}</td><td>{H(s.Kind)}</td><td>{H(s.Name)}</td><td>{H(s.Command)}</td><td>{H(s.Notes)}</td></tr>");
                sb.Append("</table>");
            }

            // Events
            sb.Append($"<h2>Windows security events ({events.Count})</h2>");
            if (events.Count == 0) sb.Append("<p class='muted'>No notable security events recorded since HostGuard started.</p>");
            else
            {
                sb.Append("<table><tr><th>Time</th><th>Risk</th><th>Log</th><th>ID</th><th>Event</th></tr>");
                foreach (var e in events) sb.Append($"<tr><td>{e.Time:dd.MM HH:mm}</td><td>{Badge(e.Risk)}</td><td>{H(e.Log)}</td><td>{e.EventId}</td><td>{H(e.Summary)}</td></tr>");
                sb.Append("</table>");
            }

            // Scan
            sb.Append("<h2>Last file scan</h2>");
            sb.Append($"<p class='muted'>{H(m.LastScanSummary)}</p>");
            if (m.LastScanResults.Count > 0)
            {
                sb.Append("<table><tr><th>Risk</th><th>File</th><th>Findings</th></tr>");
                foreach (var r in m.LastScanResults.Take(100)) sb.Append($"<tr><td>{Badge(r.Risk)}</td><td>{H(r.Path)}</td><td>{H(r.ReasonText)}</td></tr>");
                sb.Append("</table>");
            }

            sb.Append($"<footer>HostGuard v3 · This report reflects what HostGuard observed and is not a guarantee that the PC is free of malware. " +
                      "To save as PDF: press Ctrl+P and choose 'Microsoft Print to PDF'.</footer></div></body></html>");

            var baseName = Path.Combine(ReportsDir, $"HostGuard_Report_{now:yyyy-MM-dd_HHmm}");
            var html = baseName + ".html";
            File.WriteAllText(html, sb.ToString(), Encoding.UTF8);
            string? pdfPath = pdf ? TryPdf(html, baseName + ".pdf") : null;

            if (open)
            {
                try { Process.Start(new ProcessStartInfo(pdfPath ?? html) { UseShellExecute = true }); } catch { }
            }
            return (html, pdfPath);
        }

        private static string? FindEdge()
        {
            foreach (var p in new[]
                     {
                         Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), @"Microsoft\Edge\Application\msedge.exe"),
                         Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Microsoft\Edge\Application\msedge.exe"),
                     })
                if (File.Exists(p)) return p;
            return null;
        }

        private static string? TryPdf(string html, string pdf)
        {
            var edge = FindEdge();
            if (edge == null) return null;
            try
            {
                var tmpProfile = Path.Combine(Path.GetTempPath(), "hostguard-edge-pdf");
                var psi = new ProcessStartInfo(edge) { UseShellExecute = false, CreateNoWindow = true };
                psi.ArgumentList.Add("--headless");
                psi.ArgumentList.Add("--disable-gpu");
                psi.ArgumentList.Add("--no-pdf-header-footer");
                psi.ArgumentList.Add($"--user-data-dir={tmpProfile}");
                psi.ArgumentList.Add($"--print-to-pdf={pdf}");
                psi.ArgumentList.Add(new Uri(html).AbsoluteUri);
                using var p = Process.Start(psi)!;
                if (!p.WaitForExit(30000)) { try { p.Kill(true); } catch { } }
                return File.Exists(pdf) && new FileInfo(pdf).Length > 1000 ? pdf : null;
            }
            catch { return null; }
        }
    }
}
