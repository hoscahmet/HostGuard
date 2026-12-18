using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Mail;
using System.Threading;
using System.Threading.Tasks;

namespace HostGuard.Core
{
    /// <summary>Sends alert e-mails via SMTP (e.g. Gmail with an app password).</summary>
    public sealed class EmailNotifier
    {
        private readonly Settings _s;
        private readonly BlockingCollection<(string subject, string body)> _queue = new(100);
        private DateTime _windowStart = DateTime.Now;
        private int _sent;

        public EmailNotifier(Settings s)
        {
            _s = s;
            new Thread(Pump) { IsBackground = true, Name = "HostGuard Email" }.Start();
        }

        public bool Configured => _s.EmailEnabled && !string.IsNullOrWhiteSpace(_s.SmtpHost) && !string.IsNullOrWhiteSpace(_s.EmailTo);

        public void Notify(Finding f)
        {
            if (f.Quiet || !Configured || f.Severity < _s.EmailMinSeverity) return;
            var subject = $"[HostGuard] {f.SeverityText}: {f.Title}";
            var body = $"{f.SeverityText} alert on {Environment.MachineName}\nTime: {f.TimeText}\nType: {f.Category}\n\n{f.Description}\n\n-- HostGuard";
            _queue.TryAdd((subject, body));
        }

        private void Pump()
        {
            foreach (var (subject, body) in _queue.GetConsumingEnumerable())
            {
                // flood protection: max 10 mails per 30 minutes
                if (DateTime.Now - _windowStart > TimeSpan.FromMinutes(30)) { _windowStart = DateTime.Now; _sent = 0; }
                if (++_sent > 10) continue;
                try { SendAsync(subject, body).Wait(); } catch { }
            }
        }

        public async Task<string> SendAsync(string subject, string body)
        {
            try
            {
                using var client = new SmtpClient(_s.SmtpHost.Trim(), _s.SmtpPort)
                {
                    EnableSsl = _s.SmtpSsl,
                    DeliveryMethod = SmtpDeliveryMethod.Network,
                    Timeout = 20000
                };
                if (!string.IsNullOrWhiteSpace(_s.SmtpUser))
                    client.Credentials = new NetworkCredential(_s.SmtpUser.Trim(), _s.SmtpPassword);
                var from = string.IsNullOrWhiteSpace(_s.SmtpUser) ? _s.EmailTo.Trim() : _s.SmtpUser.Trim();
                using var msg = new MailMessage(new MailAddress(from, "HostGuard"), new MailAddress(_s.EmailTo.Trim()))
                {
                    Subject = subject.Length > 200 ? subject[..200] : subject,
                    Body = body
                };
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                await client.SendMailAsync(msg, cts.Token);
                return "OK";
            }
            catch (Exception ex) { return "E-mail error: " + (ex.InnerException?.Message ?? ex.Message); }
        }
    }
}
