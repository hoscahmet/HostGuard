using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net.Http;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace HostGuard.Core
{
    /// <summary>Sends alerts to your phone through your own Telegram bot.</summary>
    public sealed class TelegramNotifier
    {
        private readonly Settings _settings;
        private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };
        private readonly BlockingCollection<string> _queue = new(200);
        private DateTime _windowStart = DateTime.Now;
        private int _sentInWindow;

        public TelegramNotifier(Settings settings)
        {
            _settings = settings;
            var t = new Thread(Pump) { IsBackground = true, Name = "HostGuard Telegram" };
            t.Start();
        }

        public bool Configured => _settings.TelegramEnabled && !string.IsNullOrWhiteSpace(_settings.TelegramBotToken) && !string.IsNullOrWhiteSpace(_settings.TelegramChatId);

        private static string Esc(string s) => s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;");

        public void Notify(Finding f)
        {
            if (f.Quiet || !Configured || f.Severity < _settings.TelegramMinSeverity) return;
            var icon = f.Severity switch { Severity.Critical => "🔴", Severity.Suspicious => "🟠", _ => "🔵" };
            var desc = f.Description.Length > 900 ? f.Description[..900] + " ..." : f.Description;
            var msg = $"{icon} <b>{Esc(f.SeverityText)}: {Esc(f.Title)}</b>\n🖥 {Esc(Environment.MachineName)} · {f.Time:dd.MM HH:mm:ss}\n\n<pre>{Esc(desc)}</pre>";
            _queue.TryAdd(msg);
        }

        private void Pump()
        {
            foreach (var msg in _queue.GetConsumingEnumerable())
            {
                // flood protection: max 20 messages per 10 minutes
                if (DateTime.Now - _windowStart > TimeSpan.FromMinutes(10)) { _windowStart = DateTime.Now; _sentInWindow = 0; }
                if (++_sentInWindow > 20)
                {
                    if (_sentInWindow == 21) SendAsync("⚠️ HostGuard: too many alerts - pausing phone notifications for a few minutes. Open HostGuard on the PC.").Wait();
                    continue;
                }
                try { SendAsync(msg).Wait(); } catch { }
                Thread.Sleep(1100);
            }
        }

        public async Task<string> SendAsync(string html)
        {
            try
            {
                var url = $"https://api.telegram.org/bot{_settings.TelegramBotToken.Trim()}/sendMessage";
                var body = new FormUrlEncodedContent(new Dictionary<string, string>
                {
                    ["chat_id"] = _settings.TelegramChatId.Trim(),
                    ["text"] = html,
                    ["parse_mode"] = "HTML",
                    ["disable_web_page_preview"] = "true"
                });
                using var resp = await _http.PostAsync(url, body);
                var text = await resp.Content.ReadAsStringAsync();
                if (resp.IsSuccessStatusCode) return "OK";
                try { using var d = JsonDocument.Parse(text); return "Telegram error: " + d.RootElement.GetProperty("description").GetString(); }
                catch { return $"Telegram error: HTTP {(int)resp.StatusCode}"; }
            }
            catch (Exception ex) { return "Telegram error: " + ex.Message; }
        }

        /// <summary>Finds the chat id of the last person who messaged the bot (user sends /start to the bot first).</summary>
        public async Task<(string? chatId, string message)> DiscoverChatIdAsync(string token)
        {
            try
            {
                var json = await _http.GetStringAsync($"https://api.telegram.org/bot{token.Trim()}/getUpdates");
                using var d = JsonDocument.Parse(json);
                string? id = null, name = null;
                foreach (var u in d.RootElement.GetProperty("result").EnumerateArray())
                {
                    if (u.TryGetProperty("message", out var m) && m.TryGetProperty("chat", out var c))
                    {
                        id = c.GetProperty("id").GetRawText();
                        name = c.TryGetProperty("first_name", out var fn) ? fn.GetString() : c.TryGetProperty("title", out var t) ? t.GetString() : "";
                    }
                }
                return id == null
                    ? (null, "No messages found. Open your bot in Telegram, press Start (or send any message), then try again.")
                    : (id, $"Found chat with {name} (id {id}).");
            }
            catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.Unauthorized || ex.StatusCode == System.Net.HttpStatusCode.NotFound)
            {
                return (null, "Invalid bot token.");
            }
            catch (Exception ex) { return (null, "Error: " + ex.Message); }
        }
    }
}
