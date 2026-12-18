using System.ComponentModel;
using System.Windows.Media;
using HostGuard.Core;

namespace HostGuard.UI
{
    /// <summary>UI wrapper around a Finding with a mutable status.</summary>
    public sealed class AlertItem : INotifyPropertyChanged
    {
        public Finding Finding { get; }
        private string _status = "New";

        public AlertItem(Finding f, string status = "New") { Finding = f; _status = status; }

        public string Status
        {
            get => _status;
            set { _status = value; PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Status))); PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(IsActive))); }
        }

        public bool IsActive => _status == "New";
        public Severity Risk => Finding.Severity;
        public string Title => Finding.Title;
        public string Category => Finding.Category;
        public string Time => Finding.TimeText;
        public string SeverityText => Finding.SeverityText;

        public Brush SeverityBrush => Finding.Severity switch
        {
            Severity.Critical => new SolidColorBrush(Color.FromRgb(0xEF, 0x44, 0x44)),
            Severity.Suspicious => new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B)),
            _ => new SolidColorBrush(Color.FromRgb(0x3B, 0x82, 0xF6))
        };

        public event PropertyChangedEventHandler? PropertyChanged;
    }
}
