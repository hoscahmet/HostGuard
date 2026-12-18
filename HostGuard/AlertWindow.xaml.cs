using System.Collections.Generic;
using System.Windows;
using HostGuard.Core;
using HostGuard.UI;

namespace HostGuard
{
    public partial class AlertWindow : Window
    {
        private readonly AlertItem _item;
        private Finding F => _item.Finding;

        public AlertWindow(AlertItem item)
        {
            InitializeComponent();
            _item = item;
            TitleText.Text = F.Title;
            BodyText.Text = $"{F.TimeText}  ·  {F.Category}\n\n{F.Description}";
            KillBtn.IsEnabled = F.ProcessId != null;
            BlockBtn.IsEnabled = !string.IsNullOrEmpty(F.FilePath) || !string.IsNullOrEmpty(F.RemoteAddress);
            QuarBtn.IsEnabled = !string.IsNullOrEmpty(F.FilePath);
        }

        private string Kill() => F.ProcessId is int pid ? ResponseActions.KillProcess(pid) : "";

        private string Block()
        {
            var r = new List<string>();
            if (!string.IsNullOrEmpty(F.FilePath)) r.Add(ResponseActions.BlockProgram(F.FilePath!));
            if (!string.IsNullOrEmpty(F.RemoteAddress) && F.RemoteAddress != "*") r.Add(ResponseActions.BlockIp(F.RemoteAddress!));
            return string.Join("\n", r);
        }

        private string Quarantine() => string.IsNullOrEmpty(F.FilePath) ? "" : ResponseActions.Quarantine(F.FilePath!);

        private void Done(string msg)
        {
            ResultText.Text = msg.Trim();
            _item.Status = "Resolved";
        }

        private void Kill_Click(object sender, RoutedEventArgs e) => Done(Kill());
        private void Block_Click(object sender, RoutedEventArgs e) => Done(Block());

        private void Quarantine_Click(object sender, RoutedEventArgs e)
        {
            if (MessageBox.Show(this, $"Move this file to quarantine?\n\n{F.FilePath}", "HostGuard", MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes)
                Done(Quarantine());
        }

        private void All_Click(object sender, RoutedEventArgs e)
        {
            if (MessageBox.Show(this, "Kill the process, block its internet access and quarantine the file?", "HostGuard", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes) return;
            Done(string.Join("\n", Kill(), Block(), Quarantine()));
        }

        private void Trust_Click(object sender, RoutedEventArgs e)
        {
            App.Monitor.Alerts.Trust(F, trustFile: !string.IsNullOrEmpty(F.FilePath));
            _item.Status = "Trusted";
            Close();
        }

        private void Details_Click(object sender, RoutedEventArgs e)
        {
            App.Current.ShowMain();
            Close();
        }

        private void Dismiss_Click(object sender, RoutedEventArgs e) => Close();
    }
}
