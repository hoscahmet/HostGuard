using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows.Media;
using HostGuard.Core;

namespace HostGuard.UI
{
    /// <summary>Node of the process tree (parent → children).</summary>
    public sealed class ProcNode
    {
        public ProcessInfo Info { get; }
        public ObservableCollection<ProcNode> Children { get; } = new();
        public bool IsExpanded { get; set; } = true;

        public ProcNode(ProcessInfo info) { Info = info; }

        public string Extra =>
            (Info.Risk >= Severity.Suspicious ? $"[{Info.Risk}] " : "") +
            (Info.Path == null ? "" : Info.Signed ? Info.Signer : "UNSIGNED") +
            (string.IsNullOrEmpty(Info.CommandLine) || Info.CommandLine.Length < 3 ? "" : "  ·  " + (Info.CommandLine.Length > 120 ? Info.CommandLine[..120] + "…" : Info.CommandLine));

        public Brush Brush => Info.Risk switch
        {
            Severity.Critical => Brushes.OrangeRed,
            Severity.Suspicious => Brushes.Orange,
            _ => Info.Path != null && !Info.Signed ? Brushes.Khaki : Brushes.MediumSeaGreen
        };

        /// <summary>Builds the forest. A process whose parent is gone becomes a root.</summary>
        public static List<ProcNode> Build(IEnumerable<ProcessInfo> processes, string? filter, bool riskyOnly)
        {
            var nodes = processes.ToDictionary(p => p.Pid, p => new ProcNode(p));
            var roots = new List<ProcNode>();
            foreach (var n in nodes.Values.OrderBy(n => n.Info.Pid))
            {
                if (n.Info.ParentPid != n.Info.Pid && n.Info.Pid > 4 && nodes.TryGetValue(n.Info.ParentPid, out var parent)) parent.Children.Add(n);
                else roots.Add(n);
            }

            bool Keep(ProcNode n)
            {
                bool self = (string.IsNullOrEmpty(filter) || n.Info.Name.Contains(filter, System.StringComparison.OrdinalIgnoreCase) || (n.Info.Path ?? "").Contains(filter, System.StringComparison.OrdinalIgnoreCase))
                            && (!riskyOnly || n.Info.Risk >= Severity.Suspicious || (!n.Info.Signed && n.Info.Path != null));
                foreach (var c in n.Children.ToList())
                    if (!Keep(c)) n.Children.Remove(c);
                return self || n.Children.Count > 0;
            }

            bool filtering = !string.IsNullOrEmpty(filter) || riskyOnly;
            return filtering ? roots.Where(Keep).ToList() : roots;
        }
    }
}
