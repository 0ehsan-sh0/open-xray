using System.Collections.ObjectModel;

namespace OpenXray.Windows;

internal sealed class ConnectionLog
{
    private const int MaximumEntries = 1200;
    internal ObservableCollection<string> Entries { get; } = [];

    internal void Add(string source, string message)
    {
        if (Entries.Count == MaximumEntries)
            Entries.RemoveAt(0);
        Entries.Add($"{DateTimeOffset.Now:HH:mm:ss.fff zzz}  [{source}] {message}");
    }

    internal string Snapshot() => string.Join(Environment.NewLine, Entries);
}
