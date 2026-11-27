using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Microsoft.Win32;
using OpenXray.Core;

namespace OpenXray.Windows;

public partial class MainWindow : Window
{
    private readonly ProfileStore store = new();
    private readonly ConnectionLog connectionLog = new();
    private readonly TunnelSession tunnel;
    private SavedSettings settings = SavedSettings.Empty;
    private OpenVpnProfile? profile;
    private CancellationTokenSource? connectionPreparation;
    private bool refreshingProfiles;
    private bool storeAvailable = true;
    private BypassKind ruleKind;

    public MainWindow()
    {
        tunnel = new TunnelSession(Dispatcher, connectionLog);
        InitializeComponent();
        LogList.ItemsSource = connectionLog.Entries;
        connectionLog.Entries.CollectionChanged += (_, _) => RefreshLogPage();
        RefreshLogPage();
        tunnel.Changed += RefreshConnection;
        try
        {
            settings = store.Load();
        }
        catch (Exception ex) when (IsStoreError(ex))
        {
            storeAvailable = false;
            ConnectionFeedback.Text = "The saved profiles could not be opened with this Windows account.";
        }
        RefreshProfiles();
        ShowRuleTab(BypassKind.Ip);
    }

    private SavedProfile? SelectedProfile => settings.Profiles.FirstOrDefault(item => item.Id == settings.Selected);

    private void NavigationChanged(object sender, RoutedEventArgs e)
    {
        if (ConnectionPage is null || RulesPage is null || LogsPage is null) return;
        ConnectionPage.Visibility = sender == ConnectionNav ? Visibility.Visible : Visibility.Collapsed;
        RulesPage.Visibility = sender == RulesNav ? Visibility.Visible : Visibility.Collapsed;
        LogsPage.Visibility = sender == LogsNav ? Visibility.Visible : Visibility.Collapsed;
        ScrollToLatestLog();
    }

    private void ImportClicked(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Import an OpenVPN profile", Filter = "OpenVPN profiles (*.ovpn)|*.ovpn" };
        if (dialog.ShowDialog(this) == true)
            ImportProfile(dialog.FileName);
    }

    private void ImportProfile(string filePath)
    {
        try
        {
            string sourcePath = Path.GetFullPath(filePath);
            var imported = ProfileStore.ReadProfileFile(sourcePath);
            var existing = settings.Profiles.FirstOrDefault(item => string.Equals(item.SourcePath, sourcePath, StringComparison.OrdinalIgnoreCase))
                ?? settings.Profiles.FirstOrDefault(item => item.LegacyFile.AsSpan().SequenceEqual(imported.SavedFile));
            var entry = new SavedProfile(existing?.Id ?? Guid.NewGuid(), Path.GetFileNameWithoutExtension(sourcePath),
                sourcePath, existing?.Username ?? "");
            var updated = existing is null ? settings.Profiles.Append(entry).ToArray()
                : settings.Profiles.Select(item => item.Id == entry.Id ? entry : item).ToArray();
            if (!TrySave(settings with { Profiles = updated, Selected = entry.Id }, ConnectionFeedback)) return;
            RefreshProfiles();
            if (profile is not null)
                ConnectionFeedback.Text = "Profile linked. Keep the original .ovpn file available.";
        }
        catch (Exception ex) when (IsStoreError(ex) || ex is FormatException or ArgumentException)
        {
            ConnectionFeedback.Text = ex is FormatException ? ex.Message : "The profile or one of its certificate files could not be imported.";
        }
    }

    private void ExportClicked(object sender, RoutedEventArgs e)
    {
        if (SelectedProfile is not { } entry) return;
        byte[] bytes;
        try { bytes = ProfileStore.ReadProfile(entry).SavedFile; }
        catch (Exception ex) when (IsProfileReadError(ex))
        {
            ConnectionFeedback.Text = "Open the original .ovpn file again before exporting it.";
            return;
        }

        var dialog = new SaveFileDialog
        {
            Title = "Save an OpenVPN profile",
            Filter = "OpenVPN profiles (*.ovpn)|*.ovpn",
            DefaultExt = ".ovpn",
            AddExtension = true,
            FileName = $"{entry.Name}.ovpn"
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            File.WriteAllBytes(dialog.FileName, bytes);
            ConnectionFeedback.Text = "The .ovpn file was saved.";
        }
        catch (Exception ex) when (IsStoreError(ex))
        {
            ConnectionFeedback.Text = "The .ovpn file could not be written. Choose another location.";
        }
    }

    private void RemoveProfileClicked(object sender, RoutedEventArgs e)
    {
        if (SelectedProfile is not { } entry || tunnel.Active) return;
        if (MessageBox.Show(this, $"Remove {entry.Name} from Open Xray?", "Remove VPN profile",
                MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
            return;

        var updated = settings.Profiles.Where(item => item.Id != entry.Id).ToArray();
        if (!TrySave(settings with { Profiles = updated, Selected = updated.FirstOrDefault()?.Id }, ConnectionFeedback)) return;
        RefreshProfiles();
        ConnectionFeedback.Text = "Saved profile removed.";
    }

    private void ProfileChanged(object sender, SelectionChangedEventArgs e)
    {
        if (refreshingProfiles || tunnel.Active || ProfilePicker.SelectedItem is not SavedProfile entry || settings.Selected == entry.Id)
            return;
        ConnectionFeedback.Text = "";
        TrySave(settings with { Selected = entry.Id }, ConnectionFeedback);
        RefreshProfiles();
    }

    private void RefreshProfiles()
    {
        refreshingProfiles = true;
        ProfilePicker.ItemsSource = settings.Profiles;
        var entry = SelectedProfile;
        ProfilePicker.SelectedItem = entry;
        refreshingProfiles = false;
        Username.Text = entry?.Username ?? "";
        Password.Clear();
        KeyPassphrase.Clear();
        profile = null;
        if (entry is not null && LoadProfile(entry) && entry.LegacyFile is not null)
            ConnectionFeedback.Text = "Import the original .ovpn to replace this older cached copy with a file link.";

        ProfileDetails.Visibility = entry is null ? Visibility.Collapsed : Visibility.Visible;
        NoProfile.Visibility = entry is null ? Visibility.Visible : Visibility.Collapsed;
        RefreshProfileDetails();
    }

    private bool LoadProfile(SavedProfile entry)
    {
        try
        {
            profile = ProfileStore.ReadProfile(entry);
            return true;
        }
        catch (Exception ex) when (IsProfileReadError(ex))
        {
            profile = null;
            ConnectionFeedback.Text = ex is FormatException ? ex.Message
                : "The profile or one of its certificate files is unavailable. Open the original .ovpn again.";
            return false;
        }
    }

    private void RefreshProfileDetails()
    {
        CredentialsPanel.Visibility = profile?.RequiresCredentials == true ? Visibility.Visible : Visibility.Collapsed;
        PrivateKeyPanel.Visibility = profile?.RequiresPrivateKeyPassphrase == true ? Visibility.Visible : Visibility.Collapsed;
        ServerText.Text = profile is null ? "Profile unavailable" : profile.Server;
        RefreshConnection();
    }

    private async void ConnectClicked(object sender, RoutedEventArgs e)
    {
        if (connectionPreparation is { } preparing)
        {
            preparing.Cancel();
            RefreshConnection();
            return;
        }
        if (tunnel.Active)
        {
            tunnel.Stop();
            return;
        }
        if (SelectedProfile is not { } entry) return;
        ConnectionFeedback.Text = "";
        bool profileAvailable = LoadProfile(entry);
        RefreshProfileDetails();
        if (!profileAvailable || profile is null)
        {
            connectionLog.Add("Profile", ConnectionFeedback.Text);
            return;
        }
        if (!File.Exists(TunnelSession.EnginePath))
        {
            ConnectionFeedback.Text = "Install sing-box with Install-Engine.ps1, then try again.";
            connectionLog.Add("Engine", "sing-box.exe was not found.");
            return;
        }
        if (!TunnelSession.IsElevated)
        {
            RestartAsAdministrator();
            return;
        }
        if (profile.RequiresCredentials && (string.IsNullOrWhiteSpace(Username.Text) || Password.Password.Length == 0))
        {
            ConnectionFeedback.Text = "Enter the username and password for this VPN profile.";
            return;
        }
        if (profile.RequiresCredentials)
            RememberUsername(entry, Username.Text);
        if (profile.RequiresPrivateKeyPassphrase && KeyPassphrase.Password.Length == 0)
        {
            ConnectionFeedback.Text = "Enter the passphrase for this profile’s private key.";
            KeyPassphrase.Focus();
            return;
        }

        connectionLog.Add("Connection", $"Starting attempt in Open Xray {typeof(MainWindow).Assembly.GetName().Version?.ToString(3)} " +
            $"on {System.Runtime.InteropServices.RuntimeInformation.OSDescription}.");
        foreach (var server in profile.Endpoint.GetProperty("servers").EnumerateArray().Take(8))
        {
            connectionLog.Add("Profile", $"Endpoint {server.GetProperty("server").GetString()}:{server.GetProperty("server_port").GetInt32()} " +
                $"over {server.GetProperty("network").GetString()?.ToUpperInvariant()}.");
        }
        var bypass = settings.Bypass;
        connectionLog.Add("Routing", $"{bypass.Ips.Length} IP, {bypass.Domains.Length} domain, and {bypass.Applications.Length} application exceptions.");
        string username = Username.Text;
        string password = Password.Password;
        string configuration;
        IPAddress[] protectedEndpoints;
        using var preparation = new CancellationTokenSource();
        connectionPreparation = preparation;
        RefreshConnection();
        try
        {
            var resolvedHosts = await tunnel.ResolveEndpointHostsAsync(profile, preparation.Token);
            preparation.Token.ThrowIfCancellationRequested();
            protectedEndpoints = EngineConfiguration.GetEndpointAddresses(profile, resolvedHosts);
            if (protectedEndpoints.Length == 0)
            {
                ConnectionFeedback.Text = "Windows could not resolve any VPN endpoint. See Logs for details.";
                return;
            }
            connectionLog.Add("Routing", $"Keeping {protectedEndpoints.Length} VPN endpoint address(es) outside the tunnel routes.");
            configuration = EngineConfiguration.Create(profile, bypass, username, password,
                tunnel.FindLocalResolver(), KeyPassphrase.Password, resolvedHosts);
            if (profile.RequiresPrivateKeyPassphrase)
                connectionLog.Add("Profile", "The client private key was unlocked locally.");
        }
        catch (OperationCanceledException) when (preparation.IsCancellationRequested)
        {
            connectionLog.Add("Connection", "Connection cancelled before the tunnel started.");
            return;
        }
        catch (CryptographicException ex)
        {
            ConnectionFeedback.Text = ex.Message;
            connectionLog.Add("Profile", "The client private key could not be unlocked.");
            KeyPassphrase.Clear();
            _ = Dispatcher.InvokeAsync(() => KeyPassphrase.Focus());
            return;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Net.NetworkInformation.NetworkInformationException)
        {
            ConnectionFeedback.Text = "Windows could not determine the network settings. Check your internet connection.";
            connectionLog.Add("Network", $"Connection setup failed before starting the engine ({ex.GetType().Name}).");
            return;
        }
        finally
        {
            connectionPreparation = null;
            if (IsLoaded) RefreshConnection();
        }

        Password.Clear();
        KeyPassphrase.Clear();
        await tunnel.StartAsync(configuration, [username, password], protectedEndpoints);
    }

    private void RefreshLogPage()
    {
        bool hasEntries = connectionLog.Entries.Count != 0;
        EmptyLogs.Visibility = hasEntries ? Visibility.Collapsed : Visibility.Visible;
        CopyLogsButton.IsEnabled = SaveLogsButton.IsEnabled = ClearLogsButton.IsEnabled = hasEntries;
        ScrollToLatestLog();
    }

    private void FollowLogsChecked(object sender, RoutedEventArgs e) => ScrollToLatestLog();

    private void ScrollToLatestLog()
    {
        if (LogsPage?.Visibility == Visibility.Visible && FollowLogs?.IsChecked == true && connectionLog.Entries.Count > 0)
            LogList.ScrollIntoView(connectionLog.Entries[^1]);
    }

    private void CopyLogsClicked(object sender, RoutedEventArgs e)
    {
        try
        {
            Clipboard.SetText(connectionLog.Snapshot());
            LogFeedback.Text = "Logs copied to the clipboard.";
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            LogFeedback.Text = "Windows could not write to the clipboard. Try saving the logs instead.";
        }
    }

    private void SaveLogsClicked(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "Save diagnostic logs", Filter = "Log files (*.log)|*.log", DefaultExt = ".log",
            FileName = $"OpenXray-diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.log"
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            File.WriteAllText(dialog.FileName, connectionLog.Snapshot());
            LogFeedback.Text = "Diagnostic logs saved.";
        }
        catch (Exception ex) when (IsStoreError(ex))
        {
            LogFeedback.Text = "The log file could not be written. Choose another location.";
        }
    }

    private void ClearLogsClicked(object sender, RoutedEventArgs e)
    {
        connectionLog.Entries.Clear();
        LogFeedback.Text = "Logs cleared.";
    }

    private void RememberUsername(SavedProfile entry, string username)
    {
        if (entry.Username == username) return;
        var updated = settings.Profiles.Select(item => item.Id == entry.Id ? item with { Username = username } : item).ToArray();
        TrySave(settings with { Profiles = updated }, ConnectionFeedback);
    }

    private void RestartAsAdministrator()
    {
        try
        {
            var start = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = true, Verb = "runas" };
            if (Path.GetFileNameWithoutExtension(start.FileName).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
                start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, $"{typeof(MainWindow).Assembly.GetName().Name}.dll"));
            using var elevated = Process.Start(start);
            if (elevated is null) throw new InvalidOperationException("Windows did not launch the app.");
            Close();
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            ConnectionFeedback.Text = "Administrator access is required to create the Windows VPN tunnel.";
        }
    }

    private void RefreshConnection()
    {
        bool preparing = connectionPreparation is not null;
        bool cancelling = connectionPreparation?.IsCancellationRequested == true;
        string label = preparing ? "Preparing connection" : tunnel.Status == TunnelStatus.Failed ? "Connection failed" : tunnel.Status.ToString();
        MainStatus.Text = label;
        RailStatus.Text = label;
        Color color = tunnel.Status switch
        {
            _ when preparing => Color.FromRgb(170, 106, 21),
            TunnelStatus.Connected => Color.FromRgb(0, 133, 109),
            TunnelStatus.Connecting or TunnelStatus.Reconnecting or TunnelStatus.Disconnecting => Color.FromRgb(170, 106, 21),
            TunnelStatus.Failed => Color.FromRgb(177, 68, 64),
            _ => Color.FromRgb(122, 149, 146)
        };
        StatusDot.Fill = new SolidColorBrush(color);
        RailDot.Fill = tunnel.Status == TunnelStatus.Connected ? new SolidColorBrush(Color.FromRgb(125, 222, 196)) : StatusDot.Fill;
        bool engineAvailable = File.Exists(TunnelSession.EnginePath);
        bool elevated = TunnelSession.IsElevated;
        ConnectionDetail.Text = preparing ? "Resolving VPN endpoints before starting the tunnel." : tunnel.Detail ?? ((profile, engineAvailable, elevated) switch
        {
            (null, _, _) => SelectedProfile is null ? "Import a profile to get started." : "Open the original .ovpn to restore this profile.",
            (_, false, _) => "Install the sing-box engine to connect.",
            (_, _, false) => "Select Connect as admin to continue.",
            _ => "Ready when you are."
        });
        ConnectButton.IsEnabled = !cancelling && (SelectedProfile is not null || tunnel.Active) && tunnel.Status != TunnelStatus.Disconnecting;
        ConnectButton.Content = tunnel.Status switch
        {
            _ when cancelling => "Cancelling…",
            _ when preparing => "Cancel",
            TunnelStatus.Disconnecting => "Disconnecting…",
            TunnelStatus.Connecting => "Cancel",
            TunnelStatus.Connected or TunnelStatus.Reconnecting => "Disconnect",
            _ when profile is not null && engineAvailable && !elevated => "Connect as admin",
            _ => "Connect"
        };
        bool canEditProfile = !preparing && !tunnel.Active;
        ImportButton.IsEnabled = ProfilePicker.IsEnabled = RemoveProfileButton.IsEnabled = canEditProfile && storeAvailable;
        CredentialsPanel.IsEnabled = PrivateKeyPanel.IsEnabled = elevated && canEditProfile;
    }

    private void RuleTabChanged(object sender, RoutedEventArgs e)
    {
        if (RuleInput is null) return;
        ShowRuleTab(sender == DomainsTab ? BypassKind.Domain : sender == ApplicationsTab ? BypassKind.Application : BypassKind.Ip);
    }

    private void ShowRuleTab(BypassKind kind)
    {
        ruleKind = kind;
        (RuleLabel.Content, RuleHint.Text) = kind switch
        {
            BypassKind.Domain => ("_Domain", "example.com matches one host. *.example.com matches its subdomains."),
            BypassKind.Application => ("_Windows executable", "Enter a name such as app.exe, or browse to match a specific file."),
            _ => ("_IP address or CIDR range", "For example, 203.0.113.42 or 2001:db8::/48.")
        };
        BrowseAppButton.Visibility = kind == BypassKind.Application ? Visibility.Visible : Visibility.Collapsed;
        RuleInput.Clear();
        RuleFeedback.Text = "Rules apply to every saved profile.";
        RefreshRules();
    }

    private string[] CurrentRules => ruleKind switch
    {
        BypassKind.Domain => settings.Bypass.Domains,
        BypassKind.Application => settings.Bypass.Applications,
        _ => settings.Bypass.Ips
    };

    private void RefreshRules()
    {
        RuleList.ItemsSource = CurrentRules;
        RuleCount.Text = $"Saved rules ({CurrentRules.Length})";
        EmptyRules.Visibility = CurrentRules.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        RemoveRuleButton.IsEnabled = RuleList.SelectedIndex >= 0;
    }

    private void BrowseAppClicked(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Choose a Windows application", Filter = "Applications (*.exe)|*.exe" };
        if (dialog.ShowDialog(this) == true)
            RuleInput.Text = dialog.FileName;
    }

    private void AddRuleClicked(object sender, RoutedEventArgs e) => AddRule();

    private void RuleInputKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter) return;
        e.Handled = true;
        AddRule();
    }

    private void AddRule()
    {
        try
        {
            string rule = BypassRules.Normalize(ruleKind, RuleInput.Text);
            if (CurrentRules.Contains(rule, StringComparer.OrdinalIgnoreCase))
            {
                RuleFeedback.Text = "This rule is already saved.";
                return;
            }
            if (SaveRules(CurrentRules.Append(rule).ToArray()))
            {
                RuleInput.Clear();
                RuleInput.Focus();
            }
        }
        catch (FormatException ex)
        {
            RuleFeedback.Text = ex.Message;
        }
    }

    private void RuleSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (RemoveRuleButton is not null)
            RemoveRuleButton.IsEnabled = RuleList.SelectedIndex >= 0;
    }

    private void RemoveRuleClicked(object sender, RoutedEventArgs e) => RemoveRule();

    private void RuleListKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Delete) return;
        e.Handled = true;
        RemoveRule();
    }

    private void RemoveRule()
    {
        if (RuleList.SelectedItem is string selected)
            SaveRules(CurrentRules.Where(rule => rule != selected).ToArray());
    }

    private bool SaveRules(string[] updated)
    {
        var bypass = ruleKind switch
        {
            BypassKind.Domain => settings.Bypass with { Domains = updated },
            BypassKind.Application => settings.Bypass with { Applications = updated },
            _ => settings.Bypass with { Ips = updated }
        };
        if (!TrySave(settings with { Bypass = bypass }, RuleFeedback)) return false;
        RefreshRules();
        RuleFeedback.Text = tunnel.Active
            ? "Rules saved. Reconnect to apply your changes."
            : "Rules saved for every profile.";
        return true;
    }

    private bool TrySave(SavedSettings updated, TextBlock feedback)
    {
        try
        {
            if (!storeAvailable) throw new InvalidDataException();
            store.Save(updated);
            settings = updated;
            return true;
        }
        catch (Exception ex) when (IsStoreError(ex))
        {
            feedback.Text = "Your changes could not be saved to the current Windows account.";
            return false;
        }
    }

    private static bool IsStoreError(Exception ex) => ex is IOException or InvalidDataException or UnauthorizedAccessException
        or CryptographicException or JsonException;

    private static bool IsProfileReadError(Exception ex) => IsStoreError(ex) || ex is FormatException or ArgumentException;

    protected override void OnClosed(EventArgs e)
    {
        connectionPreparation?.Cancel();
        tunnel.Dispose();
        base.OnClosed(e);
    }
}
