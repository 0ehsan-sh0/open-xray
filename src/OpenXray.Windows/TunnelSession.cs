using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using System.Windows.Threading;
using Microsoft.Win32.SafeHandles;

namespace OpenXray.Windows;

internal enum TunnelStatus { Disconnected, Connecting, Connected, Reconnecting, Disconnecting, Failed }

internal sealed class TunnelSession(Dispatcher dispatcher) : IDisposable
{
    private Process? process;
    private SafeFileHandle? job;
    private CancellationTokenSource? deadline;
    private string? failure;

    internal static string EnginePath
    {
        get
        {
            string besideApp = Path.Combine(AppContext.BaseDirectory, "engine", "sing-box.exe");
            return File.Exists(besideApp) ? besideApp : Path.Combine(ProfileStore.AppFolder, "engine", "sing-box.exe");
        }
    }

    internal static bool IsElevated
    {
        get
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    internal TunnelStatus Status { get; private set; }
    internal bool Active => process is not null;
    internal string? Detail { get; private set; }
    internal event Action? Changed;

    internal async Task StartAsync(string configuration)
    {
        if (Active) return;

        failure = null;
        var engine = new Process
        {
            StartInfo = new ProcessStartInfo(EnginePath)
            {
                WorkingDirectory = Path.GetDirectoryName(EnginePath)!,
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                StandardInputEncoding = new UTF8Encoding(false),
                ArgumentList = { "run", "-c", "stdin", "--disable-color" }
            },
            EnableRaisingEvents = true
        };
        engine.OutputDataReceived += (_, e) => QueueLog(engine, e.Data);
        engine.ErrorDataReceived += (_, e) => QueueLog(engine, e.Data);

        try
        {
            engine.Start();
            process = engine;
            _ = ObserveExitAsync(engine);
            job = ProcessJob.Track(engine);
            engine.BeginOutputReadLine();
            engine.BeginErrorReadLine();
            SetStatus(TunnelStatus.Connecting, "Waiting for the OpenVPN handshake.");
            BeginDeadline(engine);
            await engine.StandardInput.WriteAsync(configuration);
            engine.StandardInput.Close();
        }
        catch (Exception exception) when (exception is IOException or InvalidOperationException or Win32Exception)
        {
            if (process == engine)
            {
                failure ??= "The VPN engine could not start or read the connection settings.";
                StopProcess(engine);
            }
            else
            {
                engine.Dispose();
                if (!Active && Status != TunnelStatus.Failed)
                    SetStatus(TunnelStatus.Failed, "The VPN engine could not start. Check that sing-box is installed.");
            }
        }
    }

    internal void Stop()
    {
        if (process is not { } engine || Status == TunnelStatus.Disconnecting)
            return;
        failure = null;
        SetStatus(TunnelStatus.Disconnecting, "Removing the VPN tunnel.");
        StopProcess(engine);
    }

    public void Dispose()
    {
        StopDeadline();
        job?.Dispose();
        job = null;
    }

    private void QueueLog(Process engine, string? line)
    {
        if (line is null) return;
        string? error = line switch
        {
            _ when line.Contains("AUTH_FAILED", StringComparison.OrdinalIgnoreCase) ||
                   line.Contains("authentication failed", StringComparison.OrdinalIgnoreCase)
                => "The VPN server rejected the sign-in. Check your username and password.",
            _ when line.Contains("certificate", StringComparison.OrdinalIgnoreCase) &&
                   (line.Contains("error", StringComparison.OrdinalIgnoreCase) || line.Contains("fatal", StringComparison.OrdinalIgnoreCase))
                => "The engine could not load or verify a certificate. Check the .ovpn profile with your VPN administrator.",
            _ when line.Contains("FATAL", StringComparison.OrdinalIgnoreCase)
                => "The VPN engine rejected the profile or could not create the Windows tunnel.",
            _ => null
        };
        bool vpnLog = line.Contains($"openvpn-client[{Core.EngineConfiguration.VpnTag}]", StringComparison.Ordinal);
        bool ready = vpnLog && (line.Contains("tunnel established to ", StringComparison.Ordinal) ||
                                line.Contains("tunnel re-established to ", StringComparison.Ordinal));
        bool terminated = vpnLog && line.Contains("client terminated", StringComparison.Ordinal);
        bool restarting = vpnLog && !ready && (terminated ||
            (line.Contains("WARN", StringComparison.Ordinal) &&
             !line.Contains("ignored pushed options", StringComparison.Ordinal)));
        if (error is null && !ready && !restarting) return;

        _ = dispatcher.InvokeAsync(() =>
        {
            if (process != engine || Status == TunnelStatus.Disconnecting) return;
            if (error is not null) failure = error;
            if (ready)
            {
                failure = null;
                StopDeadline();
                SetStatus(TunnelStatus.Connected, "Non-matching traffic uses the company VPN.");
            }
            else if (Status == TunnelStatus.Connected && restarting)
            {
                SetStatus(TunnelStatus.Reconnecting, "Waiting for the VPN tunnel to recover.");
                BeginDeadline(engine);
            }
            if (terminated)
            {
                failure ??= "The VPN server ended the session.";
                StopProcess(engine);
            }
        });
    }

    private async Task ObserveExitAsync(Process engine)
    {
        await engine.WaitForExitAsync();
        if (process != engine) return;
        StopDeadline();
        job?.Dispose();
        job = null;
        process = null;
        engine.Dispose();
        SetStatus(Status == TunnelStatus.Disconnecting ? TunnelStatus.Disconnected : TunnelStatus.Failed,
            Status == TunnelStatus.Disconnecting ? null : failure ?? "The VPN engine stopped before the tunnel could continue.");
    }

    private void SetStatus(TunnelStatus status, string? detail)
    {
        Status = status;
        Detail = detail;
        Changed?.Invoke();
    }

    private void BeginDeadline(Process engine)
    {
        StopDeadline();
        deadline = new CancellationTokenSource();
        _ = WaitForHandshakeAsync(engine, deadline.Token);
    }

    private async Task WaitForHandshakeAsync(Process engine, CancellationToken token)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(90), token); }
        catch (OperationCanceledException) { return; }
        if (process != engine) return;
        failure ??= "The VPN handshake timed out. Check the server address and network connection.";
        StopProcess(engine);
    }

    private void StopDeadline()
    {
        deadline?.Cancel();
        deadline?.Dispose();
        deadline = null;
    }

    private void StopProcess(Process engine)
    {
        StopDeadline();
        if (job is { } activeJob)
        {
            activeJob.Dispose();
            job = null;
        }
        else if (!engine.HasExited)
        {
            try { engine.Kill(); }
            catch (InvalidOperationException) { }
        }
    }

    internal static string FindLocalResolver()
    {
        IPAddress? source = null;
        try
        {
            using var route = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            route.Connect(IPAddress.Parse("1.1.1.1"), 53);
            source = (route.LocalEndPoint as IPEndPoint)?.Address;
        }
        catch (SocketException) { }

        var interfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up && adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Select(adapter => adapter.GetIPProperties())
            .OrderByDescending(properties => properties.UnicastAddresses.Any(address => address.Address.Equals(source)));

        return interfaces.SelectMany(properties => properties.DnsAddresses)
            .FirstOrDefault(address => address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(address))
            ?.ToString() ?? "1.1.1.1";
    }
}
