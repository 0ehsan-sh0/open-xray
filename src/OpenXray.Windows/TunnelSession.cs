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
using OpenXray.Core;

namespace OpenXray.Windows;

internal enum TunnelStatus { Disconnected, Connecting, Connected, Reconnecting, Disconnecting, Failed }

internal sealed class TunnelSession(Dispatcher dispatcher, ConnectionLog log) : IDisposable
{
    private const int HandshakeTimeoutSeconds = 90;
    private const int ProgressIntervalSeconds = 15;
    private Process? process;
    private SafeFileHandle? job;
    private CancellationTokenSource? deadline;
    private string? failure;
    private bool tcpProbeStarted;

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

    internal async Task StartAsync(string configuration, IReadOnlyList<string> secrets, IPAddress[] protectedEndpoints)
    {
        if (Active) return;

        failure = null;
        tcpProbeStarted = false;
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
        engine.OutputDataReceived += (_, e) => QueueLog(engine, e.Data, secrets, protectedEndpoints);
        engine.ErrorDataReceived += (_, e) => QueueLog(engine, e.Data, secrets, protectedEndpoints);

        bool observing = false;
        try
        {
            engine.Start();
            process = engine;
            SetStatus(TunnelStatus.Connecting, "Waiting for the OpenVPN handshake.");
            log.Add("Engine", $"Process started (PID {engine.Id}). Waiting up to {HandshakeTimeoutSeconds} seconds for the VPN handshake.");
            job = ProcessJob.Track(engine);
            engine.BeginOutputReadLine();
            engine.BeginErrorReadLine();
            BeginDeadline(engine);
            _ = ObserveExitAsync(engine);
            observing = true;
            await engine.StandardInput.WriteAsync(configuration);
            engine.StandardInput.Close();
        }
        catch (Exception exception) when (exception is IOException or InvalidOperationException or Win32Exception)
        {
            string code = exception is Win32Exception windows ? $" (Windows error {windows.NativeErrorCode})" : "";
            log.Add("Engine", $"Could not start the process or deliver its settings: {exception.GetType().Name}{code}.");
            if (process == engine)
            {
                failure ??= "The VPN engine could not start or read the connection settings.";
                StopProcess(engine);
                if (!observing)
                    _ = ObserveExitAsync(engine);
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
        log.Add("Connection", Status == TunnelStatus.Connecting ? "Connection cancelled." : "Disconnect requested.");
        SetStatus(TunnelStatus.Disconnecting, "Removing the VPN tunnel.");
        StopProcess(engine);
    }

    public void Dispose()
    {
        StopDeadline();
        job?.Dispose();
        job = null;
    }

    private void QueueLog(Process engine, string? line, IReadOnlyList<string> secrets, IPAddress[] protectedEndpoints)
    {
        if (line is null || VpnEngineEvent.Parse(line, secrets) is not { } report) return;

        _ = dispatcher.InvokeAsync(() =>
        {
            if (process != engine) return;
            log.Add("Engine", report.Log);
            if (Status == TunnelStatus.Disconnecting) return;
            if (report.IsEngineReady)
                LogEndpointRoutes(protectedEndpoints);
            if (report.Failure is not null) failure = report.Failure;
            if (report.IsConnected)
            {
                failure = null;
                tcpProbeStarted = false;
                StopDeadline();
                SetStatus(TunnelStatus.Connected, "Non-matching traffic uses the company VPN.");
            }
            else if (Status == TunnelStatus.Connected && report.IsRetrying)
            {
                SetStatus(TunnelStatus.Reconnecting, failure ?? "Waiting for the VPN tunnel to recover.");
                BeginDeadline(engine);
            }
            else if (report.Failure is not null && Status is TunnelStatus.Connecting or TunnelStatus.Reconnecting)
            {
                SetStatus(Status, $"{report.Failure} See Logs for details.");
            }
            if (!tcpProbeStarted && report.TimedOutTcpEndpoint is { } target &&
                protectedEndpoints.Contains(target.Address) && deadline is { } handshakeDeadline)
            {
                tcpProbeStarted = true;
                _ = ProbeTcpEndpointAsync(engine, target, handshakeDeadline.Token);
            }
            if (report.IsTerminal)
            {
                failure ??= "The VPN server ended the session.";
                StopProcess(engine);
            }
        });
    }

    internal async Task<IReadOnlyDictionary<string, IPAddress[]>> ResolveEndpointHostsAsync(
        OpenVpnProfile profile, CancellationToken cancellationToken)
    {
        var hosts = profile.Endpoint.GetProperty("servers").EnumerateArray()
            .Select(server => server.GetProperty("server").GetString()!)
            .Where(host => !IPAddress.TryParse(host, out _))
            .Distinct(StringComparer.OrdinalIgnoreCase);

        var results = await Task.WhenAll(hosts.Select(async host =>
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));
            try
            {
                var addresses = await Dns.GetHostAddressesAsync(host, timeout.Token);
                log.Add("Network", $"Resolved VPN endpoint {host} to {addresses.Length} address(es) before starting the tunnel.");
                return (Host: host, Addresses: addresses);
            }
            catch (SocketException ex)
            {
                log.Add("Network", $"Could not resolve VPN endpoint {host} ({ex.SocketErrorCode}).");
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                log.Add("Network", $"The DNS lookup for VPN endpoint {host} timed out.");
            }
            return (Host: host, Addresses: Array.Empty<IPAddress>());
        }));
        return results.ToDictionary(result => result.Host, result => result.Addresses, StringComparer.OrdinalIgnoreCase);
    }

    private void LogEndpointRoutes(IPAddress[] addresses)
    {
        try
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces();
            foreach (var address in addresses.Take(8))
            {
                try
                {
                    // An unbound datagram socket selects the system route without sending a packet.
                    using var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                    socket.Connect(address, 443);
                    var source = ((IPEndPoint)socket.LocalEndPoint!).Address;
                    var adapter = interfaces.FirstOrDefault(nic => nic.GetIPProperties().UnicastAddresses
                        .Any(unicast => unicast.Address.Equals(source)));
                    log.Add("Routing", adapter is null
                        ? $"Windows selected source address {source} for VPN endpoint {address} after route installation."
                        : $"Windows selected {adapter.Name} as the source adapter for VPN endpoint {address} after route installation.");
                    if (string.Equals(adapter?.Name, "OpenXray", StringComparison.OrdinalIgnoreCase))
                        log.Add("Routing", $"Warning. VPN endpoint {address} still routes into the tunnel.");
                }
                catch (SocketException ex)
                {
                    log.Add("Routing", $"Route check for VPN endpoint {address} returned {ex.SocketErrorCode}.");
                }
            }
        }
        catch (NetworkInformationException)
        {
            log.Add("Routing", "Windows could not report the adapters for the VPN endpoint route check.");
        }
    }

    private async Task ProbeTcpEndpointAsync(Process engine, IPEndPoint target, CancellationToken sessionToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(sessionToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(3));
        using var socket = new Socket(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        string result;
        try
        {
            await socket.ConnectAsync(target, timeout.Token);
            result = "connected";
        }
        catch (OperationCanceledException)
        {
            if (sessionToken.IsCancellationRequested) return;
            result = "timed out";
        }
        catch (SocketException ex)
        {
            result = ex.SocketErrorCode.ToString();
        }
        if (process == engine && !sessionToken.IsCancellationRequested)
            log.Add("Network", $"Independent TCP check of {target} during the engine retry: {result}.");
    }

    private async Task ObserveExitAsync(Process engine)
    {
        await engine.WaitForExitAsync();
        if (process != engine) return;
        log.Add("Engine", $"Process exited with code {engine.ExitCode}.");
        StopDeadline();
        job?.Dispose();
        job = null;
        process = null;
        engine.Dispose();
        SetStatus(Status == TunnelStatus.Disconnecting ? TunnelStatus.Disconnected : TunnelStatus.Failed,
            Status == TunnelStatus.Disconnecting ? null : (failure ?? "The VPN engine stopped before the tunnel could continue.") + " See Logs for details.");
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
        for (var elapsed = ProgressIntervalSeconds; elapsed <= HandshakeTimeoutSeconds; elapsed += ProgressIntervalSeconds)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(ProgressIntervalSeconds), token); }
            catch (OperationCanceledException) { return; }
            if (process != engine || token.IsCancellationRequested) return;
            if (elapsed < HandshakeTimeoutSeconds)
                log.Add("Connection", $"Still waiting for the VPN handshake after {elapsed} seconds.");
        }
        log.Add("Connection", $"The attempt reached the {HandshakeTimeoutSeconds}-second limit. {failure ?? "The tunnel was never established."}");
        failure ??= "The VPN handshake timed out.";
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

    internal string FindLocalResolver()
    {
        IPAddress? source = null;
        try
        {
            using var route = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            route.Connect(IPAddress.Parse("1.1.1.1"), 53);
            source = (route.LocalEndPoint as IPEndPoint)?.Address;
        }
        catch (SocketException ex)
        {
            log.Add("Network", $"IPv4 default route detection returned {ex.SocketErrorCode}.");
        }

        var interfaces = NetworkInterface.GetAllNetworkInterfaces()
            .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up && adapter.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Select(adapter => (adapter.Name, adapter.NetworkInterfaceType, Properties: adapter.GetIPProperties()))
            .OrderByDescending(adapter => adapter.Properties.UnicastAddresses.Any(address => address.Address.Equals(source)))
            .ToArray();
        log.Add("Network", $"Windows reports {interfaces.Length} active non-loopback network adapters.");
        foreach (var adapter in interfaces.Take(8))
        {
            string families = string.Join(", ", adapter.Properties.UnicastAddresses.Select(address => address.Address.AddressFamily)
                .Distinct().Select(family => family == AddressFamily.InterNetwork ? "IPv4" : "IPv6"));
            bool defaultPath = adapter.Properties.UnicastAddresses.Any(address => address.Address.Equals(source));
            log.Add("Network", $"{adapter.Name} ({adapter.NetworkInterfaceType}); addresses: {families}; " +
                $"gateways: {adapter.Properties.GatewayAddresses.Count}; selected IPv4 route: {(defaultPath ? "yes" : "no")}.");
        }

        string? resolver = interfaces.SelectMany(adapter => adapter.Properties.DnsAddresses)
            .FirstOrDefault(address => address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(address))
            ?.ToString();
        log.Add("Network", resolver is null ? "Using the fallback DNS resolver 1.1.1.1." : $"Selected local DNS resolver {resolver}.");
        return resolver ?? "1.1.1.1";
    }
}
