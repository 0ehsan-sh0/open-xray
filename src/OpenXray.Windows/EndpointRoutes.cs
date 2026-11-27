using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace OpenXray.Windows;

internal sealed partial class EndpointRoutes(Action<string> log) : IDisposable
{
    private const uint AlreadyExists = 5010;
    private const uint NotFound = 1168;
    private readonly List<(IPAddress Address, RouteRow Route)> ownedRoutes = [];

    internal void Protect(IPAddress address)
    {
        var destination = SocketAddressInet.FromAddress(address);
        var result = FindRoute(destination, out var upstream);
        if (result != 0)
        {
            log($"Could not find the Windows route for VPN endpoint {address} (error {result}).");
            return;
        }

        byte hostPrefix = address.AddressFamily == AddressFamily.InterNetwork ? (byte)32 : (byte)128;
        if (upstream.Destination.Length == hostPrefix)
        {
            log($"Reusing the existing VPN endpoint route {address}/{hostPrefix} on interface {upstream.InterfaceIndex}.");
            return;
        }

        InitializeIpForwardEntry(out var route);
        route.InterfaceLuid = upstream.InterfaceLuid;
        route.InterfaceIndex = upstream.InterfaceIndex;
        route.Destination = new AddressPrefix { Address = destination, Length = hostPrefix };
        route.NextHop = upstream.NextHop;
        route.Metric = upstream.Metric;
        result = CreateIpForwardEntry2(in route);
        if (result == 0)
        {
            ownedRoutes.Add((address, route));
            log($"Installed VPN endpoint route {address}/{hostPrefix} on interface {route.InterfaceIndex} before tunnel startup.");
        }
        else if (result == AlreadyExists)
        {
            log($"Reusing the concurrent VPN endpoint route {address}/{hostPrefix} on interface {route.InterfaceIndex}.");
        }
        else
        {
            log($"Could not install the VPN endpoint route {address}/{hostPrefix} (Windows error {result}).");
        }
    }

    internal static (uint Error, uint InterfaceIndex, int PrefixLength) Inspect(IPAddress address)
    {
        var error = FindRoute(SocketAddressInet.FromAddress(address), out var route);
        return (error, route.InterfaceIndex, route.Destination.Length);
    }

    public void Dispose()
    {
        foreach (var (address, route) in ownedRoutes)
        {
            var result = DeleteIpForwardEntry2(in route);
            if (result is 0 or NotFound)
                log($"Released VPN endpoint route {address}/{route.Destination.Length} on interface {route.InterfaceIndex}.");
            else
                log($"Could not remove VPN endpoint route {address}/{route.Destination.Length} (Windows error {result}).");
        }
        ownedRoutes.Clear();
    }

    private static uint FindRoute(SocketAddressInet destination, out RouteRow route)
    {
        route = default;
        var result = GetBestInterfaceEx(in destination, out var index);
        return result != 0 ? result : GetBestRoute2(0, index, 0, in destination, 0, out route, out _);
    }

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetBestInterfaceEx(in SocketAddressInet destination, out uint interfaceIndex);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint GetBestRoute2(nint interfaceLuid, uint interfaceIndex, nint source,
        in SocketAddressInet destination, uint sortOptions, out RouteRow route, out SocketAddressInet bestSource);

    [LibraryImport("iphlpapi.dll")]
    private static partial void InitializeIpForwardEntry(out RouteRow route);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint CreateIpForwardEntry2(in RouteRow route);

    [LibraryImport("iphlpapi.dll")]
    private static partial uint DeleteIpForwardEntry2(in RouteRow route);

    // SOCKADDR_INET is a union of SOCKADDR_IN and SOCKADDR_IN6.
    [StructLayout(LayoutKind.Explicit, Size = 28)]
    private struct SocketAddressInet
    {
        [FieldOffset(0)] private ushort family;
        [FieldOffset(24)] private uint scopeId;

        internal static SocketAddressInet FromAddress(IPAddress address)
        {
            var value = new SocketAddressInet { family = (ushort)address.AddressFamily };
            bool ipv4 = address.AddressFamily == AddressFamily.InterNetwork;
            var bytes = MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref value, 1));
            address.TryWriteBytes(bytes[(ipv4 ? 4 : 8)..], out _);
            if (!ipv4)
                value.scopeId = (uint)address.ScopeId;
            return value;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AddressPrefix
    {
        public SocketAddressInet Address;
        public byte Length;
    }

    // MIB_IPFORWARD_ROW2, including byte-sized BOOLEAN members.
    [StructLayout(LayoutKind.Sequential)]
    private struct RouteRow
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public AddressPrefix Destination;
        public SocketAddressInet NextHop;
        public byte SitePrefixLength;
        public uint ValidLifetime, PreferredLifetime, Metric, Protocol;
        public byte Loopback, AutoconfigureAddress, Publish, Immortal;
        public uint Age, Origin;
    }
}
