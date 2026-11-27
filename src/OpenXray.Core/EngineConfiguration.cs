using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace OpenXray.Core;

public static class EngineConfiguration
{
    public const string VpnTag = "company-vpn";
    private const string LocalDns = "local-dns";
    private const string VpnDns = "company-dns";
    private const string EndpointDns = "endpoint-dns";

    public static string Create(OpenVpnProfile profile, BypassRules bypass, string username, string password, string localResolver,
        string privateKeyPassphrase = "", IReadOnlyDictionary<string, IPAddress[]>? resolvedEndpointHosts = null)
    {
        var endpoint = JsonNode.Parse(profile.Endpoint.GetRawText())!.AsObject();
        endpoint["domain_resolver"] = LocalDns;
        var protectedEndpoints = GetEndpointAddresses(profile, resolvedEndpointHosts);
        var dnsServers = new List<object>
        {
            new { type = "udp", tag = LocalDns, server = localResolver },
            new { type = "openvpn", tag = VpnDns, endpoint = VpnTag, accept_default_resolvers = true, accept_search_domain = true }
        };
        if (resolvedEndpointHosts is not null)
        {
            var predefined = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            var servers = endpoint["servers"]!.AsArray();
            for (int i = servers.Count - 1; i >= 0; i--)
            {
                string host = servers[i]!["server"]!.GetValue<string>();
                if (IPAddress.TryParse(host, out _)) continue;
                if (resolvedEndpointHosts.TryGetValue(host, out var addresses) && addresses.Length > 0)
                    predefined[host] = addresses.Select(address => NormalizeAddress(address).ToString()).Distinct().ToArray();
                else
                    servers.RemoveAt(i);
            }
            if (servers.Count == 0)
                throw new InvalidOperationException("Windows could not resolve any of the configured VPN endpoints.");
            if (predefined.Count > 0)
            {
                dnsServers.Add(new { type = "hosts", tag = EndpointDns, predefined });
                endpoint["domain_resolver"] = EndpointDns;
            }
        }
        if (profile.RequiresCredentials)
        {
            endpoint["username"] = username;
            endpoint["password"] = password;
        }
        if (profile.RequiresPrivateKeyPassphrase)
        {
            var tls = endpoint["tls"]!.AsObject();
            string encryptedKey = tls["client_key"]![0]!.GetValue<string>();
            tls["client_key"] = new JsonArray(PrivateKeyUnlocker.Unlock(encryptedKey, privateKeyPassphrase));
        }

        var routeRules = new List<object>
        {
            new { action = "sniff", timeout = "500ms" },
            new { protocol = "dns", action = "hijack-dns" }
        };
        var dnsRules = new List<object>();
        var exactDomains = bypass.Domains.Where(domain => !domain.StartsWith("*.")).ToArray();
        var suffixes = bypass.Domains.Where(domain => domain.StartsWith("*.")).Select(domain => domain[1..]).ToArray();
        if (bypass.Ips.Length > 0)
            routeRules.Add(new { ip_cidr = bypass.Ips, action = "route", outbound = "direct" });
        if (exactDomains.Length > 0)
        {
            routeRules.Add(new { domain = exactDomains, action = "route", outbound = "direct" });
            dnsRules.Add(new { domain = exactDomains, action = "route", server = LocalDns });
        }
        if (suffixes.Length > 0)
        {
            routeRules.Add(new { domain_suffix = suffixes, action = "route", outbound = "direct" });
            dnsRules.Add(new { domain_suffix = suffixes, action = "route", server = LocalDns });
        }
        if (bypass.Applications.Length > 0)
        {
            var processPatterns = bypass.Applications.Select(BypassRules.ApplicationPattern).ToArray();
            routeRules.Add(new { process_path_regex = processPatterns, action = "route", outbound = "direct" });
            dnsRules.Add(new { process_path_regex = processPatterns, action = "route", server = LocalDns });
        }
        return JsonSerializer.Serialize(new
        {
            log = new { level = "debug" },
            dns = new
            {
                servers = dnsServers,
                rules = dnsRules,
                final = VpnDns,
                reverse_mapping = true
            },
            inbounds = new[]
            {
                new
                {
                    type = "tun", tag = "windows-tun", interface_name = "OpenXray",
                    address = new[] { "198.18.0.1/30", "fdfe:dcba:9876::1/126" },
                    route_exclude_address = protectedEndpoints.Select(address =>
                        $"{address}/{(address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128)}").ToArray(),
                    mtu = 1500, auto_route = true, strict_route = true, dns_mode = "hijack"
                }
            },
            endpoints = new[] { endpoint },
            outbounds = new[] { new { type = "direct", tag = "direct" } },
            route = new
            {
                rules = routeRules, final = VpnTag, auto_detect_interface = true, default_domain_resolver = LocalDns
            }
        });
    }

    public static IPAddress[] GetEndpointAddresses(OpenVpnProfile profile,
        IReadOnlyDictionary<string, IPAddress[]>? resolvedEndpointHosts = null)
    {
        var addresses = new List<IPAddress>();
        foreach (var server in profile.Endpoint.GetProperty("servers").EnumerateArray())
        {
            string host = server.GetProperty("server").GetString()!;
            if (IPAddress.TryParse(host, out var address))
                addresses.Add(address);
            else if (resolvedEndpointHosts?.TryGetValue(host, out var resolved) == true)
                addresses.AddRange(resolved);
        }
        return addresses.Select(NormalizeAddress).Distinct().ToArray();
    }

    private static IPAddress NormalizeAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
            return address.MapToIPv4();
        // Prefixes and DNS answer records do not carry the Windows interface scope.
        return address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0
            ? new IPAddress(address.GetAddressBytes())
            : address;
    }
}
