using System.Text.Json;
using System.Text.Json.Nodes;

namespace OpenXray.Core;

public static class EngineConfiguration
{
    public const string VpnTag = "company-vpn";
    private const string LocalDns = "local-dns";
    private const string VpnDns = "company-dns";

    public static string Create(OpenVpnProfile profile, BypassRules bypass, string username, string password, string localResolver,
        string privateKeyPassphrase = "")
    {
        var endpoint = JsonNode.Parse(profile.Endpoint.GetRawText())!.AsObject();
        endpoint["domain_resolver"] = LocalDns;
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
                servers = new object[]
                {
                    new { type = "udp", tag = LocalDns, server = localResolver },
                    new { type = "openvpn", tag = VpnDns, endpoint = VpnTag, accept_default_resolvers = true, accept_search_domain = true }
                },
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
}
