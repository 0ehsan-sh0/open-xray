using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace OpenXray.Core;

public enum BypassKind { Ip, Domain, Application }

public sealed record BypassRules(string[] Ips, string[] Domains, string[] Applications)
{
    public static BypassRules Empty => new([], [], []);

    public static string Normalize(BypassKind kind, string value)
    {
        value = value.Trim();
        return kind switch
        {
            BypassKind.Ip => NormalizeIp(value),
            BypassKind.Domain => NormalizeDomain(value),
            BypassKind.Application => NormalizeApplication(value),
            _ => throw new ArgumentOutOfRangeException(nameof(kind))
        };
    }

    private static string NormalizeIp(string value)
    {
        var parts = value.Split('/');
        if (parts.Length > 2 || parts[0].Contains('%') || !IPAddress.TryParse(parts[0], out var ip) ||
            ip.IsIPv4MappedToIPv6 || (ip.AddressFamily == AddressFamily.InterNetwork && ip.ToString() != parts[0]))
            throw new FormatException("Enter an IPv4 or IPv6 address or a CIDR range.");

        var bytes = ip.GetAddressBytes();
        int prefix = bytes.Length * 8;
        if (parts.Length == 2 && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) ||
                                  prefix < 1 || prefix > bytes.Length * 8))
            throw new FormatException("Enter a CIDR prefix of 1–32 for IPv4 or 1–128 for IPv6.");

        for (var index = 0; index < bytes.Length; index++)
        {
            int bits = Math.Clamp(prefix - index * 8, 0, 8);
            bytes[index] &= (byte)(255 << (8 - bits));
        }
        return $"{new IPAddress(bytes)}/{prefix}";
    }

    private static string NormalizeDomain(string value)
    {
        bool wildcard = value.StartsWith("*.", StringComparison.Ordinal);
        string host = (wildcard ? value[2..] : value).TrimEnd('.');
        try { host = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(host).ToLowerInvariant(); }
        catch (ArgumentException) { throw new FormatException("Enter a hostname such as example.com or *.example.com."); }

        if (Uri.CheckHostName(host) != UriHostNameType.Dns || !host.Contains('.'))
            throw new FormatException("Enter a hostname such as example.com or *.example.com.");

        return wildcard ? "*." + host : host;
    }

    private static string NormalizeApplication(string value)
    {
        if (!value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || value.Length <= 4 ||
            value.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0 || value.Any(char.IsControl))
            throw new FormatException("Enter an .exe name or browse for a Windows executable.");

        if (value.IndexOfAny(['\\', '/', ':']) < 0)
            return value;

        if (!Regex.IsMatch(value, @"^[a-zA-Z]:[\\/]") || value[2..].Contains(':'))
            throw new FormatException("Use a full local path or an executable name such as app.exe.");

        return value.Replace('/', '\\');
    }

    internal static string ApplicationPattern(string rule)
    {
        // Escape only regex metacharacters so the same pattern works in Go's RE2 engine.
        string escaped = Regex.Replace(rule, @"[\\.^$|?*+()[\]{}]", @"\$&");
        return rule.Contains('\\') ? $"(?i)^{escaped}$" : $@"(?i)(^|[\\/]){escaped}$";
    }
}
