using System.Net;
using System.Text.RegularExpressions;

namespace OpenXray.Core;

public sealed partial record VpnEngineEvent(string Log, string? Failure, bool IsConnected, bool IsRetrying, bool IsTerminal,
    bool IsEngineReady, IPEndPoint? TimedOutTcpEndpoint)
{
    public static VpnEngineEvent? Parse(string line, IReadOnlyList<string> secrets)
    {
        var match = LogHeader().Match(line);
        if (!match.Success || PrivatePayload().IsMatch(line))
            return null;

        string severity = match.Groups["level"].Value;
        string message = line[match.Length..];
        string vpnPrefix = $"endpoint/openvpn-client[{EngineConfiguration.VpnTag}]:";
        bool vpn = message.StartsWith(vpnPrefix, StringComparison.Ordinal);
        bool tun = message.StartsWith("inbound/tun[", StringComparison.Ordinal);
        bool engineReady = message.StartsWith("sing-box started", StringComparison.Ordinal);
        if (message.StartsWith(vpnPrefix + " outbound ", StringComparison.Ordinal) ||
            message.StartsWith(vpnPrefix + " inbound ", StringComparison.Ordinal) ||
            tun && Has(message, "connection to ", "connection from ", "packet connection", "inbound DNS packet"))
            return null;

        if (!vpn && !tun && !message.StartsWith("network:", StringComparison.Ordinal) &&
            !message.StartsWith("dns/openvpn[", StringComparison.Ordinal) && !engineReady && severity != "FATAL")
            return null;

        bool terminal = vpn && Has(message, "client terminated");
        bool retrying = vpn && Has(message, "retrying in ", "session restart", "server restart", "ping timeout");
        bool connected = vpn && Has(message, "tunnel established to ", "tunnel re-established to ");
        bool rejected = vpn && Has(message, "AUTH_FAILED", "authentication failed", "authentication rejected");
        string? failure = null;
        IPEndPoint? timedOutTcpEndpoint = null;
        if (vpn && Has(message, "no shared cipher", "no shared data cipher", "no common cipher", "no mutually supported cipher", "cipher negotiation", "unsupported cipher"))
            failure = "The VPN endpoints could not agree on a data cipher.";
        else if (rejected)
            failure = "The VPN server rejected authentication. Check the sign-in and account requirements.";
        else if (vpn && Has(message, "unknown certificate", "bad certificate", "certificate required"))
            failure = "The VPN peer rejected a certificate during TLS.";
        else if (Has(message, "x509:", "certificate verification", "unknown authority", "certificate has expired"))
            failure = "TLS certificate verification failed. Check the profile and the Windows clock.";
        else if (vpn && Has(message, "handshake timeout", "handshake timed out"))
            failure = "The OpenVPN handshake timed out.";
        else if (vpn && Has(message, "dial tcp ") && Has(message, "i/o timeout", "context deadline exceeded"))
        {
            failure = "The TCP connection to the VPN endpoint timed out before the handshake.";
            var address = TcpDialAddress().Match(message);
            if (address.Success)
                IPEndPoint.TryParse(address.Groups["endpoint"].ValueSpan, out timedOutTcpEndpoint);
        }
        else if (vpn && Has(message, "connection reset", "forcibly closed", "unexpected EOF", "connection refused"))
            failure = "The VPN endpoint closed or refused the transport connection.";
        else if (vpn && Has(message, "no route to host", "network is unreachable", "no such host"))
            failure = "Windows could not reach or resolve the VPN endpoint.";
        else if (severity == "FATAL")
            failure = "The VPN engine stopped during setup.";

        if (rejected)
        {
            message = $"{vpnPrefix} {failure}";
            connected = false;
        }
        else if (Has(message, "ignored pushed options", "pushed options are not applicable"))
            message = $"{vpnPrefix} The server pushed options that this client could not apply.";

        foreach (string secret in secrets)
        {
            if (!string.IsNullOrEmpty(secret))
            {
                message = message.Replace(secret, "[redacted]", StringComparison.Ordinal);
                if (secret.Length >= 4)
                    message = message.Replace(Uri.EscapeDataString(secret), "[redacted]", StringComparison.Ordinal);
            }
        }
        message = new string(message.Where(character => !char.IsControl(character)).Take(1200).ToArray());
        return new VpnEngineEvent($"{severity} {message}", failure, connected, retrying, terminal, engineReady, timedOutTcpEndpoint);
    }

    private static bool Has(string value, params string[] terms) =>
        terms.Any(term => value.Contains(term, StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex(@"^(?<level>TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\[[^\]\r\n]{1,24}\]\s+(?:\[[^\]\r\n]{1,80}\]\s+)?")]
    private static partial Regex LogHeader();

    [GeneratedRegex(@"\bdial tcp (?<endpoint>\S+): ")]
    private static partial Regex TcpDialAddress();

    [GeneratedRegex(@"-----BEGIN|-----END|PUSH_REPLY|AUTH_PENDING|WEB_AUTH|OPEN_URL|CRV1:|auth-token|(?:password|passphrase|username|client_key|static_key)[""']?\s*[:=]", RegexOptions.IgnoreCase)]
    private static partial Regex PrivatePayload();
}
