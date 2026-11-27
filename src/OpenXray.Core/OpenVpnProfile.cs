using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace OpenXray.Core;

public sealed class OpenVpnProfile
{
    private static readonly Dictionary<string, string> Materials = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ca"] = "CERTIFICATE", ["cert"] = "CERTIFICATE", ["key"] = "PRIVATE KEY",
        ["tls-auth"] = "OpenVPN Static key V1", ["tls-crypt"] = "OpenVPN Static key V1",
        ["tls-crypt-v2"] = "OpenVPN tls-crypt-v2 client key"
    };

    private static readonly HashSet<string> CompatibilityOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "client", "pull", "tls-client", "nobind", "persist-key", "persist-tun", "auth-nocache",
        "verb", "mute", "resolv-retry", "connect-retry", "connect-retry-max", "connect-timeout",
        "explicit-exit-notify", "route-delay", "push-peer-info", "register-dns", "block-outside-dns",
        "inactive", "tun-mtu-extra", "sndbuf", "rcvbuf", "fast-io", "float", "windows-driver", "disable-dco"
    };

    private OpenVpnProfile(byte[] savedFile, string server, bool requiresCredentials, bool requiresPrivateKeyPassphrase,
        JsonElement endpoint)
        => (SavedFile, Server, RequiresCredentials, RequiresPrivateKeyPassphrase, Endpoint) =
            (savedFile, server, requiresCredentials, requiresPrivateKeyPassphrase, endpoint);

    public byte[] SavedFile { get; }
    public string Server { get; }
    public bool RequiresCredentials { get; }
    public bool RequiresPrivateKeyPassphrase { get; }
    public JsonElement Endpoint { get; }

    public static OpenVpnProfile Parse(byte[] bytes, Func<string, string>? readMaterial = null)
    {
        if (bytes.Length == 0 || bytes.Length > 2_000_000)
            throw new FormatException("Choose a nonempty .ovpn profile under 2 MB.");

        using var reader = new StreamReader(new MemoryStream(bytes), new UTF8Encoding(false, true));
        var source = reader.ReadToEnd();
        var lines = source.ReplaceLineEndings("\n").Split('\n');
        var embed = new Dictionary<int, string>();
        var directives = new List<string[]>();
        var materials = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var index = 0; index < lines.Length; index++)
        {
            var line = lines[index].Trim();
            if (line.Length == 0 || line[0] is '#' or ';')
                continue;

            if (line.StartsWith('<'))
            {
                var name = line.Trim('<', '>').ToLowerInvariant();
                if (!Materials.ContainsKey(name) && name != "auth-user-pass")
                    throw new FormatException($"The <{name}> block is unsupported.");

                int start = ++index;
                while (index < lines.Length && !lines[index].Trim().Equals($"</{name}>", StringComparison.OrdinalIgnoreCase))
                    index++;
                if (index == lines.Length)
                    throw new FormatException($"The <{name}> block is missing its closing tag.");
                if (name == "auth-user-pass")
                    directives.Add(["auth-user-pass"]);
                else
                    AddMaterial(materials, name, string.Join('\n', lines[start..index]).Trim());
                continue;
            }

            var words = Tokenize(line);
            if (words.Length == 0)
                continue;

            string option = words[0].TrimStart('-').ToLowerInvariant();
            words[0] = option;
            if (words is ["setenv", "opt", _, ..])
            {
                words = words[2..];
                words[0] = words[0].ToLowerInvariant();
                option = words[0];
            }
            if (!Materials.ContainsKey(option))
            {
                directives.Add(words);
                continue;
            }

            if (words.Length == 1 || words[1].Equals("[inline]", StringComparison.OrdinalIgnoreCase))
            {
                if (words.Length > 2)
                    throw Invalid(option);
                continue;
            }
            if (words.Length > (option == "tls-auth" ? 3 : 2) || readMaterial is null)
                throw new FormatException($"The {option} file must be available next to the imported profile or embedded in it.");

            string material = readMaterial(words[1]).Trim();
            AddMaterial(materials, option, material);
            string direction = words.Length == 3 ? $"key-direction {words[2]}\n" : "";
            if (words.Length == 3)
                directives.Add(["key-direction", words[2]]);
            embed[index] = $"{direction}<{option}>\n{material}\n</{option}>";
        }

        var endpoint = new Dictionary<string, object> { ["type"] = "openvpn-client", ["tag"] = EngineConfiguration.VpnTag };
        var tls = new Dictionary<string, object> { ["remote_certificate_tls"] = "server" };
        var remotes = new List<string[]>();
        var routeFilters = new List<Dictionary<string, string>>();
        string protocol = "udp";
        string port = "1194";
        string? directionValue = null;
        string? legacyCipher = null;
        bool asksForCredentials = false;

        foreach (string[] words in directives)
        {
            string option = words[0];
            string Value(int index = 1) => words.Length > index ? words[index] : throw Invalid(option);
            if (CompatibilityOptions.Contains(option))
                continue;

            switch (option)
            {
                case "dev" when Value().StartsWith("tun", StringComparison.OrdinalIgnoreCase):
                case "dev-type" when Value() == "tun":
                    break;
                case "user":
                case "group":
                    if (words.Length != 2) throw Invalid(option);
                    break;
                case "mute-replay-warnings":
                    if (words.Length != 1) throw Invalid(option);
                    break;
                case "proto": protocol = Value(); break;
                case "port":
                case "rport": port = Value(); break;
                case "remote":
                    _ = Value();
                    if (words.Length > 4) throw Invalid(option);
                    remotes.Add(words);
                    break;
                case "remote-random": endpoint["remote_random"] = true; break;
                case "auth-user-pass":
                    if (words.Length > 2) throw Invalid(option);
                    asksForCredentials = true;
                    break;
                case "askpass":
                    if (words.Length > 2) throw Invalid(option);
                    break;
                case "remote-cert-tls":
                    if (Value() != "server")
                        throw new FormatException("This client requires a server certificate.");
                    break;
                case "verify-x509-name":
                    tls["server_name"] = Value();
                    tls["server_name_type"] = words.Length > 2 ? Value(2) : "subject";
                    break;
                case "peer-fingerprint":
                    tls["peer_fingerprint"] = words[1..].Select(value =>
                    {
                        string hex = value.Replace(":", "").ToLowerInvariant();
                        return hex.Length == 64 && hex.All(Uri.IsHexDigit) ? hex : throw Invalid(option);
                    }).ToArray();
                    _ = Value();
                    break;
                case "remote-cert-ku":
                    tls["remote_certificate_ku"] = words[1..].Select(value =>
                        byte.TryParse(value, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out _) ? value : throw Invalid(option)).ToArray();
                    _ = Value();
                    break;
                case "remote-cert-eku":
                    tls.Remove("remote_certificate_tls");
                    tls["remote_certificate_eku"] = Value();
                    break;
                case "tls-cert-profile": tls["certificate_profile"] = Value(); break;
                case "tls-version-min": tls["version_min"] = Value(); break;
                case "tls-version-max": tls["version_max"] = Value(); break;
                case "tls-cipher": tls["cipher"] = Value(); break;
                case "tls-groups": tls["groups"] = Value(); break;
                case "key-direction":
                    directionValue = Value();
                    if (directionValue is not ("0" or "1")) throw Invalid(option);
                    break;
                case "auth": endpoint[option] = Value(); break;
                case "cipher": legacyCipher = Value(); break;
                case "data-ciphers":
                case "ncp-ciphers": endpoint["data_ciphers"] = Value().Split(':'); break;
                case "data-ciphers-fallback": endpoint["data_ciphers_fallback"] = Value(); break;
                case "tun-mtu": endpoint["mtu"] = ParsePositive(Value(), option, 65535); break;
                case "mssfix":
                    if (words.Length == 1) break;
                    if (Value() == "0") endpoint["mss_fix_disabled"] = true;
                    else endpoint["mss_fix"] = ParsePositive(Value(), option, 65535);
                    if (words.Length > 2)
                    {
                        if (Value(2) is not ("mtu" or "fixed")) throw Invalid(option);
                        endpoint["mss_fix_mode"] = Value(2);
                    }
                    break;
                case "ping": endpoint["ping_interval"] = $"{ParsePositive(Value(), option, int.MaxValue)}s"; break;
                case "ping-restart":
                    if (Value() == "0") endpoint["ping_restart_disabled"] = true;
                    else endpoint["ping_restart"] = $"{ParsePositive(Value(), option, int.MaxValue)}s";
                    break;
                case "reneg-sec":
                    if (Value() == "0") endpoint["renegotiate_disabled"] = true;
                    else endpoint["renegotiate_interval"] = $"{ParsePositive(Value(), option, int.MaxValue)}s";
                    break;
                case "pull-filter":
                    routeFilters.Add(new() { ["action"] = Value(), ["text"] = Value(2) });
                    break;
                case "route-nopull": endpoint["route_no_pull"] = true; break;
                case "redirect-gateway":
                case "redirect-private":
                    if (words.Skip(1).Any(flag => flag == "block-local")) throw Invalid(option);
                    endpoint[option.Replace('-', '_')] = true;
                    if (words.Length > 1) endpoint["redirect_gateway_flags"] = words[1..];
                    break;
                case "block-ipv6": endpoint["block_ipv6"] = true; break;
                case "auth-retry": endpoint["auth_retry"] = Value(); break;
                case "allow-compression" when Value() == "no":
                    break;
                default:
                    throw new FormatException($"The OpenVPN directive '{option}' is unsupported by this app.");
            }
        }

        if (remotes.Count == 0)
            throw new FormatException("The profile does not specify a VPN server.");
        if (!materials.ContainsKey("ca") && !tls.ContainsKey("peer_fingerprint"))
            throw new FormatException("The profile needs a CA certificate or a pinned server certificate fingerprint.");
        if (materials.ContainsKey("cert") != materials.ContainsKey("key"))
            throw new FormatException("The client certificate and key must both be supplied.");
        Attach("ca", "certificate");
        Attach("cert", "client_certificate");
        Attach("key", "client_key");
        var controlKeys = new[] { "tls-auth", "tls-crypt", "tls-crypt-v2" }.Where(materials.ContainsKey).ToArray();
        if (controlKeys.Length > 1)
            throw new FormatException("The profile contains more than one TLS control channel key.");
        if (controlKeys is [var control])
        {
            var wrap = new Dictionary<string, object> { ["type"] = control.Replace('-', '_'), ["key"] = new[] { materials[control] } };
            if (directionValue is not null && control == "tls-auth")
                wrap["direction"] = directionValue == "0" ? "server" : "client";
            tls["control_wrap"] = wrap;
        }

        var servers = remotes.Select(words => new
        {
            server = ParseHost(words[1]),
            server_port = ParsePositive(words.Length > 2 ? words[2] : port, "remote port", 65535),
            network = NormalizeProtocol(words.Length > 3 ? words[3] : protocol)
        }).ToArray();
        endpoint["servers"] = servers;
        endpoint["tls"] = tls;
        if (legacyCipher is not null && !endpoint.ContainsKey("data_ciphers"))
        {
            if (legacyCipher.Equals("none", StringComparison.OrdinalIgnoreCase))
                throw Invalid("cipher");
            endpoint["data_ciphers"] = new[] { "AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305", legacyCipher }
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            endpoint.TryAdd("data_ciphers_fallback", legacyCipher);
        }
        if (routeFilters.Count > 0)
            endpoint["pull_filters"] = routeFilters;
        if (embed.Count > 0)
            bytes = Encoding.UTF8.GetBytes(string.Join('\n', lines.Select((line, index) => embed.GetValueOrDefault(index, line))));

        string host = servers[0].server;
        string displayHost = host.Contains(':') ? $"[{host}]" : host;
        bool asksForPrivateKeyPassphrase = materials.TryGetValue("key", out string? clientKey) &&
            PrivateKeyUnlocker.IsEncrypted(clientKey);
        return new OpenVpnProfile(bytes, $"{displayHost}:{servers[0].server_port}", asksForCredentials, asksForPrivateKeyPassphrase,
            JsonSerializer.SerializeToElement(endpoint));

        void Attach(string name, string field)
        {
            if (materials.TryGetValue(name, out var material))
                tls[field] = new[] { material };
        }
    }

    private static string ParseHost(string input)
    {
        string host = input.Trim('[', ']');
        if (IPAddress.TryParse(host, out var address))
            return address.ToString();
        if (Uri.CheckHostName(host) != UriHostNameType.Dns)
            throw Invalid("remote");
        return new IdnMapping().GetAscii(host);
    }

    private static string NormalizeProtocol(string protocol) => protocol.ToLowerInvariant() switch
    {
        "udp" or "udp4" or "udp6" => "udp",
        "tcp" or "tcp-client" or "tcp4" or "tcp6" or "tcp4-client" or "tcp6-client" => "tcp",
        _ => throw Invalid("proto")
    };

    private static int ParsePositive(string text, string option, int max)
        => int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out int result) && result >= 1 && result <= max
            ? result : throw Invalid(option);

    private static FormatException Invalid(string option) => new($"The OpenVPN option '{option}' has an invalid or unsupported value.");

    private static void AddMaterial(Dictionary<string, string> materials, string name, string value)
    {
        bool expectedHeader = name == "key"
            ? Regex.IsMatch(value, @"^-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----", RegexOptions.Multiline)
            : value.Split('\n').Any(line => line.TrimEnd('\r') == $"-----BEGIN {Materials[name]}-----");
        if (!expectedHeader || !materials.TryAdd(name, value))
            throw new FormatException($"The {name} section is invalid or duplicated.");
    }

    private static string[] Tokenize(string line)
    {
        var words = new List<string>();
        var word = new StringBuilder();
        char quote = '\0';
        bool started = false;
        for (var index = 0; index < line.Length; index++)
        {
            char character = line[index];
            if (character == '\\' && quote != '\'' && index + 1 < line.Length &&
                (line[index + 1] is '\\' or '"' or '\'' || char.IsWhiteSpace(line[index + 1])))
            {
                word.Append(line[++index]);
                started = true;
            }
            else if (quote != '\0')
            {
                if (character == quote) quote = '\0';
                else word.Append(character);
            }
            else if (character is '"' or '\'')
            {
                quote = character;
                started = true;
            }
            else if (char.IsWhiteSpace(character))
            {
                if (started) words.Add(word.ToString());
                word.Clear();
                started = false;
            }
            else if (!started && character is '#' or ';')
                break;
            else
            {
                started = true;
                word.Append(character);
            }
        }
        if (quote != '\0') throw new FormatException("The profile contains an unterminated quoted option.");
        if (started) words.Add(word.ToString());
        return words.ToArray();
    }
}
