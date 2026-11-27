using System.Security.Cryptography;
using System.Net;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

namespace OpenXray.Core.Tests;

public class ProfileAndRoutingTests
{
    private const string ProfileText = """
        client
        dev tun
        proto udp
        remote vpn.example.net 1194
        remote backup.example.net 443 tcp-client
        auth-user-pass
        auth SHA256
        verify-x509-name "Company VPN" name
        remote-cert-tls server
        data-ciphers AES-256-GCM:AES-128-GCM
        <ca>
        -----BEGIN CERTIFICATE-----
        ExampleCA
        -----END CERTIFICATE-----
        </ca>
        """;

    [Fact]
    public void InlineProfileKeepsOriginalBytes()
    {
        byte[] source = Encoding.UTF8.GetPreamble().Concat(Encoding.UTF8.GetBytes(ProfileText.ReplaceLineEndings("\r\n"))).ToArray();
        var profile = OpenVpnProfile.Parse(source);

        Assert.Equal(source, profile.SavedFile);
        Assert.Equal("vpn.example.net:1194", profile.Server);
        Assert.True(profile.RequiresCredentials);
        Assert.Equal("tcp", profile.Endpoint.GetProperty("servers")[1].GetProperty("network").GetString());
        Assert.Equal("Company VPN", profile.Endpoint.GetProperty("tls").GetProperty("server_name").GetString());
    }

    [Fact]
    public void WindowsImportsUnixPrivilegeOptionsAndTheReplayLogOption()
    {
        byte[] source = Encoding.UTF8.GetBytes(ProfileText + """

            user nobody
            group nogroup
            mute-replay-warnings
            """);
        var profile = OpenVpnProfile.Parse(source);
        using var json = JsonDocument.Parse(EngineConfiguration.Create(
            profile, BypassRules.Empty, "test-vpn-user", "test-login", "192.0.2.53"));
        var endpoint = json.RootElement.GetProperty("endpoints")[0];

        Assert.Equal("test-vpn-user", endpoint.GetProperty("username").GetString());
        Assert.False(endpoint.TryGetProperty("user", out _));
        Assert.False(endpoint.TryGetProperty("group", out _));
        Assert.False(endpoint.TryGetProperty("mute-replay-warnings", out _));
        Assert.Equal(source, profile.SavedFile);
    }

    [Fact]
    public void LegacyCipherIsAvailableForTlsNegotiationAndFallback()
    {
        byte[] source = Encoding.UTF8.GetBytes(ProfileText.Replace("data-ciphers AES-256-GCM:AES-128-GCM",
            "cipher AES-256-CBC"));
        var endpoint = OpenVpnProfile.Parse(source).Endpoint;

        Assert.False(endpoint.TryGetProperty("cipher", out _));
        Assert.Equal("AES-256-CBC", endpoint.GetProperty("data_ciphers_fallback").GetString());
        Assert.Contains(endpoint.GetProperty("data_ciphers").EnumerateArray(), cipher => cipher.GetString() == "AES-256-CBC");
    }

    [Fact]
    public void ExplicitDataCiphersTakePrecedenceOverLegacyCipher()
    {
        byte[] source = Encoding.UTF8.GetBytes(ProfileText + "\ncipher AES-256-CBC\n");
        var endpoint = OpenVpnProfile.Parse(source).Endpoint;

        Assert.False(endpoint.TryGetProperty("cipher", out _));
        Assert.False(endpoint.TryGetProperty("data_ciphers_fallback", out _));
        Assert.Equal(["AES-256-GCM", "AES-128-GCM"],
            endpoint.GetProperty("data_ciphers").EnumerateArray().Select(cipher => cipher.GetString()));
    }

    [Fact]
    public void WindowsTunExcludesBothFamiliesOfLiteralVpnEndpoint()
    {
        byte[] source = Encoding.UTF8.GetBytes(ProfileText.Replace("vpn.example.net", "192.0.2.42")
            .Replace("backup.example.net", "2001:db8::42"));
        var profile = OpenVpnProfile.Parse(source);
        using var json = JsonDocument.Parse(EngineConfiguration.Create(profile, BypassRules.Empty, "test", "test", "192.0.2.53"));

        var tun = json.RootElement.GetProperty("inbounds")[0];
        Assert.Equal(["192.0.2.42/32", "2001:db8::42/128"],
            tun.GetProperty("route_exclude_address").EnumerateArray().Select(item => item.GetString()));
        Assert.True(tun.GetProperty("strict_route").GetBoolean());
    }

    [Fact]
    public void VpnHostnameUsesTheSameAddressesForExclusionsAndDialing()
    {
        var profile = OpenVpnProfile.Parse(Encoding.UTF8.GetBytes(ProfileText));
        var resolved = new Dictionary<string, IPAddress[]>
        {
            ["vpn.example.net"] = [IPAddress.Parse("192.0.2.42")],
            ["backup.example.net"] = []
        };
        using var json = JsonDocument.Parse(EngineConfiguration.Create(profile, BypassRules.Empty, "test", "test", "192.0.2.53",
            resolvedEndpointHosts: resolved));

        var root = json.RootElement;
        var endpoint = root.GetProperty("endpoints")[0];
        Assert.Single(endpoint.GetProperty("servers").EnumerateArray());
        Assert.Equal("vpn.example.net", endpoint.GetProperty("servers")[0].GetProperty("server").GetString());
        Assert.Equal("Company VPN", endpoint.GetProperty("tls").GetProperty("server_name").GetString());
        var dns = root.GetProperty("dns").GetProperty("servers").EnumerateArray()
            .Single(server => server.GetProperty("tag").GetString() == endpoint.GetProperty("domain_resolver").GetString());
        Assert.Equal("hosts", dns.GetProperty("type").GetString());
        Assert.Equal("192.0.2.42", dns.GetProperty("predefined").GetProperty("vpn.example.net")[0].GetString());
        Assert.Equal("192.0.2.42/32", root.GetProperty("inbounds")[0].GetProperty("route_exclude_address")[0].GetString());
    }

    [Fact]
    public void EncryptedPrivateKeyCanBeImportedAndExportedUnchanged()
    {
        using var key = RSA.Create(2048);
        string encrypted = key.ExportEncryptedPkcs8PrivateKeyPem("test-key-passphrase",
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1_000));
        byte[] source = ProfileWithKey(encrypted, "askpass");

        var profile = OpenVpnProfile.Parse(source);

        Assert.True(profile.RequiresCredentials);
        Assert.True(profile.RequiresPrivateKeyPassphrase);
        Assert.Equal(source, profile.SavedFile);
        AssertEngineCanReadKey(profile, key);
    }

    [Fact]
    public void LegacyEncryptedPemUsesThePrivateKeyPassphrase()
    {
        using var key = RSA.Create(2048);
        using var output = new StringWriter();
        new PemWriter(output).WriteObject(DotNetUtilities.GetRsaKeyPair(key), "AES-256-CBC",
            "test-key-passphrase".ToCharArray(), new SecureRandom());
        byte[] source = ProfileWithKey(output.ToString(), "askpass passphrase.txt");
        var profile = OpenVpnProfile.Parse(source, _ => throw new InvalidOperationException("Do not read password files."));

        Assert.True(profile.RequiresPrivateKeyPassphrase);
        AssertEngineCanReadKey(profile, key);
    }

    [Fact]
    public void WrongPrivateKeyPassphraseDoesNotChangeTheSavedProfile()
    {
        using var key = RSA.Create(2048);
        string encrypted = key.ExportEncryptedPkcs8PrivateKeyPem("test-key-passphrase",
            new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1_000));
        var source = ProfileWithKey(encrypted);
        var profile = OpenVpnProfile.Parse(source);

        Assert.Throws<CryptographicException>(() =>
            EngineConfiguration.Create(profile, BypassRules.Empty, "test-user", "test-login", "192.0.2.53", "wrong"));
        Assert.Equal(source, profile.SavedFile);
        AssertEngineCanReadKey(profile, key);
    }

    [Theory]
    [InlineData("auth-user-pass login.txt")]
    [InlineData("<auth-user-pass>\nexample-user\nexample-password\n</auth-user-pass>")]
    public void ImportedAuthenticationSourcesPromptForLogin(string authOption)
    {
        byte[] source = Encoding.UTF8.GetBytes(ProfileText.Replace("auth-user-pass", authOption));
        var profile = OpenVpnProfile.Parse(source, _ => throw new InvalidOperationException("Do not read password files."));

        Assert.True(profile.RequiresCredentials);
        Assert.False(profile.RequiresPrivateKeyPassphrase);
        Assert.DoesNotContain("example-password", EngineConfiguration.Create(profile, BypassRules.Empty, "manual-user", "manual-login", "192.0.2.53"));
    }

    private static void AssertEngineCanReadKey(OpenVpnProfile profile, RSA originalKey)
    {
        string config = EngineConfiguration.Create(profile, BypassRules.Empty, "test-user", "test-login", "192.0.2.53", "test-key-passphrase");
        using var json = JsonDocument.Parse(config);
        var endpoint = json.RootElement.GetProperty("endpoints")[0];
        string unlockedPem = endpoint.GetProperty("tls").GetProperty("client_key")[0].GetString()!;
        using var unlocked = RSA.Create();
        unlocked.ImportFromPem(unlockedPem);

        Assert.Equal(originalKey.ExportRSAPrivateKey(), unlocked.ExportRSAPrivateKey());
        Assert.Equal("test-user", endpoint.GetProperty("username").GetString());
        Assert.Equal("test-login", endpoint.GetProperty("password").GetString());
        Assert.DoesNotContain("test-key-passphrase", config);
    }

    private static byte[] ProfileWithKey(string privateKey, string extraOptions = "") =>
        Encoding.UTF8.GetBytes(ProfileText + $"\n{extraOptions}\n<cert>\n-----BEGIN CERTIFICATE-----\nExampleClient\n-----END CERTIFICATE-----\n</cert>\n<key>\n{privateKey}\n</key>\n");

    [Fact]
    public void CaFileIsEmbeddedForPortableExport()
    {
        const string ca = "-----BEGIN CERTIFICATE-----\nTest\n-----END CERTIFICATE-----";
        const string config = "client\nremote 192.0.2.42\nca \"company ca.pem\"\n";
        var profile = OpenVpnProfile.Parse(Encoding.UTF8.GetBytes(config), path => path == "company ca.pem" ? ca : throw new InvalidDataException());
        var reimported = OpenVpnProfile.Parse(profile.SavedFile);

        Assert.Contains("<ca>", Encoding.UTF8.GetString(profile.SavedFile));
        Assert.Equal(profile.Endpoint.GetRawText(), reimported.Endpoint.GetRawText());
    }

    [Fact]
    public void UnsupportedVerificationDirectiveFailsImport()
    {
        byte[] source = Encoding.UTF8.GetBytes(ProfileText + "\ntls-verify verify-peer.ps1\n");

        Assert.Contains("tls-verify", Assert.Throws<FormatException>(() => OpenVpnProfile.Parse(source)).Message);
    }

    [Fact]
    public void OpenVpnKeyDirectionAndFingerprintsAreMappedToEngineFormat()
    {
        string fingerprint = string.Join(':', Enumerable.Repeat("AB", 32));
        var source = ProfileText + $"""

            key-direction 1
            peer-fingerprint {fingerprint}
            remote-cert-ku a0
            <tls-auth>
            # OpenVPN key
            -----BEGIN OpenVPN Static key V1-----
            ExampleKey
            -----END OpenVPN Static key V1-----
            </tls-auth>
            """;
        var tls = OpenVpnProfile.Parse(Encoding.UTF8.GetBytes(source)).Endpoint.GetProperty("tls");

        Assert.Equal("client", tls.GetProperty("control_wrap").GetProperty("direction").GetString());
        Assert.Equal(string.Concat(Enumerable.Repeat("ab", 32)), tls.GetProperty("peer_fingerprint")[0].GetString());
        Assert.Equal("a0", tls.GetProperty("remote_certificate_ku")[0].GetString());
    }

    [Theory]
    [InlineData(BypassKind.Ip, "203.0.113.42", "203.0.113.42/32")]
    [InlineData(BypassKind.Ip, "203.0.113.42/24", "203.0.113.0/24")]
    [InlineData(BypassKind.Ip, "2001:0DB8::12/64", "2001:db8::/64")]
    [InlineData(BypassKind.Domain, "*.Bücher.Example.", "*.xn--bcher-kva.example")]
    [InlineData(BypassKind.Application, "Teams.exe", "Teams.exe")]
    public void InputIsNormalized(BypassKind kind, string input, string expected) =>
        Assert.Equal(expected, BypassRules.Normalize(kind, input));

    [Theory]
    [InlineData(BypassKind.Ip, "127.1")]
    [InlineData(BypassKind.Ip, "0.0.0.0/0")]
    [InlineData(BypassKind.Domain, "https://example.com/path")]
    [InlineData(BypassKind.Application, "folder\\example.exe")]
    public void InvalidInputIsRejected(BypassKind kind, string input) =>
        Assert.Throws<FormatException>(() => BypassRules.Normalize(kind, input));

    [Fact]
    public void ConfigurationRoutesEachExceptionBeforeTheVpnDefault()
    {
        var profile = OpenVpnProfile.Parse(Encoding.UTF8.GetBytes(ProfileText));
        var rules = new BypassRules(["203.0.113.42/32"], ["example.com", "*.another.net"], ["Example.exe", @"C:\Program Files\Other.exe"]);
        using var json = JsonDocument.Parse(EngineConfiguration.Create(profile, rules, "demo", "secret", "192.0.2.53"));
        var root = json.RootElement;
        var route = root.GetProperty("route");
        var directRules = route.GetProperty("rules").EnumerateArray().Where(rule => rule.TryGetProperty("outbound", out _)).ToArray();

        Assert.Equal("company-vpn", route.GetProperty("final").GetString());
        Assert.True(route.GetProperty("auto_detect_interface").GetBoolean());
        Assert.Contains(directRules, rule => rule.TryGetProperty("ip_cidr", out var value) && value[0].GetString() == "203.0.113.42/32");
        Assert.Contains(directRules, rule => rule.TryGetProperty("domain", out var value) && value[0].GetString() == "example.com");
        Assert.Contains(directRules, rule => rule.TryGetProperty("domain_suffix", out var value) && value[0].GetString() == ".another.net");
        Assert.Contains(directRules, rule => rule.TryGetProperty("process_path_regex", out var value) && value.GetArrayLength() == 2);
        Assert.All(directRules, rule => Assert.Equal("direct", rule.GetProperty("outbound").GetString()));
        Assert.Equal("secret", root.GetProperty("endpoints")[0].GetProperty("password").GetString());
        Assert.Equal("192.0.2.53", root.GetProperty("dns").GetProperty("servers")[0].GetProperty("server").GetString());
    }
}
