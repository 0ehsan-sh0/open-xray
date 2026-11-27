using System.Text;
using System.Text.Json;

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
