namespace OpenXray.Core.Tests;

public class VpnEngineEventTests
{
    [Fact]
    public void FailedHandshakeRetainsRetryAndNetworkDetails()
    {
        var report = VpnEngineEvent.Parse(
            "DEBUG[0012] [7 12s] endpoint/openvpn-client[company-vpn]: session with 192.0.2.1:443 over tcp failed; retrying in 1s: control handshake timeout", []);

        Assert.NotNull(report);
        Assert.Contains("192.0.2.1:443 over tcp", report.Log);
        Assert.Contains("retrying in 1s", report.Log);
        Assert.Contains("handshake", report.Failure);
    }

    [Theory]
    [InlineData("INFO[0002] [7 2s] endpoint/openvpn-client[company-vpn]: outbound connection to private.example.net:443")]
    [InlineData("DEBUG[0002] dns: exchanged private.example.net IN A")]
    [InlineData("FATAL[0000] decode config: {\"client_key\":\"secret-key-content\"}")]
    [InlineData("ERROR[0001] endpoint/openvpn-client[company-vpn]: -----BEGIN PRIVATE KEY-----")]
    public void PrivateTrafficAndConfigurationAreExcluded(string raw) =>
        Assert.Null(VpnEngineEvent.Parse(raw, []));

    [Fact]
    public void AuthReplyDoesNotKeepServerSuppliedText()
    {
        var report = VpnEngineEvent.Parse("WARN[0001] endpoint/openvpn-client[company-vpn]: AUTH_FAILED,server-supplied string", []);

        Assert.NotNull(report);
        Assert.Contains("rejected", report.Failure);
        Assert.DoesNotContain("server-supplied", report.Log);
    }

    [Fact]
    public void CipherRejectionIsDistinguishedFromInvalidCredentials()
    {
        var report = VpnEngineEvent.Parse(
            "WARN[0001] endpoint/openvpn-client[company-vpn]: AUTH_FAILED,no shared data cipher. server-supplied diagnostic", []);

        Assert.NotNull(report);
        Assert.Contains("data cipher", report.Failure);
        Assert.DoesNotContain("server-supplied", report.Log);
    }

    [Fact]
    public void SecretValuesAreRedactedWhileTheConnectionEventIsRecognized()
    {
        var report = VpnEngineEvent.Parse(
            "INFO[0001] endpoint/openvpn-client[company-vpn]: tunnel established to example.net:443 over tcp, test-user, test-pass",
            ["test-user", "test-pass"]);

        Assert.NotNull(report);
        Assert.True(report.IsConnected);
        Assert.DoesNotContain("test-user", report.Log);
        Assert.DoesNotContain("test-pass", report.Log);
    }
}
