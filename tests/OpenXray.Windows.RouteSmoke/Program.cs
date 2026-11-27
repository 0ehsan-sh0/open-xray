using System.Net;
using OpenXray.Windows;

VerifyHostRoute(IPAddress.Parse("192.0.2.219"), 32);
var ipv6 = IPAddress.Parse("2001:db8::219");
if (EndpointRoutes.Inspect(ipv6).Error == 0)
    VerifyHostRoute(ipv6, 128);

static void VerifyHostRoute(IPAddress endpoint, int prefixLength)
{
    var baseline = EndpointRoutes.Inspect(endpoint);
    if (baseline.Error != 0 || baseline.PrefixLength >= prefixLength)
        throw new InvalidOperationException($"Expected an upstream route shorter than /{prefixLength} for {endpoint}. Got {baseline}.");

    using (var owner = new EndpointRoutes(Console.WriteLine))
    {
        owner.Protect(endpoint);
        var expected = (0u, baseline.InterfaceIndex, prefixLength);
        if (EndpointRoutes.Inspect(endpoint) != expected)
            throw new InvalidOperationException($"Windows did not select the host route for {endpoint}.");

        using (var other = new EndpointRoutes(Console.WriteLine))
            other.Protect(endpoint);
        if (EndpointRoutes.Inspect(endpoint) != expected)
            throw new InvalidOperationException($"Another session removed the existing host route for {endpoint}.");
    }
    if (EndpointRoutes.Inspect(endpoint) != baseline)
        throw new InvalidOperationException($"The original route for {endpoint} was not restored.");
}
