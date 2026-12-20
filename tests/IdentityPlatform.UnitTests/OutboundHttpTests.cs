using System.Net;
using IdentityPlatform.BuildingBlocks;

namespace IdentityPlatform.UnitTests;

public sealed class OutboundHttpTests
{
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.1.2.3")]
    [InlineData("172.20.0.5")]
    [InlineData("192.168.1.1")]
    [InlineData("169.254.169.254")]
    [InlineData("100.64.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("224.0.0.1")]
    [InlineData("::1")]
    [InlineData("::")]
    [InlineData("fd00::1")]
    [InlineData("fe80::1")]
    [InlineData("::ffff:10.0.0.1")]
    public void Non_public_addresses_are_recognized(string address) =>
        Assert.False(OutboundHttp.IsPublic(IPAddress.Parse(address)));

    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("140.82.112.3")]
    [InlineData("2606:4700:4700::1111")]
    [InlineData("::ffff:8.8.8.8")]
    public void Public_addresses_are_allowed(string address) =>
        Assert.True(OutboundHttp.IsPublic(IPAddress.Parse(address)));

    [Theory]
    [InlineData("http://127.0.0.1:9/")]
    [InlineData("http://localhost:9/")]
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://[::1]:9/")]
    public async Task The_guarded_handler_refuses_internal_targets_before_connecting(string url)
    {
        using var client = new HttpClient(OutboundHttp.CreateHandler(allowPrivateNetworks: false));
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(url));
        // SocketsHttpHandler wraps the connect callback's exception.
        var refusal = Assert.IsType<HttpRequestException>(error.InnerException ?? error);
        Assert.Equal(HttpStatusCode.Forbidden, refusal.StatusCode);
        Assert.Contains("refused", refusal.Message, StringComparison.Ordinal);
    }
}
