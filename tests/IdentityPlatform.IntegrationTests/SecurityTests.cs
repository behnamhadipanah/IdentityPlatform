using System.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.IntegrationTests;

/// <summary>Guards from the security assessment (docs/security/assessment-2026-12.md).</summary>
[Collection(PlatformCollection.Name)]
public sealed class SecurityTests(PlatformFactory factory)
{
    [Fact]
    public void Every_management_endpoint_requires_authorization()
    {
        _ = factory.CreateClient();
        var endpoints = factory.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>()
            .Where(e => e.RoutePattern.RawText?.StartsWith("/api/", StringComparison.Ordinal) == true)
            .ToList();
        Assert.NotEmpty(endpoints);
        var open = endpoints
            .Where(e => e.Metadata.GetMetadata<IAllowAnonymous>() is not null || !e.Metadata.GetOrderedMetadata<IAuthorizeData>().Any())
            .Select(e => e.RoutePattern.RawText)
            .ToList();
        Assert.Empty(open);
    }

    [Fact]
    public async Task Responses_carry_security_headers_and_https_gets_hsts()
    {
        var client = factory.CreateClient();
        var plain = await client.GetAsync("/tenants/platform/realms/master/.well-known/openid-configuration");
        Assert.Equal(HttpStatusCode.OK, plain.StatusCode);
        Assert.Equal("nosniff", plain.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("DENY", plain.Headers.GetValues("X-Frame-Options").Single());
        Assert.False(plain.Headers.Contains("Strict-Transport-Security"));

        using var request = new HttpRequestMessage(HttpMethod.Get, "/tenants/platform/realms/master/.well-known/openid-configuration");
        request.Headers.Add("X-Forwarded-Proto", "https");
        var secure = await factory.CreateClient(new() { BaseAddress = new Uri("https://localhost") }).SendAsync(request);
        Assert.StartsWith("max-age=", secure.Headers.GetValues("Strict-Transport-Security").Single(), StringComparison.Ordinal);
    }
}
