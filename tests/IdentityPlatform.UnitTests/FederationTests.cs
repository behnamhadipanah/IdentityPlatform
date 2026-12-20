using System.Text.Json;
using IdentityPlatform.Federation.Application;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.Federation.Domain;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.UnitTests;

public class FederationTests
{
    private static readonly RealmScope Scope = new(Guid.NewGuid(), Guid.NewGuid());

    private static IdentityProvider.Settings Settings(string scopes = "openid profile", string syncMode = SyncModes.Import) => new(
        "Corp", true, false, false, syncMode, 0,
        new OidcProviderConfig { Issuer = "https://idp.test", AuthorizationUrl = "https://idp.test/a", TokenUrl = "https://idp.test/t", JwksUrl = "https://idp.test/k", ClientId = "c", Scopes = scopes });

    [Theory]
    [InlineData("corp", true)]
    [InlineData("google-2", true)]
    [InlineData("Corp", false)]
    [InlineData("-corp", false)]
    [InlineData("a b", false)]
    [InlineData("", false)]
    public void Alias_is_lowercase_url_safe(string alias, bool valid) =>
        Assert.Equal(valid, IdentityProvider.Create(Scope, alias, Settings(), "secret", DateTimeOffset.UtcNow).IsSuccess);

    [Fact]
    public void Settings_need_openid_a_secret_and_a_known_sync_mode()
    {
        Assert.Equal("identity_provider.scopes.invalid", IdentityProvider.Create(Scope, "corp", Settings("profile email"), "s", DateTimeOffset.UtcNow).Error!.Code);
        Assert.Equal("identity_provider.sync_mode.invalid", IdentityProvider.Create(Scope, "corp", Settings(syncMode: "mirror"), "s", DateTimeOffset.UtcNow).Error!.Code);
        Assert.Equal("identity_provider.client_secret.required", IdentityProvider.Create(Scope, "corp", Settings(), null, DateTimeOffset.UtcNow).Error!.Code);

        var provider = IdentityProvider.Create(Scope, "corp", Settings("openid  openid email"), "s", DateTimeOffset.UtcNow).Value;
        Assert.Equal("openid email", provider.Oidc.Scopes);
        Assert.True(provider.Apply(Settings(), null, DateTimeOffset.UtcNow).IsSuccess);
        Assert.Equal("s", provider.ProtectedClientSecret);
    }

    [Fact]
    public void Claims_map_to_the_external_identity()
    {
        var claims = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(
            """{"preferred_username":"ann","email":"ann@x.test","email_verified":"true","given_name":"Ann","family_name":7,"upn":"ann@corp"}""")!;
        var identity = OidcBroker.MapIdentity("corp", "sub-1", "preferred_username", claims);
        Assert.Equal(new ExternalIdentity("corp", "sub-1", "ann", "ann@x.test", true, "Ann", null), identity);
        Assert.Equal("ann@corp", OidcBroker.MapIdentity("corp", "sub-1", "upn", claims).Username);

        var unverified = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>("""{"email":"ann@x.test","email_verified":false}""")!;
        Assert.False(OidcBroker.MapIdentity("corp", "s", "preferred_username", unverified).EmailVerified);
    }
}
