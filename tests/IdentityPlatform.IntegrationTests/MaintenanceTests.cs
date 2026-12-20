using System.Net;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Sessions.Application;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public sealed class MaintenanceTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Maintenance-Pass-123";

    [Fact]
    public async Task Expired_codes_tokens_and_sessions_are_purged_and_live_ones_are_kept()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        await admin.CreateUserAsync(realm, "maria", Password);
        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, "maria", Password), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));
        var refresh = tokens.GetProperty("refresh_token").GetString()!;

        // The scheduled purge keeps everything that has not expired (plus the grace period).
        await factory.Services.GetRequiredService<ExpiredDataPurger>().PurgeAsync(CancellationToken.None);
        var rotated = await OidcClient.JsonAsync(await OidcClient.RefreshAsync(browser, realm.TenantSlug, realm.RealmSlug, "spa", refresh));
        refresh = rotated.GetProperty("refresh_token").GetString()!;

        // With a cutoff past every expiry, the same purges remove the code, both refresh tokens and the session.
        using var scope = factory.Services.CreateScope();
        var cutoff = DateTimeOffset.UtcNow.AddYears(10);
        Assert.True(await new ExpiredProtocolData().PurgeBatchAsync(scope.ServiceProvider, cutoff, 100_000, CancellationToken.None) >= 3);
        Assert.True(await new ExpiredSessions().PurgeBatchAsync(scope.ServiceProvider, cutoff, 100_000, CancellationToken.None) >= 1);

        var gone = await OidcClient.JsonAsync(await OidcClient.RefreshAsync(browser, realm.TenantSlug, realm.RealmSlug, "spa", refresh), HttpStatusCode.BadRequest);
        Assert.Equal("invalid_grant", gone.GetProperty("error").GetString());
    }
}
