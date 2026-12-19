using System.Security.Claims;
using System.Text.Encodings.Web;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Protocol.Api;

/// <summary>
/// Authenticates the management API with access tokens issued by the platform realm ("platform/master") for the
/// admin API audience. Tokens tied to a session are rejected once that session is revoked.
/// </summary>
public sealed class PlatformAdminAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IRealmDirectory realms,
    AccessTokenValidator validator,
    ISessionStore sessions)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var header = Request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.NoResult();
        }

        var realm = await realms.FindBySlugsAsync(PlatformRealm.TenantSlug, PlatformRealm.RealmSlug, Context.RequestAborted);
        if (realm is null || !realm.IsActive)
        {
            return AuthenticateResult.Fail("Platform realm unavailable.");
        }

        var token = await validator.ValidateAsync(realm, header[7..].Trim(), AdminPolicies.Audience, Context.RequestAborted);
        if (token is null)
        {
            return AuthenticateResult.Fail("Invalid token.");
        }

        if (token.SessionId is { } sid && await sessions.GetActiveAsync(realm.Scope, sid, touch: false, Context.RequestAborted) is null)
        {
            return AuthenticateResult.Fail("Session ended.");
        }

        var identity = new ClaimsIdentity(token.Identity.Claims, Scheme.Name, "preferred_username", "roles");
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = 401;
        Response.Headers.WWWAuthenticate = "Bearer";
        return Task.CompletedTask;
    }
}
