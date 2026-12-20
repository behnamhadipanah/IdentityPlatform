using System.Security.Claims;
using System.Text.Json;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Api;

/// <summary>Constants of the account self-service API.</summary>
public static class AccountApi
{
    /// <summary>Audience an access token must carry to call the account API (like Keycloak's "account" audience).</summary>
    public const string Audience = "account";

    /// <summary>Sensitive changes (two-step verification, passkeys) need a sign-in at most this old (RFC 9470 step-up).</summary>
    public const int RecentSignInSeconds = 300;
}

/// <summary>Request bodies of the account API.</summary>
public sealed record AccountProfileRequest(string? Email, string? FirstName, string? LastName);

public sealed record AccountPasswordRequest(string? CurrentPassword, string? NewPassword);

public sealed record AccountOtpRequest(string? SetupToken, string? Code);

/// <summary>
/// Account self-service (Keycloak's account REST API) under the realm issuer at <c>/account</c>. The caller is the
/// user of an access token issued by this realm with audience <see cref="AccountApi.Audience"/> and scope openid,
/// whose session is still active. Users change only their own data; nothing here takes an id from another user.
/// </summary>
internal static partial class OidcEndpoints
{
    private const string Account = "/account";
    private static readonly TimeSpan OtpSetupLifetime = TimeSpan.FromMinutes(10);

    private sealed record AccountCaller(Guid UserId, string Username, Guid? SessionId, DateTimeOffset? AuthTime);

    private static void MapAccount(RouteGroupBuilder realmGroup)
    {
        var account = realmGroup.MapGroup(Account).WithTags("Account").DisableAntiforgery();
        account.AddEndpointFilter(AuthenticateAccountCaller);

        account.MapGet("/", GetProfile);
        account.MapPut("/", UpdateProfile);
        account.MapPost("/password", ChangePassword).RequireRateLimiting(RateLimitPolicies.Protocol);
        account.MapGet("/sessions", ListSessions);
        account.MapDelete("/sessions", RevokeOtherSessions);
        account.MapDelete("/sessions/{sessionId:guid}", RevokeSession);
        account.MapGet("/credentials", ListCredentials);
        account.MapPost("/credentials/otp/setup", StartOtpSetup);
        account.MapPost("/credentials/otp", EnrollOtp).RequireRateLimiting(RateLimitPolicies.Protocol);
        account.MapDelete("/credentials/otp", RemoveOtp);
        account.MapDelete("/credentials/passkeys/{passkeyId:guid}", RemovePasskey);
        account.MapGet("/linked-accounts", ListLinkedAccounts);
        account.MapDelete("/linked-accounts/{alias}", UnlinkAccount);
        MapAccountSharing(account);

        // CORS preflight; the realm filter has already added the headers for registered client origins.
        realmGroup.MapMethods(Account, ["OPTIONS"], () => Results.NoContent());
        realmGroup.MapMethods($"{Account}/{{**path}}", ["OPTIONS"], (string path) => Results.NoContent());
    }

    private static AccountCaller Caller(this HttpContext http) => (AccountCaller)http.Items[typeof(AccountCaller)]!;

    private static async ValueTask<object?> AuthenticateAccountCaller(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        NoStore(http);
        var realm = http.Realm();
        var services = http.RequestServices;
        var header = http.Request.Headers.Authorization.ToString();
        var token = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header[7..].Trim() : null;
        var validated = await services.GetRequiredService<AccessTokenValidator>().ValidateAsync(realm, token, AccountApi.Audience, http.RequestAborted);
        if (validated is null || !Guid.TryParse(validated.Subject, out var userId) || validated.Subject == validated.ClientId)
        {
            return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
        }

        if (!validated.Scopes.Contains(OidcScopes.OpenId))
        {
            return BearerError("insufficient_scope", StatusCodes.Status403Forbidden);
        }

        if (validated.SessionId is { } sid && await services.GetRequiredService<ISessionStore>().GetActiveAsync(realm.Scope, sid, touch: true, http.RequestAborted) is null)
        {
            return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
        }

        var user = await services.GetRequiredService<IUserDirectory>().FindAsync(realm.Scope, userId, http.RequestAborted);
        if (user is null || !user.Enabled)
        {
            return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
        }

        var authTime = validated.Identity.FindFirst("auth_time")?.Value is { } at && long.TryParse(at, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : (DateTimeOffset?)null;
        http.Items[typeof(AccountCaller)] = new AccountCaller(userId, user.Username, validated.SessionId, authTime);
        http.User = new ClaimsPrincipal(validated.Identity); // audit entries name the user as the actor
        return await next(context);
    }

    /// <summary>RFC 9470: asks the client to sign the user in again when the last sign-in is not recent enough.</summary>
    private static IResult? RequireRecentSignIn(HttpContext http)
    {
        var authTime = http.Caller().AuthTime;
        var clock = http.RequestServices.GetRequiredService<IClock>();
        if (authTime is { } t && clock.UtcNow - t <= TimeSpan.FromSeconds(AccountApi.RecentSignInSeconds))
        {
            return null;
        }

        return new StepUpChallengeResult(AccountApi.RecentSignInSeconds);
    }

    private static object ProfileJson(UserClaims user) => new
    {
        id = user.Id,
        username = user.Username,
        email = user.Email,
        emailVerified = user.EmailVerified,
        firstName = user.FirstName,
        lastName = user.LastName,
    };

    private static async Task<IResult> GetProfile(HttpContext http, IUserDirectory users, CancellationToken ct)
    {
        var user = await users.FindAsync(http.Realm().Scope, http.Caller().UserId, ct);
        return user is null ? Results.NotFound() : Results.Ok(ProfileJson(user));
    }

    private static async Task<IResult> UpdateProfile(HttpContext http, AccountProfileRequest request, IUserDirectory users, CancellationToken ct)
    {
        var result = await users.UpdateProfileAsync(http.Realm().Scope, http.Caller().UserId, new ProfileUpdate(request.Email, request.FirstName, request.LastName), ct);
        return result.ToHttp(user => Results.Ok(ProfileJson(user)));
    }

    private static async Task<IResult> ChangePassword(
        HttpContext http, AccountPasswordRequest request, IUserDirectory users, ISessionStore sessions, IAuditLog audit, CancellationToken ct)
    {
        var realm = http.Realm();
        var caller = http.Caller();
        if (string.IsNullOrEmpty(request.CurrentPassword) || string.IsNullOrEmpty(request.NewPassword))
        {
            return Error.Validation("password.required", "currentPassword and newPassword are required.").ToProblem();
        }

        // Counts toward the realm lockout like a sign-in, so a stolen token cannot be used to guess the password.
        var check = await users.CheckPasswordAsync(realm.Scope, caller.Username, request.CurrentPassword, ct);
        if (check.Outcome != PasswordCheckOutcome.Success || check.UserId != caller.UserId)
        {
            await audit.RecordAsync(new AuditEntry("account.password_change", AuditOutcome.Failure, realm.TenantId, realm.RealmId, "user", caller.UserId.ToString(),
                new Dictionary<string, string?> { ["reason"] = check.Outcome.ToString() }), ct);
            return check.Outcome == PasswordCheckOutcome.LockedOut
                ? Error.Validation("password.locked", "Too many wrong passwords. Try again later.").ToProblem()
                : Error.Validation("password.current_invalid", "Your current password is not correct.").ToProblem();
        }

        var set = await users.SetPasswordAsync(realm.Scope, caller.UserId, request.NewPassword, ct);
        if (set.IsFailure)
        {
            return set.ToHttp();
        }

        var revoked = await sessions.RevokeOthersAsync(realm.Scope, caller.UserId, caller.SessionId, "password_changed", ct);
        await audit.RecordAsync(new AuditEntry("account.password_changed", AuditOutcome.Success, realm.TenantId, realm.RealmId, "user", caller.UserId.ToString(),
            new Dictionary<string, string?> { ["otherSessionsRevoked"] = revoked.ToString(System.Globalization.CultureInfo.InvariantCulture) }), ct);
        return Results.NoContent();
    }

    private static async Task<IResult> ListSessions(HttpContext http, ISessionStore sessions, CancellationToken ct)
    {
        var caller = http.Caller();
        var list = await sessions.ListActiveForUserAsync(http.Realm().Scope, caller.UserId, ct);
        return Results.Ok(list.Select(s => new
        {
            id = s.Id,
            authenticatedAt = s.AuthenticatedAt,
            lastSeenAt = s.LastSeenAt,
            expiresAt = s.ExpiresAt,
            authenticationMethods = s.AuthenticationMethods,
            ipAddress = s.IpAddress,
            userAgent = s.UserAgent,
            current = s.Id == caller.SessionId,
        }));
    }

    private static async Task<IResult> RevokeSession(HttpContext http, Guid sessionId, ISessionStore sessions, CancellationToken ct)
    {
        var realm = http.Realm();
        var caller = http.Caller();
        var own = await sessions.ListActiveForUserAsync(realm.Scope, caller.UserId, ct);
        if (own.All(s => s.Id != sessionId))
        {
            return Error.NotFound("session.not_found", "Session not found.").ToProblem();
        }

        await sessions.RevokeAsync(realm.Scope, sessionId, "user", ct);
        return Results.NoContent();
    }

    private static async Task<IResult> RevokeOtherSessions(HttpContext http, ISessionStore sessions, CancellationToken ct)
    {
        var caller = http.Caller();
        var count = await sessions.RevokeOthersAsync(http.Realm().Scope, caller.UserId, caller.SessionId, "user_others", ct);
        return Results.Ok(new { revoked = count });
    }

    private static async Task<IResult> ListCredentials(HttpContext http, IUserDirectory users, CancellationToken ct)
    {
        var realm = http.Realm();
        var caller = http.Caller();
        var passkeys = await users.GetPasskeysAsync(realm.Scope, caller.UserId, ct);
        return Results.Ok(new
        {
            otp = new { configured = await users.HasOtpAsync(realm.Scope, caller.UserId, ct) },
            passkeysEnabled = Passkeys.Available(realm),
            passkeys = passkeys.Select(p => new { id = p.Id, name = p.Name, createdAt = p.CreatedAt, lastUsedAt = p.LastUsedAt }),
            recentSignInSeconds = AccountApi.RecentSignInSeconds,
        });
    }

    /// <summary>
    /// Creates an authenticator secret for the caller. The secret goes back to the browser once, with a setup token
    /// (encrypted, bound to this user and realm, 10 minutes) that must accompany the first code.
    /// </summary>
    private static IResult StartOtpSetup(HttpContext http, IDataProtectionProvider dataProtection)
    {
        if (RequireRecentSignIn(http) is { } challenge)
        {
            return challenge;
        }

        var realm = http.Realm();
        var caller = http.Caller();
        var secret = NewOtpSecret();
        var setup = new OtpSetupState(realm.TenantId, realm.RealmId, caller.UserId, secret);
        var setupToken = OtpSetupProtector(dataProtection).Protect(JsonSerializer.Serialize(setup), OtpSetupLifetime);
        var label = Uri.EscapeDataString($"{realm.DisplayName}:{caller.Username}");
        var issuer = Uri.EscapeDataString(realm.DisplayName);
        var uri = $"otpauth://totp/{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30";
        var qr = "data:image/svg+xml;base64," + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(QrSvg(uri)));
        return Results.Ok(new { secret, otpauthUri = uri, qrCode = qr, setupToken, expiresIn = (int)OtpSetupLifetime.TotalSeconds });
    }

    private static async Task<IResult> EnrollOtp(HttpContext http, AccountOtpRequest request, IUserDirectory users, IDataProtectionProvider dataProtection, CancellationToken ct)
    {
        if (RequireRecentSignIn(http) is { } challenge)
        {
            return challenge;
        }

        var realm = http.Realm();
        var caller = http.Caller();
        OtpSetupState? setup = null;
        if (!string.IsNullOrEmpty(request.SetupToken) && request.SetupToken.Length <= 4000)
        {
            try
            {
                setup = JsonSerializer.Deserialize<OtpSetupState>(OtpSetupProtector(dataProtection).Unprotect(request.SetupToken));
            }
            catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or JsonException)
            {
                setup = null;
            }
        }

        if (setup is null || setup.TenantId != realm.TenantId || setup.RealmId != realm.RealmId || setup.UserId != caller.UserId)
        {
            return Error.Validation("otp.setup.expired", "This setup has expired. Start again.").ToProblem();
        }

        return (await users.EnrollOtpAsync(realm.Scope, caller.UserId, setup.Secret, request.Code, ct)).ToHttp();
    }

    private static async Task<IResult> RemoveOtp(HttpContext http, IUserDirectory users, CancellationToken ct)
    {
        if (RequireRecentSignIn(http) is { } challenge)
        {
            return challenge;
        }

        return (await users.RemoveOtpAsync(http.Realm().Scope, http.Caller().UserId, ct)).ToHttp();
    }

    private static async Task<IResult> RemovePasskey(HttpContext http, Guid passkeyId, IUserDirectory users, CancellationToken ct)
    {
        if (RequireRecentSignIn(http) is { } challenge)
        {
            return challenge;
        }

        return (await users.RemovePasskeyAsync(http.Realm().Scope, http.Caller().UserId, passkeyId, ct)).ToHttp();
    }

    private static ITimeLimitedDataProtector OtpSetupProtector(IDataProtectionProvider provider) =>
        provider.CreateProtector("IdentityPlatform.Protocol.AccountOtpSetup.v1").ToTimeLimitedDataProtector();

    private sealed record OtpSetupState(Guid TenantId, Guid RealmId, Guid UserId, string Secret);

    /// <summary>401 with <c>insufficient_user_authentication</c> and <c>max_age</c> (RFC 9470).</summary>
    private sealed class StepUpChallengeResult(int maxAge) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext)
        {
            httpContext.Response.StatusCode = StatusCodes.Status401Unauthorized;
            httpContext.Response.Headers.WWWAuthenticate =
                $"Bearer error=\"insufficient_user_authentication\", error_description=\"Sign in again to continue.\", max_age={maxAge}";
            return httpContext.Response.WriteAsJsonAsync(new { error = "insufficient_user_authentication", max_age = maxAge });
        }
    }
}
