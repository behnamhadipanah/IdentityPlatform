using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Events.Contracts;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Protocol.Domain;
using IdentityPlatform.Protocol.Infrastructure;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Api;

/// <summary>
/// Password reset by email: "Forgot password?" (inside an authorization request) sends a single-use link; the
/// link page sets a new password, clears a lockout, verifies the email and ends every session of the user.
/// The response never reveals whether an account exists.
/// </summary>
internal static partial class OidcEndpoints
{
    private static readonly TimeSpan ResetLifetime = TimeSpan.FromMinutes(30);

    private static void MapPasswordReset(RouteGroupBuilder group)
    {
        group.MapGet($"{Oidc}/forgot-password", ForgotPasswordGet).RequireRateLimiting(RateLimitPolicies.Protocol);
        group.MapPost($"{Oidc}/forgot-password", ForgotPasswordPost).RequireRateLimiting(RateLimitPolicies.Protocol).DisableAntiforgery();
        group.MapGet($"{Oidc}/reset-password", ResetPasswordGet).RequireRateLimiting(RateLimitPolicies.Protocol);
        group.MapPost($"{Oidc}/reset-password", ResetPasswordPost).RequireRateLimiting(RateLimitPolicies.Protocol).DisableAntiforgery();
    }

    private static Task<IResult> ForgotPasswordGet(HttpContext http, CancellationToken ct) =>
        ForgotPasswordAsync(http, http.Request.Query.ToDictionary(q => q.Key, q => (string?)q.Value.ToString()), null, ct);

    private static async Task<IResult> ForgotPasswordPost(HttpContext http, IAntiforgery antiforgery, CancellationToken ct)
    {
        if (!http.Request.HasFormContentType || !await antiforgery.IsRequestValidAsync(http))
        {
            return MessageView(http, "Page expired", "This page expired. Go back to the application and try again.", StatusCodes.Status400BadRequest);
        }

        var form = await http.Request.ReadFormAsync(ct);
        var parameters = AuthorizationRequestValidator.ForwardedParameters.ToDictionary(n => n, n => (string?)form[n].ToString());
        return await ForgotPasswordAsync(http, parameters, form["username"].ToString(), ct);
    }

    private static async Task<IResult> ForgotPasswordAsync(HttpContext http, Dictionary<string, string?> parameters, string? login, CancellationToken ct)
    {
        NoStore(http);
        var services = http.RequestServices;
        var realm = http.Realm();
        if (!realm.Policies.ResetPasswordAllowed || !realm.IsActive)
        {
            return MessageView(http, "Password reset is not available", "Ask the application owner to reset your password.", StatusCodes.Status403Forbidden);
        }

        var validation = await ValidateRequestAsync(http, realm, parameters, ct);
        switch (validation)
        {
            case AuthorizationValidation.ShowError error:
                return MessageView(http, "Cannot reset the password", error.Description, StatusCodes.Status400BadRequest);
            case AuthorizationValidation.RedirectError error:
                return RedirectWithError(realm, error.RedirectUri, error.Error, error.Description, error.State);
        }

        var basePath = $"{new Uri(realm.Issuer).AbsolutePath}{Oidc}";
        var loginUrl = $"{basePath}/auth{ForwardedQuery(parameters)}";
        if (login is null)
        {
            var tokens = services.GetRequiredService<IAntiforgery>().GetAndStoreTokens(http);
            return View(
                http,
                LoginPages.ForgotPassword(realm.DisplayName, $"{basePath}/forgot-password", parameters, tokens.FormFieldName, tokens.RequestToken!, loginUrl, null),
                () => new System.Text.Json.Nodes.JsonObject { ["step"] = "forgot-password" },
                StatusCodes.Status200OK);
        }

        var user = string.IsNullOrWhiteSpace(login) ? null : await services.GetRequiredService<IUserDirectory>().FindByLoginAsync(realm.Scope, login, ct);
        if (user is { Enabled: true, Email: { } email })
        {
            var db = services.GetRequiredService<ProtocolDbContext>();
            var clock = services.GetRequiredService<IClock>();
            var token = OpaqueHandle.Create();
            db.PasswordResetTickets.Add(new PasswordResetTicket(
                realm.Scope, OpaqueHandle.Hash(token), user.Id, email, ForwardedQuery(parameters).TrimStart('?'), clock.UtcNow, ResetLifetime));
            await db.SaveChangesAsync(ct);
            var link = QueryHelpers.AddQueryString(WithLanguage($"{realm.Issuer}{Oidc}/reset-password"), "token", token);
            await services.GetRequiredService<IEmailSender>().SendAsync(new EmailMessage(
                email,
                UiText.Format("Reset your password for {0}", realm.DisplayName),
                string.Join("\n\n",
                    UiText.Format("Someone asked to reset the password of your {0} account.", realm.DisplayName),
                    UiText.T("Open this link within 30 minutes to choose a new password:") + "\n" + link,
                    UiText.T("If this was not you, ignore this email. Your password stays the same."))), ct);
            await services.GetRequiredService<IRealmEventPublisher>().PublishAsync(realm.Scope, RealmEventTypes.SendResetPassword, user.Id, ct);
            await services.GetRequiredService<IAuditLog>().RecordAsync(new AuditEntry(
                "user.password_reset_requested", AuditOutcome.Success, realm.TenantId, realm.RealmId, "user", user.Id.ToString(),
                null, "anonymous", http.Connection.RemoteIpAddress?.ToString() ?? "unknown"), ct);
        }

        // Same answer whether or not the account exists (no account enumeration).
        return MessageView(http, "Check your email", "If an account matches what you entered, we sent it a link to choose a new password.", StatusCodes.Status200OK, "Back to sign in", loginUrl);
    }

    private static async Task<IResult> ResetPasswordGet(HttpContext http, string? token, CancellationToken ct)
    {
        NoStore(http);
        var realm = http.Realm();
        var ticket = await FindResetTicketAsync(http, realm, token, ct);
        return ticket is null ? InvalidResetLink(http) : ResetForm(http, realm, token!, null);
    }

    private static async Task<IResult> ResetPasswordPost(HttpContext http, IAntiforgery antiforgery, CancellationToken ct)
    {
        NoStore(http);
        if (!http.Request.HasFormContentType || !await antiforgery.IsRequestValidAsync(http))
        {
            return MessageView(http, "Page expired", "This page expired. Open the link from the email again.", StatusCodes.Status400BadRequest);
        }

        var services = http.RequestServices;
        var realm = http.Realm();
        var form = await http.Request.ReadFormAsync(ct);
        var token = form["token"].ToString();
        var ticket = await FindResetTicketAsync(http, realm, token, ct);
        if (ticket is null)
        {
            return InvalidResetLink(http);
        }

        var password = form["password"].ToString();
        if (password.Length is 0 or > 256 || password != form["confirmPassword"].ToString())
        {
            return ResetForm(http, realm, token, "The passwords do not match.");
        }

        var directory = services.GetRequiredService<IUserDirectory>();
        var user = await directory.FindAsync(realm.Scope, ticket.UserId, ct);
        if (user is null || !user.Enabled || !string.Equals(user.Email, ticket.Email, StringComparison.Ordinal))
        {
            return InvalidResetLink(http);
        }

        var reset = await directory.ResetPasswordAsync(realm.Scope, ticket.UserId, password, ct);
        if (reset.IsFailure)
        {
            return ResetForm(http, realm, token, reset.Error!.Message);
        }

        var clock = services.GetRequiredService<IClock>();
        var db = services.GetRequiredService<ProtocolDbContext>();
        ticket.Consume(clock.UtcNow);
        await db.SaveChangesAsync(ct);
        await services.GetRequiredService<ISessionStore>().RevokeAllForUserAsync(realm.Scope, ticket.UserId, ct);
        services.GetRequiredService<SessionCookie>().Clear(http, realm);
        await services.GetRequiredService<IRealmEventPublisher>().PublishAsync(realm.Scope, RealmEventTypes.ResetPassword, ticket.UserId, ct);

        var continueUrl = $"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/auth?{ticket.ReturnQuery}";
        return MessageView(http, "Password changed", "Your password is changed and you were signed out everywhere.", StatusCodes.Status200OK, "Continue to sign in", continueUrl);
    }

    private static async Task<PasswordResetTicket?> FindResetTicketAsync(HttpContext http, RealmDescriptor realm, string? token, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || token.Length > 200 || !realm.Policies.ResetPasswordAllowed)
        {
            return null;
        }

        var services = http.RequestServices;
        var hash = OpaqueHandle.Hash(token);
        var ticket = await services.GetRequiredService<ProtocolDbContext>().PasswordResetTickets
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.TenantId == realm.TenantId && t.RealmId == realm.RealmId, ct);
        return ticket is not null && ticket.IsUsable(services.GetRequiredService<IClock>().UtcNow) ? ticket : null;
    }

    private static IResult ResetForm(HttpContext http, RealmDescriptor realm, string token, string? error)
    {
        error = UiText.T(error);
        var tokens = http.RequestServices.GetRequiredService<IAntiforgery>().GetAndStoreTokens(http);
        return View(
            http,
            LoginPages.ResetPassword(realm.DisplayName, WithLanguage($"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/reset-password"), token,
                tokens.FormFieldName, tokens.RequestToken!, realm.Policies.PasswordMinLength, error),
            () => new System.Text.Json.Nodes.JsonObject
            {
                ["step"] = "reset-password", ["token"] = token, ["error"] = error, ["passwordMinLength"] = realm.Policies.PasswordMinLength,
            },
            error is null ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest);
    }

    private static IResult InvalidResetLink(HttpContext http) =>
        MessageView(http, "Link not valid", "This password reset link is not valid or has expired. Ask for a new one from the sign-in page.", StatusCodes.Status400BadRequest);
}
