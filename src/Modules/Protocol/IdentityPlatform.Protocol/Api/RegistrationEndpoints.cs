using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Protocol.Domain;
using IdentityPlatform.Protocol.Infrastructure;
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
/// Self-registration (Keycloak-compatible path <c>/protocol/openid-connect/registrations</c>) and email
/// verification. Registration runs inside a validated authorization request, so after it the user continues
/// to the client exactly as after a sign-in.
/// </summary>
internal static partial class OidcEndpoints
{
    private static readonly TimeSpan VerificationLifetime = TimeSpan.FromHours(12);

    private static void MapRegistration(RouteGroupBuilder group)
    {
        group.MapGet($"{Oidc}/registrations", RegisterGet).RequireRateLimiting(RateLimitPolicies.Protocol);
        group.MapPost($"{Oidc}/registrations", RegisterPost).RequireRateLimiting(RateLimitPolicies.Protocol).DisableAntiforgery();
        group.MapGet($"{Oidc}/verify-email", VerifyEmail).RequireRateLimiting(RateLimitPolicies.Protocol);
    }

    private static Task<IResult> RegisterGet(HttpContext http, CancellationToken ct) =>
        RegisterAsync(http, http.Request.Query.ToDictionary(q => q.Key, q => (string?)q.Value.ToString()), null, ct);

    private static async Task<IResult> RegisterPost(HttpContext http, IAntiforgery antiforgery, CancellationToken ct)
    {
        if (!http.Request.HasFormContentType)
        {
            return MessageView(http, "Bad request", "Unsupported request.", StatusCodes.Status400BadRequest);
        }

        if (!await antiforgery.IsRequestValidAsync(http))
        {
            return MessageView(http, "Page expired", "This page expired. Go back to the application and try again.", StatusCodes.Status400BadRequest);
        }

        var form = await http.Request.ReadFormAsync(ct);
        var parameters = AuthorizationRequestValidator.ForwardedParameters.ToDictionary(n => n, n => (string?)form[n].ToString());
        return await RegisterAsync(http, parameters, form, ct);
    }

    private static async Task<IResult> RegisterAsync(HttpContext http, Dictionary<string, string?> parameters, IFormCollection? form, CancellationToken ct)
    {
        NoStore(http);
        var services = http.RequestServices;
        var realm = http.Realm();
        if (!realm.Policies.RegistrationAllowed || !realm.IsActive)
        {
            return MessageView(http, "Registration is not available", "This sign-in does not allow creating accounts. Ask the application owner for an account.", StatusCodes.Status403Forbidden);
        }

        var validation = await ValidateRequestAsync(http, realm, parameters, ct);
        switch (validation)
        {
            case AuthorizationValidation.ShowError error:
                return MessageView(http, "Cannot create an account", error.Description, StatusCodes.Status400BadRequest);
            case AuthorizationValidation.RedirectError error:
                return RedirectWithError(realm, error.RedirectUri, error.Error, error.Description, error.State);
        }

        var request = ((AuthorizationValidation.Valid)validation).Request;
        if (form is null)
        {
            return RegistrationForm(http, realm, parameters, new LoginPages.RegistrationValues(null, null, null, null), null);
        }

        var values = new LoginPages.RegistrationValues(
            form["username"].ToString().Trim(), form["email"].ToString().Trim(), form["firstName"].ToString().Trim(), form["lastName"].ToString().Trim());
        var password = form["password"].ToString();
        if (string.IsNullOrEmpty(values.Username) || string.IsNullOrEmpty(values.Email) || string.IsNullOrEmpty(password))
        {
            return RegistrationForm(http, realm, parameters, values, "Enter an email, a username and a password.");
        }

        if (password.Length > 256 || password != form["confirmPassword"].ToString())
        {
            return RegistrationForm(http, realm, parameters, values, "The passwords do not match.");
        }

        var directory = services.GetRequiredService<IUserDirectory>();
        var registered = await directory.RegisterAsync(
            realm.Scope,
            new SelfRegistration(values.Username, values.Email, NullIfEmpty(values.FirstName), NullIfEmpty(values.LastName), password),
            ct);
        if (registered.IsFailure)
        {
            var message = registered.Error!.Kind == ErrorKind.Conflict
                ? "That username or email is already registered. Sign in instead, or use another one."
                : registered.Error!.Message;
            return RegistrationForm(http, realm, parameters, values, message);
        }

        var userId = registered.Value;
        if (realm.Policies.VerifyEmail)
        {
            var user = await directory.FindAsync(realm.Scope, userId, ct);
            await SendVerificationEmailAsync(http, realm, request.Client.ClientId, userId, user!.Email!, parameters, ct);
            return MessageView(http, "Check your email", $"We sent a verification link to {user.Email}. Open it to finish creating your account.", StatusCodes.Status200OK);
        }

        return await StartSessionAsync(http, realm, request, userId, null, ["pwd"], ct);
    }

    private static async Task<IResult> VerifyEmail(HttpContext http, string? token, CancellationToken ct)
    {
        NoStore(http);
        var services = http.RequestServices;
        var realm = http.Realm();
        var clock = services.GetRequiredService<IClock>();
        var db = services.GetRequiredService<ProtocolDbContext>();
        var invalid = MessageView(http, "Link not valid", "This verification link is not valid or has expired. Sign in to get a new one.", StatusCodes.Status400BadRequest);
        if (string.IsNullOrEmpty(token) || token.Length > 200)
        {
            return invalid;
        }

        var hash = OpaqueHandle.Hash(token);
        var ticket = await db.EmailVerificationTickets
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.TenantId == realm.TenantId && t.RealmId == realm.RealmId, ct);
        var now = clock.UtcNow;
        if (ticket is null || !ticket.IsUsable(now))
        {
            return invalid;
        }

        ticket.Consume(now);
        await db.SaveChangesAsync(ct);
        if (!await services.GetRequiredService<IUserDirectory>().MarkEmailVerifiedAsync(realm.Scope, ticket.UserId, ticket.Email, ct))
        {
            return invalid;
        }

        // Continue the original authorization request. The user signs in with their password (a link from an
        // email never creates a session by itself); an existing session in this browser completes it silently.
        var continueUrl = $"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/auth?{ticket.ReturnQuery}";
        return MessageView(http, "Email verified", "Your email address is verified.", StatusCodes.Status200OK, "Continue to sign in", continueUrl);
    }

    private static async Task SendVerificationEmailAsync(
        HttpContext http, RealmDescriptor realm, string clientId, Guid userId, string email, IReadOnlyDictionary<string, string?> parameters, CancellationToken ct)
    {
        var services = http.RequestServices;
        var db = services.GetRequiredService<ProtocolDbContext>();
        var clock = services.GetRequiredService<IClock>();
        var token = OpaqueHandle.Create();
        var returnQuery = ForwardedQuery(parameters).TrimStart('?');
        db.EmailVerificationTickets.Add(new EmailVerificationTicket(
            realm.Scope, OpaqueHandle.Hash(token), userId, email, clientId, returnQuery, clock.UtcNow, VerificationLifetime));
        await db.SaveChangesAsync(ct);

        // The link is built from the configured issuer, never from the request's Host header.
        var link = QueryHelpers.AddQueryString(WithLanguage($"{realm.Issuer}{Oidc}/verify-email"), "token", token);
        await services.GetRequiredService<IEmailSender>().SendAsync(new EmailMessage(
            email,
            UiText.Format("Verify your email for {0}", realm.DisplayName),
            string.Join("\n\n",
                UiText.Format("Someone created an account for {0} with this email address.", realm.DisplayName),
                UiText.T("Open this link within 12 hours to verify it:") + "\n" + link,
                UiText.T("If this was not you, ignore this email."))), ct);
        await services.GetRequiredService<IAuditLog>().RecordAsync(new AuditEntry(
            "user.email_verification_sent", AuditOutcome.Success, realm.TenantId, realm.RealmId, "user", userId.ToString(),
            new Dictionary<string, string?> { ["clientId"] = clientId }, "anonymous", http.Connection.RemoteIpAddress?.ToString() ?? "unknown"), ct);
    }

    private static IResult RegistrationForm(
        HttpContext http, RealmDescriptor realm, IReadOnlyDictionary<string, string?> parameters, LoginPages.RegistrationValues values, string? error)
    {
        error = UiText.T(error);
        var tokens = http.RequestServices.GetRequiredService<IAntiforgery>().GetAndStoreTokens(http);
        var basePath = $"{new Uri(realm.Issuer).AbsolutePath}{Oidc}";
        return View(
            http,
            LoginPages.Register(realm.DisplayName, $"{basePath}/registrations", parameters, tokens.FormFieldName, tokens.RequestToken!, values, error,
                $"{basePath}/auth{ForwardedQuery(parameters)}", realm.Policies.PasswordMinLength),
            () => new System.Text.Json.Nodes.JsonObject
            {
                ["step"] = "register",
                ["error"] = error,
                ["passwordMinLength"] = realm.Policies.PasswordMinLength,
                ["values"] = new System.Text.Json.Nodes.JsonObject
                {
                    ["username"] = values.Username, ["email"] = values.Email, ["firstName"] = values.FirstName, ["lastName"] = values.LastName,
                },
            },
            error is null ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest);
    }

    /// <summary>The forwarded authorization parameters as "?a=b&amp;..." (empty values dropped).</summary>
    private static string ForwardedQuery(IReadOnlyDictionary<string, string?> parameters) =>
        QueryHelpers.AddQueryString(string.Empty, AuthorizationRequestValidator.ForwardedParameters
            .Where(n => parameters.TryGetValue(n, out var v) && !string.IsNullOrEmpty(v))
            .Select(n => new KeyValuePair<string, string?>(n, parameters[n])));

    /// <summary>Links in an email open in the language of the email.</summary>
    private static string WithLanguage(string url) =>
        UiText.IsPersian ? QueryHelpers.AddQueryString(url, "ui_locales", UiText.Persian) : url;

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;
}
