using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Api;

/// <summary>
/// Passkeys (WebAuthn) on the hosted login, when the realm turns them on:
/// <list type="bullet">
/// <item>"Sign in with a passkey" on the login page: a discoverable passkey with user verification, no password.</item>
/// <item>A passkey as the second step after the password, for users who registered one.</item>
/// <item>Registering a passkey instead of an authenticator app when two-step verification is set up.</item>
/// </list>
/// Each adds <c>hwk</c> to the session's <c>amr</c>, so tokens carry <c>acr</c> "2".
/// </summary>
internal static partial class OidcEndpoints
{
    private static void MapPasskeys(RouteGroupBuilder group) =>
        group.MapGet($"{Oidc}/passkeys.js", (HttpContext http) =>
        {
            http.Response.Headers.CacheControl = "public, max-age=3600";
            return Results.Text(PasskeyScript.Source, "text/javascript; charset=utf-8");
        });

    private static PasskeyPrompt PasskeyPromptFor(HttpContext http, RealmDescriptor realm, string clientId, string ceremony, string optionsJson, string label)
    {
        var state = http.RequestServices.GetRequiredService<PasskeyStateProtector>()
            .Protect(new PasskeyState(realm.TenantId, realm.RealmId, clientId, ceremony, optionsJson));
        return new PasskeyPrompt(state, Passkeys.ForPage(optionsJson), ceremony, label);
    }

    /// <summary>The "Sign in with a passkey" option for the login page, or null when the realm has passkeys off.</summary>
    private static PasskeyPrompt? LoginPasskeyPrompt(HttpContext http, RealmDescriptor realm, IReadOnlyDictionary<string, string?> parameters) =>
        Passkeys.Available(realm) && parameters.TryGetValue("client_id", out var clientId) && !string.IsNullOrEmpty(clientId)
            ? PasskeyPromptFor(http, realm, clientId, PasskeyCeremonies.Assert, Passkeys.NewAssertion(realm, []).ToJson(), "Sign in with a passkey")
            : null;

    private static async Task<IResult> PasskeyPostAsync(HttpContext http, Dictionary<string, string?> parameters, IFormCollection form, CancellationToken ct)
    {
        NoStore(http);
        var services = http.RequestServices;
        var realm = http.Realm();
        var validation = await AuthorizationRequestValidator.ValidateAsync(realm, parameters, services.GetRequiredService<IClientRegistry>(), ct);
        switch (validation)
        {
            case AuthorizationValidation.ShowError error:
                return MessageView(http, "Cannot sign in", error.Description, StatusCodes.Status400BadRequest);
            case AuthorizationValidation.RedirectError error:
                return RedirectWithError(realm, error.RedirectUri, error.Error, error.Description, error.State);
        }

        var request = ((AuthorizationValidation.Valid)validation).Request;
        var state = services.GetRequiredService<PasskeyStateProtector>().Unprotect(form["passkey_state"].ToString());
        if (!Passkeys.Available(realm) || state is null
            || state.TenantId != realm.TenantId || state.RealmId != realm.RealmId || state.ClientId != request.Client.ClientId)
        {
            return await LoginFormAsync(http, realm, parameters, null, "Your sign-in took too long. Sign in again.", ct);
        }

        var directory = services.GetRequiredService<IUserDirectory>();
        var response = form["passkey_response"].ToString();
        if (!form.ContainsKey("login_ticket"))
        {
            return await PasswordlessAsync(http, realm, request, parameters, state, response, ct);
        }

        var ticket = services.GetRequiredService<LoginTicketProtector>().Unprotect(form["login_ticket"].ToString());
        if (ticket is null || ticket.TenantId != realm.TenantId || ticket.RealmId != realm.RealmId || ticket.ClientId != request.Client.ClientId)
        {
            return await LoginFormAsync(http, realm, parameters, null, "Your sign-in took too long. Sign in again.", ct);
        }

        if (state.Ceremony == PasskeyCeremonies.Register)
        {
            // Only during set-up: a user who already has a second factor must use it, not add a new one.
            var registered = ticket.NewOtpSecret is null
                ? Error.Validation("passkey.not_allowed", "Use your existing second step.")
                : await Passkeys.RegisterAsync(realm, directory, ticket.UserId, state.OptionsJson, response, PasskeyName(http), ct);
            if (registered.IsFailure)
            {
                await AuditPasskeyFailureAsync(http, realm, request, ticket.UserId, "registration", ct);
                return await SecondFactorFormAsync(http, realm, parameters, ticket, registered.Error!.Message, ct);
            }

            return await CompleteSecondFactorAsync(http, realm, request, ticket, "hwk", ct);
        }

        if (await Passkeys.VerifyAssertionAsync(realm, directory, state.OptionsJson, response, ticket.UserId, ct) is null)
        {
            await AuditPasskeyFailureAsync(http, realm, request, ticket.UserId, "assertion", ct);
            return await SecondFactorFormAsync(http, realm, parameters, ticket, "That passkey could not be verified. Try again.", ct);
        }

        return await CompleteSecondFactorAsync(http, realm, request, ticket, "hwk", ct);
    }

    private static async Task<IResult> PasswordlessAsync(
        HttpContext http, RealmDescriptor realm, AuthorizationRequest request, Dictionary<string, string?> parameters,
        PasskeyState state, string response, CancellationToken ct)
    {
        var services = http.RequestServices;
        var directory = services.GetRequiredService<IUserDirectory>();
        var userId = state.Ceremony == PasskeyCeremonies.Assert
            ? await Passkeys.VerifyAssertionAsync(realm, directory, state.OptionsJson, response, null, ct)
            : null;
        var user = userId is { } id ? await directory.FindAsync(realm.Scope, id, ct) : null;
        if (user is not { Enabled: true })
        {
            await AuditPasskeyFailureAsync(http, realm, request, userId, user is null ? "assertion" : "disabled", ct);
            return await LoginFormAsync(http, realm, parameters, null, "Passkey sign-in failed. Try again or use your password.", ct);
        }

        if (realm.Policies.VerifyEmail && !user.EmailVerified)
        {
            if (user.Email is not null)
            {
                await SendVerificationEmailAsync(http, realm, request.Client.ClientId, user.Id, user.Email, parameters, ct);
            }

            return await LoginFormAsync(http, realm, parameters, null, "Verify your email address before signing in. We sent you a new verification link.", ct);
        }

        var cookieSessionId = services.GetRequiredService<SessionCookie>().Read(http, realm);
        var previous = cookieSessionId is { } sid ? await services.GetRequiredService<ISessionStore>().GetActiveAsync(realm.Scope, sid, touch: false, ct) : null;
        return await StartSessionAsync(http, realm, request, user.Id, previous, ["hwk"], ct);
    }

    private static Task AuditPasskeyFailureAsync(HttpContext http, RealmDescriptor realm, AuthorizationRequest request, Guid? userId, string reason, CancellationToken ct) =>
        http.RequestServices.GetRequiredService<IAuditLog>().RecordAsync(new AuditEntry(
            "login.passkey_failure", AuditOutcome.Failure, realm.TenantId, realm.RealmId, "user", userId?.ToString(),
            new Dictionary<string, string?> { ["reason"] = reason, ["clientId"] = request.Client.ClientId },
            "anonymous", http.Connection.RemoteIpAddress?.ToString() ?? "unknown"), ct);

    private static string PasskeyName(HttpContext http)
    {
        var agent = http.Request.Headers.UserAgent.ToString();
        var device = agent.Contains("iPhone", StringComparison.Ordinal) ? "iPhone"
            : agent.Contains("iPad", StringComparison.Ordinal) ? "iPad"
            : agent.Contains("Android", StringComparison.Ordinal) ? "Android"
            : agent.Contains("Mac OS X", StringComparison.Ordinal) ? "Mac"
            : agent.Contains("Windows", StringComparison.Ordinal) ? "Windows"
            : agent.Contains("Linux", StringComparison.Ordinal) ? "Linux"
            : null;
        return device is null ? "Passkey" : $"Passkey ({device})";
    }
}
