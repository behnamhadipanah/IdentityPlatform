using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using QRCoder;

namespace IdentityPlatform.Protocol.Api;

/// <summary>
/// Second factor (TOTP) at sign-in and step-up. A second factor is required when the user already has an
/// authenticator, the realm requires MFA for everyone or for one of the user's roles, or the client asked for
/// <c>acr_values=2</c>. A user who needs one and has none sets it up on the spot. Success adds <c>otp</c> to the
/// session's <c>amr</c>, which makes the tokens' <c>acr</c> "2" with a fresh <c>auth_time</c>.
/// </summary>
internal static partial class OidcEndpoints
{
    private static async Task<bool> NeedsSecondFactorAsync(HttpContext http, RealmDescriptor realm, AuthorizationRequest request, Guid userId, CancellationToken ct)
    {
        if (request.RequiresMfa || realm.Policies.RequireMfa)
        {
            return true;
        }

        var services = http.RequestServices;
        var directory = services.GetRequiredService<IUserDirectory>();
        if (await directory.HasOtpAsync(realm.Scope, userId, ct)
            || (Passkeys.Available(realm) && (await directory.GetPasskeyIdsAsync(realm.Scope, userId, ct)).Count > 0))
        {
            return true;
        }

        var required = realm.Policies.MfaRequiredRoles;
        if (required is not { Count: > 0 })
        {
            return false;
        }

        var roles = await services.GetRequiredService<IRoleQueries>().GetRoleNamesAsync(realm.Scope, PrincipalType.User, userId.ToString(), ct);
        return roles.Any(r => required.Contains(r, StringComparer.Ordinal));
    }

    private static async Task<IResult> SecondFactorAsync(
        HttpContext http, RealmDescriptor realm, AuthorizationRequest request, IReadOnlyDictionary<string, string?> parameters,
        Guid userId, string[] methods, Guid? previousSessionId, CancellationToken ct)
    {
        var directory = http.RequestServices.GetRequiredService<IUserDirectory>();
        var hasSecondFactor = await directory.HasOtpAsync(realm.Scope, userId, ct)
            || (Passkeys.Available(realm) && (await directory.GetPasskeyIdsAsync(realm.Scope, userId, ct)).Count > 0);
        var secret = hasSecondFactor ? null : NewOtpSecret();
        var ticket = new LoginTicket(realm.TenantId, realm.RealmId, userId, request.Client.ClientId, methods, secret, previousSessionId);
        return await SecondFactorFormAsync(http, realm, parameters, ticket, null, ct);
    }

    private static async Task<IResult> SecondFactorPostAsync(
        HttpContext http, Dictionary<string, string?> parameters, string ticketValue, string code, CancellationToken ct)
    {
        NoStore(http);
        var services = http.RequestServices;
        var realm = http.Realm();
        var ticket = services.GetRequiredService<LoginTicketProtector>().Unprotect(ticketValue);
        var validation = await ValidateRequestAsync(http, realm, parameters, ct);
        switch (validation)
        {
            case AuthorizationValidation.ShowError error:
                return MessageView(http, "Cannot sign in", error.Description, StatusCodes.Status400BadRequest);
            case AuthorizationValidation.RedirectError error:
                return RedirectWithError(realm, error.RedirectUri, error.Error, error.Description, error.State);
        }

        var request = ((AuthorizationValidation.Valid)validation).Request;
        if (ticket is null || ticket.TenantId != realm.TenantId || ticket.RealmId != realm.RealmId || ticket.ClientId != request.Client.ClientId)
        {
            return await LoginFormAsync(http, realm, parameters, null, "Your sign-in took too long. Sign in again.", ct);
        }

        var directory = services.GetRequiredService<IUserDirectory>();
        var audit = services.GetRequiredService<IAuditLog>();
        bool ok;
        string? failure;
        if (ticket.NewOtpSecret is { } secret)
        {
            var enrolled = await directory.EnrollOtpAsync(realm.Scope, ticket.UserId, secret, code, ct);
            ok = enrolled.IsSuccess;
            failure = enrolled.Error?.Message;
        }
        else
        {
            ok = await directory.VerifyOtpAsync(realm.Scope, ticket.UserId, code, ct);
            failure = "That code is not valid. Try the newest code from your app.";
        }

        if (!ok)
        {
            await audit.RecordAsync(new AuditEntry("login.otp_failure", AuditOutcome.Failure, realm.TenantId, realm.RealmId, "user", ticket.UserId.ToString(),
                new Dictionary<string, string?> { ["clientId"] = request.Client.ClientId }, "anonymous", http.Connection.RemoteIpAddress?.ToString() ?? "unknown"), ct);
            return await SecondFactorFormAsync(http, realm, parameters, ticket, failure, ct);
        }

        return await CompleteSecondFactorAsync(http, realm, request, ticket, "otp", ct);
    }

    private static async Task<IResult> CompleteSecondFactorAsync(
        HttpContext http, RealmDescriptor realm, AuthorizationRequest request, LoginTicket ticket, string method, CancellationToken ct)
    {
        var previous = ticket.PreviousSessionId is { } sid
            ? await http.RequestServices.GetRequiredService<ISessionStore>().GetActiveAsync(realm.Scope, sid, touch: false, ct)
            : null;
        var methods = ticket.Methods.Append(method).Distinct(StringComparer.Ordinal).ToArray();
        return await StartSessionAsync(http, realm, request, ticket.UserId, previous, methods, ct);
    }

    private static async Task<IResult> SecondFactorFormAsync(
        HttpContext http, RealmDescriptor realm, IReadOnlyDictionary<string, string?> parameters, LoginTicket ticket, string? error, CancellationToken ct)
    {
        error = UiText.T(error);
        var services = http.RequestServices;
        var directory = services.GetRequiredService<IUserDirectory>();
        var tokens = services.GetRequiredService<IAntiforgery>().GetAndStoreTokens(http);
        var protectedTicket = services.GetRequiredService<LoginTicketProtector>().Protect(ticket);
        var action = $"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/auth";
        var status = error is null ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest;
        var passkeyIds = Passkeys.Available(realm) ? await directory.GetPasskeyIdsAsync(realm.Scope, ticket.UserId, ct) : [];
        if (ticket.NewOtpSecret is not { } secret)
        {
            var assert = passkeyIds.Count == 0 ? null
                : PasskeyPromptFor(http, realm, ticket.ClientId, PasskeyCeremonies.Assert, Passkeys.NewAssertion(realm, passkeyIds).ToJson(), "Use a passkey");
            var hasOtp = await directory.HasOtpAsync(realm.Scope, ticket.UserId, ct);
            var showOtp = hasOtp || assert is null;
            return View(
                http,
                LoginPages.Otp(realm.DisplayName, action, parameters, tokens.FormFieldName, tokens.RequestToken!, protectedTicket, error, assert, showOtp),
                () => new System.Text.Json.Nodes.JsonObject
                {
                    ["step"] = "otp",
                    ["loginTicket"] = protectedTicket,
                    ["error"] = error,
                    ["otp"] = showOtp,
                    ["passkey"] = PasskeyJson(assert),
                },
                status);
        }

        PasskeyPrompt? register = null;
        if (Passkeys.Available(realm) && await directory.FindAsync(realm.Scope, ticket.UserId, ct) is { } user)
        {
            register = PasskeyPromptFor(http, realm, ticket.ClientId, PasskeyCeremonies.Register,
                Passkeys.NewRegistration(realm, user, passkeyIds).ToJson(), "Use a passkey instead");
        }

        var label = Uri.EscapeDataString($"{realm.DisplayName}");
        var uri = $"otpauth://totp/{label}?secret={secret}&issuer={label}&algorithm=SHA1&digits=6&period=30";
        var qr = QrSvg(uri);
        return View(
            http,
            LoginPages.OtpSetup(realm.DisplayName, action, parameters, tokens.FormFieldName, tokens.RequestToken!, protectedTicket, secret, qr, error, register),
            () => new System.Text.Json.Nodes.JsonObject
            {
                ["step"] = "otp-setup",
                ["loginTicket"] = protectedTicket,
                ["error"] = error,
                ["secret"] = secret,
                ["otpauthUri"] = uri,
                ["qrCode"] = "data:image/svg+xml;base64," + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(qr)),
                ["passkey"] = PasskeyJson(register),
            },
            status);
    }

    private static string NewOtpSecret()
    {
        var bytes = System.Security.Cryptography.RandomNumberGenerator.GetBytes(20);
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var result = new System.Text.StringBuilder(32);
        int buffer = 0, bits = 0;
        foreach (var b in bytes)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                result.Append(alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }

        return result.ToString();
    }

    private static string QrSvg(string text)
    {
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(text, QRCodeGenerator.ECCLevel.M);
        var svg = new SvgQRCode(data).GetGraphic(4);
        var start = svg.IndexOf("<svg", StringComparison.Ordinal);
        return start > 0 ? svg[start..] : svg;
    }
}
