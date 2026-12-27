using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Tenancy.Contracts;

namespace IdentityPlatform.Protocol.Application;

public sealed record AuthorizationRequest(
    ClientDescriptor Client,
    string RedirectUri,
    IReadOnlyList<string> Scopes,
    string? State,
    string? Nonce,
    string CodeChallenge,
    string? Prompt,
    int? MaxAge,
    string? LoginHint,
    IReadOnlyList<string>? AcrValues = null)
{
    /// <summary>The client asked for a second factor (<c>acr_values=2</c>), for example for a step-up.</summary>
    public bool RequiresMfa => AcrValues?.Contains(Acr.MultiFactor, StringComparer.Ordinal) == true;

    /// <summary>Set when the sign-in answers a SAML AuthnRequest: the result is a SAML Response, not a code.</summary>
    public SamlAuthnContext? Saml { get; init; }
}

/// <summary>Authentication context class references issued by the platform.</summary>
public static class Acr
{
    public const string Password = "1";
    public const string MultiFactor = "2";

    public static readonly IReadOnlySet<string> SecondFactorMethods = new HashSet<string>(StringComparer.Ordinal) { "otp", "hwk" };

    public static bool HasSecondFactor(IEnumerable<string> methods) => methods.Any(SecondFactorMethods.Contains);

    public static string For(IEnumerable<string> methods) => HasSecondFactor(methods) ? MultiFactor : Password;
}

public abstract record AuthorizationValidation
{
    public sealed record Valid(AuthorizationRequest Request) : AuthorizationValidation;

    /// <summary>The client or redirect URI cannot be trusted: show an error page, never redirect.</summary>
    public sealed record ShowError(string Error, string Description) : AuthorizationValidation;

    /// <summary>Redirect URI is verified, so the error goes back to the client.</summary>
    public sealed record RedirectError(string RedirectUri, string Error, string Description, string? State) : AuthorizationValidation;
}

public static class AuthorizationRequestValidator
{
    public const int MaxParameterLength = 2000;

    public static async Task<AuthorizationValidation> ValidateAsync(
        RealmDescriptor realm, IReadOnlyDictionary<string, string?> p, IClientRegistry clients, CancellationToken ct)
    {
        if (p.Values.Any(v => v is { Length: > MaxParameterLength }))
        {
            return new AuthorizationValidation.ShowError(OAuthErrors.InvalidRequest, "A request parameter is too long.");
        }

        if (!realm.IsActive)
        {
            return new AuthorizationValidation.ShowError(OAuthErrors.TemporarilyUnavailable, "This realm is not accepting sign-ins.");
        }

        var clientId = Get(p, "client_id");
        var client = clientId is null ? null : await clients.FindAsync(realm.Scope, clientId, ct);
        if (client is null || !client.Enabled)
        {
            return new AuthorizationValidation.ShowError(OAuthErrors.InvalidClient, "Unknown or disabled client.");
        }

        if (client.IsSaml)
        {
            return new AuthorizationValidation.ShowError(OAuthErrors.UnauthorizedClient, "This is a SAML client. Start the sign-in from the service provider.");
        }

        var redirectUri = Get(p, "redirect_uri");
        if (!client.HasRedirectUri(redirectUri))
        {
            // Exact match only. Never redirect to an unregistered URI (open redirect).
            return new AuthorizationValidation.ShowError(OAuthErrors.InvalidRequest, "redirect_uri is missing or not registered for this client.");
        }

        var state = Get(p, "state");
        AuthorizationValidation Fail(string error, string description) =>
            new AuthorizationValidation.RedirectError(redirectUri!, error, description, state);

        if (Get(p, "request") is not null || Get(p, "request_uri") is not null)
        {
            return Fail("request_not_supported", "Request objects are not supported.");
        }

        if (Get(p, "response_type") != "code")
        {
            return Fail(OAuthErrors.UnsupportedResponseType, "Only response_type=code is supported.");
        }

        if (Get(p, "response_mode") is { } mode && mode != "query")
        {
            return Fail(OAuthErrors.InvalidRequest, "Only response_mode=query is supported.");
        }

        if (!client.AllowsGrant(GrantTypes.AuthorizationCode))
        {
            return Fail(OAuthErrors.UnauthorizedClient, "The client is not allowed to use the authorization code flow.");
        }

        var challenge = Get(p, "code_challenge");
        if (Get(p, "code_challenge_method") != "S256" || !Pkce.IsValidChallenge(challenge))
        {
            return Fail(OAuthErrors.InvalidRequest, "PKCE is required: send code_challenge with code_challenge_method=S256.");
        }

        var scopes = ParseScopes(Get(p, "scope"));
        if (scopes.Any(s => !client.AllowedScopes.Contains(s, StringComparer.Ordinal)))
        {
            return Fail(OAuthErrors.InvalidScope, "A requested scope is not allowed for this client.");
        }

        var prompt = Get(p, "prompt");
        if (prompt is not (null or "none" or "login" or "consent"))
        {
            return Fail(OAuthErrors.InvalidRequest, "Unsupported prompt value.");
        }

        int? maxAge = null;
        if (Get(p, "max_age") is { } maxAgeText)
        {
            if (!int.TryParse(maxAgeText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var parsed))
            {
                return Fail(OAuthErrors.InvalidRequest, "max_age must be a non-negative integer.");
            }

            maxAge = parsed;
        }

        return new AuthorizationValidation.Valid(new AuthorizationRequest(
            client, redirectUri!, scopes, state, Get(p, "nonce"), challenge!, prompt, maxAge, Get(p, "login_hint"),
            Get(p, "acr_values")?.Split(' ', StringSplitOptions.RemoveEmptyEntries)));
    }

    public static IReadOnlyList<string> ParseScopes(string? scope) =>
        (scope ?? string.Empty).Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal).ToList();

    /// <summary>The parameters that are echoed through the login form.</summary>
    public static readonly string[] ForwardedParameters =
    [
        "client_id", "redirect_uri", "response_type", "response_mode", "scope", "state", "nonce",
        "code_challenge", "code_challenge_method", "prompt", "max_age", "login_hint", "acr_values", "saml_request", "ui_locales",
    ];

    private static string? Get(IReadOnlyDictionary<string, string?> p, string name) =>
        p.TryGetValue(name, out var value) && !string.IsNullOrEmpty(value) ? value : null;
}
