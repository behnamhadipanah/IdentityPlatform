using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Clients.Contracts;

public static class GrantTypes
{
    public const string AuthorizationCode = "authorization_code";
    public const string RefreshToken = "refresh_token";
    public const string ClientCredentials = "client_credentials";

    /// <summary>UMA 2.0 grant: exchanges a permission ticket (or requested permissions) for an RPT.</summary>
    public const string UmaTicket = "urn:ietf:params:oauth:grant-type:uma-ticket";

    /// <summary>Grants this platform supports. Implicit and resource owner password credentials are intentionally absent (RFC 9700).</summary>
    public static readonly IReadOnlySet<string> Supported = new HashSet<string>(StringComparer.Ordinal)
    {
        AuthorizationCode, RefreshToken, ClientCredentials, UmaTicket,
    };
}

public static class ClientProtocols
{
    public const string OpenIdConnect = "openid-connect";
    public const string Saml = "saml";
}

/// <summary>NameID formats a SAML client can ask for (Keycloak's names), and their URNs.</summary>
public static class SamlNameIdFormats
{
    public const string Username = "username";
    public const string Email = "email";
    public const string Persistent = "persistent";
    public const string Transient = "transient";

    public static readonly IReadOnlyDictionary<string, string> Urns = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        [Username] = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        [Email] = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        [Persistent] = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        [Transient] = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
    };
}

/// <summary>
/// SAML service provider settings. The client id is the SP entity id and the redirect URIs are its assertion
/// consumer service URLs. <see cref="SigningCertificate"/> is the SP's certificate (base64 DER) for signed requests.
/// </summary>
public sealed record SamlClientSettings(
    string NameIdFormat, bool SignResponse, bool SignAssertions, bool RequireSignedRequests, string? SigningCertificate, string? SingleLogoutUrl);

public sealed record ClientDescriptor(
    Guid Id,
    string ClientId,
    string DisplayName,
    bool IsConfidential,
    bool Enabled,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> AllowedGrantTypes,
    IReadOnlyList<string> AllowedScopes,
    IReadOnlyList<string> AllowedOrigins,
    IReadOnlyList<string> Audiences,
    IReadOnlyList<string> UserAttributeClaims,
    string? UserIdClaim = null,
    string Protocol = ClientProtocols.OpenIdConnect,
    SamlClientSettings? Saml = null)
{
    public bool IsSaml => Protocol == ClientProtocols.Saml;

    public bool AllowsGrant(string grantType) => AllowedGrantTypes.Contains(grantType, StringComparer.Ordinal);

    /// <summary>Exact, ordinal comparison. No wildcards, no prefix matching.</summary>
    public bool HasRedirectUri(string? uri) => uri is not null && RedirectUris.Contains(uri, StringComparer.Ordinal);

    public bool HasPostLogoutRedirectUri(string? uri) => uri is not null && PostLogoutRedirectUris.Contains(uri, StringComparer.Ordinal);
}

public interface IClientRegistry
{
    Task<ClientDescriptor?> FindAsync(RealmScope scope, string clientId, CancellationToken cancellationToken);

    /// <summary>Verifies a confidential client's secret in constant time.</summary>
    Task<bool> VerifySecretAsync(RealmScope scope, string clientId, string secret, CancellationToken cancellationToken);

    /// <summary>True when an enabled client of the realm lists the origin in AllowedOrigins (used for CORS).</summary>
    Task<bool> IsOriginAllowedAsync(RealmScope scope, string origin, CancellationToken cancellationToken);
}
