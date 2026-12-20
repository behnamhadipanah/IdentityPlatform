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
    string? UserIdClaim = null)
{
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
