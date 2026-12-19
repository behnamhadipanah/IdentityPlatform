using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Tenancy.Contracts;

/// <summary>Token, session and credential policies of a realm, read by other modules.</summary>
public sealed record RealmPolicies(
    int AccessTokenLifetimeSeconds,
    int IdTokenLifetimeSeconds,
    int RefreshTokenLifetimeSeconds,
    int AuthorizationCodeLifetimeSeconds,
    int SsoSessionIdleSeconds,
    int SsoSessionMaxSeconds,
    int PasswordMinLength,
    int MaxLoginFailures,
    int LockoutSeconds,
    bool RegistrationAllowed = false,
    bool VerifyEmail = false,
    bool ResetPasswordAllowed = false,
    bool RequireMfa = false,
    IReadOnlyList<string>? MfaRequiredRoles = null,
    bool PasskeysEnabled = false);

public sealed record RealmDescriptor(
    Guid TenantId,
    string TenantSlug,
    Guid RealmId,
    string RealmSlug,
    string DisplayName,
    string Issuer,
    bool IsActive,
    RealmPolicies Policies)
{
    public RealmScope Scope => new(TenantId, RealmId);
}

public interface IRealmDirectory
{
    /// <summary>Resolves a realm from canonical route slugs (never from a Host header).</summary>
    Task<RealmDescriptor?> FindBySlugsAsync(string tenantSlug, string realmSlug, CancellationToken cancellationToken);

    Task<RealmDescriptor?> FindAsync(RealmScope scope, CancellationToken cancellationToken);
}

public static class PlatformRealm
{
    public const string TenantSlug = "platform";
    public const string RealmSlug = "master";
}

public static class IssuerFormat
{
    /// <summary>Issuer of a realm: {PublicBaseUrl}/tenants/{tenantSlug}/realms/{realmSlug}.</summary>
    public static string For(string publicBaseUrl, string tenantSlug, string realmSlug) =>
        $"{publicBaseUrl.TrimEnd('/')}/tenants/{tenantSlug}/realms/{realmSlug}";

    public static string Path(string tenantSlug, string realmSlug) => $"/tenants/{tenantSlug}/realms/{realmSlug}";
}
