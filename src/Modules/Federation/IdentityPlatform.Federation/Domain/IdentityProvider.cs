using System.Text.RegularExpressions;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Federation.Domain;

/// <summary>Endpoints and client registration of an external OpenID Connect provider.</summary>
public sealed class OidcProviderConfig
{
    public const string ClientSecretBasic = "client_secret_basic";
    public const string ClientSecretPost = "client_secret_post";

    public string Issuer { get; set; } = string.Empty;

    public string AuthorizationUrl { get; set; } = string.Empty;

    public string TokenUrl { get; set; } = string.Empty;

    public string JwksUrl { get; set; } = string.Empty;

    public string? UserInfoUrl { get; set; }

    public string ClientId { get; set; } = string.Empty;

    public string ClientAuthMethod { get; set; } = ClientSecretBasic;

    public string Scopes { get; set; } = "openid profile email";

    /// <summary>Claim that becomes the local username of a new user (falls back to email, then a generated name).</summary>
    public string UsernameClaim { get; set; } = "preferred_username";
}

/// <summary>An external identity provider of a realm (Keycloak's identity provider instance), addressed by its alias.</summary>
public sealed partial class IdentityProvider
{
    public const int MaxPerRealm = 50;

    private IdentityProvider()
    {
    }

    public Guid Id { get; private set; }

    public Guid TenantId { get; private set; }

    public Guid RealmId { get; private set; }

    /// <summary>Lowercase letters, digits and '-'. Part of the broker URLs, so it never changes.</summary>
    public string Alias { get; private set; } = string.Empty;

    public string DisplayName { get; private set; } = string.Empty;

    public string Type { get; private set; } = IdentityProviderTypes.Oidc;

    public bool Enabled { get; private set; }

    public bool HideOnLogin { get; private set; }

    /// <summary>
    /// Trust the provider's verified email: new users get it as verified, and an existing user with the same
    /// verified-at-the-provider email is linked without signing in again.
    /// </summary>
    public bool TrustEmail { get; private set; }

    public string SyncMode { get; private set; } = SyncModes.Import;

    public int DisplayOrder { get; private set; }

    public OidcProviderConfig Oidc { get; private set; } = new();

    /// <summary>The OIDC client secret, encrypted with Data Protection. Never returned by the API.</summary>
    public string? ProtectedClientSecret { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset UpdatedAt { get; private set; }

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,49}$")]
    private static partial Regex AliasPattern();

    public sealed record Settings(string DisplayName, bool Enabled, bool HideOnLogin, bool TrustEmail, string SyncMode, int DisplayOrder, OidcProviderConfig Oidc);

    public static Result<IdentityProvider> Create(RealmScope scope, string? alias, Settings settings, string? protectedSecret, DateTimeOffset now)
    {
        if (string.IsNullOrEmpty(alias) || !AliasPattern().IsMatch(alias))
        {
            return Error.Validation("identity_provider.alias.invalid", "alias must be 1-50 lowercase letters, digits or '-', starting with a letter or digit.");
        }

        var provider = new IdentityProvider
        {
            Id = Guid.NewGuid(),
            TenantId = scope.TenantId,
            RealmId = scope.RealmId,
            Alias = alias,
            Type = IdentityProviderTypes.Oidc,
            CreatedAt = now,
        };
        var applied = provider.Apply(settings, protectedSecret, now);
        return applied.IsFailure ? applied.Error! : provider;
    }

    /// <summary>Applies new settings. A null <paramref name="protectedSecret"/> keeps the current secret.</summary>
    public Result Apply(Settings settings, string? protectedSecret, DateTimeOffset now)
    {
        var displayName = settings.DisplayName.Trim();
        if (displayName.Length is 0 or > 100)
        {
            return Error.Validation("identity_provider.display_name.invalid", "displayName must be 1-100 characters.");
        }

        if (settings.SyncMode is not (SyncModes.Import or SyncModes.Force))
        {
            return Error.Validation("identity_provider.sync_mode.invalid", "syncMode must be import or force.");
        }

        if (settings.DisplayOrder is < 0 or > 1000)
        {
            return Error.Validation("identity_provider.display_order.invalid", "displayOrder must be 0-1000.");
        }

        var oidc = settings.Oidc;
        if (string.IsNullOrWhiteSpace(oidc.ClientId) || oidc.ClientId.Length > 200)
        {
            return Error.Validation("identity_provider.client_id.invalid", "clientId is required (at most 200 characters).");
        }

        if (oidc.ClientAuthMethod is not (OidcProviderConfig.ClientSecretBasic or OidcProviderConfig.ClientSecretPost))
        {
            return Error.Validation("identity_provider.client_auth_method.invalid", "clientAuthMethod must be client_secret_basic or client_secret_post.");
        }

        var scopes = oidc.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (!scopes.Contains("openid") || oidc.Scopes.Length > 500)
        {
            return Error.Validation("identity_provider.scopes.invalid", "scopes must include openid (at most 500 characters).");
        }

        if (string.IsNullOrWhiteSpace(oidc.UsernameClaim) || oidc.UsernameClaim.Length > 100)
        {
            return Error.Validation("identity_provider.username_claim.invalid", "usernameClaim is required (at most 100 characters).");
        }

        if (string.IsNullOrWhiteSpace(oidc.Issuer) || oidc.Issuer.Length > 2000)
        {
            return Error.Validation("identity_provider.issuer.invalid", "issuer is required.");
        }

        if (protectedSecret is null && ProtectedClientSecret is null)
        {
            return Error.Validation("identity_provider.client_secret.required", "clientSecret is required.");
        }

        DisplayName = displayName;
        Enabled = settings.Enabled;
        HideOnLogin = settings.HideOnLogin;
        TrustEmail = settings.TrustEmail;
        SyncMode = settings.SyncMode;
        DisplayOrder = settings.DisplayOrder;
        Oidc = new OidcProviderConfig
        {
            Issuer = oidc.Issuer.Trim(),
            AuthorizationUrl = oidc.AuthorizationUrl,
            TokenUrl = oidc.TokenUrl,
            JwksUrl = oidc.JwksUrl,
            UserInfoUrl = string.IsNullOrWhiteSpace(oidc.UserInfoUrl) ? null : oidc.UserInfoUrl,
            ClientId = oidc.ClientId.Trim(),
            ClientAuthMethod = oidc.ClientAuthMethod,
            Scopes = string.Join(' ', scopes.Distinct(StringComparer.Ordinal)),
            UsernameClaim = oidc.UsernameClaim.Trim(),
        };
        ProtectedClientSecret = protectedSecret ?? ProtectedClientSecret;
        UpdatedAt = now;
        return Result.Success();
    }
}

/// <summary>A local user's account at an external provider (Keycloak's federated identity).</summary>
public sealed class FederatedIdentity
{
    private FederatedIdentity()
    {
    }

    public FederatedIdentity(RealmScope scope, Guid userId, string alias, string subject, string? username, DateTimeOffset now)
    {
        Id = Guid.NewGuid();
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        UserId = userId;
        Alias = alias;
        Subject = subject;
        Username = username is { Length: > 254 } ? username[..254] : username;
        CreatedAt = now;
    }

    public Guid Id { get; private set; }

    public Guid TenantId { get; private set; }

    public Guid RealmId { get; private set; }

    public Guid UserId { get; private set; }

    public string Alias { get; private set; } = string.Empty;

    /// <summary>The provider's <c>sub</c> for the user.</summary>
    public string Subject { get; private set; } = string.Empty;

    public string? Username { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }
}
