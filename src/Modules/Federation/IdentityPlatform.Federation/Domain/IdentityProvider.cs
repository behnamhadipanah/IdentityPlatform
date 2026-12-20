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

/// <summary>
/// An external SAML 2.0 identity provider. The realm is the service provider: its entity ID is the realm issuer and
/// its ACS URL the broker endpoint. Several signing certificates can be kept at once, so a rollover at the provider
/// does not break sign-ins; with <see cref="MetadataUrl"/> set they are refreshed from the provider's metadata.
/// </summary>
public sealed class SamlProviderConfig
{
    public const int MaxCertificates = 10;

    public static readonly IReadOnlyDictionary<string, string> NameIdFormats = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["unspecified"] = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        ["email"] = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        ["persistent"] = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        ["transient"] = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
    };

    /// <summary>The provider's entity ID: the Issuer of its responses and assertions.</summary>
    public string EntityId { get; set; } = string.Empty;

    /// <summary>Single sign-on URL for the HTTP-Redirect binding.</summary>
    public string SingleSignOnUrl { get; set; } = string.Empty;

    /// <summary>The provider's signing certificates, base64 DER. Any of them may sign.</summary>
    public List<string> SigningCertificates { get; set; } = [];

    /// <summary>Optional metadata URL, read again when no stored certificate verifies a response.</summary>
    public string? MetadataUrl { get; set; }

    public DateTimeOffset? MetadataRefreshedAt { get; set; }

    /// <summary>NameID format asked for in the AuthnRequest (key of <see cref="NameIdFormats"/>).</summary>
    public string NameIdFormat { get; set; } = "unspecified";

    /// <summary>Refuse responses whose assertion is not signed itself (a signed response alone is not enough).</summary>
    public bool WantAssertionsSigned { get; set; } = true;

    /// <summary>Attribute that identifies the user at the provider. Empty: the NameID.</summary>
    public string? PrincipalAttribute { get; set; }

    /// <summary>Attribute that becomes the username of a new user. Empty: the NameID.</summary>
    public string? UsernameAttribute { get; set; }

    public string EmailAttribute { get; set; } = "email";

    public string FirstNameAttribute { get; set; } = "firstName";

    public string LastNameAttribute { get; set; } = "lastName";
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

    /// <summary>Set for SAML providers only.</summary>
    public SamlProviderConfig? Saml { get; private set; }

    /// <summary>The OIDC client secret, encrypted with Data Protection. Never returned by the API.</summary>
    public string? ProtectedClientSecret { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset UpdatedAt { get; private set; }

    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,49}$")]
    private static partial Regex AliasPattern();

    /// <summary>Settings of either type: <see cref="Oidc"/> for OpenID Connect providers, <see cref="Saml"/> for SAML ones.</summary>
    public sealed record Settings(
        string DisplayName, bool Enabled, bool HideOnLogin, bool TrustEmail, string SyncMode, int DisplayOrder, OidcProviderConfig? Oidc,
        SamlProviderConfig? Saml = null);

    public static Result<IdentityProvider> Create(
        RealmScope scope, string? alias, Settings settings, string? protectedSecret, DateTimeOffset now, string type = IdentityProviderTypes.Oidc)
    {
        if (type is not (IdentityProviderTypes.Oidc or IdentityProviderTypes.Saml))
        {
            return Error.Validation("identity_provider.type.invalid", "type must be oidc or saml.");
        }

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
            Type = type,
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

        if (Type == IdentityProviderTypes.Saml)
        {
            if (settings.Saml is not { } saml)
            {
                return Error.Validation("identity_provider.saml.required", "saml settings are required.");
            }

            var checkedSaml = ValidateSaml(saml);
            if (checkedSaml.IsFailure)
            {
                return checkedSaml;
            }

            ApplyCommon(settings, displayName, now);
            Saml = saml;
            return Result.Success();
        }

        if (settings.Oidc is not { } oidc)
        {
            return Error.Validation("identity_provider.oidc.required", "oidc settings are required.");
        }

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

        ApplyCommon(settings, displayName, now);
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
        return Result.Success();
    }

    /// <summary>Replaces the provider's signing certificates after its metadata was read again.</summary>
    public void RefreshSamlCertificates(IReadOnlyList<string> certificates, DateTimeOffset now)
    {
        if (Saml is null)
        {
            return;
        }

        // A new object, so EF Core sees the jsonb value change.
        Saml = new SamlProviderConfig
        {
            EntityId = Saml.EntityId,
            SingleSignOnUrl = Saml.SingleSignOnUrl,
            SigningCertificates = certificates.Count > 0 ? certificates.Take(SamlProviderConfig.MaxCertificates).ToList() : Saml.SigningCertificates,
            MetadataUrl = Saml.MetadataUrl,
            MetadataRefreshedAt = now,
            NameIdFormat = Saml.NameIdFormat,
            WantAssertionsSigned = Saml.WantAssertionsSigned,
            PrincipalAttribute = Saml.PrincipalAttribute,
            UsernameAttribute = Saml.UsernameAttribute,
            EmailAttribute = Saml.EmailAttribute,
            FirstNameAttribute = Saml.FirstNameAttribute,
            LastNameAttribute = Saml.LastNameAttribute,
        };
        UpdatedAt = now;
    }

    private void ApplyCommon(Settings settings, string displayName, DateTimeOffset now)
    {
        DisplayName = displayName;
        Enabled = settings.Enabled;
        HideOnLogin = settings.HideOnLogin;
        TrustEmail = settings.TrustEmail;
        SyncMode = settings.SyncMode;
        DisplayOrder = settings.DisplayOrder;
        UpdatedAt = now;
    }

    /// <summary>Checks SAML settings. URLs are checked by the service (https rules); certificates here.</summary>
    internal static Result ValidateSaml(SamlProviderConfig saml)
    {
        if (string.IsNullOrWhiteSpace(saml.EntityId) || saml.EntityId.Length > 500)
        {
            return Error.Validation("identity_provider.entity_id.invalid", "entityId is required (at most 500 characters).");
        }

        if (!SamlProviderConfig.NameIdFormats.ContainsKey(saml.NameIdFormat))
        {
            return Error.Validation("identity_provider.name_id_format.invalid", $"nameIdFormat must be one of: {string.Join(", ", SamlProviderConfig.NameIdFormats.Keys)}.");
        }

        if (saml.SigningCertificates.Count is 0 or > SamlProviderConfig.MaxCertificates)
        {
            return Error.Validation("identity_provider.signing_certificates.invalid", $"Give 1-{SamlProviderConfig.MaxCertificates} signing certificates of the provider.");
        }

        foreach (var certificate in saml.SigningCertificates)
        {
            using var parsed = IdentityPlatform.BuildingBlocks.Saml.ParseCertificate(certificate);
            using var key = parsed is null ? null : System.Security.Cryptography.X509Certificates.RSACertificateExtensions.GetRSAPublicKey(parsed);
            if (key is null)
            {
                return Error.Validation("identity_provider.signing_certificates.invalid", "Each signing certificate must be a PEM or base64 DER X.509 certificate with an RSA key.");
            }
        }

        foreach (var (name, value) in new[]
        {
            ("principalAttribute", saml.PrincipalAttribute), ("usernameAttribute", saml.UsernameAttribute), ("emailAttribute", saml.EmailAttribute),
            ("firstNameAttribute", saml.FirstNameAttribute), ("lastNameAttribute", saml.LastNameAttribute),
        })
        {
            if (value is { Length: > 200 })
            {
                return Error.Validation($"identity_provider.{name}.invalid", $"{name} must be at most 200 characters.");
            }
        }

        return Result.Success();
    }
}

/// <summary>
/// A SAML assertion ID that was already accepted, kept until the assertion expires. Only the SHA-256 of the alias and
/// ID is stored; the unique index turns a replayed assertion into a conflict.
/// </summary>
public sealed class SamlAssertionReplay
{
    private SamlAssertionReplay()
    {
    }

    public SamlAssertionReplay(RealmScope scope, byte[] assertionHash, DateTimeOffset expiresAt)
    {
        Id = Guid.NewGuid();
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        AssertionHash = assertionHash;
        ExpiresAt = expiresAt;
    }

    public Guid Id { get; private set; }

    public Guid TenantId { get; private set; }

    public Guid RealmId { get; private set; }

    public byte[] AssertionHash { get; private set; } = default!;

    public DateTimeOffset ExpiresAt { get; private set; }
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
