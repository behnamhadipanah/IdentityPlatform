using System.Text.RegularExpressions;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Clients.Domain;

public enum ClientType
{
    Public,
    Confidential,
}

/// <summary>SAML service provider settings of a client (stored as jsonb).</summary>
public sealed class SamlClientConfig
{
    public string NameIdFormat { get; set; } = SamlNameIdFormats.Username;

    public bool SignResponse { get; set; } = true;

    public bool SignAssertions { get; set; } = true;

    public bool RequireSignedRequests { get; set; }

    /// <summary>The SP's signing certificate, base64 DER.</summary>
    public string? SigningCertificate { get; set; }

    public string? SingleLogoutUrl { get; set; }
}

public sealed partial class Client : RealmScopedEntity
{
    [GeneratedRegex("^[A-Za-z0-9._:-]{1,100}$")]
    private static partial Regex ClientIdPattern();

    /// <summary>SAML entity ids are URIs: printable ASCII without spaces, quotes, angle brackets or backslashes.</summary>
    [GeneratedRegex("^[\\x21\\x23-\\x3B\\x3D\\x3F-\\x5B\\x5D-\\x7E]{1,100}$")]
    private static partial Regex EntityIdPattern();

    [GeneratedRegex("^[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,100}$")]
    private static partial Regex ScopePattern();

    [GeneratedRegex("^[A-Za-z][A-Za-z0-9_.-]{0,99}$")]
    private static partial Regex ClaimNamePattern();

    /// <summary>Claims the platform sets itself. A user attribute can never replace one of them.</summary>
    public static readonly IReadOnlySet<string> ReservedClaims = new HashSet<string>(StringComparer.Ordinal)
    {
        "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "typ", "cnf", "nonce", "at_hash", "c_hash",
        "auth_time", "amr", "acr", "azp", "sid", "client_id", "scope", "roles", "resource_access", "authorization", "groups", "tenant", "realm",
        "preferred_username", "name", "given_name", "family_name", "email", "email_verified",
    };

    private Client()
    {
    }

    public string ClientId { get; private set; } = default!;

    /// <summary><see cref="ClientProtocols.OpenIdConnect"/> or <see cref="ClientProtocols.Saml"/>. Fixed at registration.</summary>
    public string Protocol { get; private set; } = ClientProtocols.OpenIdConnect;

    /// <summary>SAML settings; set only for SAML clients.</summary>
    public SamlClientConfig? Saml { get; private set; }
    public string DisplayName { get; private set; } = default!;
    public ClientType Type { get; private set; }
    public List<string> RedirectUris { get; private set; } = [];
    public List<string> PostLogoutRedirectUris { get; private set; } = [];
    public List<string> AllowedGrantTypes { get; private set; } = [];
    public List<string> AllowedScopes { get; private set; } = [];
    public List<string> AllowedOrigins { get; private set; } = [];

    /// <summary>Audiences put in access tokens. Defaults to the client id when empty.</summary>
    public List<string> Audiences { get; private set; } = [];

    /// <summary>
    /// User attribute keys copied into this client's access and ID tokens as claims of the same name
    /// (like a Keycloak "user attribute" mapper). A user without the attribute gets no claim.
    /// </summary>
    public List<string> UserAttributeClaims { get; private set; } = [];

    /// <summary>
    /// When set, the platform user id is also put in this claim of the client's access and ID tokens
    /// (like a Keycloak "user property id" mapper), for applications that keep the provider id under their own name.
    /// </summary>
    public string? UserIdClaim { get; private set; }

    /// <summary>SHA-256 of the secret. The raw secret is shown once and never stored.</summary>
    public byte[]? SecretHash { get; private set; }
    public DateTimeOffset? SecretRotatedAt { get; private set; }
    public bool Enabled { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset UpdatedAt { get; private set; }

    public sealed record Settings(
        string? DisplayName,
        IReadOnlyList<string>? RedirectUris,
        IReadOnlyList<string>? PostLogoutRedirectUris,
        IReadOnlyList<string>? AllowedGrantTypes,
        IReadOnlyList<string>? AllowedScopes,
        IReadOnlyList<string>? AllowedOrigins,
        IReadOnlyList<string>? Audiences,
        IReadOnlyList<string>? UserAttributeClaims = null,
        string? UserIdClaim = null,
        SamlClientConfig? Saml = null);

    public static Result<Client> Register(
        RealmScope scope, string? clientId, ClientType type, Settings settings, DateTimeOffset now, string protocol = ClientProtocols.OpenIdConnect)
    {
        var saml = protocol == ClientProtocols.Saml;
        if (!saml && protocol != ClientProtocols.OpenIdConnect)
        {
            return Error.Validation("client.protocol.invalid", "protocol must be openid-connect or saml.");
        }

        if (saml ? clientId is null || !EntityIdPattern().IsMatch(clientId) : clientId is null || !ClientIdPattern().IsMatch(clientId))
        {
            return saml
                ? Error.Validation("client.client_id.invalid", "A SAML clientId is the SP entity id: 1-100 printable characters without spaces, quotes, '<', '>' or '\\'.")
                : Error.Validation("client.client_id.invalid", "clientId must be 1-100 characters of letters, digits, '.', '_', ':' or '-'.");
        }

        var client = new Client
        {
            TenantId = scope.TenantId,
            RealmId = scope.RealmId,
            ClientId = clientId,
            Protocol = protocol,
            // A SAML service provider never authenticates to the token endpoint: no secret, no grants.
            Type = saml ? ClientType.Public : type,
            Enabled = true,
            CreatedAt = now,
            AllowedGrantTypes = saml ? [] : [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            AllowedScopes = saml ? [] : ["openid", "profile", "email"],
            Saml = saml ? new SamlClientConfig() : null,
        };
        var applied = client.Apply(settings with { DisplayName = settings.DisplayName ?? clientId }, now);
        return applied.IsFailure ? applied.Error! : client;
    }

    public Result Apply(Settings settings, DateTimeOffset now)
    {
        var displayName = DisplayName;
        if (settings.DisplayName is not null)
        {
            var name = Text.Required(settings.DisplayName, "displayName");
            if (name.IsFailure)
            {
                return name.Error!;
            }

            displayName = name.Value;
        }

        var redirects = settings.RedirectUris?.ToList() ?? RedirectUris;
        var postLogout = settings.PostLogoutRedirectUris?.ToList() ?? PostLogoutRedirectUris;
        foreach (var uri in redirects.Concat(postLogout))
        {
            var valid = ValidateRedirectUri(uri);
            if (valid.IsFailure)
            {
                return valid;
            }
        }

        var grants = settings.AllowedGrantTypes?.Distinct(StringComparer.Ordinal).ToList() ?? AllowedGrantTypes;
        var samlConfig = Saml;
        if (Protocol == ClientProtocols.Saml)
        {
            if (grants.Count > 0)
            {
                return Error.Validation("client.saml.grants", "SAML clients have no OAuth grants.");
            }

            if (redirects.Count == 0)
            {
                return Error.Validation("client.redirect_uris.required", "A SAML client needs at least one assertion consumer service URL (redirectUris).");
            }

            var checkedSaml = ValidateSaml(settings.Saml ?? Saml ?? new SamlClientConfig());
            if (checkedSaml.IsFailure)
            {
                return checkedSaml.Error!;
            }

            samlConfig = checkedSaml.Value;
        }

        foreach (var grant in grants)
        {
            if (!GrantTypes.Supported.Contains(grant))
            {
                return Error.Validation("client.grant.unsupported", $"Grant type '{grant}' is not supported. Implicit and password grants are not allowed.");
            }
        }

        if (Type == ClientType.Public && grants.Contains(GrantTypes.ClientCredentials))
        {
            return Error.Validation("client.grant.public_client_credentials", "Public clients cannot use client_credentials.");
        }

        if (grants.Contains(GrantTypes.AuthorizationCode) && redirects.Count == 0)
        {
            return Error.Validation("client.redirect_uris.required", "authorization_code clients need at least one redirect URI.");
        }

        var scopes = settings.AllowedScopes?.Distinct(StringComparer.Ordinal).ToList() ?? AllowedScopes;
        if (scopes.Any(s => !ScopePattern().IsMatch(s)))
        {
            return Error.Validation("client.scope.invalid", "Scopes must be printable ASCII without spaces, quotes or backslashes.");
        }

        var origins = settings.AllowedOrigins?.Distinct(StringComparer.Ordinal).ToList() ?? AllowedOrigins;
        foreach (var origin in origins)
        {
            if (!Uri.TryCreate(origin, UriKind.Absolute, out var parsed) || parsed.GetLeftPart(UriPartial.Authority) != origin)
            {
                return Error.Validation("client.origin.invalid", $"Origin '{origin}' must be scheme://host[:port] without a path.");
            }
        }

        var audiences = settings.Audiences?.Distinct(StringComparer.Ordinal).ToList() ?? Audiences;
        if (audiences.Any(a => string.IsNullOrWhiteSpace(a) || a.Length > 200))
        {
            return Error.Validation("client.audience.invalid", "Audiences must be non-empty and at most 200 characters.");
        }

        var attributeClaims = settings.UserAttributeClaims?.Distinct(StringComparer.Ordinal).ToList() ?? UserAttributeClaims;
        if (attributeClaims.Count > 20)
        {
            return Error.Validation("client.user_attribute_claims.too_many", "At most 20 user attribute claims.");
        }

        foreach (var claim in attributeClaims)
        {
            if (claim is null || !ClaimNamePattern().IsMatch(claim))
            {
                return Error.Validation("client.user_attribute_claims.invalid", $"User attribute claim '{claim}' must start with a letter and use only letters, digits, '_', '.' or '-' (at most 100).");
            }

            if (ReservedClaims.Contains(claim))
            {
                return Error.Validation("client.user_attribute_claims.reserved", $"'{claim}' is set by the platform and cannot come from a user attribute.");
            }
        }

        var userIdClaim = UserIdClaim;
        if (settings.UserIdClaim is not null)
        {
            userIdClaim = settings.UserIdClaim.Length == 0 ? null : settings.UserIdClaim;
        }

        if (userIdClaim is not null)
        {
            if (!ClaimNamePattern().IsMatch(userIdClaim) || ReservedClaims.Contains(userIdClaim))
            {
                return Error.Validation("client.user_id_claim.invalid", $"userIdClaim '{userIdClaim}' must be a claim name the platform does not set itself.");
            }

            if (attributeClaims.Contains(userIdClaim))
            {
                return Error.Validation("client.user_id_claim.conflict", $"'{userIdClaim}' cannot be both the user id claim and a user attribute claim.");
            }
        }

        DisplayName = displayName;
        RedirectUris = redirects.Distinct(StringComparer.Ordinal).ToList();
        PostLogoutRedirectUris = postLogout.Distinct(StringComparer.Ordinal).ToList();
        AllowedGrantTypes = grants;
        AllowedScopes = scopes;
        AllowedOrigins = origins;
        Audiences = audiences;
        UserAttributeClaims = attributeClaims;
        UserIdClaim = userIdClaim;
        Saml = samlConfig;
        UpdatedAt = now;
        return Result.Success();
    }

    private static Result<SamlClientConfig> ValidateSaml(SamlClientConfig config)
    {
        if (!SamlNameIdFormats.Urns.ContainsKey(config.NameIdFormat ?? string.Empty))
        {
            return Error.Validation("client.saml.name_id_format", $"nameIdFormat must be one of: {string.Join(", ", SamlNameIdFormats.Urns.Keys)}.");
        }

        if (!config.SignResponse && !config.SignAssertions)
        {
            return Error.Validation("client.saml.unsigned", "Sign the response, the assertion or both.");
        }

        string? certificate = null;
        if (!string.IsNullOrWhiteSpace(config.SigningCertificate))
        {
            var text = config.SigningCertificate.Replace("-----BEGIN CERTIFICATE-----", string.Empty, StringComparison.Ordinal)
                .Replace("-----END CERTIFICATE-----", string.Empty, StringComparison.Ordinal);
            text = string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
            try
            {
                using var parsed = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(Convert.FromBase64String(text));
                using var rsa = System.Security.Cryptography.X509Certificates.RSACertificateExtensions.GetRSAPublicKey(parsed);
                if (rsa is null)
                {
                    return Error.Validation("client.saml.certificate", "signingCertificate must hold an RSA key.");
                }
            }
            catch (Exception exception) when (exception is FormatException or System.Security.Cryptography.CryptographicException)
            {
                return Error.Validation("client.saml.certificate", "signingCertificate must be a PEM or base64 DER X.509 certificate.");
            }

            certificate = text;
        }

        if (config.RequireSignedRequests && certificate is null)
        {
            return Error.Validation("client.saml.certificate_required", "requireSignedRequests needs the SP's signingCertificate.");
        }

        var logoutUrl = string.IsNullOrWhiteSpace(config.SingleLogoutUrl) ? null : config.SingleLogoutUrl.Trim();
        if (logoutUrl is not null && ValidateRedirectUri(logoutUrl).IsFailure)
        {
            return Error.Validation("client.saml.single_logout_url", "singleLogoutUrl must be an absolute https URL (http only for loopback).");
        }

        return new SamlClientConfig
        {
            NameIdFormat = config.NameIdFormat!,
            SignResponse = config.SignResponse,
            SignAssertions = config.SignAssertions,
            RequireSignedRequests = config.RequireSignedRequests,
            SigningCertificate = certificate,
            SingleLogoutUrl = logoutUrl,
        };
    }

    /// <summary>
    /// Redirect URIs must be absolute, have no fragment and no wildcard. HTTPS is required except for loopback
    /// hosts; private-use schemes (com.example.app:/callback) are allowed for native apps (RFC 8252).
    /// </summary>
    public static Result ValidateRedirectUri(string? uri)
    {
        if (string.IsNullOrWhiteSpace(uri) || uri.Length > 2000 || uri.Contains('*', StringComparison.Ordinal)
            || !Uri.TryCreate(uri, UriKind.Absolute, out var parsed) || !string.IsNullOrEmpty(parsed.Fragment) || uri.Contains('#', StringComparison.Ordinal))
        {
            return Error.Validation("client.redirect_uri.invalid", $"Redirect URI '{uri}' must be absolute, without wildcards or fragments.");
        }

        var scheme = parsed.Scheme;
        if (scheme == Uri.UriSchemeHttps)
        {
            return Result.Success();
        }

        if (scheme == Uri.UriSchemeHttp)
        {
            return parsed.IsLoopback
                ? Result.Success()
                : Error.Validation("client.redirect_uri.insecure", $"Redirect URI '{uri}' must use https (http is allowed only for loopback).");
        }

        // Private-use URI scheme for native apps must contain a dot (reverse domain name).
        return scheme.Contains('.', StringComparison.Ordinal) && scheme is not ("javascript" or "data" or "file")
            ? Result.Success()
            : Error.Validation("client.redirect_uri.scheme", $"Redirect URI '{uri}' uses a scheme that is not allowed.");
    }

    public void SetSecretHash(byte[] hash, DateTimeOffset now)
    {
        SecretHash = hash;
        SecretRotatedAt = now;
        UpdatedAt = now;
    }

    public void SetEnabled(bool enabled, DateTimeOffset now)
    {
        Enabled = enabled;
        UpdatedAt = now;
    }

    public ClientDescriptor ToDescriptor() => new(
        Id, ClientId, DisplayName, Type == ClientType.Confidential, Enabled, RedirectUris, PostLogoutRedirectUris,
        AllowedGrantTypes, AllowedScopes, AllowedOrigins, Audiences.Count == 0 ? [ClientId] : Audiences,
        UserAttributeClaims, UserIdClaim, Protocol,
        Saml is null ? null : new SamlClientSettings(Saml.NameIdFormat, Saml.SignResponse, Saml.SignAssertions, Saml.RequireSignedRequests, Saml.SigningCertificate, Saml.SingleLogoutUrl));
}
