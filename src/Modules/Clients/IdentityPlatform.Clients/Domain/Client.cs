using System.Text.RegularExpressions;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Clients.Domain;

public enum ClientType
{
    Public,
    Confidential,
}

public sealed partial class Client : RealmScopedEntity
{
    [GeneratedRegex("^[A-Za-z0-9._:-]{1,100}$")]
    private static partial Regex ClientIdPattern();

    [GeneratedRegex("^[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,100}$")]
    private static partial Regex ScopePattern();

    private Client()
    {
    }

    public string ClientId { get; private set; } = default!;
    public string DisplayName { get; private set; } = default!;
    public ClientType Type { get; private set; }
    public List<string> RedirectUris { get; private set; } = [];
    public List<string> PostLogoutRedirectUris { get; private set; } = [];
    public List<string> AllowedGrantTypes { get; private set; } = [];
    public List<string> AllowedScopes { get; private set; } = [];
    public List<string> AllowedOrigins { get; private set; } = [];

    /// <summary>Audiences put in access tokens. Defaults to the client id when empty.</summary>
    public List<string> Audiences { get; private set; } = [];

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
        IReadOnlyList<string>? Audiences);

    public static Result<Client> Register(RealmScope scope, string? clientId, ClientType type, Settings settings, DateTimeOffset now)
    {
        if (clientId is null || !ClientIdPattern().IsMatch(clientId))
        {
            return Error.Validation("client.client_id.invalid", "clientId must be 1-100 characters of letters, digits, '.', '_', ':' or '-'.");
        }

        var client = new Client
        {
            TenantId = scope.TenantId,
            RealmId = scope.RealmId,
            ClientId = clientId,
            Type = type,
            Enabled = true,
            CreatedAt = now,
            AllowedGrantTypes = [GrantTypes.AuthorizationCode, GrantTypes.RefreshToken],
            AllowedScopes = ["openid", "profile", "email"],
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

        DisplayName = displayName;
        RedirectUris = redirects.Distinct(StringComparer.Ordinal).ToList();
        PostLogoutRedirectUris = postLogout.Distinct(StringComparer.Ordinal).ToList();
        AllowedGrantTypes = grants;
        AllowedScopes = scopes;
        AllowedOrigins = origins;
        Audiences = audiences;
        UpdatedAt = now;
        return Result.Success();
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
        AllowedGrantTypes, AllowedScopes, AllowedOrigins, Audiences.Count == 0 ? [ClientId] : Audiences);
}
