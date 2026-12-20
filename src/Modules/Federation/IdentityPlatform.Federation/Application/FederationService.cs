using System.Net.Http.Json;
using System.Text.Json;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.Federation.Domain;
using IdentityPlatform.Federation.Infrastructure;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Federation.Application;

public sealed class FederationOptions
{
    public const string Section = "Federation";

    /// <summary>Allows http:// provider URLs on any host (local development). Otherwise http is allowed only for loopback.</summary>
    public bool AllowHttp { get; set; }

    public int TimeoutSeconds { get; set; } = 10;
}

public sealed record OidcSettingsInput(
    string? Issuer, string? AuthorizationUrl, string? TokenUrl, string? JwksUrl, string? UserInfoUrl, string? ClientId, string? ClientSecret,
    string? ClientAuthMethod, string? Scopes, string? UsernameClaim);

/// <summary>Create (alias required) or replace (alias ignored) an identity provider. A null clientSecret keeps the stored one.</summary>
public sealed record IdentityProviderInput(
    string? Alias, string? DisplayName, bool? Enabled, bool? HideOnLogin, bool? TrustEmail, string? SyncMode, int? DisplayOrder, OidcSettingsInput? Oidc);

public sealed record OidcSettingsDto(
    string Issuer, string AuthorizationUrl, string TokenUrl, string JwksUrl, string? UserInfoUrl, string ClientId, string ClientAuthMethod,
    string Scopes, string UsernameClaim, bool HasClientSecret);

/// <summary><see cref="RedirectUri"/> is the callback to register at the external provider.</summary>
public sealed record IdentityProviderDto(
    Guid Id, string Alias, string DisplayName, string Type, bool Enabled, bool HideOnLogin, bool TrustEmail, string SyncMode, int DisplayOrder,
    string RedirectUri, OidcSettingsDto Oidc, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

public sealed record DiscoveryRequest(string? Issuer);

public sealed record DiscoveredOidcSettings(string Issuer, string AuthorizationUrl, string TokenUrl, string JwksUrl, string? UserInfoUrl);

public sealed record FederatedIdentityDto(string Alias, string? DisplayName, string Subject, string? Username, DateTimeOffset CreatedAt);

/// <summary>Identity provider administration and the links between local users and external accounts.</summary>
public sealed class FederationService(
    FederationDbContext db, IDataProtectionProvider dataProtection, IRealmDirectory realms, IUserDirectory users, IAuditLog audit, IClock clock,
    IHttpClientFactory httpClients, IOptions<FederationOptions> options) : IFederatedIdentityStore
{
    public const string HttpClientName = "federation";
    private const string SecretPurpose = "IdentityPlatform.Federation.ClientSecret.v1";

    internal static IDataProtector SecretProtector(IDataProtectionProvider provider) => provider.CreateProtector(SecretPurpose);

    /// <summary>The broker callback URL of a provider: {issuer}/broker/{alias}/endpoint (as in Keycloak).</summary>
    public static string RedirectUriFor(string issuer, string alias) => $"{issuer}/broker/{alias}/endpoint";

    public async Task<IReadOnlyList<IdentityProviderDto>> ListAsync(RealmScope scope, CancellationToken ct)
    {
        var issuer = await IssuerAsync(scope, ct);
        var providers = await Scoped(scope).AsNoTracking().OrderBy(p => p.DisplayOrder).ThenBy(p => p.Alias).ToListAsync(ct);
        return providers.Select(p => ToDto(p, issuer)).ToList();
    }

    public async Task<Result<IdentityProviderDto>> GetAsync(RealmScope scope, string alias, CancellationToken ct) =>
        await Scoped(scope).AsNoTracking().FirstOrDefaultAsync(p => p.Alias == alias, ct) is { } provider
            ? ToDto(provider, await IssuerAsync(scope, ct))
            : NotFound;

    public async Task<Result<IdentityProviderDto>> CreateAsync(RealmScope scope, IdentityProviderInput input, CancellationToken ct)
    {
        var settings = ToSettings(input, null);
        if (settings.IsFailure)
        {
            return settings.Error!;
        }

        if (string.IsNullOrEmpty(input.Oidc?.ClientSecret))
        {
            return Error.Validation("identity_provider.client_secret.required", "clientSecret is required.");
        }

        var secret = ProtectSecret(input.Oidc.ClientSecret);
        if (secret.IsFailure)
        {
            return secret.Error!;
        }

        var created = IdentityProvider.Create(scope, input.Alias?.Trim(), settings.Value, secret.Value, clock.UtcNow);
        if (created.IsFailure)
        {
            return created.Error!;
        }

        if (await Scoped(scope).AnyAsync(p => p.Alias == created.Value.Alias, ct))
        {
            return Error.Conflict("identity_provider.alias.taken", "An identity provider with this alias already exists.");
        }

        if (await Scoped(scope).CountAsync(ct) >= IdentityProvider.MaxPerRealm)
        {
            return Error.Validation("identity_provider.limit", $"A realm can have at most {IdentityProvider.MaxPerRealm} identity providers.");
        }

        db.IdentityProviders.Add(created.Value);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("identity_provider.created", AuditOutcome.Success, scope.TenantId, scope.RealmId, "identity_provider", created.Value.Alias), ct);
        return ToDto(created.Value, await IssuerAsync(scope, ct));
    }

    public async Task<Result<IdentityProviderDto>> UpdateAsync(RealmScope scope, string alias, IdentityProviderInput input, CancellationToken ct)
    {
        var provider = await Scoped(scope).FirstOrDefaultAsync(p => p.Alias == alias, ct);
        if (provider is null)
        {
            return NotFound;
        }

        var settings = ToSettings(input, provider);
        if (settings.IsFailure)
        {
            return settings.Error!;
        }

        string? secret = null;
        if (!string.IsNullOrEmpty(input.Oidc?.ClientSecret))
        {
            var protectedSecret = ProtectSecret(input.Oidc.ClientSecret);
            if (protectedSecret.IsFailure)
            {
                return protectedSecret.Error!;
            }

            secret = protectedSecret.Value;
        }

        var applied = provider.Apply(settings.Value, secret, clock.UtcNow);
        if (applied.IsFailure)
        {
            return applied.Error!;
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("identity_provider.updated", AuditOutcome.Success, scope.TenantId, scope.RealmId, "identity_provider", alias), ct);
        return ToDto(provider, await IssuerAsync(scope, ct));
    }

    /// <summary>Deletes the provider and every link to it.</summary>
    public async Task<Result> DeleteAsync(RealmScope scope, string alias, CancellationToken ct)
    {
        var deleted = await Scoped(scope).Where(p => p.Alias == alias).ExecuteDeleteAsync(ct);
        if (deleted == 0)
        {
            return NotFound;
        }

        await db.FederatedIdentities.Where(f => f.TenantId == scope.TenantId && f.RealmId == scope.RealmId && f.Alias == alias).ExecuteDeleteAsync(ct);
        await audit.RecordAsync(new AuditEntry("identity_provider.deleted", AuditOutcome.Success, scope.TenantId, scope.RealmId, "identity_provider", alias), ct);
        return Result.Success();
    }

    /// <summary>Reads {issuer}/.well-known/openid-configuration so an administrator does not type the endpoints.</summary>
    public async Task<Result<DiscoveredOidcSettings>> DiscoverAsync(DiscoveryRequest request, CancellationToken ct)
    {
        var issuer = request.Issuer?.Trim().TrimEnd('/');
        var issuerCheck = CheckUrl("issuer", issuer, required: true);
        if (issuerCheck.IsFailure)
        {
            return issuerCheck.Error!;
        }

        JsonElement document;
        try
        {
            using var http = Http();
            using var response = await http.GetAsync($"{issuer}/.well-known/openid-configuration", ct);
            if (!response.IsSuccessStatusCode)
            {
                return Error.Validation("identity_provider.discovery.failed", $"The discovery document returned HTTP {(int)response.StatusCode}.");
            }

            document = await response.Content.ReadFromJsonAsync<JsonElement>(ct);
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or JsonException or NotSupportedException)
        {
            return Error.Validation("identity_provider.discovery.failed", "The discovery document could not be read.");
        }

        string? Read(string name) => document.ValueKind == JsonValueKind.Object && document.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

        // OpenID Connect Discovery 1.0, section 4.3: the issuer in the document must equal the one it was fetched for.
        if (Read("issuer")?.TrimEnd('/') != issuer)
        {
            return Error.Validation("identity_provider.discovery.issuer_mismatch", "The discovery document names a different issuer.");
        }

        var discovered = new DiscoveredOidcSettings(Read("issuer")!, Read("authorization_endpoint") ?? string.Empty, Read("token_endpoint") ?? string.Empty,
            Read("jwks_uri") ?? string.Empty, Read("userinfo_endpoint"));
        foreach (var (name, value, required) in new[]
        {
            ("authorization_endpoint", discovered.AuthorizationUrl, true), ("token_endpoint", discovered.TokenUrl, true),
            ("jwks_uri", discovered.JwksUrl, true), ("userinfo_endpoint", discovered.UserInfoUrl, false),
        })
        {
            var check = CheckUrl(name, value, required);
            if (check.IsFailure)
            {
                return check.Error!;
            }
        }

        return discovered;
    }

    public async Task<Result<IReadOnlyList<FederatedIdentityDto>>> ListUserLinksAsync(RealmScope scope, Guid userId, CancellationToken ct)
    {
        if (!await users.ExistsAsync(scope, userId, ct))
        {
            return Error.NotFound("user.not_found", "User not found.");
        }

        var names = await Scoped(scope).AsNoTracking().ToDictionaryAsync(p => p.Alias, p => p.DisplayName, ct);
        var links = await ListAsync(scope, userId, ct);
        return links.Select(l => new FederatedIdentityDto(l.Alias, names.GetValueOrDefault(l.Alias), l.Subject, l.Username, l.CreatedAt)).ToList();
    }

    public async Task<Guid?> FindUserAsync(RealmScope scope, string alias, string subject, CancellationToken ct) =>
        await Links(scope).Where(f => f.Alias == alias && f.Subject == subject).Select(f => (Guid?)f.UserId).FirstOrDefaultAsync(ct);

    public async Task<Result> LinkAsync(RealmScope scope, Guid userId, ExternalIdentity identity, CancellationToken ct)
    {
        if (await Links(scope).AnyAsync(f => f.Alias == identity.Alias && (f.Subject == identity.Subject || f.UserId == userId), ct))
        {
            return Error.Conflict("federation.already_linked", "This account is already linked.");
        }

        db.FederatedIdentities.Add(new FederatedIdentity(scope, userId, identity.Alias, identity.Subject, identity.Username ?? identity.Email, clock.UtcNow));
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            return Error.Conflict("federation.already_linked", "This account is already linked.");
        }

        await audit.RecordAsync(new AuditEntry("user.federated_identity_linked", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(),
            new Dictionary<string, string?> { ["identityProvider"] = identity.Alias }), ct);
        return Result.Success();
    }

    public async Task<IReadOnlyList<FederatedLink>> ListAsync(RealmScope scope, Guid userId, CancellationToken ct) =>
        await Links(scope).AsNoTracking().Where(f => f.UserId == userId).OrderBy(f => f.Alias)
            .Select(f => new FederatedLink(f.Alias, f.Subject, f.Username, f.CreatedAt)).ToListAsync(ct);

    public async Task<Result> UnlinkAsync(RealmScope scope, Guid userId, string alias, CancellationToken ct)
    {
        var deleted = await Links(scope).Where(f => f.UserId == userId && f.Alias == alias).ExecuteDeleteAsync(ct);
        if (deleted == 0)
        {
            return Error.NotFound("federation.link_not_found", "The user has no link to this identity provider.");
        }

        await audit.RecordAsync(new AuditEntry("user.federated_identity_unlinked", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(),
            new Dictionary<string, string?> { ["identityProvider"] = alias }), ct);
        return Result.Success();
    }

    internal HttpClient Http()
    {
        var http = httpClients.CreateClient(HttpClientName);
        http.Timeout = TimeSpan.FromSeconds(options.Value.TimeoutSeconds);
        http.MaxResponseContentBufferSize = 512 * 1024;
        return http;
    }

    /// <summary>Provider URLs must be absolute https (http only for loopback or with Federation:AllowHttp), without credentials or fragment.</summary>
    internal Result CheckUrl(string name, string? value, bool required)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return required ? Error.Validation($"identity_provider.{name}.invalid", $"{name} is required.") : Result.Success();
        }

        if (value.Length > 2000 || !Uri.TryCreate(value, UriKind.Absolute, out var url) || url.Scheme is not ("https" or "http")
            || !string.IsNullOrEmpty(url.UserInfo) || !string.IsNullOrEmpty(url.Fragment))
        {
            return Error.Validation($"identity_provider.{name}.invalid", $"{name} must be an absolute https URL without credentials or fragment.");
        }

        return url.Scheme == "http" && !url.IsLoopback && !options.Value.AllowHttp
            ? Error.Validation($"identity_provider.{name}.insecure", $"{name} must use https (http is allowed only for loopback, or with Federation:AllowHttp).")
            : Result.Success();
    }

    private static readonly Error NotFound = Error.NotFound("identity_provider.not_found", "Identity provider not found.");

    private IQueryable<IdentityProvider> Scoped(RealmScope scope) =>
        db.IdentityProviders.Where(p => p.TenantId == scope.TenantId && p.RealmId == scope.RealmId);

    private IQueryable<FederatedIdentity> Links(RealmScope scope) =>
        db.FederatedIdentities.Where(f => f.TenantId == scope.TenantId && f.RealmId == scope.RealmId);

    private Result<IdentityProvider.Settings> ToSettings(IdentityProviderInput input, IdentityProvider? current)
    {
        var oidc = input.Oidc;
        if (oidc is null)
        {
            return Error.Validation("identity_provider.oidc.required", "oidc settings are required.");
        }

        foreach (var (name, value, required) in new[]
        {
            ("authorizationUrl", oidc.AuthorizationUrl, true), ("tokenUrl", oidc.TokenUrl, true), ("jwksUrl", oidc.JwksUrl, true),
            ("userInfoUrl", oidc.UserInfoUrl, false),
        })
        {
            var check = CheckUrl(name, value, required);
            if (check.IsFailure)
            {
                return check.Error!;
            }
        }

        return new IdentityProvider.Settings(
            input.DisplayName ?? current?.DisplayName ?? input.Alias ?? string.Empty,
            input.Enabled ?? current?.Enabled ?? true,
            input.HideOnLogin ?? current?.HideOnLogin ?? false,
            input.TrustEmail ?? current?.TrustEmail ?? false,
            input.SyncMode ?? current?.SyncMode ?? SyncModes.Import,
            input.DisplayOrder ?? current?.DisplayOrder ?? 0,
            new OidcProviderConfig
            {
                Issuer = oidc.Issuer?.Trim() ?? string.Empty,
                AuthorizationUrl = oidc.AuthorizationUrl!.Trim(),
                TokenUrl = oidc.TokenUrl!.Trim(),
                JwksUrl = oidc.JwksUrl!.Trim(),
                UserInfoUrl = oidc.UserInfoUrl?.Trim(),
                ClientId = oidc.ClientId ?? string.Empty,
                ClientAuthMethod = oidc.ClientAuthMethod ?? current?.Oidc.ClientAuthMethod ?? OidcProviderConfig.ClientSecretBasic,
                Scopes = oidc.Scopes ?? current?.Oidc.Scopes ?? "openid profile email",
                UsernameClaim = oidc.UsernameClaim ?? current?.Oidc.UsernameClaim ?? "preferred_username",
            });
    }

    private Result<string> ProtectSecret(string secret) =>
        secret.Length > 1000
            ? Error.Validation("identity_provider.client_secret.invalid", "clientSecret must be at most 1000 characters.")
            : SecretProtector(dataProtection).Protect(secret);

    private async Task<string> IssuerAsync(RealmScope scope, CancellationToken ct) =>
        (await realms.FindAsync(scope, ct))?.Issuer ?? string.Empty;

    private static IdentityProviderDto ToDto(IdentityProvider p, string issuer) => new(
        p.Id, p.Alias, p.DisplayName, p.Type, p.Enabled, p.HideOnLogin, p.TrustEmail, p.SyncMode, p.DisplayOrder, RedirectUriFor(issuer, p.Alias),
        new OidcSettingsDto(p.Oidc.Issuer, p.Oidc.AuthorizationUrl, p.Oidc.TokenUrl, p.Oidc.JwksUrl, p.Oidc.UserInfoUrl, p.Oidc.ClientId,
            p.Oidc.ClientAuthMethod, p.Oidc.Scopes, p.Oidc.UsernameClaim, p.ProtectedClientSecret is not null),
        p.CreatedAt, p.UpdatedAt);
}
