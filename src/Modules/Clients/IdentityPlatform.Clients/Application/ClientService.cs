using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Clients.Domain;
using IdentityPlatform.Clients.Infrastructure;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Clients.Application;

public sealed record ClientDto(
    Guid Id, string ClientId, string DisplayName, string Type, bool Enabled,
    IReadOnlyList<string> RedirectUris, IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> AllowedGrantTypes, IReadOnlyList<string> AllowedScopes,
    IReadOnlyList<string> AllowedOrigins, IReadOnlyList<string> Audiences,
    IReadOnlyList<string> UserAttributeClaims, string? UserIdClaim,
    DateTimeOffset? SecretRotatedAt, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt,
    string Protocol = ClientProtocols.OpenIdConnect, SamlClientConfig? Saml = null);

/// <summary>Returned only when a secret is created or rotated; the secret is never retrievable again.</summary>
public sealed record ClientWithSecretDto(ClientDto Client, string? ClientSecret);

public sealed record RegisterClientRequest(
    string? ClientId, string? DisplayName, string? Type,
    IReadOnlyList<string>? RedirectUris, IReadOnlyList<string>? PostLogoutRedirectUris,
    IReadOnlyList<string>? AllowedGrantTypes, IReadOnlyList<string>? AllowedScopes,
    IReadOnlyList<string>? AllowedOrigins, IReadOnlyList<string>? Audiences,
    IReadOnlyList<string>? UserAttributeClaims = null, string? UserIdClaim = null,
    string? Protocol = null, SamlClientConfig? Saml = null);

public sealed record UpdateClientRequest(
    string? DisplayName,
    IReadOnlyList<string>? RedirectUris, IReadOnlyList<string>? PostLogoutRedirectUris,
    IReadOnlyList<string>? AllowedGrantTypes, IReadOnlyList<string>? AllowedScopes,
    IReadOnlyList<string>? AllowedOrigins, IReadOnlyList<string>? Audiences,
    IReadOnlyList<string>? UserAttributeClaims = null, string? UserIdClaim = null, SamlClientConfig? Saml = null);

public sealed class ClientService(ClientsDbContext db, IClock clock, IAuditLog audit) : IClientRegistry
{
    private static readonly Error NotFound = Error.NotFound("client.not_found", "Client not found.");

    public async Task<Result<ClientWithSecretDto>> RegisterAsync(RealmScope scope, RegisterClientRequest request, CancellationToken ct)
    {
        if (!Enum.TryParse<ClientType>(request.Type ?? nameof(ClientType.Public), ignoreCase: true, out var type))
        {
            return Error.Validation("client.type.invalid", "type must be 'public' or 'confidential'.");
        }

        var client = Client.Register(scope, request.ClientId, type, new Client.Settings(
            request.DisplayName, request.RedirectUris, request.PostLogoutRedirectUris, request.AllowedGrantTypes,
            request.AllowedScopes, request.AllowedOrigins, request.Audiences, request.UserAttributeClaims, request.UserIdClaim, request.Saml),
            clock.UtcNow, request.Protocol ?? ClientProtocols.OpenIdConnect);
        if (client.IsFailure)
        {
            return client.Error!;
        }

        if (await db.Clients.AnyAsync(c => c.TenantId == scope.TenantId && c.RealmId == scope.RealmId && c.ClientId == client.Value.ClientId, ct))
        {
            return Error.Conflict("client.client_id_taken", "A client with this clientId already exists in the realm.");
        }

        string? secret = null;
        if (type == ClientType.Confidential)
        {
            secret = ClientSecrets.Generate();
            client.Value.SetSecretHash(ClientSecrets.Hash(secret), clock.UtcNow);
        }

        db.Clients.Add(client.Value);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("client.registered", AuditOutcome.Success, scope.TenantId, scope.RealmId, "client", client.Value.ClientId), ct);
        return new ClientWithSecretDto(ToDto(client.Value), secret);
    }

    public async Task<PagedResult<ClientDto>> ListAsync(RealmScope scope, PageRequest page, string? search, CancellationToken ct)
    {
        var query = Scoped(scope).AsNoTracking();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            query = query.Where(c => c.ClientId.Contains(term) || c.DisplayName.Contains(term));
        }

        var total = await query.LongCountAsync(ct);
        var items = await query.OrderBy(c => c.ClientId).Skip(page.Skip).Take(page.SafePageSize).ToListAsync(ct);
        return new PagedResult<ClientDto>(items.Select(ToDto).ToList(), page.SafePage, page.SafePageSize, total);
    }

    public async Task<Result<ClientDto>> GetAsync(RealmScope scope, Guid id, CancellationToken ct)
    {
        var client = await Scoped(scope).AsNoTracking().FirstOrDefaultAsync(c => c.Id == id, ct);
        return client is null ? NotFound : ToDto(client);
    }

    public async Task<Result<ClientDto>> UpdateAsync(RealmScope scope, Guid id, UpdateClientRequest request, CancellationToken ct)
    {
        var client = await Scoped(scope).FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null)
        {
            return NotFound;
        }

        var applied = client.Apply(new Client.Settings(
            request.DisplayName, request.RedirectUris, request.PostLogoutRedirectUris, request.AllowedGrantTypes,
            request.AllowedScopes, request.AllowedOrigins, request.Audiences, request.UserAttributeClaims, request.UserIdClaim, request.Saml), clock.UtcNow);
        if (applied.IsFailure)
        {
            return applied.Error!;
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("client.updated", AuditOutcome.Success, scope.TenantId, scope.RealmId, "client", client.ClientId), ct);
        return ToDto(client);
    }

    public async Task<Result<ClientWithSecretDto>> RotateSecretAsync(RealmScope scope, Guid id, CancellationToken ct)
    {
        var client = await Scoped(scope).FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null)
        {
            return NotFound;
        }

        if (client.Type != ClientType.Confidential)
        {
            return Error.Validation("client.public_no_secret", "Public clients do not have a secret.");
        }

        var secret = ClientSecrets.Generate();
        client.SetSecretHash(ClientSecrets.Hash(secret), clock.UtcNow);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("client.secret_rotated", AuditOutcome.Success, scope.TenantId, scope.RealmId, "client", client.ClientId), ct);
        return new ClientWithSecretDto(ToDto(client), secret);
    }

    public async Task<Result<ClientDto>> SetEnabledAsync(RealmScope scope, Guid id, bool enabled, CancellationToken ct)
    {
        var client = await Scoped(scope).FirstOrDefaultAsync(c => c.Id == id, ct);
        if (client is null)
        {
            return NotFound;
        }

        client.SetEnabled(enabled, clock.UtcNow);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry(enabled ? "client.enabled" : "client.disabled", AuditOutcome.Success, scope.TenantId, scope.RealmId, "client", client.ClientId), ct);
        return ToDto(client);
    }

    /// <summary>Bootstrap helper: creates or updates a client, optionally with a known secret.</summary>
    public async Task EnsureAsync(RealmScope scope, string clientId, ClientType type, Client.Settings settings, string? secret, CancellationToken ct)
    {
        var client = await Scoped(scope).FirstOrDefaultAsync(c => c.ClientId == clientId, ct);
        if (client is null)
        {
            client = Client.Register(scope, clientId, type, settings, clock.UtcNow).Value;
            db.Clients.Add(client);
        }
        else
        {
            var applied = client.Apply(settings, clock.UtcNow);
            if (applied.IsFailure)
            {
                throw new InvalidOperationException($"Bootstrap client '{clientId}' is invalid: {applied.Error!.Message}");
            }
        }

        if (secret is not null)
        {
            client.SetSecretHash(ClientSecrets.Hash(secret), clock.UtcNow);
        }

        await db.SaveChangesAsync(ct);
    }

    public async Task<ClientDescriptor?> FindAsync(RealmScope scope, string clientId, CancellationToken cancellationToken)
    {
        var client = await Scoped(scope).AsNoTracking().FirstOrDefaultAsync(c => c.ClientId == clientId, cancellationToken);
        return client?.ToDescriptor();
    }

    public async Task<bool> VerifySecretAsync(RealmScope scope, string clientId, string secret, CancellationToken cancellationToken)
    {
        var hash = await Scoped(scope).AsNoTracking()
            .Where(c => c.ClientId == clientId && c.Type == ClientType.Confidential)
            .Select(c => c.SecretHash)
            .FirstOrDefaultAsync(cancellationToken);
        return ClientSecrets.Verify(secret, hash);
    }

    public Task<bool> IsOriginAllowedAsync(RealmScope scope, string origin, CancellationToken cancellationToken) =>
        Scoped(scope).AsNoTracking().AnyAsync(c => c.Enabled && c.AllowedOrigins.Contains(origin), cancellationToken);

    private IQueryable<Client> Scoped(RealmScope scope) =>
        db.Clients.Where(c => c.TenantId == scope.TenantId && c.RealmId == scope.RealmId);

    private static ClientDto ToDto(Client c) => new(
        c.Id, c.ClientId, c.DisplayName, c.Type.ToString().ToLowerInvariant(), c.Enabled, c.RedirectUris, c.PostLogoutRedirectUris,
        c.AllowedGrantTypes, c.AllowedScopes, c.AllowedOrigins, c.Audiences, c.UserAttributeClaims, c.UserIdClaim, c.SecretRotatedAt, c.CreatedAt, c.UpdatedAt,
        c.Protocol, c.Saml);
}
