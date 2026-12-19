using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using IdentityPlatform.Tenancy.Domain;
using IdentityPlatform.Tenancy.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Tenancy.Application;

public sealed record TenantDto(Guid Id, string Slug, string DisplayName, string Status, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

public sealed record RealmDto(
    Guid Id, Guid TenantId, string Slug, string DisplayName, string Status, string Issuer,
    RealmSettings Settings, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

public sealed record CreateTenantRequest(string? Slug, string? DisplayName);
public sealed record UpdateTenantRequest(string? DisplayName);
public sealed record CreateRealmRequest(string? Slug, string? DisplayName, RealmSettings? Settings);
public sealed record UpdateRealmRequest(string? DisplayName, RealmSettings? Settings);

public sealed class TenancyService(TenancyDbContext db, IClock clock, IAuditLog audit, IOptions<PlatformOptions> options)
{
    private static readonly Error TenantNotFound = Error.NotFound("tenant.not_found", "Tenant not found.");

    public async Task<Result<TenantDto>> CreateTenantAsync(CreateTenantRequest request, CancellationToken ct)
    {
        var tenant = Tenant.Create(request.Slug, request.DisplayName, clock.UtcNow);
        if (tenant.IsFailure)
        {
            return tenant.Error!;
        }

        if (await db.Tenants.AnyAsync(t => t.Slug == tenant.Value.Slug, ct))
        {
            return Error.Conflict("tenant.slug_taken", "A tenant with this slug already exists.");
        }

        db.Tenants.Add(tenant.Value);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("tenant.created", AuditOutcome.Success, tenant.Value.Id, null, "tenant", tenant.Value.Id.ToString()), ct);
        return ToDto(tenant.Value);
    }

    public async Task<PagedResult<TenantDto>> ListTenantsAsync(PageRequest page, string? search, CancellationToken ct)
    {
        var query = db.Tenants.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim().ToLowerInvariant();
            query = query.Where(t => t.Slug.Contains(term) || t.DisplayName.ToLower().Contains(term));
        }

        var total = await query.LongCountAsync(ct);
        var items = await query.OrderBy(t => t.Slug).Skip(page.Skip).Take(page.SafePageSize).ToListAsync(ct);
        return new PagedResult<TenantDto>(items.Select(ToDto).ToList(), page.SafePage, page.SafePageSize, total);
    }

    public async Task<Result<TenantDto>> GetTenantAsync(Guid tenantId, CancellationToken ct)
    {
        var tenant = await db.Tenants.AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId, ct);
        return tenant is null ? TenantNotFound : ToDto(tenant);
    }

    public async Task<Result<TenantDto>> UpdateTenantAsync(Guid tenantId, UpdateTenantRequest request, CancellationToken ct)
    {
        var tenant = await db.Tenants.FirstOrDefaultAsync(t => t.Id == tenantId, ct);
        if (tenant is null)
        {
            return TenantNotFound;
        }

        if (request.DisplayName is not null)
        {
            var renamed = tenant.Rename(request.DisplayName, clock.UtcNow);
            if (renamed.IsFailure)
            {
                return renamed.Error!;
            }
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("tenant.updated", AuditOutcome.Success, tenant.Id, null, "tenant", tenant.Id.ToString()), ct);
        return ToDto(tenant);
    }

    public async Task<Result<TenantDto>> ChangeTenantStatusAsync(Guid tenantId, TenantStatus status, CancellationToken ct)
    {
        var tenant = await db.Tenants.FirstOrDefaultAsync(t => t.Id == tenantId, ct);
        if (tenant is null)
        {
            return TenantNotFound;
        }

        if (tenant.Slug == PlatformRealm.TenantSlug && status != TenantStatus.Active)
        {
            return Error.Conflict("tenant.platform_protected", "The platform tenant cannot be suspended or disabled.");
        }

        var changed = tenant.ChangeStatus(status, clock.UtcNow);
        if (changed.IsFailure)
        {
            return changed.Error!;
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry($"tenant.{status.ToString().ToLowerInvariant()}", AuditOutcome.Success, tenant.Id, null, "tenant", tenant.Id.ToString()), ct);
        return ToDto(tenant);
    }

    public async Task<Result<RealmDto>> CreateRealmAsync(Guid tenantId, CreateRealmRequest request, CancellationToken ct)
    {
        var tenant = await db.Tenants.AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId, ct);
        if (tenant is null)
        {
            return TenantNotFound;
        }

        var realm = Realm.Create(tenantId, request.Slug, request.DisplayName, clock.UtcNow);
        if (realm.IsFailure)
        {
            return realm.Error!;
        }

        if (request.Settings is not null)
        {
            var updated = realm.Value.Update(null, request.Settings, clock.UtcNow);
            if (updated.IsFailure)
            {
                return updated.Error!;
            }
        }

        if (await db.Realms.AnyAsync(r => r.TenantId == tenantId && r.Slug == realm.Value.Slug, ct))
        {
            return Error.Conflict("realm.slug_taken", "A realm with this slug already exists in the tenant.");
        }

        db.Realms.Add(realm.Value);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("realm.created", AuditOutcome.Success, tenantId, realm.Value.Id, "realm", realm.Value.Id.ToString()), ct);
        return ToDto(realm.Value, tenant.Slug);
    }

    public async Task<Result<PagedResult<RealmDto>>> ListRealmsAsync(Guid tenantId, PageRequest page, CancellationToken ct)
    {
        var tenant = await db.Tenants.AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId, ct);
        if (tenant is null)
        {
            return TenantNotFound;
        }

        var query = db.Realms.AsNoTracking().Where(r => r.TenantId == tenantId);
        var total = await query.LongCountAsync(ct);
        var items = await query.OrderBy(r => r.Slug).Skip(page.Skip).Take(page.SafePageSize).ToListAsync(ct);
        return new PagedResult<RealmDto>(items.Select(r => ToDto(r, tenant.Slug)).ToList(), page.SafePage, page.SafePageSize, total);
    }

    public async Task<Result<RealmDto>> GetRealmAsync(Guid tenantId, Guid realmId, CancellationToken ct)
    {
        var tenant = await db.Tenants.AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId, ct);
        var realm = tenant is null ? null : await db.Realms.AsNoTracking().FirstOrDefaultAsync(r => r.Id == realmId && r.TenantId == tenantId, ct);
        return realm is null ? BuildingBlocks.ResultHttpExtensions.RealmNotFound : ToDto(realm, tenant!.Slug);
    }

    public async Task<Result<RealmDto>> UpdateRealmAsync(Guid tenantId, Guid realmId, UpdateRealmRequest request, CancellationToken ct)
    {
        var tenant = await db.Tenants.AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId, ct);
        var realm = tenant is null ? null : await db.Realms.FirstOrDefaultAsync(r => r.Id == realmId && r.TenantId == tenantId, ct);
        if (realm is null)
        {
            return BuildingBlocks.ResultHttpExtensions.RealmNotFound;
        }

        var updated = realm.Update(request.DisplayName, request.Settings, clock.UtcNow);
        if (updated.IsFailure)
        {
            return updated.Error!;
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("realm.updated", AuditOutcome.Success, tenantId, realmId, "realm", realmId.ToString()), ct);
        return ToDto(realm, tenant!.Slug);
    }

    public async Task<Result<RealmDto>> ChangeRealmStatusAsync(Guid tenantId, Guid realmId, RealmStatus status, CancellationToken ct)
    {
        var tenant = await db.Tenants.AsNoTracking().FirstOrDefaultAsync(t => t.Id == tenantId, ct);
        var realm = tenant is null ? null : await db.Realms.FirstOrDefaultAsync(r => r.Id == realmId && r.TenantId == tenantId, ct);
        if (realm is null)
        {
            return BuildingBlocks.ResultHttpExtensions.RealmNotFound;
        }

        if (tenant!.Slug == PlatformRealm.TenantSlug && realm.Slug == PlatformRealm.RealmSlug && status != RealmStatus.Active)
        {
            return Error.Conflict("realm.platform_protected", "The platform realm cannot be suspended.");
        }

        realm.ChangeStatus(status, clock.UtcNow);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry($"realm.{status.ToString().ToLowerInvariant()}", AuditOutcome.Success, tenantId, realmId, "realm", realmId.ToString()), ct);
        return ToDto(realm, tenant.Slug);
    }

    /// <summary>Creates the platform tenant and master realm if they do not exist yet.</summary>
    public async Task<RealmScope> EnsurePlatformRealmAsync(CancellationToken ct)
    {
        var tenant = await db.Tenants.FirstOrDefaultAsync(t => t.Slug == PlatformRealm.TenantSlug, ct);
        if (tenant is null)
        {
            tenant = Tenant.Create(PlatformRealm.TenantSlug, "Platform", clock.UtcNow).Value;
            db.Tenants.Add(tenant);
        }

        var realm = await db.Realms.FirstOrDefaultAsync(r => r.TenantId == tenant.Id && r.Slug == PlatformRealm.RealmSlug, ct);
        if (realm is null)
        {
            realm = Realm.Create(tenant.Id, PlatformRealm.RealmSlug, "Platform administration", clock.UtcNow).Value;
            db.Realms.Add(realm);
        }

        await db.SaveChangesAsync(ct);
        return new RealmScope(tenant.Id, realm.Id);
    }

    private static TenantDto ToDto(Tenant t) => new(t.Id, t.Slug, t.DisplayName, t.Status.ToString(), t.CreatedAt, t.UpdatedAt);

    private RealmDto ToDto(Realm r, string tenantSlug) => new(
        r.Id, r.TenantId, r.Slug, r.DisplayName, r.Status.ToString(),
        IssuerFormat.For(options.Value.PublicBaseUrl, tenantSlug, r.Slug), r.Settings, r.CreatedAt, r.UpdatedAt);
}
