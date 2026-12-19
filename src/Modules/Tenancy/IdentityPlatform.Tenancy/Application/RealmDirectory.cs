using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using IdentityPlatform.Tenancy.Domain;
using IdentityPlatform.Tenancy.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Tenancy.Application;

internal sealed class RealmDirectory(TenancyDbContext db, IOptions<PlatformOptions> options) : IRealmDirectory, IRealmScopeValidator
{
    public async Task<RealmDescriptor?> FindBySlugsAsync(string tenantSlug, string realmSlug, CancellationToken cancellationToken)
    {
        if (!Slug.IsValid(tenantSlug) || !Slug.IsValid(realmSlug))
        {
            return null;
        }

        var row = await (from t in db.Tenants.AsNoTracking()
                         join r in db.Realms.AsNoTracking() on t.Id equals r.TenantId
                         where t.Slug == tenantSlug && r.Slug == realmSlug
                         select new { Tenant = t, Realm = r }).FirstOrDefaultAsync(cancellationToken);
        return row is null ? null : Describe(row.Tenant, row.Realm);
    }

    public async Task<RealmDescriptor?> FindAsync(RealmScope scope, CancellationToken cancellationToken)
    {
        var row = await (from t in db.Tenants.AsNoTracking()
                         join r in db.Realms.AsNoTracking() on t.Id equals r.TenantId
                         where t.Id == scope.TenantId && r.Id == scope.RealmId
                         select new { Tenant = t, Realm = r }).FirstOrDefaultAsync(cancellationToken);
        return row is null ? null : Describe(row.Tenant, row.Realm);
    }

    public async Task<RealmScope?> ValidateAsync(Guid tenantId, Guid realmId, CancellationToken cancellationToken)
    {
        var exists = await db.Realms.AsNoTracking().AnyAsync(r => r.Id == realmId && r.TenantId == tenantId, cancellationToken);
        return exists ? new RealmScope(tenantId, realmId) : null;
    }

    public Task<bool> TenantExistsAsync(Guid tenantId, CancellationToken cancellationToken) =>
        db.Tenants.AsNoTracking().AnyAsync(t => t.Id == tenantId, cancellationToken);

    private RealmDescriptor Describe(Tenant tenant, Realm realm)
    {
        var s = realm.Settings;
        return new RealmDescriptor(
            tenant.Id, tenant.Slug, realm.Id, realm.Slug, realm.DisplayName,
            IssuerFormat.For(options.Value.PublicBaseUrl, tenant.Slug, realm.Slug),
            tenant.AcceptsAuthentication && realm.Status == RealmStatus.Active,
            new RealmPolicies(
                s.AccessTokenLifetimeSeconds, s.IdTokenLifetimeSeconds, s.RefreshTokenLifetimeSeconds,
                s.AuthorizationCodeLifetimeSeconds, s.SsoSessionIdleSeconds, s.SsoSessionMaxSeconds,
                s.PasswordMinLength, s.MaxLoginFailures, s.LockoutSeconds,
                s.RegistrationAllowed, s.VerifyEmail, s.ResetPasswordAllowed, s.RequireMfa, s.MfaRequiredRoles.ToArray(), s.PasskeysEnabled));
    }
}
