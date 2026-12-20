using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;

namespace IdentityPlatform.AccessControl.Application;

public sealed record TenantAdminDto(Guid UserId, string Username, string? Email, bool Enabled);

/// <summary>
/// Tenant administrators are users of the platform realm holding the role <c>tenant-admin:{tenantId}</c>. They sign in
/// to the Admin Console like platform admins and can manage only their tenant's realms.
/// </summary>
public sealed class TenantAdminService(
    RoleService roles, IUserDirectory users, IRealmDirectory realms, IRealmScopeValidator tenants, IAuditLog audit)
{
    private static readonly Error TenantNotFound = Error.NotFound("tenant.not_found", "Tenant not found.");

    public async Task<Result<IReadOnlyList<TenantAdminDto>>> ListAsync(Guid tenantId, CancellationToken ct)
    {
        var platform = await PlatformScopeAsync(ct);
        if (!await tenants.TenantExistsAsync(tenantId, ct))
        {
            return TenantNotFound;
        }

        var ids = await roles.GetPrincipalsWithRoleAsync(platform, AdminPolicies.TenantAdminRole(tenantId), PrincipalType.User, ct);
        var result = new List<TenantAdminDto>();
        foreach (var id in ids)
        {
            if (Guid.TryParse(id, out var userId) && await users.FindAsync(platform, userId, ct) is { } user)
            {
                result.Add(new TenantAdminDto(user.Id, user.Username, user.Email, user.Enabled));
            }
        }

        return result;
    }

    public async Task<Result> AddAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        var check = await ValidateAsync(tenantId, userId, ct);
        if (check.IsFailure)
        {
            return check.Error!;
        }

        await roles.EnsureAssignedAsync(check.Value, AdminPolicies.TenantAdminRole(tenantId), PrincipalType.User, userId.ToString(), ct);
        await audit.RecordAsync(new AuditEntry("tenant.admin_added", AuditOutcome.Success, tenantId, null, "user", userId.ToString()), ct);
        return Result.Success();
    }

    public async Task<Result> RemoveAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        var check = await ValidateAsync(tenantId, userId, ct);
        if (check.IsFailure)
        {
            return check.Error!;
        }

        if (await roles.RemoveAssignmentAsync(check.Value, AdminPolicies.TenantAdminRole(tenantId), PrincipalType.User, userId.ToString(), ct))
        {
            await audit.RecordAsync(new AuditEntry("tenant.admin_removed", AuditOutcome.Success, tenantId, null, "user", userId.ToString()), ct);
        }

        return Result.Success();
    }

    private async Task<Result<RealmScope>> ValidateAsync(Guid tenantId, Guid userId, CancellationToken ct)
    {
        var platform = await PlatformScopeAsync(ct);
        if (tenantId == platform.TenantId)
        {
            return Error.Validation("tenant.admin_platform", "The platform tenant has platform admins, not tenant admins.");
        }

        if (!await tenants.TenantExistsAsync(tenantId, ct))
        {
            return TenantNotFound;
        }

        if (!await users.ExistsAsync(platform, userId, ct))
        {
            return Error.NotFound("user.not_found", "User not found in the platform realm. Tenant admins are platform-realm users.");
        }

        return platform;
    }

    private async Task<RealmScope> PlatformScopeAsync(CancellationToken ct) =>
        (await realms.FindBySlugsAsync(PlatformRealm.TenantSlug, PlatformRealm.RealmSlug, ct)
            ?? throw new InvalidOperationException("Platform realm is missing.")).Scope;
}
