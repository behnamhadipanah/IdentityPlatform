using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.AccessControl.Domain;
using IdentityPlatform.AccessControl.Infrastructure;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.AccessControl.Application;

public sealed record RoleDto(Guid Id, string Name, string? Description, DateTimeOffset CreatedAt);

public sealed record RoleRequest(string? Name, string? Description);

public sealed class RoleService(
    AccessControlDbContext db, IUserDirectory users, IClientRegistry clients, IClock clock, IAuditLog audit) : IRoleQueries
{
    private static readonly Error RoleNotFound = Error.NotFound("role.not_found", "Role not found.");

    public async Task<Result<RoleDto>> CreateAsync(RealmScope scope, RoleRequest request, CancellationToken ct)
    {
        var role = Role.Create(scope, request.Name, request.Description, clock.UtcNow);
        if (role.IsFailure)
        {
            return role.Error!;
        }

        if (await Scoped(scope).AnyAsync(r => r.Name == role.Value.Name, ct))
        {
            return Error.Conflict("role.name_taken", "A role with this name already exists in the realm.");
        }

        db.Roles.Add(role.Value);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("role.created", AuditOutcome.Success, scope.TenantId, scope.RealmId, "role", role.Value.Name), ct);
        return ToDto(role.Value);
    }

    public async Task<PagedResult<RoleDto>> ListAsync(RealmScope scope, PageRequest page, CancellationToken ct)
    {
        var query = Scoped(scope).AsNoTracking();
        var total = await query.LongCountAsync(ct);
        var items = await query.OrderBy(r => r.Name).Skip(page.Skip).Take(page.SafePageSize).ToListAsync(ct);
        return new PagedResult<RoleDto>(items.Select(ToDto).ToList(), page.SafePage, page.SafePageSize, total);
    }

    public async Task<Result<RoleDto>> UpdateAsync(RealmScope scope, Guid roleId, RoleRequest request, CancellationToken ct)
    {
        var role = await Scoped(scope).FirstOrDefaultAsync(r => r.Id == roleId, ct);
        if (role is null)
        {
            return RoleNotFound;
        }

        role.Describe(request.Description);
        await db.SaveChangesAsync(ct);
        return ToDto(role);
    }

    public async Task<Result> DeleteAsync(RealmScope scope, Guid roleId, CancellationToken ct)
    {
        var role = await Scoped(scope).FirstOrDefaultAsync(r => r.Id == roleId, ct);
        if (role is null)
        {
            return RoleNotFound;
        }

        db.Roles.Remove(role);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("role.deleted", AuditOutcome.Success, scope.TenantId, scope.RealmId, "role", role.Name), ct);
        return Result.Success();
    }

    public async Task<Result> SetAssignmentAsync(RealmScope scope, Guid roleId, PrincipalType type, string principalId, bool assigned, CancellationToken ct)
    {
        var role = await Scoped(scope).FirstOrDefaultAsync(r => r.Id == roleId, ct);
        if (role is null)
        {
            return RoleNotFound;
        }

        var exists = type switch
        {
            PrincipalType.User => Guid.TryParse(principalId, out var userId) && await users.ExistsAsync(scope, userId, ct),
            PrincipalType.Client => await clients.FindAsync(scope, principalId, ct) is { IsConfidential: true },
            _ => false,
        };
        if (!exists)
        {
            return Error.NotFound("principal.not_found", type == PrincipalType.Client
                ? "Confidential client not found in this realm."
                : "User not found in this realm.");
        }

        var current = await db.Assignments.FirstOrDefaultAsync(a => a.RoleId == roleId && a.PrincipalType == type && a.PrincipalId == principalId, ct);
        if (assigned && current is null)
        {
            db.Assignments.Add(new RoleAssignment(roleId, type, principalId, clock.UtcNow));
        }
        else if (!assigned && current is not null)
        {
            db.Assignments.Remove(current);
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry(assigned ? "role.assigned" : "role.unassigned", AuditOutcome.Success, scope.TenantId, scope.RealmId, "role", role.Name,
            new Dictionary<string, string?> { ["principalType"] = type.ToString(), ["principalId"] = principalId }), ct);
        return Result.Success();
    }

    public async Task<IReadOnlyList<string>> GetRoleNamesAsync(RealmScope scope, PrincipalType principalType, string principalId, CancellationToken cancellationToken) =>
        await (from a in db.Assignments.AsNoTracking()
               join r in Scoped(scope).AsNoTracking() on a.RoleId equals r.Id
               where a.PrincipalType == principalType && a.PrincipalId == principalId
               orderby r.Name
               select r.Name).ToListAsync(cancellationToken);

    /// <summary>Principals of a type that hold the named role (empty when the role does not exist).</summary>
    public async Task<IReadOnlyList<string>> GetPrincipalsWithRoleAsync(RealmScope scope, string roleName, PrincipalType type, CancellationToken ct) =>
        await (from a in db.Assignments.AsNoTracking()
               join r in Scoped(scope).AsNoTracking() on a.RoleId equals r.Id
               where r.Name == roleName && a.PrincipalType == type
               orderby a.CreatedAt
               select a.PrincipalId).Take(500).ToListAsync(ct);

    /// <summary>Removes an assignment by role name; no-op when absent.</summary>
    public async Task<bool> RemoveAssignmentAsync(RealmScope scope, string roleName, PrincipalType type, string principalId, CancellationToken ct)
    {
        var assignment = await (from a in db.Assignments
                                join r in Scoped(scope) on a.RoleId equals r.Id
                                where r.Name == roleName && a.PrincipalType == type && a.PrincipalId == principalId
                                select a).FirstOrDefaultAsync(ct);
        if (assignment is null)
        {
            return false;
        }

        db.Assignments.Remove(assignment);
        await db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>Bootstrap helper: ensures the role exists and is assigned.</summary>
    public async Task EnsureAssignedAsync(RealmScope scope, string roleName, PrincipalType type, string principalId, CancellationToken ct)
    {
        var role = await Scoped(scope).FirstOrDefaultAsync(r => r.Name == roleName, ct);
        if (role is null)
        {
            role = Role.Create(scope, roleName, "Built-in role", clock.UtcNow).Value;
            db.Roles.Add(role);
            await db.SaveChangesAsync(ct);
        }

        if (!await db.Assignments.AnyAsync(a => a.RoleId == role.Id && a.PrincipalType == type && a.PrincipalId == principalId, ct))
        {
            db.Assignments.Add(new RoleAssignment(role.Id, type, principalId, clock.UtcNow));
            await db.SaveChangesAsync(ct);
        }
    }

    private IQueryable<Role> Scoped(RealmScope scope) => db.Roles.Where(r => r.TenantId == scope.TenantId && r.RealmId == scope.RealmId);

    private static RoleDto ToDto(Role r) => new(r.Id, r.Name, r.Description, r.CreatedAt);
}
