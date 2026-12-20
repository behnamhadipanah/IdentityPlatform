using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.AccessControl.Domain;
using IdentityPlatform.AccessControl.Infrastructure;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.AccessControl.Application;

public sealed record RoleDto(Guid Id, string Name, string? Description, string? ClientId, DateTimeOffset CreatedAt);

/// <summary>Create or update a role. <see cref="ClientId"/> makes a client role and is only read on create.</summary>
public sealed record RoleRequest(string? Name, string? Description, string? ClientId = null);

public sealed record RoleMember(string PrincipalType, string PrincipalId, DateTimeOffset AssignedAt);

/// <summary>A user's roles: the ones assigned directly, the ones from their groups, and the effective result.</summary>
public sealed record UserRoleMappings(IReadOnlyList<RoleDto> Direct, IReadOnlyList<RoleDto> FromGroups, EffectiveRoles Effective);

public sealed class RoleService(
    AccessControlDbContext db, IUserDirectory users, IClientRegistry clients, IClock clock, IAuditLog audit) : IRoleQueries
{
    private static readonly Error RoleNotFound = Error.NotFound("role.not_found", "Role not found.");

    public async Task<Result<RoleDto>> CreateAsync(RealmScope scope, RoleRequest request, CancellationToken ct)
    {
        var clientId = Text.Optional(request.ClientId);
        if (clientId is not null && await clients.FindAsync(scope, clientId, ct) is null)
        {
            return Error.NotFound("client.not_found", "Client not found in this realm.");
        }

        var role = Role.Create(scope, request.Name, request.Description, clock.UtcNow, clientId);
        if (role.IsFailure)
        {
            return role.Error!;
        }

        if (await Scoped(scope).AnyAsync(r => r.Name == role.Value.Name && r.ClientId == clientId, ct))
        {
            return Error.Conflict("role.name_taken", clientId is null
                ? "A role with this name already exists in the realm."
                : "This client already has a role with this name.");
        }

        db.Roles.Add(role.Value);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("role.created", AuditOutcome.Success, scope.TenantId, scope.RealmId, "role", Label(role.Value)), ct);
        return ToDto(role.Value);
    }

    /// <summary>Realm roles, or the roles of one client when <paramref name="clientId"/> is given.</summary>
    public async Task<PagedResult<RoleDto>> ListAsync(RealmScope scope, PageRequest page, CancellationToken ct, string? clientId = null)
    {
        clientId = Text.Optional(clientId);
        var query = Scoped(scope).AsNoTracking().Where(r => r.ClientId == clientId);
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
        await audit.RecordAsync(new AuditEntry("role.updated", AuditOutcome.Success, scope.TenantId, scope.RealmId, "role", Label(role)), ct);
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
        await audit.RecordAsync(new AuditEntry("role.deleted", AuditOutcome.Success, scope.TenantId, scope.RealmId, "role", Label(role)), ct);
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
            PrincipalType.Group => Guid.TryParse(principalId, out var groupId) && await users.GroupExistsAsync(scope, groupId, ct),
            _ => false,
        };
        if (!exists)
        {
            return Error.NotFound("principal.not_found", type switch
            {
                PrincipalType.Client => "Confidential client not found in this realm.",
                PrincipalType.Group => "Group not found in this realm.",
                _ => "User not found in this realm.",
            });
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
        await audit.RecordAsync(new AuditEntry(assigned ? "role.assigned" : "role.unassigned", AuditOutcome.Success, scope.TenantId, scope.RealmId, "role", Label(role),
            new Dictionary<string, string?> { ["principalType"] = type.ToString(), ["principalId"] = principalId }), ct);
        return Result.Success();
    }

    /// <summary>Who holds a role directly (users, clients and groups).</summary>
    public async Task<Result<IReadOnlyList<RoleMember>>> ListMembersAsync(RealmScope scope, Guid roleId, CancellationToken ct)
    {
        if (!await Scoped(scope).AnyAsync(r => r.Id == roleId, ct))
        {
            return RoleNotFound;
        }

        var members = await db.Assignments.AsNoTracking()
            .Where(a => a.RoleId == roleId)
            .OrderBy(a => a.PrincipalType).ThenBy(a => a.CreatedAt)
            .Take(500)
            .ToListAsync(ct);
        return members.Select(a => new RoleMember(a.PrincipalType.ToString().ToLowerInvariant(), a.PrincipalId, a.CreatedAt)).ToList();
    }

    /// <summary>The roles a composite role grants directly.</summary>
    public async Task<Result<IReadOnlyList<RoleDto>>> ListCompositesAsync(RealmScope scope, Guid roleId, CancellationToken ct)
    {
        if (!await Scoped(scope).AnyAsync(r => r.Id == roleId, ct))
        {
            return RoleNotFound;
        }

        var children = await (from c in db.Composites.AsNoTracking()
                              join r in Scoped(scope).AsNoTracking() on c.ChildRoleId equals r.Id
                              where c.ParentRoleId == roleId
                              orderby r.ClientId, r.Name
                              select r).ToListAsync(ct);
        return children.Select(ToDto).ToList();
    }

    /// <summary>Adds or removes a composite edge. Adding is refused when it would make the hierarchy cyclic.</summary>
    public async Task<Result> SetCompositeAsync(RealmScope scope, Guid parentId, Guid childId, bool included, CancellationToken ct)
    {
        var parent = await Scoped(scope).FirstOrDefaultAsync(r => r.Id == parentId, ct);
        var child = await Scoped(scope).FirstOrDefaultAsync(r => r.Id == childId, ct);
        if (parent is null || child is null)
        {
            return RoleNotFound;
        }

        var current = await db.Composites.FirstOrDefaultAsync(c => c.ParentRoleId == parentId && c.ChildRoleId == childId, ct);
        if (included && current is null)
        {
            if (RoleGraph.WouldCreateCycle(parentId, childId, await LoadGraphAsync(scope, ct)))
            {
                return Error.Conflict("role.composite.cycle", $"'{Label(child)}' already includes '{Label(parent)}', so it cannot be included in it.");
            }

            db.Composites.Add(new RoleComposite(parentId, childId, clock.UtcNow));
        }
        else if (!included && current is not null)
        {
            db.Composites.Remove(current);
        }
        else
        {
            return Result.Success();
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry(included ? "role.composite_added" : "role.composite_removed", AuditOutcome.Success, scope.TenantId, scope.RealmId, "role", Label(parent),
            new Dictionary<string, string?> { ["child"] = Label(child) }), ct);
        return Result.Success();
    }

    public async Task<Result<UserRoleMappings>> GetUserRoleMappingsAsync(RealmScope scope, Guid userId, CancellationToken ct)
    {
        if (!await users.ExistsAsync(scope, userId, ct))
        {
            return Error.NotFound("user.not_found", "User not found in this realm.");
        }

        var groupIds = (await users.GetGroupIdsAsync(scope, userId, ct)).Select(g => g.ToString()).ToList();
        var userKey = userId.ToString();
        var direct = await (from a in db.Assignments.AsNoTracking()
                            join r in Scoped(scope).AsNoTracking() on a.RoleId equals r.Id
                            where a.PrincipalType == PrincipalType.User && a.PrincipalId == userKey
                            orderby r.ClientId, r.Name
                            select r).ToListAsync(ct);
        var fromGroups = await (from a in db.Assignments.AsNoTracking()
                                join r in Scoped(scope).AsNoTracking() on a.RoleId equals r.Id
                                where a.PrincipalType == PrincipalType.Group && groupIds.Contains(a.PrincipalId)
                                select r).Distinct().ToListAsync(ct);
        fromGroups = fromGroups.OrderBy(r => r.ClientId, StringComparer.Ordinal).ThenBy(r => r.Name, StringComparer.Ordinal).ToList();
        var effective = await GetEffectiveRolesAsync(scope, PrincipalType.User, userKey, ct);
        return new UserRoleMappings(direct.Select(ToDto).ToList(), fromGroups.Select(ToDto).ToList(), effective);
    }

    public async Task<IReadOnlyList<string>> GetRoleNamesAsync(RealmScope scope, PrincipalType principalType, string principalId, CancellationToken cancellationToken) =>
        (await GetEffectiveRolesAsync(scope, principalType, principalId, cancellationToken)).RealmRoles;

    public async Task<EffectiveRoles> GetEffectiveRolesAsync(RealmScope scope, PrincipalType principalType, string principalId, CancellationToken cancellationToken)
    {
        var ct = cancellationToken;
        var principals = new List<(PrincipalType Type, string Id)> { (principalType, principalId) };
        if (principalType == PrincipalType.User && Guid.TryParse(principalId, out var userId))
        {
            principals.AddRange((await users.GetGroupIdsAsync(scope, userId, ct)).Select(g => (PrincipalType.Group, g.ToString())));
        }
        else if (principalType == PrincipalType.Group)
        {
            return EffectiveRoles.None; // groups are not principals that receive tokens
        }

        var groupKeys = principals.Where(p => p.Type == PrincipalType.Group).Select(p => p.Id).ToList();
        var directIds = await (from a in db.Assignments.AsNoTracking()
                               join r in Scoped(scope).AsNoTracking() on a.RoleId equals r.Id
                               where (a.PrincipalType == principalType && a.PrincipalId == principalId)
                                     || (a.PrincipalType == PrincipalType.Group && groupKeys.Contains(a.PrincipalId))
                               select r.Id).Distinct().ToListAsync(ct);
        if (directIds.Count == 0)
        {
            return EffectiveRoles.None;
        }

        var all = RoleGraph.Expand(directIds, await LoadGraphAsync(scope, ct)).ToList();
        var roles = await Scoped(scope).AsNoTracking().Where(r => all.Contains(r.Id)).Select(r => new { r.Name, r.ClientId }).ToListAsync(ct);
        var realmRoles = roles.Where(r => r.ClientId is null).Select(r => r.Name).Distinct().Order(StringComparer.Ordinal).ToList();
        var clientRoles = roles.Where(r => r.ClientId is not null)
            .GroupBy(r => r.ClientId!, StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<string>)g.Select(r => r.Name).Distinct().Order(StringComparer.Ordinal).ToList(), StringComparer.Ordinal);
        return new EffectiveRoles(realmRoles, clientRoles);
    }

    /// <summary>Principals of a type that hold the named role (empty when the role does not exist).</summary>
    public async Task<IReadOnlyList<string>> GetPrincipalsWithRoleAsync(RealmScope scope, string roleName, PrincipalType type, CancellationToken ct) =>
        await (from a in db.Assignments.AsNoTracking()
               join r in Scoped(scope).AsNoTracking() on a.RoleId equals r.Id
               where r.Name == roleName && r.ClientId == null && a.PrincipalType == type
               orderby a.CreatedAt
               select a.PrincipalId).Take(500).ToListAsync(ct);

    /// <summary>Removes an assignment by role name; no-op when absent.</summary>
    public async Task<bool> RemoveAssignmentAsync(RealmScope scope, string roleName, PrincipalType type, string principalId, CancellationToken ct)
    {
        var assignment = await (from a in db.Assignments
                                join r in Scoped(scope) on a.RoleId equals r.Id
                                where r.Name == roleName && r.ClientId == null && a.PrincipalType == type && a.PrincipalId == principalId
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
        var role = await Scoped(scope).FirstOrDefaultAsync(r => r.Name == roleName && r.ClientId == null, ct);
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

    private async Task<Dictionary<Guid, List<Guid>>> LoadGraphAsync(RealmScope scope, CancellationToken ct)
    {
        var edges = await (from c in db.Composites.AsNoTracking()
                           join r in Scoped(scope).AsNoTracking() on c.ParentRoleId equals r.Id
                           select new { c.ParentRoleId, c.ChildRoleId }).ToListAsync(ct);
        return edges.GroupBy(e => e.ParentRoleId).ToDictionary(g => g.Key, g => g.Select(e => e.ChildRoleId).ToList());
    }

    private static string Label(Role r) => r.ClientId is null ? r.Name : $"{r.ClientId}/{r.Name}";

    private static RoleDto ToDto(Role r) => new(r.Id, r.Name, r.Description, r.ClientId, r.CreatedAt);
}
