using System.Text.RegularExpressions;
using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.AccessControl.Domain;

/// <summary>A realm role, or a client role when <see cref="ClientId"/> is set. Names are unique per realm or per client.</summary>
public sealed partial class Role : RealmScopedEntity
{
    [GeneratedRegex("^[a-z0-9][a-z0-9._:-]{0,99}$")]
    private static partial Regex NamePattern();

    private Role()
    {
    }

    public string Name { get; private set; } = default!;
    public string? Description { get; private set; }

    /// <summary>The client that owns this role; null for a realm role.</summary>
    public string? ClientId { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public static Result<Role> Create(RealmScope scope, string? name, string? description, DateTimeOffset now, string? clientId = null)
    {
        var normalized = name?.Trim().ToLowerInvariant();
        if (normalized is null || !NamePattern().IsMatch(normalized))
        {
            return Error.Validation("role.name.invalid", "Role name must be 1-100 lowercase letters, digits, '.', '_', ':' or '-'.");
        }

        return new Role
        {
            TenantId = scope.TenantId,
            RealmId = scope.RealmId,
            Name = normalized,
            Description = Text.Optional(description),
            ClientId = Text.Optional(clientId),
            CreatedAt = now,
        };
    }

    public void Describe(string? description) => Description = Text.Optional(description);
}

public sealed class RoleAssignment
{
    private RoleAssignment()
    {
    }

    public RoleAssignment(Guid roleId, PrincipalType principalType, string principalId, DateTimeOffset now)
    {
        RoleId = roleId;
        PrincipalType = principalType;
        PrincipalId = principalId;
        CreatedAt = now;
    }

    public Guid RoleId { get; private set; }
    public PrincipalType PrincipalType { get; private set; }
    public string PrincipalId { get; private set; } = default!;
    public DateTimeOffset CreatedAt { get; private set; }
}

/// <summary>A composite role edge: holding the parent role grants the child role too.</summary>
public sealed class RoleComposite
{
    private RoleComposite()
    {
    }

    public RoleComposite(Guid parentRoleId, Guid childRoleId, DateTimeOffset now)
    {
        ParentRoleId = parentRoleId;
        ChildRoleId = childRoleId;
        CreatedAt = now;
    }

    public Guid ParentRoleId { get; private set; }
    public Guid ChildRoleId { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
}

/// <summary>Role hierarchy rules, kept pure so they can be tested without a database.</summary>
public static class RoleGraph
{
    /// <summary>Most roles a composite expansion follows; a guard against pathological graphs.</summary>
    public const int MaxExpandedRoles = 1000;

    /// <summary>True when adding parent → child would create a cycle (child already reaches parent, or they are equal).</summary>
    public static bool WouldCreateCycle(Guid parent, Guid child, IReadOnlyDictionary<Guid, List<Guid>> children)
    {
        if (parent == child)
        {
            return true;
        }

        return Expand([child], children).Contains(parent);
    }

    /// <summary>The given roles plus every role they reach through composites (breadth first, bounded).</summary>
    public static HashSet<Guid> Expand(IEnumerable<Guid> roots, IReadOnlyDictionary<Guid, List<Guid>> children)
    {
        var seen = new HashSet<Guid>();
        var queue = new Queue<Guid>(roots);
        while (queue.Count > 0 && seen.Count < MaxExpandedRoles)
        {
            var current = queue.Dequeue();
            if (!seen.Add(current))
            {
                continue;
            }

            if (children.TryGetValue(current, out var next))
            {
                foreach (var child in next)
                {
                    queue.Enqueue(child);
                }
            }
        }

        return seen;
    }
}
