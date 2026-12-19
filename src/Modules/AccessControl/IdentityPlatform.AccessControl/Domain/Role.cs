using System.Text.RegularExpressions;
using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.AccessControl.Domain;

public sealed partial class Role : RealmScopedEntity
{
    [GeneratedRegex("^[a-z0-9][a-z0-9._:-]{0,99}$")]
    private static partial Regex NamePattern();

    private Role()
    {
    }

    public string Name { get; private set; } = default!;
    public string? Description { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    public static Result<Role> Create(RealmScope scope, string? name, string? description, DateTimeOffset now)
    {
        var normalized = name?.Trim().ToLowerInvariant();
        if (normalized is null || !NamePattern().IsMatch(normalized))
        {
            return Error.Validation("role.name.invalid", "Role name must be 1-100 lowercase letters, digits, '.', '_', ':' or '-'.");
        }

        return new Role { TenantId = scope.TenantId, RealmId = scope.RealmId, Name = normalized, Description = Text.Optional(description), CreatedAt = now };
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
