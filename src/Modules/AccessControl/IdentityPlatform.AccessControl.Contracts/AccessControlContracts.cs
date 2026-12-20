using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.AccessControl.Contracts;

public enum PrincipalType
{
    User,

    /// <summary>A confidential client acting for itself (client_credentials).</summary>
    Client,

    /// <summary>A directory group; its members inherit the group's roles.</summary>
    Group,
}

/// <summary>
/// The roles a principal holds after following group membership and composite roles: realm roles, and client roles
/// keyed by the client id that owns them.
/// </summary>
public sealed record EffectiveRoles(IReadOnlyList<string> RealmRoles, IReadOnlyDictionary<string, IReadOnlyList<string>> ClientRoles)
{
    public static readonly EffectiveRoles None = new([], new Dictionary<string, IReadOnlyList<string>>());
}

public interface IRoleQueries
{
    /// <summary>
    /// Effective realm role names of a principal (direct, through its groups and through composite roles).
    /// Unknown principals have no roles (deny by default).
    /// </summary>
    Task<IReadOnlyList<string>> GetRoleNamesAsync(RealmScope scope, PrincipalType principalType, string principalId, CancellationToken cancellationToken);

    /// <summary>Effective realm and client roles of a user or client.</summary>
    Task<EffectiveRoles> GetEffectiveRolesAsync(RealmScope scope, PrincipalType principalType, string principalId, CancellationToken cancellationToken);
}
