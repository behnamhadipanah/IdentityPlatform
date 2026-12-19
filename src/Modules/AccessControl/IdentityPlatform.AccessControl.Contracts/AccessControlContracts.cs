using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.AccessControl.Contracts;

public enum PrincipalType
{
    User,

    /// <summary>A confidential client acting for itself (client_credentials).</summary>
    Client,
}

public interface IRoleQueries
{
    /// <summary>Realm role names assigned to a principal. Unknown principals have no roles (deny by default).</summary>
    Task<IReadOnlyList<string>> GetRoleNamesAsync(RealmScope scope, PrincipalType principalType, string principalId, CancellationToken cancellationToken);
}
