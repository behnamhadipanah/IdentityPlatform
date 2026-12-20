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

/// <summary>A resource as registered through the UMA protection API.</summary>
public sealed record UmaResource(
    Guid Id, string Name, string? DisplayName, string? Type, IReadOnlyList<string> Scopes, IReadOnlyList<string> Uris,
    Guid? OwnerId, bool OwnerManagedAccess, IReadOnlyDictionary<string, string> Attributes);

public sealed record UmaResourceInput(
    string? Name, string? DisplayName, string? Type, IReadOnlyList<string>? Scopes, IReadOnlyList<string>? Uris,
    Guid? OwnerId, bool OwnerManagedAccess, IReadOnlyDictionary<string, string>? Attributes);

/// <summary>Resource (id or name) and the scopes asked for; no scopes means all of the resource's scopes.</summary>
public sealed record RequestedPermission(string Resource, IReadOnlyList<string> Scopes);

/// <summary>A permission in an RPT (<c>authorization.permissions</c>).</summary>
public sealed record GrantedPermission(Guid ResourceId, string ResourceName, IReadOnlyList<string> Scopes);

/// <summary>
/// An RPT request. With <see cref="Ticket"/> the resource server and permissions come from the ticket; otherwise from
/// <see cref="Audience"/> and <see cref="Permissions"/> (none: every resource of the audience).
/// </summary>
public sealed record UmaAuthorizationRequest(
    string ClientId, Guid? UserId, string? Ticket, string? Audience, IReadOnlyList<RequestedPermission> Permissions, bool SubmitRequest);

public sealed record UmaGrant(string ResourceServer, IReadOnlyList<GrantedPermission> Permissions);

public static class UmaErrors
{
    public const string InvalidTicket = "uma.invalid_ticket";
    public const string RequestDenied = "uma.request_denied";
    public const string RequestSubmitted = "uma.request_submitted";
}

/// <summary>A resource the user owns, with how many people it is shared with.</summary>
public sealed record OwnedResource(Guid Id, string Name, string? DisplayName, string ResourceServer, IReadOnlyList<string> Scopes, bool OwnerManagedAccess, int SharedWith, int PendingRequests);

/// <summary>A share or a pending request: who, for which scopes.</summary>
public sealed record ResourceShare(Guid Id, Guid ResourceId, string ResourceName, Guid OwnerId, Guid RequesterId, IReadOnlyList<string> Scopes, bool Granted, DateTimeOffset CreatedAt);

/// <summary>UMA 2.0: protection API for resource servers, RPT decisions and owner-managed sharing.</summary>
public interface IUmaService
{
    Task<Result<UmaResource>> RegisterResourceAsync(RealmScope scope, string resourceServer, UmaResourceInput input, CancellationToken ct);

    Task<IReadOnlyList<Guid>> ListResourceIdsAsync(RealmScope scope, string resourceServer, string? name, Guid? ownerId, CancellationToken ct);

    Task<Result<UmaResource>> GetResourceAsync(RealmScope scope, string resourceServer, Guid id, CancellationToken ct);

    Task<Result<UmaResource>> UpdateResourceAsync(RealmScope scope, string resourceServer, Guid id, UmaResourceInput input, CancellationToken ct);

    Task<Result> DeleteResourceAsync(RealmScope scope, string resourceServer, Guid id, CancellationToken ct);

    /// <summary>Creates a short-lived, single-use permission ticket for the resource server's own resources.</summary>
    Task<Result<string>> CreateTicketAsync(RealmScope scope, string resourceServer, IReadOnlyList<RequestedPermission> permissions, CancellationToken ct);

    /// <summary>Decides an RPT request. Fails with an <see cref="UmaErrors"/> code when nothing is granted.</summary>
    Task<Result<UmaGrant>> AuthorizeAsync(RealmScope scope, UmaAuthorizationRequest request, CancellationToken ct);

    Task<IReadOnlyList<OwnedResource>> ListOwnedResourcesAsync(RealmScope scope, Guid ownerId, CancellationToken ct);

    /// <summary>Shares and pending requests for the owner's resources (one resource, or all when null).</summary>
    Task<Result<IReadOnlyList<ResourceShare>>> ListSharesAsync(RealmScope scope, Guid ownerId, Guid? resourceId, CancellationToken ct);

    /// <summary>Grants (or replaces) the scopes a user may use on the owner's resource; empty scopes revoke.</summary>
    Task<Result> ShareAsync(RealmScope scope, Guid ownerId, Guid resourceId, Guid requesterId, IReadOnlyList<string> scopes, CancellationToken ct);

    /// <summary>Removes a share or a pending request on one of the owner's resources.</summary>
    Task<Result> RevokeShareAsync(RealmScope scope, Guid ownerId, Guid shareId, CancellationToken ct);

    /// <summary>Approves or denies a pending request on one of the owner's resources.</summary>
    Task<Result> DecideRequestAsync(RealmScope scope, Guid ownerId, Guid shareId, bool approve, CancellationToken ct);

    /// <summary>Resources other users shared with this user.</summary>
    Task<IReadOnlyList<ResourceShare>> ListSharedWithMeAsync(RealmScope scope, Guid userId, CancellationToken ct);
}
