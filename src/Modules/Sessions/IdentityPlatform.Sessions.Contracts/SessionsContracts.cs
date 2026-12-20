using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Sessions.Contracts;

public sealed record SessionInfo(Guid Id, Guid UserId, DateTimeOffset AuthenticatedAt, IReadOnlyList<string> AuthenticationMethods);

/// <summary>An active session as shown to its own user (account console).</summary>
public sealed record UserSessionView(
    Guid Id, DateTimeOffset AuthenticatedAt, DateTimeOffset LastSeenAt, DateTimeOffset ExpiresAt,
    IReadOnlyList<string> AuthenticationMethods, string? IpAddress, string? UserAgent);

public sealed record NewSession(
    Guid UserId,
    TimeSpan IdleTimeout,
    TimeSpan MaxLifetime,
    IReadOnlyList<string> AuthenticationMethods,
    string? IpAddress,
    string? UserAgent);

/// <summary>SSO sessions. A session is independent of access tokens; revoking it stops refresh and userinfo.</summary>
public interface ISessionStore
{
    Task<SessionInfo> CreateAsync(RealmScope scope, NewSession session, CancellationToken cancellationToken);

    /// <summary>Returns the session if it is not revoked and not past its idle or absolute timeout.</summary>
    Task<SessionInfo?> GetActiveAsync(RealmScope scope, Guid sessionId, bool touch, CancellationToken cancellationToken);

    Task RevokeAsync(RealmScope scope, Guid sessionId, string reason, CancellationToken cancellationToken);

    /// <summary>Revokes every active session of the user (for example after a password reset).</summary>
    Task<int> RevokeAllForUserAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);

    /// <summary>The user's sessions that are still active (not revoked, not idle or past their lifetime), newest first.</summary>
    Task<IReadOnlyList<UserSessionView>> ListActiveForUserAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);

    /// <summary>Revokes every active session of the user except <paramref name="keepSessionId"/>.</summary>
    Task<int> RevokeOthersAsync(RealmScope scope, Guid userId, Guid? keepSessionId, string reason, CancellationToken cancellationToken);
}
