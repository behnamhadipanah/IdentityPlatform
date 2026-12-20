using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.Sessions.Domain;
using IdentityPlatform.Sessions.Infrastructure;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Sessions.Application;

public sealed record SessionDto(
    Guid Id, Guid UserId, DateTimeOffset AuthenticatedAt, DateTimeOffset LastSeenAt, DateTimeOffset ExpiresAt,
    IReadOnlyList<string> AuthenticationMethods, string? IpAddress, string? UserAgent, bool Active);

public sealed class SessionService(SessionsDbContext db, IClock clock, IAuditLog audit) : ISessionStore
{
    // Avoid a write on every request: LastSeenAt is refreshed at most once a minute.
    private static readonly TimeSpan TouchGranularity = TimeSpan.FromMinutes(1);

    public async Task<SessionInfo> CreateAsync(RealmScope scope, NewSession session, CancellationToken cancellationToken)
    {
        var entity = new UserSession(scope, session.UserId, session.IdleTimeout, session.MaxLifetime, session.AuthenticationMethods, session.IpAddress, session.UserAgent, clock.UtcNow);
        db.Sessions.Add(entity);
        await db.SaveChangesAsync(cancellationToken);
        await audit.RecordAsync(new AuditEntry("session.created", AuditOutcome.Success, scope.TenantId, scope.RealmId, "session", entity.Id.ToString(),
            ActorType: "user", ActorId: session.UserId.ToString()), cancellationToken);
        return ToInfo(entity);
    }

    public async Task<SessionInfo?> GetActiveAsync(RealmScope scope, Guid sessionId, bool touch, CancellationToken cancellationToken)
    {
        var session = await Scoped(scope).FirstOrDefaultAsync(s => s.Id == sessionId, cancellationToken);
        var now = clock.UtcNow;
        if (session is null || !session.IsActive(now))
        {
            return null;
        }

        if (touch && now - session.LastSeenAt > TouchGranularity)
        {
            session.Touch(now);
            await db.SaveChangesAsync(cancellationToken);
        }

        return ToInfo(session);
    }

    public async Task RevokeAsync(RealmScope scope, Guid sessionId, string reason, CancellationToken cancellationToken)
    {
        var session = await Scoped(scope).FirstOrDefaultAsync(s => s.Id == sessionId, cancellationToken);
        if (session is null || session.RevokedAt is not null)
        {
            return;
        }

        session.Revoke(reason, clock.UtcNow);
        await db.SaveChangesAsync(cancellationToken);
        await audit.RecordAsync(new AuditEntry("session.revoked", AuditOutcome.Success, scope.TenantId, scope.RealmId, "session", sessionId.ToString(),
            new Dictionary<string, string?> { ["reason"] = reason }), cancellationToken);
    }

    public async Task<IReadOnlyList<SessionDto>> ListForUserAsync(RealmScope scope, Guid userId, CancellationToken ct)
    {
        var now = clock.UtcNow;
        var sessions = await Scoped(scope).AsNoTracking()
            .Where(s => s.UserId == userId && s.RevokedAt == null && s.ExpiresAt > now)
            .OrderByDescending(s => s.AuthenticatedAt)
            .Take(200)
            .ToListAsync(ct);
        return sessions.Select(s => new SessionDto(s.Id, s.UserId, s.AuthenticatedAt, s.LastSeenAt, s.ExpiresAt, s.AuthenticationMethods, s.IpAddress, s.UserAgent, s.IsActive(now))).ToList();
    }

    public async Task<Result> RevokeOneAsync(RealmScope scope, Guid sessionId, CancellationToken ct)
    {
        if (!await Scoped(scope).AnyAsync(s => s.Id == sessionId, ct))
        {
            return Error.NotFound("session.not_found", "Session not found.");
        }

        await RevokeAsync(scope, sessionId, "admin", ct);
        return Result.Success();
    }

    public async Task<int> RevokeAllForUserAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken)
    {
        var now = clock.UtcNow;
        var sessions = await Scoped(scope).Where(s => s.UserId == userId && s.RevokedAt == null).ToListAsync(cancellationToken);
        foreach (var session in sessions)
        {
            session.Revoke("admin_all", now);
        }

        await db.SaveChangesAsync(cancellationToken);
        await audit.RecordAsync(new AuditEntry("session.revoked_all", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(),
            new Dictionary<string, string?> { ["count"] = sessions.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) }), cancellationToken);
        return sessions.Count;
    }

    public async Task<IReadOnlyList<UserSessionView>> ListActiveForUserAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken)
    {
        var now = clock.UtcNow;
        var sessions = await Scoped(scope).AsNoTracking()
            .Where(s => s.UserId == userId && s.RevokedAt == null && s.ExpiresAt > now)
            .OrderByDescending(s => s.AuthenticatedAt)
            .Take(200)
            .ToListAsync(cancellationToken);
        return sessions.Where(s => s.IsActive(now))
            .Select(s => new UserSessionView(s.Id, s.AuthenticatedAt, s.LastSeenAt, s.ExpiresAt, s.AuthenticationMethods, s.IpAddress, s.UserAgent))
            .ToList();
    }

    public async Task<int> RevokeOthersAsync(RealmScope scope, Guid userId, Guid? keepSessionId, string reason, CancellationToken cancellationToken)
    {
        var now = clock.UtcNow;
        var sessions = await Scoped(scope).Where(s => s.UserId == userId && s.RevokedAt == null && s.Id != keepSessionId).ToListAsync(cancellationToken);
        foreach (var session in sessions)
        {
            session.Revoke(reason, now);
        }

        await db.SaveChangesAsync(cancellationToken);
        await audit.RecordAsync(new AuditEntry("session.revoked_others", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(),
            new Dictionary<string, string?> { ["count"] = sessions.Count.ToString(System.Globalization.CultureInfo.InvariantCulture), ["reason"] = reason }), cancellationToken);
        return sessions.Count;
    }

    private IQueryable<UserSession> Scoped(RealmScope scope) => db.Sessions.Where(s => s.TenantId == scope.TenantId && s.RealmId == scope.RealmId);

    private static SessionInfo ToInfo(UserSession s) => new(s.Id, s.UserId, s.AuthenticatedAt, s.AuthenticationMethods);
}
