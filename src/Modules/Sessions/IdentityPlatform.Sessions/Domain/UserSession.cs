using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Sessions.Domain;

public sealed class UserSession : RealmScopedEntity
{
    private UserSession()
    {
    }

    public UserSession(RealmScope scope, Guid userId, TimeSpan idle, TimeSpan max, IEnumerable<string> methods, string? ip, string? userAgent, DateTimeOffset now)
    {
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        UserId = userId;
        AuthenticatedAt = now;
        LastSeenAt = now;
        IdleTimeoutSeconds = (int)idle.TotalSeconds;
        ExpiresAt = now + max;
        AuthenticationMethods = methods.ToList();
        IpAddress = ip?[..Math.Min(ip.Length, 64)];
        UserAgent = userAgent?[..Math.Min(userAgent.Length, 300)];
    }

    public Guid UserId { get; private set; }
    public DateTimeOffset AuthenticatedAt { get; private set; }
    public DateTimeOffset LastSeenAt { get; private set; }
    public int IdleTimeoutSeconds { get; private set; }

    /// <summary>Absolute expiry.</summary>
    public DateTimeOffset ExpiresAt { get; private set; }
    public List<string> AuthenticationMethods { get; private set; } = [];
    public string? IpAddress { get; private set; }
    public string? UserAgent { get; private set; }
    public DateTimeOffset? RevokedAt { get; private set; }
    public string? RevokedReason { get; private set; }

    public bool IsActive(DateTimeOffset now) =>
        RevokedAt is null && now < ExpiresAt && now < LastSeenAt.AddSeconds(IdleTimeoutSeconds);

    public void Touch(DateTimeOffset now) => LastSeenAt = now;

    public void Revoke(string reason, DateTimeOffset now)
    {
        if (RevokedAt is null)
        {
            RevokedAt = now;
            RevokedReason = reason.Length > 64 ? reason[..64] : reason;
        }
    }
}
