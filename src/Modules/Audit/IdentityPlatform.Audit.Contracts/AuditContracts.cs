namespace IdentityPlatform.Audit.Contracts;

public static class AuditOutcome
{
    public const string Success = "success";
    public const string Failure = "failure";
}

/// <summary>
/// A security or management event. Never put passwords, secrets, tokens or OTPs in <see cref="Details"/>.
/// When <see cref="ActorType"/> is null the actor is taken from the current request.
/// </summary>
public sealed record AuditEntry(
    string Action,
    string Outcome,
    Guid? TenantId,
    Guid? RealmId,
    string? TargetType = null,
    string? TargetId = null,
    IReadOnlyDictionary<string, string?>? Details = null,
    string? ActorType = null,
    string? ActorId = null);

public interface IAuditLog
{
    Task RecordAsync(AuditEntry entry, CancellationToken cancellationToken = default);
}
