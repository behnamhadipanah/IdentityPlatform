using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Audit.Domain;

public sealed class AuditEvent : Entity
{
    private AuditEvent()
    {
    }

    public AuditEvent(
        DateTimeOffset occurredAt, Guid? tenantId, Guid? realmId, string actorType, string actorId,
        string action, string outcome, string? targetType, string? targetId, string? correlationId,
        Dictionary<string, string?> details)
    {
        OccurredAt = occurredAt;
        TenantId = tenantId;
        RealmId = realmId;
        ActorType = actorType;
        ActorId = actorId;
        Action = action;
        Outcome = outcome;
        TargetType = targetType;
        TargetId = targetId;
        CorrelationId = correlationId;
        Details = details;
    }

    public DateTimeOffset OccurredAt { get; private set; }
    public Guid? TenantId { get; private set; }
    public Guid? RealmId { get; private set; }
    public string ActorType { get; private set; } = default!;
    public string ActorId { get; private set; } = default!;
    public string Action { get; private set; } = default!;
    public string Outcome { get; private set; } = default!;
    public string? TargetType { get; private set; }
    public string? TargetId { get; private set; }
    public string? CorrelationId { get; private set; }
    public Dictionary<string, string?> Details { get; private set; } = new();
}
