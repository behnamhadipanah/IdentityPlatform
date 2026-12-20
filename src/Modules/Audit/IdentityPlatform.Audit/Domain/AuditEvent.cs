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

    /// <summary>Position in the hash chain: 1, 2, 3… without gaps. Events written before the chain existed have no hash.</summary>
    public long Sequence { get; private set; }

    /// <summary>Hash of the event before this one (empty for the first chained event).</summary>
    public string? PreviousHash { get; private set; }

    /// <summary>HMAC-SHA256 (or SHA-256 without a key) of <see cref="PreviousHash"/> and the canonical event, hex.</summary>
    public string? Hash { get; private set; }

    internal void Chain(long sequence, string previousHash, string hash)
    {
        Sequence = sequence;
        PreviousHash = previousHash;
        Hash = hash;
    }
}
