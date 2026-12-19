using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Audit.Domain;
using IdentityPlatform.Audit.Infrastructure;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.SharedKernel;
using Microsoft.Extensions.Logging;

namespace IdentityPlatform.Audit.Application;

internal sealed partial class AuditLog(AuditDbContext db, ICurrentActor currentActor, IClock clock, ILogger<AuditLog> logger) : IAuditLog
{
    private static readonly HashSet<string> ForbiddenDetailKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "secret", "client_secret", "token", "access_token", "refresh_token", "id_token", "code", "otp",
    };

    public async Task RecordAsync(AuditEntry entry, CancellationToken cancellationToken = default)
    {
        var actor = currentActor.Actor;
        var details = entry.Details?
            .Where(pair => !ForbiddenDetailKeys.Contains(pair.Key))
            .ToDictionary(pair => pair.Key, pair => pair.Value) ?? new Dictionary<string, string?>();

        var auditEvent = new AuditEvent(
            clock.UtcNow, entry.TenantId, entry.RealmId,
            entry.ActorType ?? actor.Type, entry.ActorId ?? actor.Id,
            entry.Action, entry.Outcome, entry.TargetType, entry.TargetId, currentActor.CorrelationId, details);

        db.Events.Add(auditEvent);
        await db.SaveChangesAsync(cancellationToken);
        LogRecorded(logger, entry.Action, entry.Outcome, entry.TenantId, entry.RealmId);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Audit {Action} {Outcome} tenant={TenantId} realm={RealmId}")]
    private static partial void LogRecorded(ILogger logger, string action, string outcome, Guid? tenantId, Guid? realmId);
}

public sealed record AuditEventDto(
    Guid Id, DateTimeOffset OccurredAt, Guid? TenantId, Guid? RealmId, string ActorType, string ActorId,
    string Action, string Outcome, string? TargetType, string? TargetId, string? CorrelationId,
    IReadOnlyDictionary<string, string?> Details);
