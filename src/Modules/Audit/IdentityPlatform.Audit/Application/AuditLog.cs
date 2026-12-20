using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Audit.Domain;
using IdentityPlatform.Audit.Infrastructure;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Audit.Application;

/// <summary>
/// Writes audit events. The table is append-only (a database trigger refuses UPDATE, DELETE and TRUNCATE) and every
/// event is chained to the one before it by an HMAC, so a change made around the trigger shows up on verification.
/// </summary>
internal sealed partial class AuditLog(
    AuditDbContext db, ICurrentActor currentActor, IClock clock, IOptions<AuditOptions> options, ILogger<AuditLog> logger) : IAuditLog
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
            AuditChain.Truncate(clock.UtcNow), entry.TenantId, entry.RealmId,
            entry.ActorType ?? actor.Type, entry.ActorId ?? actor.Id,
            entry.Action, entry.Outcome, entry.TargetType, entry.TargetId, currentActor.CorrelationId, details);

        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        // One writer at a time extends the chain; the lock ends with the transaction.
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        await db.Database.ExecuteSqlAsync($"SELECT pg_advisory_xact_lock({AuditChain.AdvisoryLockId})", cancellationToken);
        var last = await db.Events.AsNoTracking()
            .OrderByDescending(e => e.Sequence)
            .Select(e => new { e.Sequence, e.Hash })
            .FirstOrDefaultAsync(cancellationToken);

        var sequence = (last?.Sequence ?? 0) + 1;
        var previous = last?.Hash ?? string.Empty;
        auditEvent.Chain(sequence, previous, string.Empty);
        auditEvent.Chain(sequence, previous, AuditChain.ComputeHash(AuditChain.ParseKey(options.Value.IntegrityKey), previous, auditEvent));

        db.Events.Add(auditEvent);
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        PlatformMetrics.AuditAppendDuration.Record(System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalSeconds);
        PlatformMetrics.AuditEvents.Add(1, new KeyValuePair<string, object?>("action", entry.Action), new KeyValuePair<string, object?>("outcome", entry.Outcome));
        LogRecorded(logger, entry.Action, entry.Outcome, entry.TenantId, entry.RealmId);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Audit {Action} {Outcome} tenant={TenantId} realm={RealmId}")]
    private static partial void LogRecorded(ILogger logger, string action, string outcome, Guid? tenantId, Guid? realmId);
}

public sealed record AuditEventDto(
    Guid Id, DateTimeOffset OccurredAt, Guid? TenantId, Guid? RealmId, string ActorType, string ActorId,
    string Action, string Outcome, string? TargetType, string? TargetId, string? CorrelationId,
    IReadOnlyDictionary<string, string?> Details, long Sequence, string? Hash);

/// <summary>Result of walking the whole chain. Keep <see cref="LastSequence"/> and <see cref="LastHash"/> outside the
/// database (a ticket, a log store) as an anchor: a later run that does not reach them shows the tail was cut.</summary>
public sealed record AuditVerification(
    bool Valid, bool Keyed, long Checked, long Unchained, long? LastSequence, string? LastHash,
    long? FirstInvalidSequence, string? Reason);

internal sealed class AuditVerifier(AuditDbContext db, IOptions<AuditOptions> options)
{
    private const int BatchSize = 1000;

    public async Task<AuditVerification> VerifyAsync(CancellationToken ct)
    {
        var key = AuditChain.ParseKey(options.Value.IntegrityKey);
        long expected = 1, chained = 0, unchained = 0, after = 0;
        string? previous = null;
        while (true)
        {
            var batch = await db.Events.AsNoTracking().Where(e => e.Sequence > after).OrderBy(e => e.Sequence).Take(BatchSize).ToListAsync(ct);
            foreach (var e in batch)
            {
                string? reason;
                if (previous is null && e.Hash is null)
                {
                    // Written before the chain existed (numbered by the migration): only order is checked.
                    reason = e.Sequence == expected ? null : $"Expected sequence {expected} but found {e.Sequence}: events were removed or inserted.";
                    unchained++;
                }
                else
                {
                    reason = AuditChain.Check(key, expected, previous ?? string.Empty, e);
                    chained++;
                    previous = e.Hash;
                }

                if (reason is not null)
                {
                    return new AuditVerification(false, key is not null, chained + unchained - 1, unchained, expected - 1, previous, e.Sequence, reason);
                }

                expected++;
                after = e.Sequence;
            }

            if (batch.Count < BatchSize)
            {
                return new AuditVerification(true, key is not null, chained + unchained, unchained, after == 0 ? null : after, previous, null, null);
            }
        }
    }
}
