using System.Diagnostics.Metrics;

namespace IdentityPlatform.BuildingBlocks;

/// <summary>
/// Business and operational metrics (meter "IdentityPlatform"), exported with the rest of OpenTelemetry. The alert rules
/// in ops/monitoring/alerts.yml are written against these names (dots become underscores in Prometheus).
/// </summary>
public static class PlatformMetrics
{
    public const string MeterName = "IdentityPlatform";

    private static readonly Meter Meter = new(MeterName);

    /// <summary>Every audited event by action and outcome: logins, token issuance, admin changes, failures.</summary>
    public static readonly Counter<long> AuditEvents = Meter.CreateCounter<long>(
        "identityplatform.audit.events", "{event}", "Audit events written, by action and outcome.");

    /// <summary>Time to append to the audit chain, including the wait for the chain lock.</summary>
    public static readonly Histogram<double> AuditAppendDuration = Meter.CreateHistogram<double>(
        "identityplatform.audit.append.duration", "s", "Time to append one audit event, including the chain lock wait.");

    public static readonly Counter<long> WebhookDeliveries = Meter.CreateCounter<long>(
        "identityplatform.webhook.deliveries", "{delivery}", "Webhook delivery attempts, by result (delivered, failed).");

    public static readonly Counter<long> RateLimited = Meter.CreateCounter<long>(
        "identityplatform.rate_limited", "{request}", "Requests refused by a rate limit, by policy.");

    public static readonly Counter<long> PurgedRows = Meter.CreateCounter<long>(
        "identityplatform.maintenance.purged", "{row}", "Expired rows removed, by kind.");
}
