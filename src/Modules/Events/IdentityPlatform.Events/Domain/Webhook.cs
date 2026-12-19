namespace IdentityPlatform.Events.Domain;

/// <summary>
/// A realm's subscription to user events: an HTTPS endpoint, the event types it wants, and an HMAC-SHA256 key
/// (stored encrypted) used to sign each request body. The signature goes in <see cref="SignatureHeader"/>.
/// </summary>
public sealed class Webhook
{
    private Webhook()
    {
    }

    public Webhook(Guid tenantId, Guid realmId, string name, string url, IEnumerable<string> eventTypes, string signatureHeader, string protectedSecret, DateTimeOffset now)
    {
        Id = Guid.CreateVersion7();
        TenantId = tenantId;
        RealmId = realmId;
        Name = name;
        Url = url;
        EventTypes = eventTypes.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
        SignatureHeader = signatureHeader;
        ProtectedSecret = protectedSecret;
        Enabled = true;
        CreatedAt = now;
    }

    public Guid Id { get; private set; }
    public Guid TenantId { get; private set; }
    public Guid RealmId { get; private set; }
    public string Name { get; private set; } = default!;
    public string Url { get; private set; } = default!;
    public List<string> EventTypes { get; private set; } = [];
    public string SignatureHeader { get; private set; } = default!;
    public string ProtectedSecret { get; private set; } = default!;
    public bool Enabled { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    public void SetEnabled(bool enabled) => Enabled = enabled;
}

/// <summary>One event waiting for, or done with, delivery to one webhook (transactional outbox row).</summary>
public sealed class WebhookDelivery
{
    public const int MaxAttempts = 12;

    private WebhookDelivery()
    {
    }

    public WebhookDelivery(Guid webhookId, Guid eventId, string eventType, string payload, DateTimeOffset now)
    {
        Id = Guid.CreateVersion7();
        WebhookId = webhookId;
        EventId = eventId;
        EventType = eventType;
        Payload = payload;
        CreatedAt = now;
        NextAttemptAt = now;
    }

    public Guid Id { get; private set; }
    public Guid WebhookId { get; private set; }

    /// <summary>The event's id, the same for every webhook; receivers use it to drop duplicates.</summary>
    public Guid EventId { get; private set; }

    public string EventType { get; private set; } = default!;
    public string Payload { get; private set; } = default!;
    public int Attempts { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset? NextAttemptAt { get; private set; }
    public DateTimeOffset? DeliveredAt { get; private set; }
    public DateTimeOffset? FailedAt { get; private set; }
    public string? LastError { get; private set; }

    public void Delivered(DateTimeOffset now)
    {
        Attempts++;
        DeliveredAt = now;
        NextAttemptAt = null;
        LastError = null;
    }

    /// <summary>Schedules a retry with exponential backoff (10 s doubling, at most 1 h), or gives up after the last attempt.</summary>
    public void AttemptFailed(string error, DateTimeOffset now)
    {
        Attempts++;
        LastError = error.Length > 500 ? error[..500] : error;
        if (Attempts >= MaxAttempts)
        {
            FailedAt = now;
            NextAttemptAt = null;
            return;
        }

        var delay = TimeSpan.FromSeconds(Math.Min(10 * Math.Pow(2, Attempts - 1), 3600));
        NextAttemptAt = now + delay;
    }
}
