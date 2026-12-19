using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Events.Contracts;
using IdentityPlatform.Events.Domain;
using IdentityPlatform.Events.Infrastructure;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Events.Application;

public sealed class WebhookOptions
{
    public const string Section = "Webhooks";

    /// <summary>Allows http:// URLs on any host (local development). https is always allowed; http is otherwise allowed only for loopback.</summary>
    public bool AllowHttp { get; set; }

    /// <summary>How often the dispatcher looks for due deliveries.</summary>
    public int PollMilliseconds { get; set; } = 2000;

    public int TimeoutSeconds { get; set; } = 10;
}

public sealed record CreateWebhookRequest(string? Name, string? Url, IReadOnlyList<string>? EventTypes, string? SignatureHeader, string? Secret);

public sealed record WebhookDto(Guid Id, string Name, string Url, IReadOnlyList<string> EventTypes, string SignatureHeader, bool Enabled, DateTimeOffset CreatedAt);

/// <summary>Returned once at creation: <see cref="Secret"/> is the base64 HMAC key and cannot be read again.</summary>
public sealed record CreatedWebhookDto(WebhookDto Webhook, string Secret);

public sealed record WebhookDeliveryDto(
    Guid Id, Guid EventId, string EventType, int Attempts, DateTimeOffset CreatedAt, DateTimeOffset? NextAttemptAt,
    DateTimeOffset? DeliveredAt, DateTimeOffset? FailedAt, string? LastError);

public sealed partial class WebhookService(
    EventsDbContext db, IDataProtectionProvider dataProtection, IClock clock, IAuditLog audit, IOptions<WebhookOptions> options) : IRealmEventPublisher
{
    public const string DefaultSignatureHeader = "X-IdentityPlatform-Signature";
    private const string ProtectorPurpose = "IdentityPlatform.Events.WebhookSecret.v1";

    private static readonly HashSet<string> ReservedHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Host", "Content-Type", "Content-Length", "Authorization", "Cookie", "Transfer-Encoding", "Connection", "User-Agent",
    };

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    [GeneratedRegex("^[A-Za-z0-9-]{1,100}$")]
    private static partial Regex HeaderName();

    internal static IDataProtector Protector(IDataProtectionProvider provider) => provider.CreateProtector(ProtectorPurpose);

    /// <summary>Lowercase hex HMAC-SHA256 of the exact request body.</summary>
    public static string Sign(ReadOnlySpan<byte> body, ReadOnlySpan<byte> key) => Convert.ToHexStringLower(HMACSHA256.HashData(key, body));

    public async Task<Result<CreatedWebhookDto>> CreateAsync(RealmScope scope, CreateWebhookRequest request, CancellationToken ct)
    {
        var name = string.IsNullOrWhiteSpace(request.Name) ? "webhook" : request.Name.Trim();
        if (name.Length > 100)
        {
            return Error.Validation("webhook.name.invalid", "name must be at most 100 characters.");
        }

        if (!Uri.TryCreate(request.Url, UriKind.Absolute, out var url) || url.Scheme is not ("https" or "http") || request.Url!.Length > 2000
            || !string.IsNullOrEmpty(url.UserInfo))
        {
            return Error.Validation("webhook.url.invalid", "url must be an absolute https URL without credentials.");
        }

        if (url.Scheme == "http" && !url.IsLoopback && !options.Value.AllowHttp)
        {
            return Error.Validation("webhook.url.insecure", "url must use https (http is allowed only for loopback, or with Webhooks:AllowHttp).");
        }

        var types = request.EventTypes ?? [];
        if (types.Count == 0 || types.Any(t => !RealmEventTypes.All.Contains(t)))
        {
            return Error.Validation("webhook.event_types.invalid", $"eventTypes must list one or more of: {string.Join(", ", RealmEventTypes.All.Order())}.");
        }

        var header = string.IsNullOrWhiteSpace(request.SignatureHeader) ? DefaultSignatureHeader : request.SignatureHeader.Trim();
        if (!HeaderName().IsMatch(header) || ReservedHeaders.Contains(header))
        {
            return Error.Validation("webhook.signature_header.invalid", "signatureHeader must be a custom header name (letters, digits and '-').");
        }

        byte[] secret;
        if (string.IsNullOrEmpty(request.Secret))
        {
            secret = RandomNumberGenerator.GetBytes(32);
        }
        else
        {
            try
            {
                secret = Convert.FromBase64String(request.Secret);
            }
            catch (FormatException)
            {
                return Error.Validation("webhook.secret.invalid", "secret must be base64.");
            }

            if (secret.Length is < 32 or > 256)
            {
                return Error.Validation("webhook.secret.invalid", "secret must decode to 32-256 bytes.");
            }
        }

        if (await db.Webhooks.CountAsync(w => w.TenantId == scope.TenantId && w.RealmId == scope.RealmId, ct) >= 20)
        {
            return Error.Validation("webhook.limit", "A realm can have at most 20 webhooks.");
        }

        var webhook = new Webhook(scope.TenantId, scope.RealmId, name, url.ToString(), types, header,
            Convert.ToBase64String(Protector(dataProtection).Protect(secret)), clock.UtcNow);
        db.Webhooks.Add(webhook);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("webhook.created", AuditOutcome.Success, scope.TenantId, scope.RealmId, "webhook", webhook.Id.ToString(),
            new Dictionary<string, string?> { ["url"] = webhook.Url, ["eventTypes"] = string.Join(',', webhook.EventTypes) }), ct);
        return new CreatedWebhookDto(ToDto(webhook), Convert.ToBase64String(secret));
    }

    public async Task<IReadOnlyList<WebhookDto>> ListAsync(RealmScope scope, CancellationToken ct) =>
        (await db.Webhooks.AsNoTracking().Where(w => w.TenantId == scope.TenantId && w.RealmId == scope.RealmId).OrderBy(w => w.CreatedAt).ToListAsync(ct))
            .Select(ToDto).ToList();

    public async Task<Result> SetEnabledAsync(RealmScope scope, Guid id, bool enabled, CancellationToken ct)
    {
        var webhook = await FindAsync(scope, id, ct);
        if (webhook is null)
        {
            return NotFound;
        }

        webhook.SetEnabled(enabled);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry(enabled ? "webhook.enabled" : "webhook.disabled", AuditOutcome.Success, scope.TenantId, scope.RealmId, "webhook", id.ToString()), ct);
        return Result.Success();
    }

    public async Task<Result> DeleteAsync(RealmScope scope, Guid id, CancellationToken ct)
    {
        var webhook = await FindAsync(scope, id, ct);
        if (webhook is null)
        {
            return NotFound;
        }

        db.Webhooks.Remove(webhook);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("webhook.deleted", AuditOutcome.Success, scope.TenantId, scope.RealmId, "webhook", id.ToString()), ct);
        return Result.Success();
    }

    public async Task<Result<IReadOnlyList<WebhookDeliveryDto>>> ListDeliveriesAsync(RealmScope scope, Guid id, CancellationToken ct)
    {
        if (await FindAsync(scope, id, ct) is null)
        {
            return NotFound;
        }

        var list = await db.Deliveries.AsNoTracking().Where(d => d.WebhookId == id).OrderByDescending(d => d.CreatedAt).Take(100)
            .Select(d => new WebhookDeliveryDto(d.Id, d.EventId, d.EventType, d.Attempts, d.CreatedAt, d.NextAttemptAt, d.DeliveredAt, d.FailedAt, d.LastError))
            .ToListAsync(ct);
        return Result<IReadOnlyList<WebhookDeliveryDto>>.Ok(list);
    }

    public async Task PublishAsync(RealmScope scope, string eventType, Guid userId, CancellationToken cancellationToken = default)
    {
        var webhooks = await db.Webhooks.AsNoTracking()
            .Where(w => w.TenantId == scope.TenantId && w.RealmId == scope.RealmId && w.Enabled)
            .ToListAsync(cancellationToken);
        var subscribed = webhooks.Where(w => w.EventTypes.Contains(eventType)).ToList();
        if (subscribed.Count == 0)
        {
            return;
        }

        var eventId = Guid.CreateVersion7();
        var now = clock.UtcNow;
        // The receiver's contract: no secrets, the user id and subject, and a stable id for de-duplication.
        var payload = JsonSerializer.Serialize(new
        {
            issuerEventId = eventId.ToString(),
            eventType,
            userId = userId.ToString(),
            externalSubject = userId.ToString(),
            occurredAt = now.ToString("O", System.Globalization.CultureInfo.InvariantCulture),
            tenantId = scope.TenantId.ToString(),
            realmId = scope.RealmId.ToString(),
        }, Json);
        foreach (var webhook in subscribed)
        {
            db.Deliveries.Add(new WebhookDelivery(webhook.Id, eventId, eventType, payload, now));
        }

        await db.SaveChangesAsync(cancellationToken);
    }

    private static readonly Error NotFound = Error.NotFound("webhook.not_found", "Webhook not found.");

    private Task<Webhook?> FindAsync(RealmScope scope, Guid id, CancellationToken ct) =>
        db.Webhooks.FirstOrDefaultAsync(w => w.Id == id && w.TenantId == scope.TenantId && w.RealmId == scope.RealmId, ct);

    private static WebhookDto ToDto(Webhook w) => new(w.Id, w.Name, w.Url, w.EventTypes, w.SignatureHeader, w.Enabled, w.CreatedAt);
}
