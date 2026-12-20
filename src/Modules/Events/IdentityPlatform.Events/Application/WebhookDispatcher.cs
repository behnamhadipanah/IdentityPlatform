using System.Text;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Events.Domain;
using IdentityPlatform.Events.Infrastructure;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Events.Application;

/// <summary>
/// Delivers queued webhook events: signs each body with the webhook's key, retries failures with backoff, and
/// leases each row before sending so several instances never send the same delivery at the same time.
/// A 2xx answer, or 409 (the receiver already has the event), completes a delivery.
/// </summary>
public sealed partial class WebhookDispatcher(
    IServiceScopeFactory scopes, IHttpClientFactory httpClients, IDataProtectionProvider dataProtection, IClock clock,
    IOptions<WebhookOptions> options, ILogger<WebhookDispatcher> logger) : BackgroundService
{
    public const string HttpClientName = "webhooks";
    private static readonly TimeSpan Lease = TimeSpan.FromMinutes(2);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var interval = TimeSpan.FromMilliseconds(Math.Max(options.Value.PollMilliseconds, 50));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await DispatchDueAsync(stoppingToken);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                LogDispatchFailed(logger, exception);
            }

            try
            {
                await Task.Delay(interval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <summary>Sends every delivery that is due now. Returns how many were attempted.</summary>
    public async Task<int> DispatchDueAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<EventsDbContext>();
        var now = clock.UtcNow;
        var due = await db.Deliveries.Where(d => d.NextAttemptAt != null && d.NextAttemptAt <= now)
            .OrderBy(d => d.NextAttemptAt).Select(d => new { d.Id, d.NextAttemptAt }).Take(20).ToListAsync(ct);
        var attempted = 0;
        foreach (var candidate in due)
        {
            var leased = await db.Deliveries.Where(d => d.Id == candidate.Id && d.NextAttemptAt == candidate.NextAttemptAt)
                .ExecuteUpdateAsync(s => s.SetProperty(d => d.NextAttemptAt, now + Lease), ct);
            if (leased == 0)
            {
                continue; // Another instance took it.
            }

            var delivery = await db.Deliveries.FirstAsync(d => d.Id == candidate.Id, ct);
            var webhook = await db.Webhooks.AsNoTracking().FirstOrDefaultAsync(w => w.Id == delivery.WebhookId, ct);
            if (webhook is null || !webhook.Enabled)
            {
                delivery.AttemptFailed("The webhook is disabled.", clock.UtcNow);
            }
            else
            {
                await SendAsync(webhook, delivery, ct);
            }

            await db.SaveChangesAsync(ct);
            attempted++;
        }

        return attempted;
    }

    private async Task SendAsync(Webhook webhook, WebhookDelivery delivery, CancellationToken ct)
    {
        var body = Encoding.UTF8.GetBytes(delivery.Payload);
        var key = WebhookService.Protector(dataProtection).Unprotect(Convert.FromBase64String(webhook.ProtectedSecret));
        using var request = new HttpRequestMessage(HttpMethod.Post, webhook.Url) { Content = new ByteArrayContent(body) };
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        request.Headers.TryAddWithoutValidation(webhook.SignatureHeader, WebhookService.Sign(body, key));
        request.Headers.TryAddWithoutValidation("X-IdentityPlatform-Event-Id", delivery.EventId.ToString());
        request.Headers.TryAddWithoutValidation("X-IdentityPlatform-Event-Type", delivery.EventType);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(options.Value.TimeoutSeconds, 1, 60)));
            using var response = await httpClients.CreateClient(HttpClientName).SendAsync(request, timeout.Token);
            if (response.IsSuccessStatusCode || response.StatusCode == System.Net.HttpStatusCode.Conflict)
            {
                delivery.Delivered(clock.UtcNow);
                PlatformMetrics.WebhookDeliveries.Add(1, new KeyValuePair<string, object?>("result", "delivered"));
                return;
            }

            delivery.AttemptFailed($"HTTP {(int)response.StatusCode}", clock.UtcNow);
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            delivery.AttemptFailed(exception is TaskCanceledException ? "Timed out." : exception.Message, clock.UtcNow);
        }

        PlatformMetrics.WebhookDeliveries.Add(1, new KeyValuePair<string, object?>("result", "failed"));
        LogDeliveryFailed(logger, delivery.Id, webhook.Id, delivery.Attempts, delivery.LastError);
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Webhook dispatch loop failed.")]
    private static partial void LogDispatchFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Webhook delivery {DeliveryId} to {WebhookId} failed (attempt {Attempts}): {Error}")]
    private static partial void LogDeliveryFailed(ILogger logger, Guid deliveryId, Guid webhookId, int attempts, string? error);
}
