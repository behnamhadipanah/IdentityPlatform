using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Events.Application;
using IdentityPlatform.Events.Contracts;
using IdentityPlatform.Events.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Events.Api;

/// <summary>
/// Realm webhooks (Keycloak's event listeners): user events such as password resets are signed with HMAC-SHA256
/// and posted to subscribed applications in the background.
/// </summary>
public sealed class EventsModule : IModule
{
    public string Name => "Events";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.AddModuleDbContext<EventsDbContext>(configuration, Name, EventsDbContext.Schema);
        services.Configure<WebhookOptions>(configuration.GetSection(WebhookOptions.Section));
        services.AddScoped<WebhookService>();
        services.AddScoped<IRealmEventPublisher>(sp => sp.GetRequiredService<WebhookService>());
        services.AddHttpClient(WebhookDispatcher.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttp.CreateHandler(
                configuration.GetValue<bool>($"{OutboundHttpOptions.Section}:{nameof(OutboundHttpOptions.AllowPrivateNetworks)}")));
        services.AddSingleton<WebhookDispatcher>();
        services.AddHostedService(sp => sp.GetRequiredService<WebhookDispatcher>());
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        var webhooks = endpoints.MapRealmAdminGroup("webhooks", "Webhooks");
        webhooks.MapPost("/", async (HttpContext http, CreateWebhookRequest request, WebhookService service, CancellationToken ct) =>
            (await service.CreateAsync(http.RealmScope(), request, ct)).ToHttp(w => Results.Created($"{http.Request.Path}/{w.Webhook.Id}", w)));
        webhooks.MapGet("/", async (HttpContext http, WebhookService service, CancellationToken ct) =>
            Results.Ok(await service.ListAsync(http.RealmScope(), ct)));
        webhooks.MapPost("/{id:guid}/enable", async (HttpContext http, Guid id, WebhookService service, CancellationToken ct) =>
            (await service.SetEnabledAsync(http.RealmScope(), id, true, ct)).ToHttp());
        webhooks.MapPost("/{id:guid}/disable", async (HttpContext http, Guid id, WebhookService service, CancellationToken ct) =>
            (await service.SetEnabledAsync(http.RealmScope(), id, false, ct)).ToHttp());
        webhooks.MapDelete("/{id:guid}", async (HttpContext http, Guid id, WebhookService service, CancellationToken ct) =>
            (await service.DeleteAsync(http.RealmScope(), id, ct)).ToHttp());
        webhooks.MapGet("/{id:guid}/deliveries", async (HttpContext http, Guid id, WebhookService service, CancellationToken ct) =>
            (await service.ListDeliveriesAsync(http.RealmScope(), id, ct)).ToHttp());
    }
}
