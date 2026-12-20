using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Federation.Application;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.Federation.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Federation.Api;

/// <summary>
/// Identity brokering (Keycloak's identity providers): a realm lets users sign in with an external OpenID Connect or
/// SAML 2.0 provider and links those accounts to local users. The browser side of the flow lives in the Protocol module.
/// </summary>
public sealed class FederationModule : IModule
{
    public string Name => "Federation";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.AddModuleDbContext<FederationDbContext>(configuration, Name, FederationDbContext.Schema);
        services.Configure<FederationOptions>(configuration.GetSection(FederationOptions.Section));
        services.AddMemoryCache();
        services.AddScoped<FederationService>();
        services.AddScoped<IFederatedIdentityStore>(sp => sp.GetRequiredService<FederationService>());
        services.AddScoped<IIdentityBroker, OidcBroker>();
        services.AddScoped<IdentityPlatform.Directory.Contracts.IUserDeletionListener, UserDeletionCleanup>();
        services.AddHttpClient(FederationService.HttpClientName)
            .ConfigurePrimaryHttpMessageHandler(() => OutboundHttp.CreateHandler(
                configuration.GetValue<bool>($"{OutboundHttpOptions.Section}:{nameof(OutboundHttpOptions.AllowPrivateNetworks)}")));
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        var providers = endpoints.MapRealmAdminGroup("identity-providers", "Identity providers");
        providers.MapGet("/", async (HttpContext http, FederationService service, CancellationToken ct) =>
            Results.Ok(await service.ListAsync(http.RealmScope(), ct)));
        providers.MapPost("/", async (HttpContext http, IdentityProviderInput input, FederationService service, CancellationToken ct) =>
            (await service.CreateAsync(http.RealmScope(), input, ct)).ToHttp(p => Results.Created($"{http.Request.Path}/{p.Alias}", p)));
        providers.MapPost("/discover", async (DiscoveryRequest request, FederationService service, CancellationToken ct) =>
            (await service.DiscoverAsync(request, ct)).ToHttp());
        providers.MapPost("/import-saml-metadata", async (SamlMetadataRequest request, FederationService service, CancellationToken ct) =>
            (await service.ImportSamlMetadataAsync(request, ct)).ToHttp());
        providers.MapGet("/{alias}", async (HttpContext http, string alias, FederationService service, CancellationToken ct) =>
            (await service.GetAsync(http.RealmScope(), alias, ct)).ToHttp());
        providers.MapPut("/{alias}", async (HttpContext http, string alias, IdentityProviderInput input, FederationService service, CancellationToken ct) =>
            (await service.UpdateAsync(http.RealmScope(), alias, input, ct)).ToHttp());
        providers.MapDelete("/{alias}", async (HttpContext http, string alias, FederationService service, CancellationToken ct) =>
            (await service.DeleteAsync(http.RealmScope(), alias, ct)).ToHttp());

        var users = endpoints.MapRealmAdminGroup("users", "Users");
        users.MapGet("/{userId:guid}/federated-identities", async (HttpContext http, Guid userId, FederationService service, CancellationToken ct) =>
            (await service.ListUserLinksAsync(http.RealmScope(), userId, ct)).ToHttp());
        users.MapDelete("/{userId:guid}/federated-identities/{alias}", async (HttpContext http, Guid userId, string alias, FederationService service, CancellationToken ct) =>
            (await service.UnlinkAsync(http.RealmScope(), userId, alias, ct)).ToHttp());
    }
}
