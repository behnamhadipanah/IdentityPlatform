using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Application;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Clients.Infrastructure;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Clients.Api;

public sealed class ClientsModule : IModule
{
    public string Name => "Clients";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.AddModuleDbContext<ClientsDbContext>(configuration, Name, ClientsDbContext.Schema);
        services.AddScoped<ClientService>();
        services.AddScoped<IClientRegistry>(sp => sp.GetRequiredService<ClientService>());
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapRealmAdminGroup("clients", "Clients");
        group.MapPost("/", async (HttpContext http, RegisterClientRequest request, ClientService service, CancellationToken ct) =>
            (await service.RegisterAsync(http.RealmScope(), request, ct)).ToHttp(c => Results.Created($"{http.Request.Path}/{c.Client.Id}", c)));
        group.MapGet("/", async (HttpContext http, int? page, int? pageSize, string? search, ClientService service, CancellationToken ct) =>
            Results.Ok(await service.ListAsync(http.RealmScope(), new PageRequest(page ?? 1, pageSize ?? 20), search, ct)));
        group.MapGet("/{id:guid}", async (HttpContext http, Guid id, ClientService service, CancellationToken ct) =>
            (await service.GetAsync(http.RealmScope(), id, ct)).ToHttp());
        group.MapPatch("/{id:guid}", async (HttpContext http, Guid id, UpdateClientRequest request, ClientService service, CancellationToken ct) =>
            (await service.UpdateAsync(http.RealmScope(), id, request, ct)).ToHttp());
        group.MapPost("/{id:guid}/rotate-secret", async (HttpContext http, Guid id, ClientService service, CancellationToken ct) =>
            (await service.RotateSecretAsync(http.RealmScope(), id, ct)).ToHttp());
        group.MapPost("/{id:guid}/disable", async (HttpContext http, Guid id, ClientService service, CancellationToken ct) =>
            (await service.SetEnabledAsync(http.RealmScope(), id, false, ct)).ToHttp());
        group.MapPost("/{id:guid}/enable", async (HttpContext http, Guid id, ClientService service, CancellationToken ct) =>
            (await service.SetEnabledAsync(http.RealmScope(), id, true, ct)).ToHttp());
    }
}
