using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Keys.Application;
using IdentityPlatform.Keys.Contracts;
using IdentityPlatform.Keys.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Keys.Api;

public sealed class KeysModule : IModule
{
    public string Name => "Keys";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.AddModuleDbContext<KeysDbContext>(configuration, Name, KeysDbContext.Schema);
        services.AddMemoryCache();
        services.AddScoped<RealmKeyStore>();
        services.AddScoped<IRealmKeyStore>(sp => sp.GetRequiredService<RealmKeyStore>());
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapRealmAdminGroup("keys", "Keys");
        group.MapGet("/", async (HttpContext http, RealmKeyStore keys, CancellationToken ct) =>
            Results.Ok(await keys.ListAsync(http.RealmScope(), ct)));
        group.MapPost("/rotate", async (HttpContext http, RealmKeyStore keys, CancellationToken ct) =>
            Results.Ok(await keys.RotateAsync(http.RealmScope(), ct)));
        group.MapPost("/{keyId}/retire", async (HttpContext http, string keyId, RealmKeyStore keys, CancellationToken ct) =>
            (await keys.RetireAsync(http.RealmScope(), keyId, ct)).ToHttp());
    }
}
