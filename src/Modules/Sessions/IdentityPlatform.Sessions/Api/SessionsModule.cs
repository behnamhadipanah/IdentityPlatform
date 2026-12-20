using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Sessions.Application;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.Sessions.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Sessions.Api;

public sealed class SessionsModule : IModule
{
    public string Name => "Sessions";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.AddModuleDbContext<SessionsDbContext>(configuration, Name, SessionsDbContext.Schema);
        services.AddScoped<SessionService>();
        services.AddSingleton<IExpiredDataPurge, ExpiredSessions>();
        services.AddScoped<ISessionStore>(sp => sp.GetRequiredService<SessionService>());
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        var userSessions = endpoints.MapRealmAdminGroup("users/{userId:guid}/sessions", "Sessions");
        userSessions.MapGet("/", async (HttpContext http, Guid userId, SessionService service, CancellationToken ct) =>
            Results.Ok(await service.ListForUserAsync(http.RealmScope(), userId, ct)));
        userSessions.MapDelete("/", async (HttpContext http, Guid userId, SessionService service, CancellationToken ct) =>
            Results.Ok(new { revoked = await service.RevokeAllForUserAsync(http.RealmScope(), userId, ct) }));

        endpoints.MapRealmAdminGroup("sessions", "Sessions")
            .MapDelete("/{sessionId:guid}", async (HttpContext http, Guid sessionId, SessionService service, CancellationToken ct) =>
                (await service.RevokeOneAsync(http.RealmScope(), sessionId, ct)).ToHttp());
    }
}
