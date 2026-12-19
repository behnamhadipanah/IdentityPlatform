using IdentityPlatform.AccessControl.Application;
using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.AccessControl.Infrastructure;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.AccessControl.Api;

public sealed class AccessControlModule : IModule
{
    public string Name => "AccessControl";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.AddModuleDbContext<AccessControlDbContext>(configuration, Name, AccessControlDbContext.Schema);
        services.AddScoped<RoleService>();
        services.AddScoped<IRoleQueries>(sp => sp.GetRequiredService<RoleService>());
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        var roles = endpoints.MapRealmAdminGroup("roles", "Roles");
        roles.MapPost("/", async (HttpContext http, RoleRequest request, RoleService service, CancellationToken ct) =>
            (await service.CreateAsync(http.RealmScope(), request, ct)).ToHttp(r => Results.Created($"{http.Request.Path}/{r.Id}", r)));
        roles.MapGet("/", async (HttpContext http, int? page, int? pageSize, RoleService service, CancellationToken ct) =>
            Results.Ok(await service.ListAsync(http.RealmScope(), new PageRequest(page ?? 1, pageSize ?? 50), ct)));
        roles.MapPatch("/{roleId:guid}", async (HttpContext http, Guid roleId, RoleRequest request, RoleService service, CancellationToken ct) =>
            (await service.UpdateAsync(http.RealmScope(), roleId, request, ct)).ToHttp());
        roles.MapDelete("/{roleId:guid}", async (HttpContext http, Guid roleId, RoleService service, CancellationToken ct) =>
            (await service.DeleteAsync(http.RealmScope(), roleId, ct)).ToHttp());
        roles.MapPut("/{roleId:guid}/users/{userId:guid}", async (HttpContext http, Guid roleId, Guid userId, RoleService service, CancellationToken ct) =>
            (await service.SetAssignmentAsync(http.RealmScope(), roleId, PrincipalType.User, userId.ToString(), true, ct)).ToHttp());
        roles.MapDelete("/{roleId:guid}/users/{userId:guid}", async (HttpContext http, Guid roleId, Guid userId, RoleService service, CancellationToken ct) =>
            (await service.SetAssignmentAsync(http.RealmScope(), roleId, PrincipalType.User, userId.ToString(), false, ct)).ToHttp());
        roles.MapPut("/{roleId:guid}/clients/{clientId}", async (HttpContext http, Guid roleId, string clientId, RoleService service, CancellationToken ct) =>
            (await service.SetAssignmentAsync(http.RealmScope(), roleId, PrincipalType.Client, clientId, true, ct)).ToHttp());
        roles.MapDelete("/{roleId:guid}/clients/{clientId}", async (HttpContext http, Guid roleId, string clientId, RoleService service, CancellationToken ct) =>
            (await service.SetAssignmentAsync(http.RealmScope(), roleId, PrincipalType.Client, clientId, false, ct)).ToHttp());

        endpoints.MapRealmAdminGroup("users/{userId:guid}/roles", "Roles")
            .MapGet("/", async (HttpContext http, Guid userId, RoleService service, CancellationToken ct) =>
                Results.Ok(await service.GetRoleNamesAsync(http.RealmScope(), PrincipalType.User, userId.ToString(), ct)));
    }
}
