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
        services.AddScoped<TenantAdminService>();
        services.AddScoped<AuthorizationService>();
        services.AddScoped<UmaService>();
        services.AddScoped<IUmaService>(sp => sp.GetRequiredService<UmaService>());
        services.AddScoped<IdentityPlatform.Directory.Contracts.IUserDeletionListener, UserDeletionCleanup>();
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        var admins = endpoints.MapGroup("/api/v1/platform/tenants/{tenantId:guid}/admins").WithTags("Tenant admins").RequireAuthorization(AdminPolicies.PlatformAdmin);
        admins.MapGet("/", async (Guid tenantId, TenantAdminService service, CancellationToken ct) =>
            (await service.ListAsync(tenantId, ct)).ToHttp());
        admins.MapPut("/{userId:guid}", async (Guid tenantId, Guid userId, TenantAdminService service, CancellationToken ct) =>
            (await service.AddAsync(tenantId, userId, ct)).ToHttp());
        admins.MapDelete("/{userId:guid}", async (Guid tenantId, Guid userId, TenantAdminService service, CancellationToken ct) =>
            (await service.RemoveAsync(tenantId, userId, ct)).ToHttp());

        // Who am I, for the Admin Console: which areas the caller may open.
        endpoints.MapGet("/api/v1/me", (HttpContext http) =>
            {
                var user = http.User;
                return Results.Ok(new
                {
                    sub = user.FindFirst("sub")?.Value,
                    username = user.FindFirst("preferred_username")?.Value,
                    platformAdmin = user.IsInRole(AdminPolicies.PlatformAdminRole),
                    tenants = AdminPolicies.AdministeredTenants(user),
                });
            })
            .WithTags("Me")
            .RequireAuthorization(AdminPolicies.AdminApiUser);

        var roles = endpoints.MapRealmAdminGroup("roles", "Roles");
        roles.MapPost("/", async (HttpContext http, RoleRequest request, RoleService service, CancellationToken ct) =>
            (await service.CreateAsync(http.RealmScope(), request, ct)).ToHttp(r => Results.Created($"{http.Request.Path}/{r.Id}", r)));
        roles.MapGet("/", async (HttpContext http, int? page, int? pageSize, string? clientId, RoleService service, CancellationToken ct) =>
            Results.Ok(await service.ListAsync(http.RealmScope(), new PageRequest(page ?? 1, pageSize ?? 50), ct, clientId)));
        roles.MapGet("/{roleId:guid}/members", async (HttpContext http, Guid roleId, RoleService service, CancellationToken ct) =>
            (await service.ListMembersAsync(http.RealmScope(), roleId, ct)).ToHttp());
        roles.MapGet("/{roleId:guid}/composites", async (HttpContext http, Guid roleId, RoleService service, CancellationToken ct) =>
            (await service.ListCompositesAsync(http.RealmScope(), roleId, ct)).ToHttp());
        roles.MapPut("/{roleId:guid}/composites/{childId:guid}", async (HttpContext http, Guid roleId, Guid childId, RoleService service, CancellationToken ct) =>
            (await service.SetCompositeAsync(http.RealmScope(), roleId, childId, true, ct)).ToHttp());
        roles.MapDelete("/{roleId:guid}/composites/{childId:guid}", async (HttpContext http, Guid roleId, Guid childId, RoleService service, CancellationToken ct) =>
            (await service.SetCompositeAsync(http.RealmScope(), roleId, childId, false, ct)).ToHttp());
        roles.MapPut("/{roleId:guid}/groups/{groupId:guid}", async (HttpContext http, Guid roleId, Guid groupId, RoleService service, CancellationToken ct) =>
            (await service.SetAssignmentAsync(http.RealmScope(), roleId, PrincipalType.Group, groupId.ToString(), true, ct)).ToHttp());
        roles.MapDelete("/{roleId:guid}/groups/{groupId:guid}", async (HttpContext http, Guid roleId, Guid groupId, RoleService service, CancellationToken ct) =>
            (await service.SetAssignmentAsync(http.RealmScope(), roleId, PrincipalType.Group, groupId.ToString(), false, ct)).ToHttp());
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

        MapAuthorization(endpoints.MapRealmAdminGroup("clients/{clientId}/authz", "Authorization"));

        // Effective realm role names (direct, from groups and through composite roles).
        endpoints.MapRealmAdminGroup("users/{userId:guid}/roles", "Roles")
            .MapGet("/", async (HttpContext http, Guid userId, RoleService service, CancellationToken ct) =>
                Results.Ok(await service.GetRoleNamesAsync(http.RealmScope(), PrincipalType.User, userId.ToString(), ct)));
        endpoints.MapRealmAdminGroup("users/{userId:guid}/role-mappings", "Roles")
            .MapGet("/", async (HttpContext http, Guid userId, RoleService service, CancellationToken ct) =>
                (await service.GetUserRoleMappingsAsync(http.RealmScope(), userId, ct)).ToHttp());
    }

    private static void MapAuthorization(RouteGroupBuilder authz)
    {
        authz.MapPost("/resources", async (HttpContext http, string clientId, ResourceRequest request, AuthorizationService service, CancellationToken ct) =>
            (await service.CreateResourceAsync(http.RealmScope(), clientId, request, ct)).ToHttp(r => Results.Created($"{http.Request.Path}/{r.Id}", r)));
        authz.MapGet("/resources", async (HttpContext http, string clientId, string? name, Guid? ownerId, int? page, int? pageSize, AuthorizationService service, CancellationToken ct) =>
            (await service.ListResourcesAsync(http.RealmScope(), clientId, name, ownerId, new PageRequest(page ?? 1, pageSize ?? 50), ct)).ToHttp());
        authz.MapGet("/resources/{id:guid}", async (HttpContext http, string clientId, Guid id, AuthorizationService service, CancellationToken ct) =>
            (await service.GetResourceAsync(http.RealmScope(), clientId, id, ct)).ToHttp());
        authz.MapPut("/resources/{id:guid}", async (HttpContext http, string clientId, Guid id, ResourceRequest request, AuthorizationService service, CancellationToken ct) =>
            (await service.UpdateResourceAsync(http.RealmScope(), clientId, id, request, ct)).ToHttp());
        authz.MapDelete("/resources/{id:guid}", async (HttpContext http, string clientId, Guid id, AuthorizationService service, CancellationToken ct) =>
            (await service.DeleteResourceAsync(http.RealmScope(), clientId, id, ct)).ToHttp());

        authz.MapPost("/policies", async (HttpContext http, string clientId, PolicyRequest request, AuthorizationService service, CancellationToken ct) =>
            (await service.CreatePolicyAsync(http.RealmScope(), clientId, request, ct)).ToHttp(p => Results.Created($"{http.Request.Path}/{p.Id}", p)));
        authz.MapGet("/policies", async (HttpContext http, string clientId, AuthorizationService service, CancellationToken ct) =>
            (await service.ListPoliciesAsync(http.RealmScope(), clientId, ct)).ToHttp());
        authz.MapPut("/policies/{id:guid}", async (HttpContext http, string clientId, Guid id, PolicyRequest request, AuthorizationService service, CancellationToken ct) =>
            (await service.UpdatePolicyAsync(http.RealmScope(), clientId, id, request, ct)).ToHttp());
        authz.MapDelete("/policies/{id:guid}", async (HttpContext http, string clientId, Guid id, AuthorizationService service, CancellationToken ct) =>
            (await service.DeletePolicyAsync(http.RealmScope(), clientId, id, ct)).ToHttp());

        authz.MapPost("/permissions", async (HttpContext http, string clientId, PermissionRequest request, AuthorizationService service, CancellationToken ct) =>
            (await service.CreatePermissionAsync(http.RealmScope(), clientId, request, ct)).ToHttp(p => Results.Created($"{http.Request.Path}/{p.Id}", p)));
        authz.MapGet("/permissions", async (HttpContext http, string clientId, AuthorizationService service, CancellationToken ct) =>
            (await service.ListPermissionsAsync(http.RealmScope(), clientId, ct)).ToHttp());
        authz.MapPut("/permissions/{id:guid}", async (HttpContext http, string clientId, Guid id, PermissionRequest request, AuthorizationService service, CancellationToken ct) =>
            (await service.UpdatePermissionAsync(http.RealmScope(), clientId, id, request, ct)).ToHttp());
        authz.MapDelete("/permissions/{id:guid}", async (HttpContext http, string clientId, Guid id, AuthorizationService service, CancellationToken ct) =>
            (await service.DeletePermissionAsync(http.RealmScope(), clientId, id, ct)).ToHttp());

        authz.MapPost("/evaluate", async (HttpContext http, string clientId, EvaluationRequest request, AuthorizationService service, CancellationToken ct) =>
            (await service.EvaluateAsync(http.RealmScope(), clientId, request, ct)).ToHttp());
    }
}
