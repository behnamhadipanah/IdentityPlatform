using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Application;
using IdentityPlatform.Tenancy.Contracts;
using IdentityPlatform.Tenancy.Domain;
using IdentityPlatform.Tenancy.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Tenancy.Api;

public sealed class TenancyModule : IModule
{
    public string Name => "Tenancy";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.Configure<PlatformOptions>(configuration.GetSection(PlatformOptions.Section));
        services.AddModuleDbContext<TenancyDbContext>(configuration, Name, TenancyDbContext.Schema);
        services.AddScoped<TenancyService>();
        services.AddScoped<RealmDirectory>();
        services.AddScoped<IRealmDirectory>(sp => sp.GetRequiredService<RealmDirectory>());
        services.AddScoped<IRealmScopeValidator>(sp => sp.GetRequiredService<RealmDirectory>());
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        var tenants = endpoints.MapGroup("/api/v1/platform/tenants").WithTags("Tenants").RequireAuthorization(AdminPolicies.PlatformAdmin);
        tenants.MapPost("/", async (CreateTenantRequest request, TenancyService service, CancellationToken ct) =>
            (await service.CreateTenantAsync(request, ct)).ToHttp(t => Results.Created($"/api/v1/platform/tenants/{t.Id}", t)));
        tenants.MapGet("/", async (int? page, int? pageSize, string? search, TenancyService service, CancellationToken ct) =>
            Results.Ok(await service.ListTenantsAsync(new PageRequest(page ?? 1, pageSize ?? 20), search, ct)));
        tenants.MapPatch("/{tenantId:guid}", async (Guid tenantId, UpdateTenantRequest request, TenancyService service, CancellationToken ct) =>
            (await service.UpdateTenantAsync(tenantId, request, ct)).ToHttp());
        tenants.MapPost("/{tenantId:guid}/suspend", async (Guid tenantId, TenancyService service, CancellationToken ct) =>
            (await service.ChangeTenantStatusAsync(tenantId, TenantStatus.Suspended, ct)).ToHttp());
        tenants.MapPost("/{tenantId:guid}/activate", async (Guid tenantId, TenancyService service, CancellationToken ct) =>
            (await service.ChangeTenantStatusAsync(tenantId, TenantStatus.Active, ct)).ToHttp());
        tenants.MapPost("/{tenantId:guid}/disable", async (Guid tenantId, TenancyService service, CancellationToken ct) =>
            (await service.ChangeTenantStatusAsync(tenantId, TenantStatus.Disabled, ct)).ToHttp());

        // Tenant admins may read their own tenant.
        endpoints.MapGet("/api/v1/platform/tenants/{tenantId:guid}", async (Guid tenantId, TenancyService service, CancellationToken ct) =>
                (await service.GetTenantAsync(tenantId, ct)).ToHttp())
            .WithTags("Tenants")
            .RequireAuthorization(AdminPolicies.TenantAdmin);

        var realms = endpoints.MapGroup("/api/v1/tenants/{tenantId:guid}/realms").WithTags("Realms").RequireAuthorization(AdminPolicies.TenantAdmin);
        realms.MapPost("/", async (Guid tenantId, CreateRealmRequest request, TenancyService service, CancellationToken ct) =>
            (await service.CreateRealmAsync(tenantId, request, ct)).ToHttp(r => Results.Created($"/api/v1/tenants/{tenantId}/realms/{r.Id}", r)));
        realms.MapGet("/", async (Guid tenantId, int? page, int? pageSize, TenancyService service, CancellationToken ct) =>
            (await service.ListRealmsAsync(tenantId, new PageRequest(page ?? 1, pageSize ?? 20), ct)).ToHttp());
        realms.MapGet("/{realmId:guid}", async (Guid tenantId, Guid realmId, TenancyService service, CancellationToken ct) =>
            (await service.GetRealmAsync(tenantId, realmId, ct)).ToHttp());
        realms.MapPatch("/{realmId:guid}", async (Guid tenantId, Guid realmId, UpdateRealmRequest request, TenancyService service, CancellationToken ct) =>
            (await service.UpdateRealmAsync(tenantId, realmId, request, ct)).ToHttp());
        realms.MapPost("/{realmId:guid}/suspend", async (Guid tenantId, Guid realmId, TenancyService service, CancellationToken ct) =>
            (await service.ChangeRealmStatusAsync(tenantId, realmId, RealmStatus.Suspended, ct)).ToHttp());
        realms.MapPost("/{realmId:guid}/activate", async (Guid tenantId, Guid realmId, TenancyService service, CancellationToken ct) =>
            (await service.ChangeRealmStatusAsync(tenantId, realmId, RealmStatus.Active, ct)).ToHttp());
    }
}
