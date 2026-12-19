using IdentityPlatform.Audit.Application;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Audit.Infrastructure;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Audit.Api;

public sealed class AuditModule : IModule
{
    public string Name => "Audit";

    public void Register(IServiceCollection services, IConfiguration configuration)
    {
        services.AddModuleDbContext<AuditDbContext>(configuration, Name, AuditDbContext.Schema);
        services.AddScoped<IAuditLog, AuditLog>();
    }

    public void MapEndpoints(IEndpointRouteBuilder endpoints)
    {
        endpoints.MapGet("/api/v1/platform/audit-events", (AuditDbContext db, [AsParameters] AuditQuery query, CancellationToken ct) =>
                Query(db.Events.AsNoTracking(), query, ct))
            .WithTags("Audit")
            .RequireAuthorization(AdminPolicies.PlatformAdmin);

        endpoints.MapRealmAdminGroup("audit-events", "Audit")
            .MapGet("/", (HttpContext http, AuditDbContext db, [AsParameters] AuditQuery query, CancellationToken ct) =>
            {
                var scope = http.RealmScope();
                return Query(db.Events.AsNoTracking().Where(e => e.TenantId == scope.TenantId && e.RealmId == scope.RealmId), query, ct);
            });
    }

    private static async Task<IResult> Query(IQueryable<Domain.AuditEvent> source, AuditQuery query, CancellationToken ct)
    {
        var page = new PageRequest(query.Page ?? 1, query.PageSize ?? 50);
        if (!string.IsNullOrWhiteSpace(query.Action))
        {
            source = source.Where(e => e.Action == query.Action);
        }

        var total = await source.LongCountAsync(ct);
        var items = await source.OrderByDescending(e => e.OccurredAt).Skip(page.Skip).Take(page.SafePageSize)
            .Select(e => new AuditEventDto(e.Id, e.OccurredAt, e.TenantId, e.RealmId, e.ActorType, e.ActorId, e.Action,
                e.Outcome, e.TargetType, e.TargetId, e.CorrelationId, e.Details))
            .ToListAsync(ct);
        return Results.Ok(new PagedResult<AuditEventDto>(items, page.SafePage, page.SafePageSize, total));
    }

    public sealed record AuditQuery(int? Page, int? PageSize, string? Action);
}
