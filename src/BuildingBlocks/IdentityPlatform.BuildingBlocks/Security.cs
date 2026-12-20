using System.Security.Claims;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.Http;

namespace IdentityPlatform.BuildingBlocks;

public static class AdminPolicies
{
    /// <summary>Authentication scheme for the management API: bearer tokens issued by the platform realm.</summary>
    public const string Scheme = "PlatformAdmin";

    /// <summary>Requires the platform-admin realm role in the platform realm.</summary>
    public const string PlatformAdmin = "platform-admin";

    public const string PlatformAdminRole = "platform-admin";

    /// <summary>Audience that management API tokens must carry.</summary>
    public const string Audience = "identityplatform-admin-api";

    /// <summary>
    /// Platform admins, or admins of the tenant named by the route's {tenantId}. Tenant admins hold the platform-realm
    /// role <c>tenant-admin:{tenantId}</c>.
    /// </summary>
    public const string TenantAdmin = "tenant-admin";

    /// <summary>Any authenticated management API caller (used by /api/v1/me).</summary>
    public const string AdminApiUser = "admin-api-user";

    public const string TenantAdminRolePrefix = "tenant-admin:";

    public static string TenantAdminRole(Guid tenantId) => TenantAdminRolePrefix + tenantId.ToString("D");

    /// <summary>Tenant ids the principal administers (from tenant-admin:{id} roles).</summary>
    public static IReadOnlyList<Guid> AdministeredTenants(ClaimsPrincipal user) =>
        user.FindAll("roles")
            .Select(c => c.Value)
            .Where(r => r.StartsWith(TenantAdminRolePrefix, StringComparison.Ordinal))
            .Select(r => Guid.TryParse(r[TenantAdminRolePrefix.Length..], out var id) ? id : Guid.Empty)
            .Where(id => id != Guid.Empty)
            .Distinct()
            .ToList();
}

/// <summary>Requirement behind <see cref="AdminPolicies.TenantAdmin"/>.</summary>
public sealed class TenantAdminRequirement : Microsoft.AspNetCore.Authorization.IAuthorizationRequirement;

public sealed class TenantAdminHandler(IHttpContextAccessor accessor)
    : Microsoft.AspNetCore.Authorization.AuthorizationHandler<TenantAdminRequirement>
{
    protected override Task HandleRequirementAsync(Microsoft.AspNetCore.Authorization.AuthorizationHandlerContext context, TenantAdminRequirement requirement)
    {
        var user = context.User;
        if (user.Identity?.IsAuthenticated != true)
        {
            return Task.CompletedTask;
        }

        if (user.IsInRole(AdminPolicies.PlatformAdminRole))
        {
            context.Succeed(requirement);
            return Task.CompletedTask;
        }

        var routeTenant = accessor.HttpContext?.Request.RouteValues["tenantId"]?.ToString();
        if (Guid.TryParse(routeTenant, out var tenantId) && user.IsInRole(AdminPolicies.TenantAdminRole(tenantId)))
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

public static class RateLimitPolicies
{
    /// <summary>Per-client-IP limit on login and token endpoints.</summary>
    public const string Protocol = "protocol";

    /// <summary>Per-client-IP limit on the SCIM API (provisioning clients make many calls in a sync).</summary>
    public const string Scim = "scim";
}

public sealed record Actor(string Type, string Id, string? DisplayName)
{
    public static readonly Actor System = new("system", "system", "system");
}

public interface ICurrentActor
{
    Actor Actor { get; }

    string? CorrelationId { get; }
}

public sealed class HttpCurrentActor(IHttpContextAccessor accessor) : ICurrentActor
{
    public Actor Actor
    {
        get
        {
            var user = accessor.HttpContext?.User;
            if (user?.Identity?.IsAuthenticated != true)
            {
                return accessor.HttpContext is null ? Actor.System : new Actor("anonymous", "anonymous", null);
            }

            var sub = user.FindFirstValue("sub") ?? "unknown";
            var isClient = user.FindFirstValue("client_id") == sub;
            return new Actor(isClient ? "client" : "user", sub, user.FindFirstValue("preferred_username") ?? sub);
        }
    }

    public string? CorrelationId => accessor.HttpContext?.TraceIdentifier;
}

/// <summary>
/// Confirms that a realm belongs to a tenant. Every tenant-scoped management route resolves its
/// <see cref="RealmScope"/> through this, so ids from the URL are never trusted on their own.
/// </summary>
public interface IRealmScopeValidator
{
    Task<RealmScope?> ValidateAsync(Guid tenantId, Guid realmId, CancellationToken cancellationToken);

    Task<bool> TenantExistsAsync(Guid tenantId, CancellationToken cancellationToken);
}
