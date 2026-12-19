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
}

public static class RateLimitPolicies
{
    /// <summary>Per-client-IP limit on login and token endpoints.</summary>
    public const string Protocol = "protocol";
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
