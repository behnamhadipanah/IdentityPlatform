using System.Security.Cryptography;
using System.Text;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.AccessControl.Domain;

/// <summary>A requested permission inside a ticket (resource id plus scopes; empty scopes: all of them).</summary>
public sealed class TicketPermission
{
    public Guid ResourceId { get; set; }
    public List<string> Scopes { get; set; } = [];
}

public sealed class TicketPermissions
{
    public List<TicketPermission> Items { get; set; } = [];
}

/// <summary>
/// UMA permission ticket: issued to a resource server for a client that was refused, exchanged once for an RPT.
/// Only a hash of the ticket is stored.
/// </summary>
public sealed class PermissionTicket : RealmScopedEntity
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    private PermissionTicket()
    {
    }

    public string ResourceServer { get; private set; } = default!;
    public string TicketHash { get; private set; } = default!;
    public TicketPermissions Permissions { get; private set; } = new();
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset ExpiresAt { get; private set; }
    public DateTimeOffset? ConsumedAt { get; private set; }

    /// <summary>Creates a ticket and returns it with its one-time value.</summary>
    public static (PermissionTicket Ticket, string Value) Issue(RealmScope scope, string resourceServer, TicketPermissions permissions, DateTimeOffset now)
    {
        var value = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return (new PermissionTicket
        {
            TenantId = scope.TenantId,
            RealmId = scope.RealmId,
            ResourceServer = resourceServer,
            TicketHash = Hash(value),
            Permissions = permissions,
            CreatedAt = now,
            ExpiresAt = now + Lifetime,
        }, value);
    }

    public static string Hash(string value) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
}

/// <summary>
/// An owner's decision to let another user use scopes of their resource (UMA sharing), or that user's pending request.
/// </summary>
public sealed class ResourcePermissionGrant : RealmScopedEntity
{
    private ResourcePermissionGrant()
    {
    }

    public ResourcePermissionGrant(RealmScope scope, AuthzResource resource, Guid requesterId, IEnumerable<string> scopes, bool granted, DateTimeOffset now)
    {
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        ResourceServer = resource.ResourceServer;
        ResourceId = resource.Id;
        OwnerId = resource.OwnerId ?? throw new InvalidOperationException("Only owned resources can be shared.");
        RequesterId = requesterId;
        Scopes = scopes.Distinct(StringComparer.Ordinal).ToList();
        Granted = granted;
        CreatedAt = now;
        DecidedAt = granted ? now : null;
    }

    public string ResourceServer { get; private set; } = default!;
    public Guid ResourceId { get; private set; }
    public Guid OwnerId { get; private set; }
    public Guid RequesterId { get; private set; }

    /// <summary>Scopes shared (or requested). Empty on a resource without scopes means the resource itself.</summary>
    public List<string> Scopes { get; private set; } = [];

    public bool Granted { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset? DecidedAt { get; private set; }

    public void Grant(IEnumerable<string> scopes, DateTimeOffset now)
    {
        Scopes = scopes.Distinct(StringComparer.Ordinal).ToList();
        Granted = true;
        DecidedAt = now;
    }

    /// <summary>Adds scopes to a pending request (a later request for more scopes).</summary>
    public void Request(IEnumerable<string> scopes) => Scopes = Scopes.Union(scopes, StringComparer.Ordinal).ToList();
}
