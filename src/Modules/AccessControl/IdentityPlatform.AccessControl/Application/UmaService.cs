using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.AccessControl.Domain;
using IdentityPlatform.AccessControl.Infrastructure;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.AccessControl.Application;

/// <summary>UMA 2.0 on top of the authorization services: protection API, tickets, RPT decisions and sharing.</summary>
public sealed class UmaService(AccessControlDbContext db, AuthorizationService authz, IUserDirectory users, IClock clock, IAuditLog audit) : IUmaService
{
    private const int MaxPermissionsPerRequest = 50;

    private static readonly Error ResourceNotFound = Error.NotFound("resource.not_found", "Resource not found.");
    private static readonly Error InvalidTicket = Error.Validation(UmaErrors.InvalidTicket, "The permission ticket is invalid, expired or already used.");
    private static readonly Error Denied = Error.Forbidden(UmaErrors.RequestDenied, "The requesting party is not allowed any of the requested permissions.");

    // ---------- Protection API ----------

    public async Task<Result<UmaResource>> RegisterResourceAsync(RealmScope scope, string resourceServer, UmaResourceInput input, CancellationToken ct) =>
        Map(await authz.CreateResourceAsync(scope, resourceServer, ToRequest(input), ct));

    public async Task<IReadOnlyList<Guid>> ListResourceIdsAsync(RealmScope scope, string resourceServer, string? name, Guid? ownerId, CancellationToken ct)
    {
        var query = authz.Resources(scope, resourceServer).AsNoTracking();
        if (Text.Optional(name) is { } filter)
        {
            query = query.Where(r => r.Name == filter);
        }

        if (ownerId is { } owner)
        {
            query = query.Where(r => r.OwnerId == owner);
        }

        return await query.OrderBy(r => r.CreatedAt).Select(r => r.Id).Take(1000).ToListAsync(ct);
    }

    public async Task<Result<UmaResource>> GetResourceAsync(RealmScope scope, string resourceServer, Guid id, CancellationToken ct) =>
        Map(await authz.GetResourceAsync(scope, resourceServer, id, ct));

    public async Task<Result<UmaResource>> UpdateResourceAsync(RealmScope scope, string resourceServer, Guid id, UmaResourceInput input, CancellationToken ct) =>
        Map(await authz.UpdateResourceAsync(scope, resourceServer, id, ToRequest(input), ct));

    public Task<Result> DeleteResourceAsync(RealmScope scope, string resourceServer, Guid id, CancellationToken ct) =>
        authz.DeleteResourceAsync(scope, resourceServer, id, ct);

    public async Task<Result<string>> CreateTicketAsync(RealmScope scope, string resourceServer, IReadOnlyList<RequestedPermission> permissions, CancellationToken ct)
    {
        if (permissions.Count is 0 or > MaxPermissionsPerRequest)
        {
            return Error.Validation("uma.permissions.count", $"Ask for 1-{MaxPermissionsPerRequest} permissions.");
        }

        var resolved = await ResolveAsync(scope, resourceServer, permissions, ct);
        if (resolved.IsFailure)
        {
            return resolved.Error!;
        }

        var items = resolved.Value.Select(r => new TicketPermission { ResourceId = r.Resource.Id, Scopes = r.Scopes.ToList() }).ToList();
        var (ticket, value) = PermissionTicket.Issue(scope, resourceServer, new TicketPermissions { Items = items }, clock.UtcNow);
        db.Tickets.Add(ticket);

        // Expired tickets are useless; drop a few on every issue so the table stays small without a background job.
        var now = clock.UtcNow;
        await db.Tickets.Where(t => t.ExpiresAt < now.AddHours(-1)).OrderBy(t => t.ExpiresAt).Take(100).ExecuteDeleteAsync(ct);
        await db.SaveChangesAsync(ct);
        return value;
    }

    // ---------- RPT decisions ----------

    public async Task<Result<UmaGrant>> AuthorizeAsync(RealmScope scope, UmaAuthorizationRequest request, CancellationToken ct)
    {
        var now = clock.UtcNow;
        string server;
        List<(AuthzResource Resource, IReadOnlyList<string> Scopes)> requested;
        if (Text.Optional(request.Ticket) is { } ticketValue)
        {
            if (ticketValue.Length > 200)
            {
                return InvalidTicket;
            }

            var hash = PermissionTicket.Hash(ticketValue);
            var ticket = await db.Tickets.AsNoTracking()
                .FirstOrDefaultAsync(t => t.TicketHash == hash && t.TenantId == scope.TenantId && t.RealmId == scope.RealmId, ct);
            if (ticket is null || ticket.ExpiresAt <= now || ticket.ConsumedAt is not null
                || (Text.Optional(request.Audience) is { } audience && audience != ticket.ResourceServer))
            {
                return InvalidTicket;
            }

            // Single use, even under concurrent redemption.
            if (await db.Tickets.Where(t => t.Id == ticket.Id && t.ConsumedAt == null).ExecuteUpdateAsync(s => s.SetProperty(t => t.ConsumedAt, now), ct) != 1)
            {
                return InvalidTicket;
            }

            server = ticket.ResourceServer;
            var ids = ticket.Permissions.Items.Select(i => i.ResourceId).ToList();
            var resources = await authz.Resources(scope, server).AsNoTracking().Where(r => ids.Contains(r.Id)).ToDictionaryAsync(r => r.Id, ct);
            requested = ticket.Permissions.Items
                .Where(i => resources.ContainsKey(i.ResourceId))
                .Select(i => (resources[i.ResourceId], (IReadOnlyList<string>)i.Scopes))
                .ToList();
        }
        else
        {
            if (Text.Optional(request.Audience) is not { } audience)
            {
                return Error.Validation("uma.audience.required", "Give a ticket, or an audience (the resource server's client id).");
            }

            if (await authz.ServerErrorAsync(scope, audience, ct) is not null)
            {
                return Error.Validation("uma.audience.invalid", "The audience is not a resource server of this realm.");
            }

            server = audience;
            if (request.Permissions.Count > MaxPermissionsPerRequest)
            {
                return Error.Validation("uma.permissions.count", $"Ask for at most {MaxPermissionsPerRequest} permissions.");
            }

            if (request.Permissions.Count == 0)
            {
                requested = (await authz.Resources(scope, server).AsNoTracking().OrderBy(r => r.Name).Take(200).ToListAsync(ct))
                    .Select(r => (r, (IReadOnlyList<string>)[])).ToList();
            }
            else
            {
                var resolved = await ResolveAsync(scope, server, request.Permissions, ct);
                if (resolved.IsFailure)
                {
                    return resolved.Error!;
                }

                requested = resolved.Value;
            }
        }

        var subject = await authz.BuildSubjectAsync(scope, request.UserId, request.ClientId, ct);
        if (subject.IsFailure)
        {
            return Denied;
        }

        var resourceIds = requested.Select(r => r.Resource.Id).ToList();
        var shares = request.UserId is { } requester
            ? await db.Grants.AsNoTracking().Where(g => g.RequesterId == requester && g.Granted && resourceIds.Contains(g.ResourceId)).ToListAsync(ct)
            : [];
        var engine = await authz.EngineAsync(scope, server, ct);
        var context = new Dictionary<string, string>();
        var granted = new List<GrantedPermission>();
        foreach (var (resource, scopes) in requested)
        {
            var share = shares.FirstOrDefault(s => s.ResourceId == resource.Id);
            IReadOnlyCollection<string?>? shared = share is null ? null : share.Scopes.Count == 0 ? [null] : share.Scopes.Cast<string?>().ToList();
            var decision = engine.Decide(resource, scopes, subject.Value, context, shared);
            if (decision.Granted)
            {
                granted.Add(new GrantedPermission(resource.Id, resource.Name, decision.GrantedScopes));
            }
        }

        var details = new Dictionary<string, string?> { ["resourceServer"] = server, ["clientId"] = request.ClientId, ["userId"] = request.UserId?.ToString() };
        if (granted.Count > 0)
        {
            await audit.RecordAsync(new AuditEntry("uma.rpt.granted", AuditOutcome.Success, scope.TenantId, scope.RealmId, "resource_server", server, details), ct);
            return new UmaGrant(server, MergeDuplicates(granted));
        }

        if (request.SubmitRequest && request.UserId is { } userId && Text.Optional(request.Ticket) is not null
            && await SubmitRequestsAsync(scope, requested, userId, ct))
        {
            await audit.RecordAsync(new AuditEntry("uma.request.submitted", AuditOutcome.Success, scope.TenantId, scope.RealmId, "resource_server", server, details), ct);
            return Error.Forbidden(UmaErrors.RequestSubmitted, "The resource owner was asked for access.");
        }

        await audit.RecordAsync(new AuditEntry("uma.rpt.denied", AuditOutcome.Failure, scope.TenantId, scope.RealmId, "resource_server", server, details), ct);
        return Denied;
    }

    // ---------- Sharing (resource owners) ----------

    public async Task<IReadOnlyList<OwnedResource>> ListOwnedResourcesAsync(RealmScope scope, Guid ownerId, CancellationToken ct)
    {
        var resources = await OwnedBy(scope, ownerId).AsNoTracking().OrderBy(r => r.Name).Take(500).ToListAsync(ct);
        var ids = resources.Select(r => r.Id).ToList();
        var counts = await db.Grants.AsNoTracking().Where(g => ids.Contains(g.ResourceId))
            .GroupBy(g => new { g.ResourceId, g.Granted }).Select(g => new { g.Key.ResourceId, g.Key.Granted, Count = g.Count() }).ToListAsync(ct);
        return resources.Select(r => new OwnedResource(
            r.Id, r.Name, r.DisplayName, r.ResourceServer, r.Scopes, r.OwnerManagedAccess,
            counts.Where(c => c.ResourceId == r.Id && c.Granted).Sum(c => c.Count),
            counts.Where(c => c.ResourceId == r.Id && !c.Granted).Sum(c => c.Count))).ToList();
    }

    public async Task<Result<IReadOnlyList<ResourceShare>>> ListSharesAsync(RealmScope scope, Guid ownerId, Guid? resourceId, CancellationToken ct)
    {
        if (resourceId is { } id && !await OwnedBy(scope, ownerId).AnyAsync(r => r.Id == id, ct))
        {
            return ResourceNotFound;
        }

        var query = Grants(scope).AsNoTracking().Where(g => g.OwnerId == ownerId);
        if (resourceId is { } rid)
        {
            query = query.Where(g => g.ResourceId == rid);
        }

        return Result.Success(await ToSharesAsync(scope, await query.OrderBy(g => g.CreatedAt).Take(500).ToListAsync(ct), ct));
    }

    public async Task<Result> ShareAsync(RealmScope scope, Guid ownerId, Guid resourceId, Guid requesterId, IReadOnlyList<string> scopes, CancellationToken ct)
    {
        var resource = await OwnedBy(scope, ownerId).FirstOrDefaultAsync(r => r.Id == resourceId, ct);
        if (resource is null)
        {
            return ResourceNotFound;
        }

        if (!resource.OwnerManagedAccess)
        {
            return Error.Validation("resource.not_shareable", "The resource server does not let owners share this resource.");
        }

        if (requesterId == ownerId || !await users.ExistsAsync(scope, requesterId, ct))
        {
            return Error.NotFound("user.not_found", "User not found in this realm.");
        }

        var unknown = scopes.FirstOrDefault(s => !resource.Scopes.Contains(s, StringComparer.Ordinal));
        if (unknown is not null)
        {
            return Error.Validation("resource.scope.unknown", $"The resource has no scope '{unknown}'.");
        }

        var existing = await db.Grants.FirstOrDefaultAsync(g => g.ResourceId == resourceId && g.RequesterId == requesterId, ct);
        var revoke = scopes.Count == 0 && resource.Scopes.Count > 0;
        if (revoke)
        {
            if (existing is not null)
            {
                db.Grants.Remove(existing);
            }
        }
        else if (existing is null)
        {
            db.Grants.Add(new ResourcePermissionGrant(scope, resource, requesterId, scopes, granted: true, clock.UtcNow));
        }
        else
        {
            existing.Grant(scopes, clock.UtcNow);
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry(revoke ? "uma.share.revoked" : "uma.share.granted", AuditOutcome.Success, scope.TenantId, scope.RealmId, "resource", resource.Name,
            new Dictionary<string, string?> { ["resourceServer"] = resource.ResourceServer, ["requesterId"] = requesterId.ToString(), ["scopes"] = string.Join(' ', scopes) }), ct);
        return Result.Success();
    }

    public async Task<Result> DecideRequestAsync(RealmScope scope, Guid ownerId, Guid shareId, bool approve, CancellationToken ct)
    {
        var grant = await Grants(scope).FirstOrDefaultAsync(g => g.Id == shareId && g.OwnerId == ownerId && !g.Granted, ct);
        if (grant is null)
        {
            return Error.NotFound("uma.request.not_found", "Request not found.");
        }

        if (approve)
        {
            grant.Grant(grant.Scopes, clock.UtcNow);
        }
        else
        {
            db.Grants.Remove(grant);
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry(approve ? "uma.request.approved" : "uma.request.denied", AuditOutcome.Success, scope.TenantId, scope.RealmId, "resource", grant.ResourceId.ToString(),
            new Dictionary<string, string?> { ["requesterId"] = grant.RequesterId.ToString() }), ct);
        return Result.Success();
    }

    public async Task<Result> RevokeShareAsync(RealmScope scope, Guid ownerId, Guid shareId, CancellationToken ct)
    {
        var grant = await Grants(scope).FirstOrDefaultAsync(g => g.Id == shareId && g.OwnerId == ownerId, ct);
        if (grant is null)
        {
            return Error.NotFound("uma.share.not_found", "Share not found.");
        }

        db.Grants.Remove(grant);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("uma.share.revoked", AuditOutcome.Success, scope.TenantId, scope.RealmId, "resource", grant.ResourceId.ToString(),
            new Dictionary<string, string?> { ["requesterId"] = grant.RequesterId.ToString() }), ct);
        return Result.Success();
    }

    public async Task<IReadOnlyList<ResourceShare>> ListSharedWithMeAsync(RealmScope scope, Guid userId, CancellationToken ct) =>
        await ToSharesAsync(scope, await Grants(scope).AsNoTracking().Where(g => g.RequesterId == userId && g.Granted).OrderBy(g => g.CreatedAt).Take(500).ToListAsync(ct), ct);

    private async Task<bool> SubmitRequestsAsync(RealmScope scope, List<(AuthzResource Resource, IReadOnlyList<string> Scopes)> requested, Guid userId, CancellationToken ct)
    {
        var submitted = false;
        foreach (var (resource, scopes) in requested.Where(r => r.Resource.OwnerManagedAccess && r.Resource.OwnerId is { } owner && owner != userId))
        {
            var wanted = scopes.Count > 0 ? scopes : resource.Scopes;
            var existing = await db.Grants.FirstOrDefaultAsync(g => g.ResourceId == resource.Id && g.RequesterId == userId, ct);
            if (existing is null)
            {
                db.Grants.Add(new ResourcePermissionGrant(scope, resource, userId, wanted, granted: false, clock.UtcNow));
            }
            else if (!existing.Granted)
            {
                existing.Request(wanted);
            }

            submitted = true;
        }

        await db.SaveChangesAsync(ct);
        return submitted;
    }

    private async Task<Result<List<(AuthzResource Resource, IReadOnlyList<string> Scopes)>>> ResolveAsync(
        RealmScope scope, string server, IReadOnlyList<RequestedPermission> permissions, CancellationToken ct)
    {
        var ids = permissions.Select(p => Guid.TryParse(p.Resource, out var id) ? id : Guid.Empty).Where(id => id != Guid.Empty).ToList();
        var names = permissions.Select(p => p.Resource).ToList();
        var candidates = await authz.Resources(scope, server).AsNoTracking()
            .Where(r => ids.Contains(r.Id) || (r.OwnerId == null && names.Contains(r.Name)))
            .ToListAsync(ct);
        var result = new List<(AuthzResource, IReadOnlyList<string>)>();
        foreach (var permission in permissions)
        {
            var resource = candidates.FirstOrDefault(r => Guid.TryParse(permission.Resource, out var id) ? r.Id == id : r.Name == permission.Resource && r.OwnerId == null);
            if (resource is null)
            {
                return Error.Validation("uma.invalid_resource", $"Unknown resource '{permission.Resource}'.");
            }

            var scopes = permission.Scopes.Where(s => s.Length > 0).Distinct(StringComparer.Ordinal).ToList();
            if (scopes.FirstOrDefault(s => !resource.Scopes.Contains(s, StringComparer.Ordinal)) is { } unknown)
            {
                return Error.Validation("uma.invalid_scope", $"Resource '{resource.Name}' has no scope '{unknown}'.");
            }

            result.Add((resource, scopes));
        }

        return result;
    }

    private async Task<IReadOnlyList<ResourceShare>> ToSharesAsync(RealmScope scope, List<ResourcePermissionGrant> grants, CancellationToken ct)
    {
        var ids = grants.Select(g => g.ResourceId).Distinct().ToList();
        var names = await db.Resources.AsNoTracking().Where(r => r.TenantId == scope.TenantId && r.RealmId == scope.RealmId && ids.Contains(r.Id))
            .ToDictionaryAsync(r => r.Id, r => r.DisplayName ?? r.Name, ct);
        return grants.Select(g => new ResourceShare(g.Id, g.ResourceId, names.GetValueOrDefault(g.ResourceId, "?"), g.OwnerId, g.RequesterId, g.Scopes, g.Granted, g.CreatedAt)).ToList();
    }

    private static List<GrantedPermission> MergeDuplicates(List<GrantedPermission> granted) =>
        granted.GroupBy(g => g.ResourceId)
            .Select(g => new GrantedPermission(g.Key, g.First().ResourceName, g.SelectMany(p => p.Scopes).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList()))
            .ToList();

    private IQueryable<AuthzResource> OwnedBy(RealmScope scope, Guid ownerId) =>
        db.Resources.Where(r => r.TenantId == scope.TenantId && r.RealmId == scope.RealmId && r.OwnerId == ownerId);

    private IQueryable<ResourcePermissionGrant> Grants(RealmScope scope) =>
        db.Grants.Where(g => g.TenantId == scope.TenantId && g.RealmId == scope.RealmId);

    private static ResourceRequest ToRequest(UmaResourceInput i) =>
        new(i.Name, i.DisplayName, i.Type, i.Uris, i.Scopes, i.OwnerId, i.OwnerManagedAccess, i.Attributes);

    private static Result<UmaResource> Map(Result<ResourceDto> result) =>
        result.IsFailure
            ? result.Error!
            : new UmaResource(result.Value.Id, result.Value.Name, result.Value.DisplayName, result.Value.Type, result.Value.Scopes, result.Value.Uris,
                result.Value.OwnerId, result.Value.OwnerManagedAccess, result.Value.Attributes);
}
