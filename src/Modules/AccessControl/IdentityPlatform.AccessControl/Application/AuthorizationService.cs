using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.AccessControl.Domain;
using IdentityPlatform.AccessControl.Infrastructure;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.SharedKernel;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.AccessControl.Application;

public sealed record ResourceRequest(
    string? Name, string? DisplayName, string? Type, IReadOnlyList<string>? Uris, IReadOnlyList<string>? Scopes,
    Guid? OwnerId, bool OwnerManagedAccess, IReadOnlyDictionary<string, string>? Attributes);

public sealed record ResourceDto(
    Guid Id, string Name, string? DisplayName, string? Type, IReadOnlyList<string> Uris, IReadOnlyList<string> Scopes,
    Guid? OwnerId, bool OwnerManagedAccess, IReadOnlyDictionary<string, string> Attributes, DateTimeOffset CreatedAt);

public sealed record PolicyRequest(string? Name, string? Description, PolicyType? Type, PolicyLogic? Logic, PolicyDefinition? Definition);

public sealed record PolicyDto(Guid Id, string Name, string? Description, PolicyType Type, PolicyLogic Logic, PolicyDefinition Definition, DateTimeOffset CreatedAt);

public sealed record PermissionRequest(
    string? Name, string? Description, IReadOnlyList<Guid>? Resources, string? ResourceType, IReadOnlyList<string>? Scopes,
    IReadOnlyList<Guid>? Policies, DecisionStrategy? Strategy);

public sealed record PermissionDto(
    Guid Id, string Name, string? Description, IReadOnlyList<Guid> Resources, string? ResourceType, IReadOnlyList<string> Scopes,
    IReadOnlyList<Guid> Policies, DecisionStrategy Strategy, DateTimeOffset CreatedAt);

/// <summary>One resource to decide; by id or by name. No scopes: all of the resource's scopes.</summary>
public sealed record EvaluationTarget(Guid? ResourceId, string? Name, IReadOnlyList<string>? Scopes);

/// <summary>
/// Admin "what if": evaluates as a user (through <see cref="ClientId"/>, if given) or as a client acting for itself.
/// No targets: every resource of the server.
/// </summary>
public sealed record EvaluationRequest(Guid? UserId, string? ClientId, IReadOnlyList<EvaluationTarget>? Resources, IReadOnlyDictionary<string, string>? Context);

public sealed record EvaluationResponse(bool Granted, IReadOnlyList<ResourceDecision> Results);

/// <summary>Resources, policies and permissions of a resource server (a confidential client), and their evaluation.</summary>
public sealed class AuthorizationService(
    AccessControlDbContext db, IRoleQueries roles, IUserDirectory users, IClientRegistry clients, IClock clock, IAuditLog audit)
{
    private const int MaxResourcesPerEvaluation = 200;

    private static readonly Error ServerNotFound = Error.NotFound("resource_server.not_found", "Confidential client not found in this realm.");
    private static readonly Error ResourceNotFound = Error.NotFound("resource.not_found", "Resource not found.");
    private static readonly Error PolicyNotFound = Error.NotFound("policy.not_found", "Policy not found.");
    private static readonly Error PermissionNotFound = Error.NotFound("permission.not_found", "Permission not found.");

    // ---------- Resources ----------

    public async Task<Result<ResourceDto>> CreateResourceAsync(RealmScope scope, string server, ResourceRequest request, CancellationToken ct)
    {
        if (await ServerErrorAsync(scope, server, ct) is { } error)
        {
            return error;
        }

        if (request.OwnerId is { } owner && !await users.ExistsAsync(scope, owner, ct))
        {
            return Error.NotFound("user.not_found", "Owner not found in this realm.");
        }

        var resource = AuthzResource.Create(scope, server, ToSpec(request), clock.UtcNow);
        if (resource.IsFailure)
        {
            return resource.Error!;
        }

        if (await ResourceNameTakenAsync(scope, server, resource.Value.OwnerId, resource.Value.Name, null, ct))
        {
            return Error.Conflict("resource.name_taken", "This owner already has a resource with this name.");
        }

        db.Resources.Add(resource.Value);
        await db.SaveChangesAsync(ct);
        await AuditAsync(scope, "authz.resource.created", server, resource.Value.Name, ct);
        return ToDto(resource.Value);
    }

    public async Task<Result<PagedResult<ResourceDto>>> ListResourcesAsync(RealmScope scope, string server, string? name, Guid? ownerId, PageRequest page, CancellationToken ct)
    {
        if (await ServerErrorAsync(scope, server, ct) is { } error)
        {
            return error;
        }

        var query = Resources(scope, server).AsNoTracking();
        if (Text.Optional(name) is { } filter)
        {
            query = query.Where(r => r.Name == filter);
        }

        if (ownerId is { } owner)
        {
            query = query.Where(r => r.OwnerId == owner);
        }

        var total = await query.LongCountAsync(ct);
        var items = await query.OrderBy(r => r.Name).ThenBy(r => r.Id).Skip(page.Skip).Take(page.SafePageSize).ToListAsync(ct);
        return new PagedResult<ResourceDto>(items.Select(ToDto).ToList(), page.SafePage, page.SafePageSize, total);
    }

    public async Task<Result<ResourceDto>> GetResourceAsync(RealmScope scope, string server, Guid id, CancellationToken ct) =>
        await Resources(scope, server).AsNoTracking().FirstOrDefaultAsync(r => r.Id == id, ct) is { } r ? ToDto(r) : ResourceNotFound;

    public async Task<Result<ResourceDto>> UpdateResourceAsync(RealmScope scope, string server, Guid id, ResourceRequest request, CancellationToken ct)
    {
        var resource = await Resources(scope, server).FirstOrDefaultAsync(r => r.Id == id, ct);
        if (resource is null)
        {
            return ResourceNotFound;
        }

        if (request.OwnerId is { } owner && owner != resource.OwnerId && !await users.ExistsAsync(scope, owner, ct))
        {
            return Error.NotFound("user.not_found", "Owner not found in this realm.");
        }

        var applied = resource.Apply(ToSpec(request));
        if (applied.IsFailure)
        {
            return applied.Error!;
        }

        if (await ResourceNameTakenAsync(scope, server, resource.OwnerId, resource.Name, id, ct))
        {
            return Error.Conflict("resource.name_taken", "This owner already has a resource with this name.");
        }

        await db.SaveChangesAsync(ct);
        await AuditAsync(scope, "authz.resource.updated", server, resource.Name, ct);
        return ToDto(resource);
    }

    public async Task<Result> DeleteResourceAsync(RealmScope scope, string server, Guid id, CancellationToken ct)
    {
        var resource = await Resources(scope, server).FirstOrDefaultAsync(r => r.Id == id, ct);
        if (resource is null)
        {
            return ResourceNotFound;
        }

        db.Resources.Remove(resource);
        foreach (var permission in await Permissions(scope, server).ToListAsync(ct))
        {
            if (permission.Resources.Contains(id))
            {
                permission.Apply(new AuthzPermission.Spec(permission.Name, permission.Description, permission.Resources.Where(r => r != id).ToList(),
                    permission.ResourceType, permission.Scopes, permission.Policies, permission.Strategy));
            }
        }

        await db.SaveChangesAsync(ct);
        await AuditAsync(scope, "authz.resource.deleted", server, resource.Name, ct);
        return Result.Success();
    }

    // ---------- Policies ----------

    public async Task<Result<PolicyDto>> CreatePolicyAsync(RealmScope scope, string server, PolicyRequest request, CancellationToken ct)
    {
        if (await ServerErrorAsync(scope, server, ct) is { } error)
        {
            return error;
        }

        if (request.Type is not { } type)
        {
            return Error.Validation("policy.type.required", "type is required: role, user, group, client, time, attribute or aggregate.");
        }

        var definition = request.Definition ?? new PolicyDefinition();
        var policy = AuthzPolicy.Create(scope, server, request.Name, request.Description, type, request.Logic ?? PolicyLogic.Positive, definition, clock.UtcNow);
        if (policy.IsFailure)
        {
            return policy.Error!;
        }

        if (await CheckPolicyAsync(scope, server, policy.Value, ct) is { } invalid)
        {
            return invalid;
        }

        db.Policies.Add(policy.Value);
        await db.SaveChangesAsync(ct);
        await AuditAsync(scope, "authz.policy.created", server, policy.Value.Name, ct);
        return ToDto(policy.Value);
    }

    public async Task<Result<IReadOnlyList<PolicyDto>>> ListPoliciesAsync(RealmScope scope, string server, CancellationToken ct)
    {
        if (await ServerErrorAsync(scope, server, ct) is { } error)
        {
            return error;
        }

        var items = await Policies(scope, server).AsNoTracking().OrderBy(p => p.Name).Take(500).ToListAsync(ct);
        return items.Select(ToDto).ToList();
    }

    public async Task<Result<PolicyDto>> UpdatePolicyAsync(RealmScope scope, string server, Guid id, PolicyRequest request, CancellationToken ct)
    {
        var policy = await Policies(scope, server).FirstOrDefaultAsync(p => p.Id == id, ct);
        if (policy is null)
        {
            return PolicyNotFound;
        }

        if (request.Type is { } type && type != policy.Type)
        {
            return Error.Validation("policy.type.immutable", "A policy's type cannot change; create a new policy instead.");
        }

        var applied = policy.Apply(request.Name, request.Description, request.Logic ?? policy.Logic, request.Definition ?? policy.Definition);
        if (applied.IsFailure)
        {
            return applied.Error!;
        }

        if (await CheckPolicyAsync(scope, server, policy, ct) is { } invalid)
        {
            return invalid;
        }

        await db.SaveChangesAsync(ct);
        await AuditAsync(scope, "authz.policy.updated", server, policy.Name, ct);
        return ToDto(policy);
    }

    /// <summary>
    /// Deletes a policy and removes it from aggregates (an aggregate left empty is deleted too). Permissions keep the id
    /// and treat it as a denying <c>missing_policy</c>, so deleting a policy never widens access.
    /// </summary>
    public async Task<Result> DeletePolicyAsync(RealmScope scope, string server, Guid id, CancellationToken ct)
    {
        var policy = await Policies(scope, server).FirstOrDefaultAsync(p => p.Id == id, ct);
        if (policy is null)
        {
            return PolicyNotFound;
        }

        db.Policies.Remove(policy);
        foreach (var aggregate in await Policies(scope, server).Where(p => p.Type == PolicyType.Aggregate && p.Id != id).ToListAsync(ct))
        {
            if (aggregate.Definition.Policies.Contains(id))
            {
                var definition = JsonCopy(aggregate.Definition);
                definition.Policies.Remove(id);
                if (definition.Policies.Count > 0)
                {
                    aggregate.Apply(aggregate.Name, aggregate.Description, aggregate.Logic, definition);
                }
                else
                {
                    db.Policies.Remove(aggregate); // nothing left to combine
                }
            }
        }

        await db.SaveChangesAsync(ct);
        await AuditAsync(scope, "authz.policy.deleted", server, policy.Name, ct);
        return Result.Success();
    }

    // ---------- Permissions ----------

    public async Task<Result<PermissionDto>> CreatePermissionAsync(RealmScope scope, string server, PermissionRequest request, CancellationToken ct)
    {
        if (await ServerErrorAsync(scope, server, ct) is { } error)
        {
            return error;
        }

        var permission = AuthzPermission.Create(scope, server, ToSpec(request, null), clock.UtcNow);
        if (permission.IsFailure)
        {
            return permission.Error!;
        }

        if (await CheckPermissionAsync(scope, server, permission.Value, ct) is { } invalid)
        {
            return invalid;
        }

        db.Permissions.Add(permission.Value);
        await db.SaveChangesAsync(ct);
        await AuditAsync(scope, "authz.permission.created", server, permission.Value.Name, ct);
        return ToDto(permission.Value);
    }

    public async Task<Result<IReadOnlyList<PermissionDto>>> ListPermissionsAsync(RealmScope scope, string server, CancellationToken ct)
    {
        if (await ServerErrorAsync(scope, server, ct) is { } error)
        {
            return error;
        }

        var items = await Permissions(scope, server).AsNoTracking().OrderBy(p => p.Name).Take(500).ToListAsync(ct);
        return items.Select(ToDto).ToList();
    }

    public async Task<Result<PermissionDto>> UpdatePermissionAsync(RealmScope scope, string server, Guid id, PermissionRequest request, CancellationToken ct)
    {
        var permission = await Permissions(scope, server).FirstOrDefaultAsync(p => p.Id == id, ct);
        if (permission is null)
        {
            return PermissionNotFound;
        }

        var applied = permission.Apply(ToSpec(request, permission.Strategy));
        if (applied.IsFailure)
        {
            return applied.Error!;
        }

        if (await CheckPermissionAsync(scope, server, permission, ct) is { } invalid)
        {
            return invalid;
        }

        await db.SaveChangesAsync(ct);
        await AuditAsync(scope, "authz.permission.updated", server, permission.Name, ct);
        return ToDto(permission);
    }

    public async Task<Result> DeletePermissionAsync(RealmScope scope, string server, Guid id, CancellationToken ct)
    {
        var permission = await Permissions(scope, server).FirstOrDefaultAsync(p => p.Id == id, ct);
        if (permission is null)
        {
            return PermissionNotFound;
        }

        db.Permissions.Remove(permission);
        await db.SaveChangesAsync(ct);
        await AuditAsync(scope, "authz.permission.deleted", server, permission.Name, ct);
        return Result.Success();
    }

    // ---------- Evaluation ----------

    public async Task<Result<EvaluationResponse>> EvaluateAsync(RealmScope scope, string server, EvaluationRequest request, CancellationToken ct)
    {
        if (await ServerErrorAsync(scope, server, ct) is { } error)
        {
            return error;
        }

        if (request.UserId is null && Text.Optional(request.ClientId) is null)
        {
            return Error.Validation("evaluation.subject.required", "Give a userId, a clientId or both.");
        }

        var subject = await BuildSubjectAsync(scope, request.UserId, Text.Optional(request.ClientId), ct);
        if (subject.IsFailure)
        {
            return subject.Error!;
        }

        var targets = request.Resources ?? [];
        if (targets.Count > MaxResourcesPerEvaluation)
        {
            return Error.Validation("evaluation.too_many", $"At most {MaxResourcesPerEvaluation} resources per evaluation.");
        }

        var resources = await Resources(scope, server).AsNoTracking().OrderBy(r => r.Name).Take(MaxResourcesPerEvaluation).ToListAsync(ct);
        var requests = new List<(AuthzResource Resource, IReadOnlyList<string>? Scopes)>();
        if (targets.Count == 0)
        {
            requests.AddRange(resources.Select(r => (r, (IReadOnlyList<string>?)null)));
        }
        else
        {
            foreach (var target in targets)
            {
                var match = resources.FirstOrDefault(r => target.ResourceId is { } id ? r.Id == id : r.Name == target.Name);
                if (match is null)
                {
                    return ResourceNotFound;
                }

                requests.Add((match, target.Scopes));
            }
        }

        var engine = await EngineAsync(scope, server, ct);
        var context = request.Context ?? new Dictionary<string, string>();
        var results = requests.Select(r => engine.Decide(r.Resource, r.Scopes, subject.Value, context)).ToList();
        return new EvaluationResponse(results.Count > 0 && results.All(r => r.Granted), results);
    }

    /// <summary>Loads everything a resource server's decisions need (used by evaluation and by the UMA endpoints).</summary>
    public async Task<PolicyEngine> EngineAsync(RealmScope scope, string server, CancellationToken ct)
    {
        var permissions = await Permissions(scope, server).AsNoTracking().ToListAsync(ct);
        var policies = await Policies(scope, server).AsNoTracking().ToDictionaryAsync(p => p.Id, ct);
        return new PolicyEngine(permissions, policies, clock.UtcNow);
    }

    /// <summary>Who is asking: roles, groups and attributes of the user (or of the client acting for itself).</summary>
    public async Task<Result<AuthzSubject>> BuildSubjectAsync(RealmScope scope, Guid? userId, string? clientId, CancellationToken ct)
    {
        if (userId is { } id)
        {
            var user = await users.FindAsync(scope, id, ct);
            if (user is null)
            {
                return Error.NotFound("user.not_found", "User not found in this realm.");
            }

            var effective = await roles.GetEffectiveRolesAsync(scope, PrincipalType.User, id.ToString(), ct);
            var groups = await users.GetGroupIdsAsync(scope, id, ct);
            var attributes = new Dictionary<string, string>(user.Attributes, StringComparer.Ordinal) { ["username"] = user.Username };
            if (user.Email is { } email)
            {
                attributes["email"] = email;
                attributes["email_verified"] = user.EmailVerified ? "true" : "false";
            }

            return new AuthzSubject(id, clientId, effective.RealmRoles, effective.ClientRoles, groups, attributes);
        }

        if (clientId is null || await clients.FindAsync(scope, clientId, ct) is null)
        {
            return Error.NotFound("client.not_found", "Client not found in this realm.");
        }

        var clientRoles = await roles.GetEffectiveRolesAsync(scope, PrincipalType.Client, clientId, ct);
        return new AuthzSubject(null, clientId, clientRoles.RealmRoles, clientRoles.ClientRoles, [], new Dictionary<string, string>());
    }

    public IQueryable<AuthzResource> Resources(RealmScope scope, string server) =>
        db.Resources.Where(r => r.TenantId == scope.TenantId && r.RealmId == scope.RealmId && r.ResourceServer == server);

    /// <summary>Null when the client exists in the realm and is confidential (a resource server must authenticate).</summary>
    public async Task<Error?> ServerErrorAsync(RealmScope scope, string server, CancellationToken ct) =>
        await clients.FindAsync(scope, server, ct) is { IsConfidential: true } ? null : ServerNotFound;

    private IQueryable<AuthzPolicy> Policies(RealmScope scope, string server) =>
        db.Policies.Where(p => p.TenantId == scope.TenantId && p.RealmId == scope.RealmId && p.ResourceServer == server);

    private IQueryable<AuthzPermission> Permissions(RealmScope scope, string server) =>
        db.Permissions.Where(p => p.TenantId == scope.TenantId && p.RealmId == scope.RealmId && p.ResourceServer == server);

    private async Task<bool> ResourceNameTakenAsync(RealmScope scope, string server, Guid? owner, string name, Guid? except, CancellationToken ct) =>
        await Resources(scope, server).AnyAsync(r => r.Name == name && r.OwnerId == owner && r.Id != except, ct);

    private async Task<Error?> CheckPolicyAsync(RealmScope scope, string server, AuthzPolicy policy, CancellationToken ct)
    {
        if (await Policies(scope, server).AnyAsync(p => p.Name == policy.Name && p.Id != policy.Id, ct))
        {
            return Error.Conflict("policy.name_taken", "This resource server already has a policy with this name.");
        }

        if (policy.Type != PolicyType.Aggregate)
        {
            return null;
        }

        var children = policy.Definition.Policies;
        var others = await Policies(scope, server).AsNoTracking().Where(p => p.Id != policy.Id).ToListAsync(ct);
        if (children.Any(c => others.All(o => o.Id != c)))
        {
            return Error.Validation("policy.policies.unknown", "An aggregate can only combine existing policies of the same resource server.");
        }

        // Reject cycles and nesting deeper than the evaluator follows.
        var graph = others.Where(o => o.Type == PolicyType.Aggregate).ToDictionary(o => o.Id, o => o.Definition.Policies.ToList());
        graph[policy.Id] = children.ToList();
        if (children.Any(c => RoleGraph.WouldCreateCycle(policy.Id, c, graph.Where(g => g.Key != policy.Id).ToDictionary())))
        {
            return Error.Conflict("policy.aggregate.cycle", "An aggregate cannot include itself, directly or through other aggregates.");
        }

        return Depth(policy.Id, graph, 0) > AuthzNames.MaxAggregateDepth || graph.Keys.Any(k => Depth(k, graph, 0) > AuthzNames.MaxAggregateDepth)
            ? Error.Validation("policy.aggregate.too_deep", $"Aggregates can nest at most {AuthzNames.MaxAggregateDepth} levels.")
            : null;
    }

    private static int Depth(Guid id, Dictionary<Guid, List<Guid>> graph, int guard) =>
        guard > 10 || !graph.TryGetValue(id, out var children) || children.Count == 0
            ? 0
            : 1 + children.Max(c => Depth(c, graph, guard + 1));

    private async Task<Error?> CheckPermissionAsync(RealmScope scope, string server, AuthzPermission permission, CancellationToken ct)
    {
        if (await Permissions(scope, server).AnyAsync(p => p.Name == permission.Name && p.Id != permission.Id, ct))
        {
            return Error.Conflict("permission.name_taken", "This resource server already has a permission with this name.");
        }

        var policyIds = permission.Policies;
        if (await Policies(scope, server).CountAsync(p => policyIds.Contains(p.Id), ct) != policyIds.Count)
        {
            return Error.Validation("permission.policies.unknown", "Every policy must belong to this resource server.");
        }

        var resourceIds = permission.Resources;
        return await Resources(scope, server).CountAsync(r => resourceIds.Contains(r.Id), ct) != resourceIds.Count
            ? Error.Validation("permission.resources.unknown", "Every resource must belong to this resource server.")
            : null;
    }

    private Task AuditAsync(RealmScope scope, string action, string server, string name, CancellationToken ct) =>
        audit.RecordAsync(new AuditEntry(action, AuditOutcome.Success, scope.TenantId, scope.RealmId, "resource_server", server,
            new Dictionary<string, string?> { ["name"] = name }), ct);

    private static PolicyDefinition JsonCopy(PolicyDefinition d) =>
        System.Text.Json.JsonSerializer.Deserialize<PolicyDefinition>(System.Text.Json.JsonSerializer.Serialize(d))!;

    private static AuthzResource.Spec ToSpec(ResourceRequest r) =>
        new(r.Name, r.DisplayName, r.Type, r.Uris, r.Scopes, r.OwnerId, r.OwnerManagedAccess, r.Attributes);

    private static AuthzPermission.Spec ToSpec(PermissionRequest r, DecisionStrategy? current) =>
        new(r.Name, r.Description, r.Resources, r.ResourceType, r.Scopes, r.Policies, r.Strategy ?? current ?? DecisionStrategy.Unanimous);

    public static ResourceDto ToDto(AuthzResource r) =>
        new(r.Id, r.Name, r.DisplayName, r.Type, r.Uris, r.Scopes, r.OwnerId, r.OwnerManagedAccess, r.Attributes, r.CreatedAt);

    private static PolicyDto ToDto(AuthzPolicy p) => new(p.Id, p.Name, p.Description, p.Type, p.Logic, p.Definition, p.CreatedAt);

    private static PermissionDto ToDto(AuthzPermission p) =>
        new(p.Id, p.Name, p.Description, p.Resources, p.ResourceType, p.Scopes, p.Policies, p.Strategy, p.CreatedAt);
}
