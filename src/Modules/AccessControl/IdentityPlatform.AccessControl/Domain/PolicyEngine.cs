namespace IdentityPlatform.AccessControl.Domain;

/// <summary>Who is asking: a user (through a client) or a client acting for itself.</summary>
public sealed record AuthzSubject(
    Guid? UserId,
    string? ClientId,
    IReadOnlyCollection<string> RealmRoles,
    IReadOnlyDictionary<string, IReadOnlyList<string>> ClientRoles,
    IReadOnlyCollection<Guid> Groups,
    IReadOnlyDictionary<string, string> Attributes);

/// <summary>Outcome of one policy. Codes: granted, denied, missing_policy, too_deep.</summary>
public sealed record PolicyResult(Guid Id, string Name, bool Granted, string Code);

public sealed record PermissionResult(Guid Id, string Name, bool Granted, IReadOnlyList<PolicyResult> Policies);

/// <summary>
/// Decision for one scope of a resource (<see cref="Scope"/> null: the resource itself). Reasons:
/// owner, shared, granted, no_permission, denied_by_permission, unknown_scope.
/// </summary>
public sealed record ScopeDecision(string? Scope, bool Granted, string Reason, IReadOnlyList<PermissionResult> Permissions);

public sealed record ResourceDecision(Guid ResourceId, string Name, IReadOnlyList<ScopeDecision> Scopes)
{
    /// <summary>True when at least one scope (or the resource itself) is granted.</summary>
    public bool Granted => Scopes.Any(s => s.Granted);

    public IReadOnlyList<string> GrantedScopes => Scopes.Where(s => s.Granted && s.Scope is not null).Select(s => s.Scope!).ToList();
}

/// <summary>
/// Deterministic, deny-by-default evaluation of a resource server's permissions and policies. No user code runs;
/// aggregates nest at most <see cref="AuthzNames.MaxAggregateDepth"/> levels. Not thread-safe (it memoizes per call).
/// </summary>
public sealed class PolicyEngine(IReadOnlyList<AuthzPermission> permissions, IReadOnlyDictionary<Guid, AuthzPolicy> policies, DateTimeOffset now)
{
    private readonly Dictionary<Guid, PolicyResult> memo = [];

    /// <summary>
    /// Decides the requested scopes of a resource (all of its scopes when none are requested; the resource itself when it
    /// has none). <paramref name="shared"/> lists scopes the owner shared with this subject (UMA); null scope means all.
    /// </summary>
    public ResourceDecision Decide(
        AuthzResource resource, IReadOnlyCollection<string>? requestedScopes, AuthzSubject subject,
        IReadOnlyDictionary<string, string> context, IReadOnlyCollection<string?>? shared = null)
    {
        memo.Clear();
        IReadOnlyCollection<string?> scopes = requestedScopes is { Count: > 0 }
            ? requestedScopes.Distinct(StringComparer.Ordinal).Cast<string?>().ToList()
            : resource.Scopes.Count > 0 ? resource.Scopes.Cast<string?>().ToList() : [null];
        var decisions = scopes.Select(scope => DecideScope(resource, scope, subject, context, shared)).ToList();
        return new ResourceDecision(resource.Id, resource.Name, decisions);
    }

    private ScopeDecision DecideScope(
        AuthzResource resource, string? scope, AuthzSubject subject, IReadOnlyDictionary<string, string> context, IReadOnlyCollection<string?>? shared)
    {
        if (scope is not null && !resource.Scopes.Contains(scope, StringComparer.Ordinal))
        {
            return new ScopeDecision(scope, false, "unknown_scope", []);
        }

        if (resource.OwnerId is { } owner && owner == subject.UserId)
        {
            return new ScopeDecision(scope, true, "owner", []);
        }

        if (shared is not null && (shared.Contains(null) || shared.Contains(scope)))
        {
            return new ScopeDecision(scope, true, "shared", []);
        }

        var applicable = permissions.Where(p => p.AppliesTo(resource, scope)).OrderBy(p => p.Name, StringComparer.Ordinal).ToList();
        if (applicable.Count == 0)
        {
            return new ScopeDecision(scope, false, "no_permission", []);
        }

        var results = applicable.Select(p =>
        {
            var policyResults = p.Policies.Select(id => Evaluate(id, resource, subject, context, 1)).ToList();
            return new PermissionResult(p.Id, p.Name, Combine(p.Strategy, policyResults.Select(r => r.Granted)), policyResults);
        }).ToList();

        // Every permission that applies must grant (Keycloak's default unanimous resource-server strategy).
        var granted = results.All(r => r.Granted);
        return new ScopeDecision(scope, granted, granted ? "granted" : "denied_by_permission", results);
    }

    public static bool Combine(DecisionStrategy strategy, IEnumerable<bool> outcomes)
    {
        var list = outcomes.ToList();
        var grants = list.Count(o => o);
        return strategy switch
        {
            DecisionStrategy.Unanimous => list.Count > 0 && grants == list.Count,
            DecisionStrategy.Affirmative => grants > 0,
            DecisionStrategy.Consensus => grants > list.Count - grants,
            _ => false,
        };
    }

    private PolicyResult Evaluate(Guid id, AuthzResource resource, AuthzSubject subject, IReadOnlyDictionary<string, string> context, int depth)
    {
        if (!policies.TryGetValue(id, out var policy))
        {
            return new PolicyResult(id, "(deleted)", false, "missing_policy");
        }

        if (depth > AuthzNames.MaxAggregateDepth)
        {
            return new PolicyResult(id, policy.Name, false, "too_deep");
        }

        if (memo.TryGetValue(id, out var cached))
        {
            return cached;
        }

        var raw = Matches(policy, resource, subject, context, depth);
        var granted = policy.Logic == PolicyLogic.Negative ? !raw : raw;
        var result = new PolicyResult(id, policy.Name, granted, granted ? "granted" : "denied");
        memo[id] = result;
        return result;
    }

    private bool Matches(AuthzPolicy policy, AuthzResource resource, AuthzSubject subject, IReadOnlyDictionary<string, string> context, int depth)
    {
        var d = policy.Definition;
        switch (policy.Type)
        {
            case PolicyType.Role:
                var held = d.Roles.Select(r => HasRole(subject, r)).ToList();
                return d.RequireAllRoles ? held.All(h => h) : held.Any(h => h);
            case PolicyType.User:
                return subject.UserId is { } user && d.Users.Contains(user);
            case PolicyType.Group:
                return d.Groups.Any(subject.Groups.Contains);
            case PolicyType.Client:
                return subject.ClientId is { } client && d.Clients.Contains(client, StringComparer.Ordinal);
            case PolicyType.Time:
                if ((d.NotBefore is { } from && now < from) || (d.NotOnOrAfter is { } to && now >= to))
                {
                    return false;
                }

                if (d is { HourFrom: { } start, HourTo: { } end })
                {
                    var hour = now.UtcDateTime.Hour;
                    return start <= end ? hour >= start && hour < end : hour >= start || hour < end;
                }

                return true;
            case PolicyType.Attribute:
                return d.Conditions.All(c => Holds(c, Lookup(c, resource, subject, context)));
            case PolicyType.Aggregate:
                return Combine(d.Strategy, d.Policies.Select(p => Evaluate(p, resource, subject, context, depth + 1).Granted));
            default:
                return false;
        }
    }

    /// <summary>"name" is a realm role; "clientId/name" is a client role.</summary>
    private static bool HasRole(AuthzSubject subject, string role)
    {
        var slash = role.IndexOf('/', StringComparison.Ordinal);
        if (slash < 0)
        {
            return subject.RealmRoles.Contains(role, StringComparer.Ordinal);
        }

        return subject.ClientRoles.TryGetValue(role[..slash], out var roles) && roles.Contains(role[(slash + 1)..], StringComparer.Ordinal);
    }

    private static string? Lookup(AttributeCondition c, AuthzResource resource, AuthzSubject subject, IReadOnlyDictionary<string, string> context) => c.Source switch
    {
        "subject" => c.Key switch
        {
            "id" => subject.UserId?.ToString(),
            "client_id" => subject.ClientId,
            _ => subject.Attributes.GetValueOrDefault(c.Key),
        },
        "resource" => c.Key switch
        {
            "name" => resource.Name,
            "type" => resource.Type,
            "owner" => resource.OwnerId?.ToString(),
            _ => resource.Attributes.GetValueOrDefault(c.Key),
        },
        "context" => context.GetValueOrDefault(c.Key),
        _ => null,
    };

    private static bool Holds(AttributeCondition c, string? value) => c.Operator switch
    {
        "exists" => value is not null,
        "not_exists" => value is null,
        "equals" or "in" => value is not null && c.Values.Contains(value, StringComparer.Ordinal),
        "not_equals" or "not_in" => value is not null && !c.Values.Contains(value, StringComparer.Ordinal),
        _ => false,
    };
}
