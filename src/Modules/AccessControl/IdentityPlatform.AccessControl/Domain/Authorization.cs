using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.AccessControl.Domain;

/// <summary>Serializes an enum as snake_case text (for the API and for jsonb).</summary>
public sealed class SnakeCaseEnumConverter<T>() : JsonStringEnumConverter<T>(JsonNamingPolicy.SnakeCaseLower, allowIntegerValues: false)
    where T : struct, Enum;

[JsonConverter(typeof(SnakeCaseEnumConverter<PolicyType>))]
public enum PolicyType
{
    /// <summary>Subject holds the listed realm roles or <c>clientId/role</c> client roles.</summary>
    Role,
    User,
    Group,

    /// <summary>The requesting client (the token's client) is one of the listed clients.</summary>
    Client,

    /// <summary>Evaluation time is inside a window and, optionally, an hour range (UTC).</summary>
    Time,

    /// <summary>Every condition on subject, resource or context attributes holds (ABAC).</summary>
    Attribute,

    /// <summary>Combines other policies with a decision strategy.</summary>
    Aggregate,
}

[JsonConverter(typeof(SnakeCaseEnumConverter<PolicyLogic>))]
public enum PolicyLogic
{
    Positive,

    /// <summary>The policy's outcome is inverted.</summary>
    Negative,
}

[JsonConverter(typeof(SnakeCaseEnumConverter<DecisionStrategy>))]
public enum DecisionStrategy
{
    /// <summary>Every input must grant (and there must be at least one).</summary>
    Unanimous,

    /// <summary>At least one input grants.</summary>
    Affirmative,

    /// <summary>More inputs grant than deny.</summary>
    Consensus,
}

/// <summary>An attribute test. Sources: <c>subject</c>, <c>resource</c> or <c>context</c>.</summary>
public sealed class AttributeCondition
{
    public static readonly IReadOnlySet<string> Sources = new HashSet<string>(StringComparer.Ordinal) { "subject", "resource", "context" };
    public static readonly IReadOnlySet<string> Operators = new HashSet<string>(StringComparer.Ordinal) { "equals", "not_equals", "in", "not_in", "exists", "not_exists" };

    public string Source { get; set; } = "subject";
    public string Key { get; set; } = "";
    public string Operator { get; set; } = "equals";
    public List<string> Values { get; set; } = [];
}

/// <summary>Settings of a policy; which fields matter depends on <see cref="PolicyType"/>.</summary>
public sealed class PolicyDefinition
{
    public List<string> Roles { get; set; } = [];
    public bool RequireAllRoles { get; set; }
    public List<Guid> Users { get; set; } = [];
    public List<Guid> Groups { get; set; } = [];
    public List<string> Clients { get; set; } = [];
    public DateTimeOffset? NotBefore { get; set; }
    public DateTimeOffset? NotOnOrAfter { get; set; }

    /// <summary>First UTC hour (0-23) of the daily window; with <see cref="HourTo"/>, may wrap past midnight.</summary>
    public int? HourFrom { get; set; }

    /// <summary>UTC hour (0-23) at which the daily window ends (exclusive).</summary>
    public int? HourTo { get; set; }

    public List<AttributeCondition> Conditions { get; set; } = [];
    public List<Guid> Policies { get; set; } = [];
    public DecisionStrategy Strategy { get; set; } = DecisionStrategy.Unanimous;
}

public static partial class AuthzNames
{
    public const int MaxListItems = 100;
    public const int MaxConditions = 20;
    public const int MaxAggregateDepth = 3;

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,99}$")]
    private static partial Regex NamePattern();

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$")]
    private static partial Regex ScopePattern();

    public static Result<string> Name(string? value, string field)
    {
        var trimmed = value?.Trim();
        return trimmed is not null && NamePattern().IsMatch(trimmed)
            ? trimmed
            : Error.Validation($"{field}.name.invalid", "Name must be 1-100 letters, digits, spaces or . _ : / -");
    }

    public static Result<List<string>> Scopes(IEnumerable<string>? values)
    {
        var scopes = (values ?? []).Select(s => s.Trim()).Where(s => s.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        if (scopes.Count > MaxListItems)
        {
            return Error.Validation("authz.scopes.too_many", $"At most {MaxListItems} scopes.");
        }

        return scopes.FirstOrDefault(s => !ScopePattern().IsMatch(s)) is { } bad
            ? Error.Validation("authz.scope.invalid", $"Scope '{bad}' must be 1-100 letters, digits or . _ : -")
            : scopes;
    }
}

/// <summary>A protected resource of a resource server (a confidential client). Optionally owned by a user.</summary>
public sealed class AuthzResource : RealmScopedEntity
{
    private AuthzResource()
    {
    }

    public string ResourceServer { get; private set; } = default!;
    public string Name { get; private set; } = default!;
    public string? DisplayName { get; private set; }
    public string? Type { get; private set; }
    public List<string> Uris { get; private set; } = [];
    public List<string> Scopes { get; private set; } = [];

    /// <summary>The user who owns the resource; null when the resource server owns it.</summary>
    public Guid? OwnerId { get; private set; }

    /// <summary>The owner may share the resource with other users (UMA).</summary>
    public bool OwnerManagedAccess { get; private set; }

    public Dictionary<string, string> Attributes { get; private set; } = new();
    public DateTimeOffset CreatedAt { get; private set; }

    public sealed record Spec(
        string? Name, string? DisplayName, string? Type, IReadOnlyList<string>? Uris, IReadOnlyList<string>? Scopes,
        Guid? OwnerId, bool OwnerManagedAccess, IReadOnlyDictionary<string, string>? Attributes);

    public static Result<AuthzResource> Create(RealmScope scope, string resourceServer, Spec spec, DateTimeOffset now)
    {
        var resource = new AuthzResource { TenantId = scope.TenantId, RealmId = scope.RealmId, ResourceServer = resourceServer, CreatedAt = now };
        var applied = resource.Apply(spec);
        return applied.IsFailure ? applied.Error! : resource;
    }

    public Result Apply(Spec spec)
    {
        var name = AuthzNames.Name(spec.Name, "resource");
        if (name.IsFailure)
        {
            return name.Error!;
        }

        var scopes = AuthzNames.Scopes(spec.Scopes);
        if (scopes.IsFailure)
        {
            return scopes.Error!;
        }

        var uris = (spec.Uris ?? []).Select(u => u.Trim()).Where(u => u.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        if (uris.Count > AuthzNames.MaxListItems || uris.Any(u => u.Length > 500))
        {
            return Error.Validation("resource.uris.invalid", $"At most {AuthzNames.MaxListItems} URIs of up to 500 characters.");
        }

        var attributes = spec.Attributes ?? new Dictionary<string, string>();
        if (attributes.Count > 50 || attributes.Any(a => a.Key.Length is 0 or > 100 || a.Value.Length > 2000))
        {
            return Error.Validation("resource.attributes.invalid", "At most 50 attributes; keys up to 100 and values up to 2000 characters.");
        }

        if (Text.Optional(spec.Type) is { Length: > 100 })
        {
            return Error.Validation("resource.type.too_long", "Type must be at most 100 characters.");
        }

        Name = name.Value;
        DisplayName = Text.Optional(spec.DisplayName) is { } display ? display[..Math.Min(display.Length, 200)] : null;
        Type = Text.Optional(spec.Type);
        Uris = uris;
        Scopes = scopes.Value;
        OwnerId = spec.OwnerId;
        OwnerManagedAccess = spec.OwnerManagedAccess;
        Attributes = new Dictionary<string, string>(attributes);
        return Result.Success();
    }
}

public sealed class AuthzPolicy : RealmScopedEntity
{
    private AuthzPolicy()
    {
    }

    public string ResourceServer { get; private set; } = default!;
    public string Name { get; private set; } = default!;
    public string? Description { get; private set; }
    public PolicyType Type { get; private set; }
    public PolicyLogic Logic { get; private set; }
    public PolicyDefinition Definition { get; private set; } = new();
    public DateTimeOffset CreatedAt { get; private set; }

    public static Result<AuthzPolicy> Create(RealmScope scope, string resourceServer, string? name, string? description, PolicyType type, PolicyLogic logic, PolicyDefinition definition, DateTimeOffset now)
    {
        var policy = new AuthzPolicy { TenantId = scope.TenantId, RealmId = scope.RealmId, ResourceServer = resourceServer, Type = type, CreatedAt = now };
        var applied = policy.Apply(name, description, logic, definition);
        return applied.IsFailure ? applied.Error! : policy;
    }

    /// <summary>Validates and applies the policy settings. The type never changes after creation.</summary>
    public Result Apply(string? name, string? description, PolicyLogic logic, PolicyDefinition definition)
    {
        var validName = AuthzNames.Name(name, "policy");
        if (validName.IsFailure)
        {
            return validName.Error!;
        }

        if (Text.Optional(description) is { Length: > 500 })
        {
            return Error.Validation("policy.description.too_long", "Description must be at most 500 characters.");
        }

        var error = Validate(Type, definition);
        if (error is not null)
        {
            return error;
        }

        Name = validName.Value;
        Description = Text.Optional(description);
        Logic = logic;
        Definition = definition;
        return Result.Success();
    }

    private static Error? Validate(PolicyType type, PolicyDefinition d)
    {
        static Error TooMany(string field) => Error.Validation($"policy.{field}.too_many", $"At most {AuthzNames.MaxListItems} {field}.");
        static Error Empty(string field) => Error.Validation($"policy.{field}.required", $"A {field} policy needs at least one entry.");

        d.Roles = d.Roles.Select(r => r.Trim()).Where(r => r.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        d.Clients = d.Clients.Select(c => c.Trim()).Where(c => c.Length > 0).Distinct(StringComparer.Ordinal).ToList();
        d.Users = d.Users.Distinct().ToList();
        d.Groups = d.Groups.Distinct().ToList();
        d.Policies = d.Policies.Distinct().ToList();
        if (d.Roles.Count > AuthzNames.MaxListItems)
        {
            return TooMany("roles");
        }

        if (d.Users.Count > AuthzNames.MaxListItems)
        {
            return TooMany("users");
        }

        if (d.Groups.Count > AuthzNames.MaxListItems)
        {
            return TooMany("groups");
        }

        if (d.Clients.Count > AuthzNames.MaxListItems)
        {
            return TooMany("clients");
        }

        if (d.Policies.Count > 20)
        {
            return Error.Validation("policy.policies.too_many", "An aggregate policy combines at most 20 policies.");
        }

        switch (type)
        {
            case PolicyType.Role when d.Roles.Count == 0:
                return Empty("role");
            case PolicyType.User when d.Users.Count == 0:
                return Empty("user");
            case PolicyType.Group when d.Groups.Count == 0:
                return Empty("group");
            case PolicyType.Client when d.Clients.Count == 0:
                return Empty("client");
            case PolicyType.Aggregate when d.Policies.Count == 0:
                return Empty("aggregate");
            case PolicyType.Time:
                if (d.NotBefore is null && d.NotOnOrAfter is null && d.HourFrom is null && d.HourTo is null)
                {
                    return Error.Validation("policy.time.required", "A time policy needs a window or an hour range.");
                }

                if ((d.HourFrom is null) != (d.HourTo is null) || d.HourFrom is < 0 or > 23 || d.HourTo is < 0 or > 23)
                {
                    return Error.Validation("policy.time.hours", "hourFrom and hourTo go together and are 0-23 (UTC).");
                }

                if (d.NotBefore is { } from && d.NotOnOrAfter is { } to && to <= from)
                {
                    return Error.Validation("policy.time.window", "notOnOrAfter must be after notBefore.");
                }

                break;
            case PolicyType.Attribute:
                if (d.Conditions.Count is 0 or > AuthzNames.MaxConditions)
                {
                    return Error.Validation("policy.conditions.count", $"An attribute policy needs 1-{AuthzNames.MaxConditions} conditions.");
                }

                foreach (var c in d.Conditions)
                {
                    c.Values = c.Values.Take(AuthzNames.MaxListItems + 1).ToList();
                    if (!AttributeCondition.Sources.Contains(c.Source) || !AttributeCondition.Operators.Contains(c.Operator)
                        || string.IsNullOrWhiteSpace(c.Key) || c.Key.Length > 100 || c.Values.Count > AuthzNames.MaxListItems
                        || c.Values.Any(v => v.Length > 500)
                        || (c.Operator is "equals" or "not_equals" or "in" or "not_in" && c.Values.Count == 0))
                    {
                        return Error.Validation("policy.condition.invalid",
                            "Each condition needs source (subject, resource, context), a key, an operator (equals, not_equals, in, not_in, exists, not_exists) and values where the operator compares.");
                    }
                }

                break;
        }

        return null;
    }
}

/// <summary>Links resources and/or scopes to the policies that decide them.</summary>
public sealed class AuthzPermission : RealmScopedEntity
{
    private AuthzPermission()
    {
    }

    public string ResourceServer { get; private set; } = default!;
    public string Name { get; private set; } = default!;
    public string? Description { get; private set; }
    public List<Guid> Resources { get; private set; } = [];

    /// <summary>Applies to every resource of this type.</summary>
    public string? ResourceType { get; private set; }

    /// <summary>Empty: a resource permission (all scopes). Otherwise a scope permission for these scopes.</summary>
    public List<string> Scopes { get; private set; } = [];

    public List<Guid> Policies { get; private set; } = [];
    public DecisionStrategy Strategy { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    public sealed record Spec(
        string? Name, string? Description, IReadOnlyList<Guid>? Resources, string? ResourceType,
        IReadOnlyList<string>? Scopes, IReadOnlyList<Guid>? Policies, DecisionStrategy Strategy);

    public static Result<AuthzPermission> Create(RealmScope scope, string resourceServer, Spec spec, DateTimeOffset now)
    {
        var permission = new AuthzPermission { TenantId = scope.TenantId, RealmId = scope.RealmId, ResourceServer = resourceServer, CreatedAt = now };
        var applied = permission.Apply(spec);
        return applied.IsFailure ? applied.Error! : permission;
    }

    public Result Apply(Spec spec)
    {
        var name = AuthzNames.Name(spec.Name, "permission");
        if (name.IsFailure)
        {
            return name.Error!;
        }

        var scopes = AuthzNames.Scopes(spec.Scopes);
        if (scopes.IsFailure)
        {
            return scopes.Error!;
        }

        if (Text.Optional(spec.Description) is { Length: > 500 })
        {
            return Error.Validation("permission.description.too_long", "Description must be at most 500 characters.");
        }

        var resources = (spec.Resources ?? []).Distinct().ToList();
        var policies = (spec.Policies ?? []).Distinct().ToList();
        var type = Text.Optional(spec.ResourceType);
        if (resources.Count > AuthzNames.MaxListItems || policies.Count is 0 or > 20)
        {
            return Error.Validation("permission.invalid", $"A permission needs 1-20 policies and at most {AuthzNames.MaxListItems} resources.");
        }

        if (scopes.Value.Count == 0 && resources.Count == 0 && type is null)
        {
            return Error.Validation("permission.target.required", "A permission needs resources, a resource type or scopes.");
        }

        if (resources.Count > 0 && type is not null)
        {
            return Error.Validation("permission.target.ambiguous", "Use either resources or a resource type, not both.");
        }

        Name = name.Value;
        Description = Text.Optional(spec.Description);
        Resources = resources;
        ResourceType = type;
        Scopes = scopes.Value;
        Policies = policies;
        Strategy = spec.Strategy;
        return Result.Success();
    }

    /// <summary>True when this permission decides <paramref name="scope"/> (null: the resource itself) of the resource.</summary>
    public bool AppliesTo(AuthzResource resource, string? scope)
    {
        var targetsResource = Resources.Contains(resource.Id) || (ResourceType is not null && string.Equals(ResourceType, resource.Type, StringComparison.Ordinal));
        if (Scopes.Count == 0)
        {
            return targetsResource;
        }

        var anyResource = Resources.Count == 0 && ResourceType is null;
        return scope is not null && Scopes.Contains(scope, StringComparer.Ordinal) && (anyResource || targetsResource);
    }
}
