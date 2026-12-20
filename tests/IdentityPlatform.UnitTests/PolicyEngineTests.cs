using IdentityPlatform.AccessControl.Domain;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.UnitTests;

public class PolicyEngineTests
{
    private static readonly RealmScope Scope = new(Guid.NewGuid(), Guid.NewGuid());
    private static readonly DateTimeOffset Noon = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);
    private static readonly Dictionary<string, string> NoContext = [];

    private static AuthzResource Resource(string name, string[] scopes, string? type = null, Guid? owner = null, Dictionary<string, string>? attributes = null) =>
        AuthzResource.Create(Scope, "api", new AuthzResource.Spec(name, null, type, null, scopes, owner, false, attributes), Noon).Value;

    private static AuthzPolicy Policy(string name, PolicyType type, PolicyDefinition definition, PolicyLogic logic = PolicyLogic.Positive) =>
        AuthzPolicy.Create(Scope, "api", name, null, type, logic, definition, Noon).Value;

    private static AuthzPermission Permission(string name, IEnumerable<AuthzPolicy> policies, Guid[]? resources = null, string? type = null, string[]? scopes = null,
        DecisionStrategy strategy = DecisionStrategy.Unanimous) =>
        AuthzPermission.Create(Scope, "api", new AuthzPermission.Spec(name, null, resources, type, scopes, policies.Select(p => p.Id).ToList(), strategy), Noon).Value;

    private static AuthzSubject Subject(string[]? roles = null, Guid? user = null, Dictionary<string, IReadOnlyList<string>>? clientRoles = null, Dictionary<string, string>? attributes = null) =>
        new(user ?? Guid.NewGuid(), "web", roles ?? [], clientRoles ?? [], [], attributes ?? []);

    private static PolicyEngine Engine(IEnumerable<AuthzPermission> permissions, params AuthzPolicy[] policies) =>
        new(permissions.ToList(), policies.ToDictionary(p => p.Id), Noon);

    [Fact]
    public void Without_a_permission_everything_is_denied()
    {
        var doc = Resource("doc", ["read"]);
        var decision = Engine([]).Decide(doc, null, Subject(["admin"]), NoContext);
        Assert.False(decision.Granted);
        Assert.Equal("no_permission", decision.Scopes.Single().Reason);
    }

    [Fact]
    public void Scope_permissions_grant_only_their_scopes()
    {
        var doc = Resource("doc", ["read", "write"]);
        var readers = Policy("readers", PolicyType.Role, new() { Roles = ["reader"] });
        var decision = Engine([Permission("read docs", [readers], scopes: ["read"])], readers).Decide(doc, null, Subject(["reader"]), NoContext);
        Assert.Equal(["read"], decision.GrantedScopes);
        Assert.Equal("no_permission", decision.Scopes.Single(s => s.Scope == "write").Reason);
        Assert.Equal("unknown_scope", Engine([]).Decide(doc, ["delete"], Subject(), NoContext).Scopes.Single().Reason);
    }

    [Fact]
    public void All_applicable_permissions_must_grant()
    {
        var doc = Resource("doc", ["read"], type: "urn:docs");
        var readers = Policy("readers", PolicyType.Role, new() { Roles = ["reader"] });
        var staff = Policy("staff", PolicyType.Role, new() { Roles = ["staff"] });
        var engine = Engine([Permission("by type", [readers], type: "urn:docs"), Permission("by scope", [staff], scopes: ["read"])], readers, staff);

        var onlyReader = engine.Decide(doc, ["read"], Subject(["reader"]), NoContext).Scopes.Single();
        Assert.False(onlyReader.Granted);
        Assert.Equal("denied_by_permission", onlyReader.Reason);
        Assert.Equal(2, onlyReader.Permissions.Count);
        Assert.True(engine.Decide(doc, ["read"], Subject(["reader", "staff"]), NoContext).Granted);
    }

    [Fact]
    public void Owners_and_shared_scopes_are_granted_without_policies()
    {
        var owner = Guid.NewGuid();
        var album = Resource("album", ["view", "edit"], owner: owner);
        Assert.Equal("owner", Engine([]).Decide(album, ["edit"], Subject(user: owner), NoContext).Scopes.Single().Reason);

        var shared = Engine([]).Decide(album, null, Subject(), NoContext, shared: ["view"]);
        Assert.Equal(["view"], shared.GrantedScopes);
    }

    [Theory]
    [InlineData(DecisionStrategy.Unanimous, false)]
    [InlineData(DecisionStrategy.Affirmative, true)]
    [InlineData(DecisionStrategy.Consensus, false)]
    public void Permission_strategies_combine_policies(DecisionStrategy strategy, bool expected)
    {
        var doc = Resource("doc", []);
        var yes = Policy("yes", PolicyType.Role, new() { Roles = ["reader"] });
        var no = Policy("no", PolicyType.Role, new() { Roles = ["missing"] });
        var engine = Engine([Permission("p", [yes, no], resources: [doc.Id], strategy: strategy)], yes, no);
        var decision = engine.Decide(doc, null, Subject(["reader"]), NoContext);
        Assert.Equal(expected, decision.Granted);
        Assert.Null(decision.Scopes.Single().Scope);
    }

    [Fact]
    public void Negative_logic_client_roles_and_require_all()
    {
        var doc = Resource("doc", []);
        var notBanned = Policy("not banned", PolicyType.Role, new() { Roles = ["banned"] }, PolicyLogic.Negative);
        var billing = Policy("billing admin", PolicyType.Role, new() { Roles = ["billing/admin", "staff"], RequireAllRoles = true });
        var engine = Engine([Permission("p", [notBanned, billing], resources: [doc.Id])], notBanned, billing);
        var clientRoles = new Dictionary<string, IReadOnlyList<string>> { ["billing"] = ["admin"] };

        Assert.True(engine.Decide(doc, null, Subject(["staff"], clientRoles: clientRoles), NoContext).Granted);
        Assert.False(engine.Decide(doc, null, Subject(["staff", "banned"], clientRoles: clientRoles), NoContext).Granted);
        Assert.False(engine.Decide(doc, null, Subject(["staff"]), NoContext).Granted);
    }

    [Fact]
    public void Time_windows_and_hours_use_utc()
    {
        var doc = Resource("doc", []);
        var office = Policy("office hours", PolicyType.Time, new() { HourFrom = 9, HourTo = 17 });
        var night = Policy("night", PolicyType.Time, new() { HourFrom = 22, HourTo = 6 });
        var expired = Policy("expired", PolicyType.Time, new() { NotOnOrAfter = Noon });
        bool Decide(AuthzPolicy p) => Engine([Permission("p", [p], resources: [doc.Id])], p).Decide(doc, null, Subject(), NoContext).Granted;

        Assert.True(Decide(office));
        Assert.False(Decide(night));
        Assert.False(Decide(expired));
    }

    [Fact]
    public void Attribute_conditions_read_subject_resource_and_context()
    {
        var doc = Resource("doc", [], attributes: new() { ["department"] = "finance" });
        var abac = Policy("same department from vpn", PolicyType.Attribute, new()
        {
            Conditions =
            [
                new() { Source = "subject", Key = "department", Operator = "equals", Values = ["finance"] },
                new() { Source = "resource", Key = "department", Operator = "in", Values = ["finance", "audit"] },
                new() { Source = "context", Key = "network", Operator = "equals", Values = ["vpn"] },
            ],
        });
        var engine = Engine([Permission("p", [abac], resources: [doc.Id])], abac);
        var finance = Subject(attributes: new() { ["department"] = "finance" });

        Assert.True(engine.Decide(doc, null, finance, new Dictionary<string, string> { ["network"] = "vpn" }).Granted);
        Assert.False(engine.Decide(doc, null, finance, NoContext).Granted);
        Assert.False(engine.Decide(doc, null, Subject(attributes: new() { ["department"] = "sales" }), new Dictionary<string, string> { ["network"] = "vpn" }).Granted);
    }

    [Fact]
    public void Aggregates_follow_their_strategy_and_stop_when_too_deep()
    {
        var doc = Resource("doc", []);
        var reader = Policy("reader", PolicyType.Role, new() { Roles = ["reader"] });
        var auditor = Policy("auditor", PolicyType.Role, new() { Roles = ["auditor"] });
        var either = Policy("either", PolicyType.Aggregate, new() { Policies = [reader.Id, auditor.Id], Strategy = DecisionStrategy.Affirmative });
        Assert.True(Engine([Permission("p", [either], resources: [doc.Id])], reader, auditor, either).Decide(doc, null, Subject(["auditor"]), NoContext).Granted);

        // Four levels of aggregates exceed the limit, so the innermost one is never reached.
        var l1 = Policy("l1", PolicyType.Aggregate, new() { Policies = [either.Id] });
        var l2 = Policy("l2", PolicyType.Aggregate, new() { Policies = [l1.Id] });
        var l3 = Policy("l3", PolicyType.Aggregate, new() { Policies = [l2.Id] });
        Assert.False(Engine([Permission("p", [l3], resources: [doc.Id])], reader, auditor, either, l1, l2, l3).Decide(doc, null, Subject(["auditor"]), NoContext).Granted);
    }

    [Fact]
    public void Invalid_definitions_are_refused()
    {
        Assert.True(AuthzPolicy.Create(Scope, "api", "x", null, PolicyType.Role, PolicyLogic.Positive, new(), Noon).IsFailure);
        Assert.True(AuthzPolicy.Create(Scope, "api", "x", null, PolicyType.Time, PolicyLogic.Positive, new() { HourFrom = 3 }, Noon).IsFailure);
        Assert.True(AuthzPolicy.Create(Scope, "api", "x", null, PolicyType.Attribute, PolicyLogic.Positive,
            new() { Conditions = [new() { Source = "env", Key = "k", Operator = "equals", Values = ["v"] }] }, Noon).IsFailure);
        Assert.True(AuthzPermission.Create(Scope, "api", new("p", null, null, null, null, [Guid.NewGuid()], DecisionStrategy.Unanimous), Noon).IsFailure);
        Assert.True(AuthzPermission.Create(Scope, "api", new("p", null, [Guid.NewGuid()], "t", null, [Guid.NewGuid()], DecisionStrategy.Unanimous), Noon).IsFailure);
        Assert.True(AuthzResource.Create(Scope, "api", new("doc", null, null, null, ["bad scope"], null, false, null), Noon).IsFailure);
    }
}
