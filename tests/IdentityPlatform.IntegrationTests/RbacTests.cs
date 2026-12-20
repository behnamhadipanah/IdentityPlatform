using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public sealed class RbacTests(PlatformFactory factory)
{
    private const string Password = "Correct-Horse-Battery-1";
    private const string Redirect = "https://app.test/callback";

    [Fact]
    public async Task Tokens_carry_roles_from_groups_composites_and_clients()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        await admin.CreateSpaClientAsync(realm, "billing", "https://billing.test/cb");
        var user = await admin.CreateUserAsync(realm, "ivy", Password);

        var group = (await admin.PostAsync($"{realm.Path}/groups", new { name = "finance" })).GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.NoContent, (await admin.Http.PutAsync($"{realm.Path}/groups/{group}/members/{user}", null)).StatusCode);

        var manager = await RoleAsync(admin, realm, "manager");
        var viewer = await RoleAsync(admin, realm, "viewer");
        var invoices = await RoleAsync(admin, realm, "invoices.read", "billing");
        await RoleAsync(admin, realm, "unused");

        // manager includes viewer and a billing client role; the group holds manager.
        await OkAsync(admin.Http.PutAsync($"{realm.Path}/roles/{manager}/composites/{viewer}", null));
        await OkAsync(admin.Http.PutAsync($"{realm.Path}/roles/{manager}/composites/{invoices}", null));
        await OkAsync(admin.Http.PutAsync($"{realm.Path}/roles/{manager}/groups/{group}", null));

        var mappings = await admin.GetAsync($"{realm.Path}/users/{user}/role-mappings");
        Assert.Empty(mappings.GetProperty("direct").EnumerateArray());
        Assert.Equal("manager", mappings.GetProperty("fromGroups")[0].GetProperty("name").GetString());
        Assert.Equal(["manager", "viewer"], Names(mappings.GetProperty("effective").GetProperty("realmRoles")));
        Assert.Equal(["invoices.read"], Names(mappings.GetProperty("effective").GetProperty("clientRoles").GetProperty("billing")));

        var p = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);
        var browser = factory.Browser();
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, "ivy", Password), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));
        var access = OidcClient.Decode(tokens.GetProperty("access_token").GetString()!);
        Assert.Equal(["manager", "viewer"], access.Claims.Where(c => c.Type == "roles").Select(c => c.Value).Order().ToArray());
        using var resourceAccess = JsonDocument.Parse(access.GetClaim("resource_access").Value);
        Assert.Equal(["invoices.read"], Names(resourceAccess.RootElement.GetProperty("billing").GetProperty("roles")));

        // Leaving the group takes the roles away.
        Assert.Equal(HttpStatusCode.NoContent, (await admin.Http.DeleteAsync($"{realm.Path}/groups/{group}/members/{user}")).StatusCode);
        Assert.Empty((await admin.GetAsync($"{realm.Path}/users/{user}/roles")).EnumerateArray());
    }

    [Fact]
    public async Task Composite_cycles_are_refused_and_client_roles_are_listed_per_client()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        var a = await RoleAsync(admin, realm, "a");
        var b = await RoleAsync(admin, realm, "b");
        var c = await RoleAsync(admin, realm, "c");
        await OkAsync(admin.Http.PutAsync($"{realm.Path}/roles/{a}/composites/{b}", null));
        await OkAsync(admin.Http.PutAsync($"{realm.Path}/roles/{b}/composites/{c}", null));

        var cycle = await admin.Http.PutAsync($"{realm.Path}/roles/{c}/composites/{a}", null);
        Assert.Equal(HttpStatusCode.Conflict, cycle.StatusCode);
        Assert.Contains("role.composite.cycle", await cycle.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.Http.PutAsync($"{realm.Path}/roles/{a}/composites/{a}", null)).StatusCode);

        // Same name may exist as a realm role and as a client role, but not twice for one client.
        var clientA = await RoleAsync(admin, realm, "a", "spa");
        Assert.NotEqual(a, clientA);
        await admin.PostAsync($"{realm.Path}/roles", new { name = "a", clientId = "spa" }, HttpStatusCode.Conflict);
        await admin.PostAsync($"{realm.Path}/roles", new { name = "x", clientId = "nope" }, HttpStatusCode.NotFound);

        Assert.Equal(["a", "b", "c"], Names((await admin.GetAsync($"{realm.Path}/roles")).GetProperty("items"), "name"));
        Assert.Equal(["a"], Names((await admin.GetAsync($"{realm.Path}/roles?clientId=spa")).GetProperty("items"), "name"));
        Assert.Equal(["b"], Names(await admin.GetAsync($"{realm.Path}/roles/{a}/composites"), "name"));
    }

    [Fact]
    public async Task Roles_of_another_realm_cannot_be_linked_or_assigned()
    {
        var admin = await Admin.CreateAsync(factory);
        var first = await admin.CreateRealmAsync();
        var second = await admin.CreateRealmAsync();
        var mine = await RoleAsync(admin, first, "mine");
        var theirs = await RoleAsync(admin, second, "theirs");
        var foreignGroup = (await admin.PostAsync($"{second.Path}/groups", new { name = "g" })).GetProperty("id").GetGuid();

        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.PutAsync($"{first.Path}/roles/{mine}/composites/{theirs}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.PutAsync($"{first.Path}/roles/{mine}/groups/{foreignGroup}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.GetAsync($"{first.Path}/roles/{theirs}/members")).StatusCode);
    }

    private static async Task<Guid> RoleAsync(Admin admin, Admin.RealmRef realm, string name, string? clientId = null) =>
        (await admin.PostAsync($"{realm.Path}/roles", new { name, clientId })).GetProperty("id").GetGuid();

    private static async Task OkAsync(Task<HttpResponseMessage> call)
    {
        var response = await call;
        Assert.True(response.IsSuccessStatusCode, $"{(int)response.StatusCode}: {await response.Content.ReadAsStringAsync()}");
    }

    private static string[] Names(JsonElement array, string? property = null) =>
        array.EnumerateArray().Select(e => (property is null ? e : e.GetProperty(property)).GetString()!).ToArray();
}
