using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public sealed class AuthorizationTests(PlatformFactory factory)
{
    private const string Password = "Correct-Horse-Battery-1";

    [Fact]
    public async Task Policies_and_permissions_decide_with_reasons()
    {
        var (admin, realm, authz) = await SetupAsync();
        var alice = await admin.CreateUserAsync(realm, "alice", Password);
        var bob = await admin.CreateUserAsync(realm, "bob", Password);
        var editor = (await admin.PostAsync($"{realm.Path}/roles", new { name = "editor" })).GetProperty("id").GetGuid();
        await admin.Http.PutAsync($"{realm.Path}/roles/{editor}/users/{alice}", null);

        var doc = (await admin.PostAsync($"{authz}/resources", new { name = "report", type = "urn:docs", scopes = new[] { "read", "write" } })).GetProperty("id").GetGuid();
        var editors = (await admin.PostAsync($"{authz}/policies", new { name = "editors", type = "role", definition = new { roles = new[] { "editor" } } })).GetProperty("id").GetGuid();
        var anyone = (await admin.PostAsync($"{authz}/policies", new
        {
            name = "verified email",
            type = "attribute",
            definition = new { conditions = new[] { new { source = "subject", key = "username", @operator = "exists", values = Array.Empty<string>() } } },
        })).GetProperty("id").GetGuid();
        await admin.PostAsync($"{authz}/permissions", new { name = "read docs", resourceType = "urn:docs", scopes = new[] { "read" }, policies = new[] { anyone } });
        await admin.PostAsync($"{authz}/permissions", new { name = "write docs", resources = new[] { doc }, scopes = new[] { "write" }, policies = new[] { editors }, strategy = "affirmative" });

        var forAlice = await admin.PostAsync($"{authz}/evaluate", new { userId = alice }, HttpStatusCode.OK);
        Assert.True(forAlice.GetProperty("granted").GetBoolean());
        Assert.Equal(["read", "write"], Strings(forAlice.GetProperty("results")[0].GetProperty("grantedScopes")));

        var forBob = await admin.PostAsync($"{authz}/evaluate", new { userId = bob, resources = new[] { new { name = "report", scopes = new[] { "write" } } } }, HttpStatusCode.OK);
        var write = forBob.GetProperty("results")[0].GetProperty("scopes")[0];
        Assert.False(write.GetProperty("granted").GetBoolean());
        Assert.Equal("denied_by_permission", write.GetProperty("reason").GetString());
        Assert.Equal("denied", write.GetProperty("permissions")[0].GetProperty("policies")[0].GetProperty("code").GetString());

        // Deleting the policy leaves the permission without its policy, which then denies even alice.
        Assert.Equal(HttpStatusCode.NoContent, (await admin.Http.DeleteAsync($"{authz}/policies/{editors}")).StatusCode);
        var after = await admin.PostAsync($"{authz}/evaluate", new { userId = alice, resources = new[] { new { resourceId = doc, scopes = new[] { "write" } } } }, HttpStatusCode.OK);
        Assert.False(after.GetProperty("granted").GetBoolean());
    }

    [Fact]
    public async Task Invalid_definitions_cycles_and_foreign_references_are_refused()
    {
        var (admin, realm, authz) = await SetupAsync();
        await admin.PostAsync($"{authz}/policies", new { name = "empty", type = "role", definition = new { roles = Array.Empty<string>() } }, HttpStatusCode.BadRequest);
        await admin.PostAsync($"{authz}/policies", new { name = "no type" }, HttpStatusCode.BadRequest);

        var a = (await admin.PostAsync($"{authz}/policies", new { name = "a", type = "user", definition = new { users = new[] { Guid.NewGuid() } } })).GetProperty("id").GetGuid();
        var agg = (await admin.PostAsync($"{authz}/policies", new { name = "agg", type = "aggregate", definition = new { policies = new[] { a } } })).GetProperty("id").GetGuid();
        var outer = (await admin.PostAsync($"{authz}/policies", new { name = "outer", type = "aggregate", definition = new { policies = new[] { agg } } })).GetProperty("id").GetGuid();
        var cycle = await admin.Http.PutAsJsonAsync($"{authz}/policies/{agg}", new { name = "agg", definition = new { policies = new[] { outer } } });
        Assert.Equal(HttpStatusCode.Conflict, cycle.StatusCode);

        // Another resource server's policy cannot be used here, and public clients are not resource servers.
        var other = await CreateServerAsync(admin, realm, "other-api");
        var foreign = (await admin.PostAsync($"{other}/policies", new { name = "f", type = "client", definition = new { clients = new[] { "x" } } })).GetProperty("id").GetGuid();
        await admin.PostAsync($"{authz}/permissions", new { name = "p", scopes = new[] { "read" }, policies = new[] { foreign } }, HttpStatusCode.BadRequest);
        await admin.CreateSpaClientAsync(realm, "spa", "https://app.test/cb");
        await admin.PostAsync($"{realm.Path}/clients/spa/authz/resources", new { name = "x" }, HttpStatusCode.NotFound);
        await admin.PostAsync($"{authz}/resources", new { name = "y", ownerId = Guid.NewGuid() }, HttpStatusCode.NotFound);
    }

    private async Task<(Admin Admin, Admin.RealmRef Realm, string Authz)> SetupAsync()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        return (admin, realm, await CreateServerAsync(admin, realm, "docs-api"));
    }

    private static async Task<string> CreateServerAsync(Admin admin, Admin.RealmRef realm, string clientId)
    {
        await admin.PostAsync($"{realm.Path}/clients", new { clientId, type = "confidential", allowedGrantTypes = new[] { "client_credentials" } });
        return $"{realm.Path}/clients/{clientId}/authz";
    }

    private static string[] Strings(JsonElement array) => array.EnumerateArray().Select(e => e.GetString()!).ToArray();
}
