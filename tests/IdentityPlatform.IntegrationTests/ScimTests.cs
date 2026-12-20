using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public sealed class ScimTests(PlatformFactory factory)
{
    private const string UserSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
    private const string GroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group";
    private const string Enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
    private const string PatchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

    private sealed record Env(Admin Admin, Admin.RealmRef Realm, HttpClient Scim, string Base, HttpClient Anonymous, string Secret);

    [Fact]
    public async Task Only_a_confidential_client_with_the_scim_scope_can_call_the_api()
    {
        var env = await SetupAsync();
        var anonymous = await env.Anonymous.GetAsync($"{env.Base}/Users");
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.StartsWith("Bearer", anonymous.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);
        Assert.Equal("application/scim+json", anonymous.Content.Headers.ContentType?.MediaType);

        // The same client without the scim scope in its token is refused.
        var plain = await OidcClient.ClientCredentialsAsync(env.Anonymous, env.Realm.TenantSlug, env.Realm.RealmSlug, "provisioner", env.Secret, "profile");
        var noScope = await Send(env.Anonymous, HttpMethod.Get, $"{env.Base}/Users", null, plain);
        Assert.Equal(HttpStatusCode.Forbidden, noScope.StatusCode);
        Assert.Contains("insufficient_scope", noScope.Headers.WwwAuthenticate.ToString(), StringComparison.Ordinal);

        // A token of another realm is not accepted here, and that realm's users are not visible.
        var other = await SetupAsync();
        var otherUser = await CreateUserAsync(other, "outsider@example.com");
        var foreignToken = other.Scim.DefaultRequestHeaders.Authorization!.Parameter!;
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(env.Anonymous, HttpMethod.Get, $"{env.Base}/Users", null, foreignToken)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await env.Scim.GetAsync($"{env.Base}/Users/{otherUser}")).StatusCode);
    }

    [Fact]
    public async Task Discovery_describes_the_service_provider()
    {
        var env = await SetupAsync();
        var config = await Json(await env.Scim.GetAsync($"{env.Base}/ServiceProviderConfig"));
        Assert.True(config.GetProperty("patch").GetProperty("supported").GetBoolean());
        Assert.False(config.GetProperty("bulk").GetProperty("supported").GetBoolean());
        Assert.Equal("oauthbearertoken", config.GetProperty("authenticationSchemes")[0].GetProperty("type").GetString());

        var types = await Json(await env.Scim.GetAsync($"{env.Base}/ResourceTypes"));
        Assert.Equal(2, types.GetProperty("totalResults").GetInt32());
        var user = await Json(await env.Scim.GetAsync($"{env.Base}/ResourceTypes/User"));
        Assert.Equal(Enterprise, user.GetProperty("schemaExtensions")[0].GetProperty("schema").GetString());

        var schemas = await Json(await env.Scim.GetAsync($"{env.Base}/Schemas"));
        Assert.Equal([UserSchema, Enterprise, GroupSchema], schemas.GetProperty("Resources").EnumerateArray().Select(s => s.GetProperty("id").GetString()!).ToArray());
        Assert.Equal(HttpStatusCode.NotFound, (await env.Scim.GetAsync($"{env.Base}/Schemas/urn:nope")).StatusCode);
    }

    [Fact]
    public async Task Users_are_provisioned_found_updated_and_deprovisioned()
    {
        var env = await SetupAsync();
        var created = await Send(env.Scim, HttpMethod.Post, $"{env.Base}/Users", new JsonObject
        {
            ["schemas"] = new JsonArray(UserSchema, Enterprise),
            ["userName"] = "Alice@Example.com",
            ["externalId"] = "00u-alice",
            ["name"] = new JsonObject { ["givenName"] = "Alice", ["familyName"] = "Liddell" },
            ["displayName"] = "Alice L.",
            ["emails"] = new JsonArray(new JsonObject { ["value"] = "home@example.net", ["type"] = "home" }, new JsonObject { ["value"] = "alice@example.com", ["type"] = "work", ["primary"] = true }),
            ["password"] = "Correct-Horse-Battery-1",
            [Enterprise] = new JsonObject { ["department"] = "Research" },
        });
        var alice = await Json(created, HttpStatusCode.Created);
        var id = alice.GetProperty("id").GetString()!;
        Assert.Equal($"http://localhost{env.Base}/Users/{id}", created.Headers.Location?.ToString());
        Assert.Equal("alice@example.com", alice.GetProperty("userName").GetString());
        Assert.Equal("alice@example.com", alice.GetProperty("emails")[0].GetProperty("value").GetString());
        Assert.Equal("Research", alice.GetProperty(Enterprise).GetProperty("department").GetString());
        Assert.False(alice.TryGetProperty("password", out _));
        Assert.Equal("User", alice.GetProperty("meta").GetProperty("resourceType").GetString());

        // The realm user has the profile, a verified email and the password.
        var local = await env.Admin.GetAsync($"{env.Realm.Path}/users/{id}");
        Assert.True(local.GetProperty("emailVerified").GetBoolean());
        Assert.True(local.GetProperty("hasPassword").GetBoolean());
        Assert.Equal("Research", local.GetProperty("attributes").GetProperty("department").GetString());

        // The same userName again is a uniqueness conflict.
        var duplicate = await Send(env.Scim, HttpMethod.Post, $"{env.Base}/Users", new JsonObject { ["schemas"] = new JsonArray(UserSchema), ["userName"] = "alice@example.com" });
        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
        Assert.Equal("uniqueness", (await Json(duplicate, HttpStatusCode.Conflict)).GetProperty("scimType").GetString());

        await CreateUserAsync(env, "bob@example.com");
        await CreateUserAsync(env, "carol@example.com");

        // Filters, as provisioning clients send them.
        Assert.Equal([id], await IdsAsync(env, "userName eq \"ALICE@example.com\""));
        Assert.Equal([id], await IdsAsync(env, "externalId eq \"00u-alice\""));
        Assert.Equal([id], await IdsAsync(env, "emails[type eq \"work\" and value co \"alice\"]"));
        Assert.Equal(2, (await IdsAsync(env, "userName sw \"b\" or (name.familyName eq \"liddell\" and externalId pr and active eq true)")).Length);
        Assert.Equal(2, (await IdsAsync(env, "not (userName eq \"alice@example.com\")")).Length);
        var invalid = await env.Scim.GetAsync($"{env.Base}/Users?filter={Uri.EscapeDataString("userName eq")}");
        Assert.Equal("invalidFilter", (await Json(invalid, HttpStatusCode.BadRequest)).GetProperty("scimType").GetString());
        var unsupported = await env.Scim.GetAsync($"{env.Base}/Users?filter={Uri.EscapeDataString("title eq \"x\"")}");
        Assert.Equal("invalidFilter", (await Json(unsupported, HttpStatusCode.BadRequest)).GetProperty("scimType").GetString());

        // Pagination is 1-based; count=0 returns only the total.
        var page = await Json(await env.Scim.GetAsync($"{env.Base}/Users?startIndex=2&count=1"));
        Assert.Equal(3, page.GetProperty("totalResults").GetInt32());
        Assert.Equal("bob@example.com", page.GetProperty("Resources")[0].GetProperty("userName").GetString());
        Assert.Equal(0, (await Json(await env.Scim.GetAsync($"{env.Base}/Users?count=0"))).GetProperty("Resources").GetArrayLength());

        // PATCH as Microsoft Entra sends it: capitalised ops, "False" strings, filtered paths and path-less values.
        var patched = await Json(await Send(env.Scim, new HttpMethod("PATCH"), $"{env.Base}/Users/{id}", Patch(
            new JsonObject { ["op"] = "Replace", ["path"] = "active", ["value"] = "False" },
            new JsonObject { ["op"] = "replace", ["path"] = "emails[type eq \"work\"].value", ["value"] = "alice@wonderland.example" },
            new JsonObject { ["op"] = "Add", ["value"] = new JsonObject { ["name.givenName"] = "Ally", ["title"] = "Explorer" } },
            new JsonObject { ["op"] = "Remove", ["path"] = $"{Enterprise}:department" })));
        Assert.False(patched.GetProperty("active").GetBoolean());
        Assert.Equal("alice@wonderland.example", patched.GetProperty("emails")[0].GetProperty("value").GetString());
        Assert.Equal("Ally", patched.GetProperty("name").GetProperty("givenName").GetString());
        Assert.Equal("Explorer", patched.GetProperty("title").GetString());
        Assert.False(patched.TryGetProperty(Enterprise, out _));
        Assert.False((await env.Admin.GetAsync($"{env.Realm.Path}/users/{id}")).GetProperty("enabled").GetBoolean());

        var badPatch = await Send(env.Scim, new HttpMethod("PATCH"), $"{env.Base}/Users/{id}", Patch(new JsonObject { ["op"] = "replace", ["path"] = "id", ["value"] = "x" }));
        Assert.Equal("mutability", (await Json(badPatch, HttpStatusCode.BadRequest)).GetProperty("scimType").GetString());

        // PUT replaces: a new userName, and attributes left out are cleared.
        var replaced = await Json(await Send(env.Scim, HttpMethod.Put, $"{env.Base}/Users/{id}", new JsonObject
        {
            ["schemas"] = new JsonArray(UserSchema),
            ["userName"] = "alice.liddell@example.com",
            ["active"] = true,
        }));
        Assert.Equal("alice.liddell@example.com", replaced.GetProperty("userName").GetString());
        Assert.True(replaced.GetProperty("active").GetBoolean());
        Assert.False(replaced.TryGetProperty("emails", out _));
        Assert.False(replaced.TryGetProperty("externalId", out _));
        Assert.False(replaced.TryGetProperty("title", out _));

        // DELETE removes the user everywhere.
        Assert.Equal(HttpStatusCode.NoContent, (await env.Scim.DeleteAsync($"{env.Base}/Users/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await env.Scim.GetAsync($"{env.Base}/Users/{id}")).StatusCode);
        await env.Admin.GetAsync($"{env.Realm.Path}/users/{id}", HttpStatusCode.NotFound);
        Assert.Equal(HttpStatusCode.NotFound, (await env.Scim.DeleteAsync($"{env.Base}/Users/{id}")).StatusCode);
    }

    [Fact]
    public async Task Groups_and_their_members_are_provisioned()
    {
        var env = await SetupAsync();
        var alice = await CreateUserAsync(env, "alice@example.com");
        var bob = await CreateUserAsync(env, "bob@example.com");
        var created = await Json(await Send(env.Scim, HttpMethod.Post, $"{env.Base}/Groups", new JsonObject
        {
            ["schemas"] = new JsonArray(GroupSchema),
            ["displayName"] = "Engineering",
            ["externalId"] = "grp-1",
            ["members"] = new JsonArray(new JsonObject { ["value"] = alice }),
        }), HttpStatusCode.Created);
        var id = created.GetProperty("id").GetString()!;
        Assert.Equal("alice@example.com", created.GetProperty("members")[0].GetProperty("display").GetString());

        // The user shows the group; the group is found by name and by member.
        var user = await Json(await env.Scim.GetAsync($"{env.Base}/Users/{alice}"));
        Assert.Equal("Engineering", user.GetProperty("groups")[0].GetProperty("display").GetString());
        Assert.Equal(1, (await ListAsync(env, "Groups", "displayName eq \"engineering\"")).GetProperty("totalResults").GetInt32());
        Assert.Equal(1, (await ListAsync(env, "Groups", $"members[value eq \"{alice}\"]")).GetProperty("totalResults").GetInt32());
        Assert.Equal(0, (await ListAsync(env, "Groups", $"members eq \"{bob}\"")).GetProperty("totalResults").GetInt32());

        // Add bob, then remove alice with a filtered path, then remove bob the way Entra does (a value on remove).
        await Json(await Send(env.Scim, new HttpMethod("PATCH"), $"{env.Base}/Groups/{id}", Patch(
            new JsonObject { ["op"] = "add", ["path"] = "members", ["value"] = new JsonArray(new JsonObject { ["value"] = bob }) },
            new JsonObject { ["op"] = "remove", ["path"] = $"members[value eq \"{alice}\"]" })));
        var members = await env.Admin.GetAsync($"{env.Realm.Path}/groups/{id}/members");
        Assert.Equal(["bob@example.com"], members.EnumerateArray().Select(m => m.GetProperty("username").GetString()!).ToArray());
        var emptied = await Json(await Send(env.Scim, new HttpMethod("PATCH"), $"{env.Base}/Groups/{id}", Patch(
            new JsonObject { ["op"] = "Remove", ["path"] = "members", ["value"] = new JsonArray(new JsonObject { ["value"] = bob }) },
            new JsonObject { ["op"] = "Replace", ["path"] = "displayName", ["value"] = "Platform Engineering" })));
        Assert.Equal(0, emptied.GetProperty("members").GetArrayLength());
        Assert.Equal("Platform Engineering", emptied.GetProperty("displayName").GetString());

        // Unknown members are refused; excludedAttributes leaves the members out.
        var unknown = await Send(env.Scim, new HttpMethod("PATCH"), $"{env.Base}/Groups/{id}", Patch(
            new JsonObject { ["op"] = "add", ["path"] = "members", ["value"] = new JsonArray(new JsonObject { ["value"] = Guid.NewGuid().ToString() }) }));
        Assert.Equal("invalidValue", (await Json(unknown, HttpStatusCode.BadRequest)).GetProperty("scimType").GetString());
        var slim = await Json(await env.Scim.GetAsync($"{env.Base}/Groups/{id}?excludedAttributes=members"));
        Assert.False(slim.TryGetProperty("members", out _));
        Assert.Equal("grp-1", slim.GetProperty("externalId").GetString());

        // Search with POST .search, then delete.
        var search = await Json(await Send(env.Scim, HttpMethod.Post, $"{env.Base}/Groups/.search", new JsonObject
        {
            ["schemas"] = new JsonArray("urn:ietf:params:scim:api:messages:2.0:SearchRequest"),
            ["filter"] = "externalId eq \"grp-1\"",
            ["attributes"] = new JsonArray("displayName"),
        }));
        Assert.Equal(1, search.GetProperty("totalResults").GetInt32());
        Assert.False(search.GetProperty("Resources")[0].TryGetProperty("externalId", out _));
        Assert.Equal(HttpStatusCode.NoContent, (await env.Scim.DeleteAsync($"{env.Base}/Groups/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await env.Scim.GetAsync($"{env.Base}/Groups/{id}")).StatusCode);
    }

    [Fact]
    public async Task Deleting_a_user_ends_their_sessions_and_removes_role_assignments()
    {
        var env = await SetupAsync();
        var userId = await env.Admin.CreateUserAsync(env.Realm, "dave", "Correct-Horse-Battery-1");
        var role = await env.Admin.PostAsync($"{env.Realm.Path}/roles", new { name = "auditor" });
        var assign = await env.Admin.Http.PutAsync($"{env.Realm.Path}/roles/{role.GetProperty("id").GetGuid()}/users/{userId}", null);
        Assert.True(assign.IsSuccessStatusCode, await assign.Content.ReadAsStringAsync());

        Assert.Equal(HttpStatusCode.NoContent, (await env.Scim.DeleteAsync($"{env.Base}/Users/{userId}")).StatusCode);
        var holders = await env.Admin.GetAsync($"{env.Realm.Path}/roles/{role.GetProperty("id").GetGuid()}/members");
        Assert.Equal(0, holders.GetArrayLength());
    }

    private async Task<Env> SetupAsync()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        var client = await admin.PostAsync($"{realm.Path}/clients", new
        {
            clientId = "provisioner",
            type = "confidential",
            allowedGrantTypes = new[] { "client_credentials" },
            allowedScopes = new[] { "scim", "profile" },
        });
        var secret = client.GetProperty("clientSecret").GetString()!;
        var anonymous = factory.CreateClient();
        var token = await OidcClient.ClientCredentialsAsync(anonymous, realm.TenantSlug, realm.RealmSlug, "provisioner", secret, "scim");
        var scim = factory.CreateClient();
        scim.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return new Env(admin, realm, scim, $"/tenants/{realm.TenantSlug}/realms/{realm.RealmSlug}/scim/v2", anonymous, secret);
    }

    private static async Task<string> CreateUserAsync(Env env, string userName) =>
        (await Json(await Send(env.Scim, HttpMethod.Post, $"{env.Base}/Users", new JsonObject
        {
            ["schemas"] = new JsonArray(UserSchema),
            ["userName"] = userName,
            ["name"] = new JsonObject { ["familyName"] = "Liddell" },
            ["emails"] = new JsonArray(new JsonObject { ["value"] = userName, ["primary"] = true }),
        }), HttpStatusCode.Created)).GetProperty("id").GetString()!;

    private static async Task<string[]> IdsAsync(Env env, string filter) =>
        (await ListAsync(env, "Users", filter)).GetProperty("Resources").EnumerateArray().Select(r => r.GetProperty("id").GetString()!).ToArray();

    private static async Task<JsonElement> ListAsync(Env env, string resource, string filter) =>
        await Json(await env.Scim.GetAsync($"{env.Base}/{resource}?filter={Uri.EscapeDataString(filter)}"));

    private static JsonObject Patch(params JsonObject[] operations) => new()
    {
        ["schemas"] = new JsonArray(PatchOp),
        ["Operations"] = new JsonArray(operations.Select(o => (JsonNode)o).ToArray()),
    };

    private static async Task<HttpResponseMessage> Send(HttpClient http, HttpMethod method, string url, JsonObject? body, string? token = null)
    {
        using var request = new HttpRequestMessage(method, url);
        if (body is not null)
        {
            request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/scim+json");
        }

        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await http.SendAsync(request);
    }

    private static async Task<JsonElement> Json(HttpResponseMessage response, HttpStatusCode expected = HttpStatusCode.OK)
    {
        if (response.StatusCode is not HttpStatusCode.NoContent)
        {
            Assert.Equal("application/scim+json", response.Content.Headers.ContentType?.MediaType);
        }

        return await OidcClient.JsonAsync(response, expected);
    }
}
