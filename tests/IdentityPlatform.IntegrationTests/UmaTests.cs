using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public sealed class UmaTests(PlatformFactory factory)
{
    private const string Redirect = "https://photos.test/callback";
    private const string Password = "Correct-Horse-Battery-1";
    private const string UmaGrant = "urn:ietf:params:oauth:grant-type:uma-ticket";

    [Fact]
    public async Task Owner_shares_a_resource_after_a_submitted_request_and_the_rpt_carries_it()
    {
        var env = await SetupAsync();
        var alice = await env.Admin.CreateUserAsync(env.Realm, "alice", Password);
        await env.Admin.CreateUserAsync(env.Realm, "bob", Password);

        // The resource server registers alice's album with its PAT.
        var album = await OidcClient.JsonAsync(await env.Pat.PostAsJsonAsync($"{env.Issuer}/authz/protection/resource_set", new
        {
            name = "alice-album",
            resource_scopes = new[] { "view", "edit" },
            owner = "alice",
            ownerManagedAccess = true,
        }), HttpStatusCode.Created);
        var albumId = album.GetProperty("_id").GetString()!;
        Assert.Equal(alice.ToString(), album.GetProperty("owner").GetString());
        Assert.Contains(albumId, (await OidcClient.JsonAsync(await env.Pat.GetAsync($"{env.Issuer}/authz/protection/resource_set?owner=alice"))).EnumerateArray().Select(e => e.GetString()));

        // Bob is refused; the resource server gets a ticket, and bob's client asks for an RPT and submits a request.
        var ticket = await TicketAsync(env, albumId, "view");
        var bob = await SignInAsync(env, "bob");
        var submitted = await RptAsync(env, bob, new() { ["ticket"] = ticket, ["submit_request"] = "true" });
        Assert.Equal(HttpStatusCode.Forbidden, submitted.StatusCode);
        Assert.Equal("request_submitted", (await submitted.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        // Tickets are single use.
        var replay = await RptAsync(env, bob, new() { ["ticket"] = ticket });
        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        Assert.Equal("invalid_grant", (await replay.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        // Alice sees the request in her account and approves it.
        var aliceToken = await SignInAsync(env, "alice");
        var account = Bearer(aliceToken);
        var owned = await OidcClient.JsonAsync(await account.GetAsync($"{env.Issuer}/account/resources"));
        Assert.Equal(1, owned[0].GetProperty("pendingRequests").GetInt32());
        var pending = await OidcClient.JsonAsync(await account.GetAsync($"{env.Issuer}/account/resources/pending-requests"));
        Assert.Equal("bob", pending[0].GetProperty("requester").GetString());
        Assert.Equal(["view"], pending[0].GetProperty("scopes").EnumerateArray().Select(s => s.GetString()!).ToArray());
        Assert.Equal(HttpStatusCode.NoContent,
            (await account.PostAsync($"{env.Issuer}/account/resources/pending-requests/{pending[0].GetProperty("id").GetString()}/approve", null)).StatusCode);

        // Now a fresh ticket gets bob an RPT for "view" only, and introspection shows the permission.
        var granted = await OidcClient.JsonAsync(await RptAsync(env, bob, new() { ["ticket"] = await TicketAsync(env, albumId) }));
        var rpt = OidcClient.Decode(granted.GetProperty("access_token").GetString()!);
        Assert.Equal(["photo-api"], rpt.Audiences);
        using (var authorization = JsonDocument.Parse(rpt.GetClaim("authorization").Value))
        {
            var permission = authorization.RootElement.GetProperty("permissions")[0];
            Assert.Equal(albumId, permission.GetProperty("rsid").GetString());
            Assert.Equal(["view"], permission.GetProperty("scopes").EnumerateArray().Select(s => s.GetString()!).ToArray());
        }

        var introspection = await OidcClient.JsonAsync(await env.Http.PostAsync($"{env.Issuer}/protocol/openid-connect/token/introspect", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["token"] = granted.GetProperty("access_token").GetString()!,
            ["client_id"] = "photo-api",
            ["client_secret"] = env.Secret,
        })));
        Assert.Equal(albumId, introspection.GetProperty("permissions")[0].GetProperty("resource_id").GetString());

        // Bob sees what is shared with him; once alice revokes it, he is denied again.
        var mine = await OidcClient.JsonAsync(await Bearer(bob).GetAsync($"{env.Issuer}/account/resources/shared-with-me"));
        Assert.Equal("alice", mine[0].GetProperty("owner").GetString());
        Assert.Equal(HttpStatusCode.NoContent, (await account.DeleteAsync($"{env.Issuer}/account/resources/shares/{mine[0].GetProperty("id").GetString()}")).StatusCode);
        var denied = await RptAsync(env, bob, new() { ["ticket"] = await TicketAsync(env, albumId) });
        Assert.Equal("request_denied", (await denied.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());

        // Alice can share directly, by username, for chosen scopes; the owner always has access.
        Assert.Equal(HttpStatusCode.NoContent, (await account.PutAsJsonAsync($"{env.Issuer}/account/resources/{albumId}/permissions", new { username = "bob", scopes = new[] { "edit" } })).StatusCode);
        var decision = await OidcClient.JsonAsync(await RptAsync(env, bob, new() { ["audience"] = "photo-api", ["permission"] = $"{albumId}#edit", ["response_mode"] = "decision" }));
        Assert.True(decision.GetProperty("result").GetBoolean());
        var ownerPermissions = await OidcClient.JsonAsync(await RptAsync(env, aliceToken, new() { ["audience"] = "photo-api", ["response_mode"] = "permissions" }));
        Assert.Equal(["edit", "view"], ownerPermissions[0].GetProperty("scopes").EnumerateArray().Select(s => s.GetString()!).Order().ToArray());
    }

    [Fact]
    public async Task Policies_decide_rpt_requests_without_a_ticket_and_clients_can_ask_for_themselves()
    {
        var env = await SetupAsync();
        var carol = await env.Admin.CreateUserAsync(env.Realm, "carol", Password);
        await env.Admin.CreateUserAsync(env.Realm, "dave", Password);
        var authz = $"{env.Realm.Path}/clients/photo-api/authz";
        var gallery = (await env.Admin.PostAsync($"{authz}/resources", new { name = "public-gallery", scopes = new[] { "view" } })).GetProperty("id").GetGuid();
        var policy = (await env.Admin.PostAsync($"{authz}/policies", new { name = "carol only", type = "user", definition = new { users = new[] { carol } } })).GetProperty("id").GetGuid();
        var robot = (await env.Admin.PostAsync($"{authz}/policies", new { name = "robot", type = "client", definition = new { clients = new[] { "photo-api" } } })).GetProperty("id").GetGuid();
        await env.Admin.PostAsync($"{authz}/permissions", new { name = "view gallery", resources = new[] { gallery }, policies = new[] { policy, robot }, strategy = "affirmative" });

        var forCarol = await OidcClient.JsonAsync(await RptAsync(env, await SignInAsync(env, "carol"), new() { ["audience"] = "photo-api", ["permission"] = "public-gallery#view" }));
        Assert.NotNull(forCarol.GetProperty("access_token").GetString());
        var forDave = await RptAsync(env, await SignInAsync(env, "dave"), new() { ["audience"] = "photo-api", ["permission"] = "public-gallery" });
        Assert.Equal(HttpStatusCode.Forbidden, forDave.StatusCode);

        // A confidential client asking for itself, with its secret instead of a user token (it needs the grant too).
        Assert.True((await env.Admin.Http.PatchAsJsonAsync($"{env.Realm.Path}/clients/{env.ServerId}", new { allowedGrantTypes = new[] { "client_credentials", UmaGrant } })).IsSuccessStatusCode);
        var self = await env.Http.PostAsync($"{env.Issuer}/protocol/openid-connect/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = UmaGrant,
            ["client_id"] = "photo-api",
            ["client_secret"] = env.Secret,
            ["audience"] = "photo-api",
            ["response_mode"] = "decision",
        }));
        Assert.Equal(HttpStatusCode.OK, self.StatusCode);

        // Unknown resources and scopes are request errors, and a PAT is not accepted from a user token.
        var unknown = await RptAsync(env, await SignInAsync(env, "carol"), new() { ["audience"] = "photo-api", ["permission"] = "nope" });
        Assert.Equal("invalid_resource_id", (await unknown.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("error").GetString());
        var badScope = await env.Pat.PostAsJsonAsync($"{env.Issuer}/authz/protection/permission", new { resource_id = gallery.ToString(), resource_scopes = new[] { "delete" } });
        Assert.Equal(HttpStatusCode.BadRequest, badScope.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Bearer(await SignInAsync(env, "carol")).GetAsync($"{env.Issuer}/authz/protection/resource_set")).StatusCode);
    }

    [Fact]
    public async Task Discovery_and_cross_realm_tickets()
    {
        var env = await SetupAsync();
        var discovery = await OidcClient.JsonAsync(await env.Http.GetAsync($"{env.Issuer}/.well-known/uma2-configuration"));
        Assert.Equal($"http://localhost{env.Issuer}/authz/protection/permission", discovery.GetProperty("permission_endpoint").GetString());

        await env.Admin.CreateUserAsync(env.Realm, "erin", Password);
        var resource = await OidcClient.JsonAsync(await env.Pat.PostAsJsonAsync($"{env.Issuer}/authz/protection/resource_set", new { name = "doc", resource_scopes = new[] { "read" } }), HttpStatusCode.Created);
        var ticket = await TicketAsync(env, resource.GetProperty("_id").GetString()!);

        // The same ticket presented in another realm is unknown there.
        var other = await SetupAsync();
        await other.Admin.CreateUserAsync(other.Realm, "erin", Password);
        var response = await RptAsync(other, await SignInAsync(other, "erin"), new() { ["ticket"] = ticket });
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private sealed record Env(Admin Admin, Admin.RealmRef Realm, string Issuer, HttpClient Http, HttpClient Pat, string Secret, Guid ServerId);

    private async Task<Env> SetupAsync()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        var server = await admin.PostAsync($"{realm.Path}/clients", new { clientId = "photo-api", type = "confidential", allowedGrantTypes = new[] { "client_credentials" } });
        var secret = server.GetProperty("clientSecret").GetString()!;
        await admin.PostAsync($"{realm.Path}/clients", new
        {
            clientId = "photo-app",
            type = "public",
            redirectUris = new[] { Redirect },
            allowedGrantTypes = new[] { "authorization_code", "refresh_token", UmaGrant },
            allowedScopes = new[] { "openid", "profile" },
            audiences = new[] { "account" },
        });
        var http = factory.CreateClient();
        var pat = await OidcClient.ClientCredentialsAsync(http, realm.TenantSlug, realm.RealmSlug, "photo-api", secret);
        return new Env(admin, realm, $"/tenants/{realm.TenantSlug}/realms/{realm.RealmSlug}", http, Bearer(pat), secret, server.GetProperty("client").GetProperty("id").GetGuid());
    }

    private async Task<string> SignInAsync(Env env, string username)
    {
        var p = new OidcClient.AuthorizeParameters(env.Realm.TenantSlug, env.Realm.RealmSlug, "photo-app", Redirect, "openid profile");
        var browser = factory.Browser();
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, username, Password), p);
        return (await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code))).GetProperty("access_token").GetString()!;
    }

    private static async Task<string> TicketAsync(Env env, string resourceId, params string[] scopes) =>
        (await OidcClient.JsonAsync(await env.Pat.PostAsJsonAsync($"{env.Issuer}/authz/protection/permission", new[] { new { resource_id = resourceId, resource_scopes = scopes } }), HttpStatusCode.Created))
            .GetProperty("ticket").GetString()!;

    private Task<HttpResponseMessage> RptAsync(Env env, string token, Dictionary<string, string> form)
    {
        form["grant_type"] = UmaGrant;
        var request = new HttpRequestMessage(HttpMethod.Post, $"{env.Issuer}/protocol/openid-connect/token") { Content = new FormUrlEncodedContent(form) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return env.Http.SendAsync(request);
    }

    private HttpClient Bearer(string token)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }
}
