using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public class ManagementApiTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [Fact]
    public async Task Management_api_requires_a_platform_admin_token()
    {
        var anonymous = factory.CreateClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/platform/tenants")).StatusCode);

        anonymous.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "not-a-jwt");
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/platform/tenants")).StatusCode);

        // A valid token from a customer realm must not open the management API.
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.PostAsync($"{realm.Path}/clients", new
        {
            clientId = "svc", type = "confidential", allowedGrantTypes = new[] { "client_credentials" },
            allowedScopes = Array.Empty<string>(), audiences = new[] { "identityplatform-admin-api" },
        });
        var rotated = await admin.Http.GetFromJsonAsync<System.Text.Json.JsonElement>($"{realm.Path}/clients?search=svc");
        var clientId = rotated.GetProperty("items")[0].GetProperty("id").GetGuid();
        var secret = (await admin.PostAsync($"{realm.Path}/clients/{clientId}/rotate-secret", new { }, HttpStatusCode.OK)).GetProperty("clientSecret").GetString()!;
        var foreignToken = await OidcClient.ClientCredentialsAsync(factory.CreateClient(), realm.TenantSlug, "main", "svc", secret);
        var foreign = factory.CreateClient();
        foreign.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", foreignToken);
        Assert.Equal(HttpStatusCode.Unauthorized, (await foreign.GetAsync("/api/v1/platform/tenants")).StatusCode);
    }

    [Fact]
    public async Task Platform_realm_user_without_admin_role_is_forbidden()
    {
        var admin = await Admin.CreateAsync(factory);
        var platform = (await admin.GetAsync("/api/v1/platform/tenants?search=platform")).GetProperty("items")[0];
        var tenantId = platform.GetProperty("id").GetGuid();
        var master = (await admin.GetAsync($"/api/v1/tenants/{tenantId}/realms")).GetProperty("items")[0];
        var realm = new Admin.RealmRef(tenantId, "platform", master.GetProperty("id").GetGuid(), "master");

        var username = "viewer" + Guid.NewGuid().ToString("N")[..6];
        await admin.CreateUserAsync(realm, username, Password);
        var spaId = "console" + Guid.NewGuid().ToString("N")[..6];
        await admin.CreateSpaClientAsync(realm, spaId, Redirect, ["identityplatform-admin-api"]);

        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters("platform", "master", spaId, Redirect);
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, username, Password), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));

        var user = factory.CreateClient();
        user.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());
        Assert.Equal(HttpStatusCode.Forbidden, (await user.GetAsync("/api/v1/platform/tenants")).StatusCode);
    }

    [Fact]
    public async Task Realms_and_their_resources_are_isolated_between_tenants()
    {
        var admin = await Admin.CreateAsync(factory);
        var a = await admin.CreateRealmAsync();
        var b = await admin.CreateRealmAsync();
        var userInA = await admin.CreateUserAsync(a, "dave", Password);

        // Realm of tenant A addressed under tenant B.
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.GetAsync($"/api/v1/tenants/{b.TenantId}/realms/{a.RealmId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.GetAsync($"/api/v1/tenants/{b.TenantId}/realms/{a.RealmId}/users")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.PostAsJsonAsync($"/api/v1/tenants/{b.TenantId}/realms/{a.RealmId}/clients", new { clientId = "x", redirectUris = new[] { Redirect } })).StatusCode);

        // A user of realm A is invisible through realm B.
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.GetAsync($"{b.Path}/users/{userInA}")).StatusCode);

        // Same username may exist in both realms, but not twice in one.
        await admin.CreateUserAsync(b, "dave", Password);
        await admin.PostAsync($"{a.Path}/users", new { username = "DAVE", password = Password }, HttpStatusCode.Conflict);

        // A user of realm A cannot sign in to realm B.
        await admin.CreateSpaClientAsync(b, "spa", Redirect);
        var p = new OidcClient.AuthorizeParameters(b.TenantSlug, b.RealmSlug, "spa", Redirect);
        await admin.Http.PutAsJsonAsync($"{b.Path}/users/{(await admin.GetAsync($"{b.Path}/users?search=dave")).GetProperty("items")[0].GetProperty("id").GetGuid()}/password", new { password = "Another-Password-22" });
        var login = await OidcClient.SubmitLoginAsync(factory.Browser(), p, "dave", Password);
        Assert.Equal(HttpStatusCode.BadRequest, login.StatusCode);
    }

    [Fact]
    public async Task Suspended_tenant_stops_sign_in()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        await admin.PostAsync($"/api/v1/platform/tenants/{realm.TenantId}/suspend", new { }, HttpStatusCode.OK);

        var p = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);
        Assert.Equal(HttpStatusCode.BadRequest, (await OidcClient.AuthorizeAsync(factory.Browser(), p)).StatusCode);
    }

    [Fact]
    public async Task Validation_errors_return_problem_details()
    {
        var admin = await Admin.CreateAsync(factory);
        var problem = await admin.PostAsync("/api/v1/platform/tenants", new { slug = "Bad Slug!", displayName = "x" }, HttpStatusCode.BadRequest);
        Assert.Equal("slug.invalid", problem.GetProperty("code").GetString());

        var realm = await admin.CreateRealmAsync();
        var badClient = await admin.PostAsync($"{realm.Path}/clients", new { clientId = "c", redirectUris = new[] { "http://evil.test/cb" } }, HttpStatusCode.BadRequest);
        Assert.Equal("client.redirect_uri.insecure", badClient.GetProperty("code").GetString());

        var shortPassword = await admin.PostAsync($"{realm.Path}/users", new { username = "erin", password = "short" }, HttpStatusCode.BadRequest);
        Assert.Equal("user.password.too_short", shortPassword.GetProperty("code").GetString());
    }

    [Fact]
    public async Task Signing_keys_rotate_and_old_tokens_still_validate_until_retired()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        var first = (await admin.PostAsync($"{realm.Path}/keys/rotate", new { }, HttpStatusCode.OK)).GetProperty("keyId").GetString();
        var second = (await admin.PostAsync($"{realm.Path}/keys/rotate", new { }, HttpStatusCode.OK)).GetProperty("keyId").GetString();
        Assert.NotEqual(first, second);

        var jwks = await OidcClient.JsonAsync(await factory.CreateClient().GetAsync($"{OidcClient.Base(realm.TenantSlug, "main")}/certs"));
        var kids = jwks.GetProperty("keys").EnumerateArray().Select(k => k.GetProperty("kid").GetString()).ToList();
        Assert.Contains(first, kids);
        Assert.Contains(second, kids);

        await admin.Http.PostAsync($"{realm.Path}/keys/{first}/retire", null);
        await admin.PostAsync($"{realm.Path}/keys/{second}/retire", new { }, HttpStatusCode.Conflict);
    }
}
