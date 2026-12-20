using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public class TenantAdminTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [Fact]
    public async Task Tenant_admin_manages_only_their_own_tenant()
    {
        var admin = await Admin.CreateAsync(factory);
        var a = await admin.CreateRealmAsync();
        var b = await admin.CreateRealmAsync();
        var (master, platformTenantId) = await MasterRealmAsync(admin);

        var username = "ta" + Guid.NewGuid().ToString("N")[..6];
        var userId = await admin.CreateUserAsync(master, username, Password);
        Assert.Equal(HttpStatusCode.NoContent, (await admin.Http.PutAsync($"/api/v1/platform/tenants/{a.TenantId}/admins/{userId}", null)).StatusCode);

        var listed = await admin.GetAsync($"/api/v1/platform/tenants/{a.TenantId}/admins");
        Assert.Contains(listed.EnumerateArray(), x => x.GetProperty("userId").GetGuid() == userId);

        var http = await SignInAsync(admin, master, username);

        var me = await OidcClient.JsonAsync(await http.GetAsync("/api/v1/me"));
        Assert.False(me.GetProperty("platformAdmin").GetBoolean());
        Assert.Equal([a.TenantId], me.GetProperty("tenants").EnumerateArray().Select(t => t.GetGuid()));

        // Own tenant: read tenant, list realms, manage users.
        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync($"/api/v1/platform/tenants/{a.TenantId}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync($"/api/v1/tenants/{a.TenantId}/realms")).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await http.PostAsJsonAsync($"{a.Path}/users", new { username = "member", password = Password })).StatusCode);
        Assert.Equal(HttpStatusCode.Created, (await http.PostAsJsonAsync($"/api/v1/tenants/{a.TenantId}/realms", new { slug = "second", displayName = "Second" })).StatusCode);

        // Other tenants, the platform realm and platform-wide operations are forbidden.
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync($"/api/v1/tenants/{b.TenantId}/realms")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync($"{b.Path}/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync($"/api/v1/platform/tenants/{b.TenantId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync($"{master.Path}/users")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync("/api/v1/platform/tenants")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PostAsync($"/api/v1/platform/tenants/{a.TenantId}/suspend", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.PutAsync($"/api/v1/platform/tenants/{a.TenantId}/admins/{userId}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await http.GetAsync("/api/v1/platform/audit-events")).StatusCode);

        // Removing the role takes effect on the next token.
        Assert.Equal(HttpStatusCode.NoContent, (await admin.Http.DeleteAsync($"/api/v1/platform/tenants/{a.TenantId}/admins/{userId}")).StatusCode);
        var after = await SignInAsync(admin, master, username);
        Assert.Equal(HttpStatusCode.Forbidden, (await after.GetAsync($"/api/v1/tenants/{a.TenantId}/realms")).StatusCode);
        Assert.Empty((await OidcClient.JsonAsync(await after.GetAsync("/api/v1/me"))).GetProperty("tenants").EnumerateArray());

        var audit = await admin.GetAsync($"/api/v1/platform/audit-events?pageSize=100&action=tenant.admin_added");
        Assert.Contains(audit.GetProperty("items").EnumerateArray(), e => e.GetProperty("targetId").GetString() == userId.ToString());
        _ = platformTenantId;
    }

    [Fact]
    public async Task Tenant_admin_assignment_is_validated()
    {
        var admin = await Admin.CreateAsync(factory);
        var a = await admin.CreateRealmAsync();
        var (master, platformTenantId) = await MasterRealmAsync(admin);
        var userId = await admin.CreateUserAsync(master, "tb" + Guid.NewGuid().ToString("N")[..6], Password);
        var userInA = await admin.CreateUserAsync(a, "local", Password);

        var platform = await admin.Http.PutAsync($"/api/v1/platform/tenants/{platformTenantId}/admins/{userId}", null);
        Assert.Equal(HttpStatusCode.BadRequest, platform.StatusCode);

        // Only platform-realm users can be tenant admins.
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.PutAsync($"/api/v1/platform/tenants/{a.TenantId}/admins/{userInA}", null)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.Http.PutAsync($"/api/v1/platform/tenants/{Guid.NewGuid()}/admins/{userId}", null)).StatusCode);
    }

    [Fact]
    public async Task Me_reports_platform_admin()
    {
        var admin = await Admin.CreateAsync(factory);
        var me = await OidcClient.JsonAsync(await admin.Http.GetAsync("/api/v1/me"));
        Assert.True(me.GetProperty("platformAdmin").GetBoolean());
        Assert.Equal(HttpStatusCode.Unauthorized, (await factory.CreateClient().GetAsync("/api/v1/me")).StatusCode);
    }

    private static async Task<(Admin.RealmRef Master, Guid PlatformTenantId)> MasterRealmAsync(Admin admin)
    {
        var platform = (await admin.GetAsync("/api/v1/platform/tenants?search=platform")).GetProperty("items")[0];
        var tenantId = platform.GetProperty("id").GetGuid();
        var master = (await admin.GetAsync($"/api/v1/tenants/{tenantId}/realms")).GetProperty("items")
            .EnumerateArray().First(r => r.GetProperty("slug").GetString() == "master");
        return (new Admin.RealmRef(tenantId, "platform", master.GetProperty("id").GetGuid(), "master"), tenantId);
    }

    private async Task<HttpClient> SignInAsync(Admin admin, Admin.RealmRef master, string username)
    {
        var spaId = "console" + Guid.NewGuid().ToString("N")[..6];
        await admin.CreateSpaClientAsync(master, spaId, Redirect, ["identityplatform-admin-api"]);
        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters("platform", "master", spaId, Redirect);
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, username, Password), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));
        var http = factory.CreateClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());
        return http;
    }
}
