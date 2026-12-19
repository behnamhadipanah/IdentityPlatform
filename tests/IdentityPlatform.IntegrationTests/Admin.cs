using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace IdentityPlatform.IntegrationTests;

/// <summary>Management API helper authenticated as the bootstrap admin-cli client.</summary>
public sealed class Admin(HttpClient http)
{
    public static async Task<Admin> CreateAsync(PlatformFactory factory)
    {
        var http = factory.CreateClient();
        var token = await OidcClient.ClientCredentialsAsync(http, "platform", "master", "admin-cli", PlatformFactory.AdminCliSecret);
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return new Admin(http);
    }

    public HttpClient Http => http;

    public async Task<JsonElement> PostAsync(string path, object body, HttpStatusCode expected = HttpStatusCode.Created) =>
        await OidcClient.JsonAsync(await http.PostAsJsonAsync(path, body), expected);

    public async Task<JsonElement> GetAsync(string path, HttpStatusCode expected = HttpStatusCode.OK) =>
        await OidcClient.JsonAsync(await http.GetAsync(path), expected);

    public sealed record RealmRef(Guid TenantId, string TenantSlug, Guid RealmId, string RealmSlug)
    {
        public string Path => $"/api/v1/tenants/{TenantId}/realms/{RealmId}";
    }

    /// <summary>Creates a fresh tenant + realm so each test is isolated.</summary>
    public async Task<RealmRef> CreateRealmAsync(object? settings = null)
    {
        var slug = "t" + Guid.NewGuid().ToString("N")[..12];
        var tenant = await PostAsync("/api/v1/platform/tenants", new { slug, displayName = "Test " + slug });
        var tenantId = tenant.GetProperty("id").GetGuid();
        var realm = await PostAsync($"/api/v1/tenants/{tenantId}/realms", new { slug = "main", displayName = "Main", settings });
        return new RealmRef(tenantId, slug, realm.GetProperty("id").GetGuid(), "main");
    }

    public async Task<Guid> CreateUserAsync(RealmRef realm, string username, string password, string? email = null) =>
        (await PostAsync($"{realm.Path}/users", new { username, password, email, emailVerified = email is not null, firstName = "Test", lastName = "User" }))
            .GetProperty("id").GetGuid();

    public Task<JsonElement> CreateSpaClientAsync(RealmRef realm, string clientId, string redirectUri, string[]? audiences = null) =>
        PostAsync($"{realm.Path}/clients", new
        {
            clientId,
            type = "public",
            redirectUris = new[] { redirectUri },
            postLogoutRedirectUris = new[] { "https://app.test/" },
            allowedOrigins = new[] { "https://app.test" },
            allowedScopes = new[] { "openid", "profile", "email", "groups" },
            audiences,
        });
}
