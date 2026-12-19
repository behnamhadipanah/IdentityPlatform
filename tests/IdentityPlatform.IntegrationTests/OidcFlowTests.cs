using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public class OidcFlowTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [Fact]
    public async Task Discovery_and_jwks_describe_the_realm()
    {
        var http = factory.CreateClient();
        var discovery = await OidcClient.JsonAsync(await http.GetAsync("/tenants/platform/realms/master/.well-known/openid-configuration"));
        Assert.Equal("http://localhost/tenants/platform/realms/master", discovery.GetProperty("issuer").GetString());
        Assert.Equal(["code"], discovery.GetProperty("response_types_supported").EnumerateArray().Select(e => e.GetString()));
        Assert.Equal(["S256"], discovery.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(e => e.GetString()));
        Assert.DoesNotContain("password", discovery.GetProperty("grant_types_supported").EnumerateArray().Select(e => e.GetString()));
        Assert.DoesNotContain("implicit", discovery.GetProperty("grant_types_supported").EnumerateArray().Select(e => e.GetString()));

        var jwks = await OidcClient.JsonAsync(await http.GetAsync("/tenants/platform/realms/master/protocol/openid-connect/certs"));
        var key = jwks.GetProperty("keys")[0];
        Assert.Equal("RSA", key.GetProperty("kty").GetString());
        Assert.False(key.TryGetProperty("d", out _), "private key material must never be published");

        Assert.Equal(HttpStatusCode.NotFound, (await http.GetAsync("/tenants/nope/realms/master/.well-known/openid-configuration")).StatusCode);
    }

    [Fact]
    public async Task Authorization_code_flow_issues_tokens_supports_sso_refresh_rotation_and_logout()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "spa", Redirect, ["flonixo-api"]);
        var userId = await admin.CreateUserAsync(realm, "alice", Password, "alice@example.com");
        var role = await admin.PostAsync($"{realm.Path}/roles", new { name = "editor" });
        await admin.Http.PutAsync($"{realm.Path}/roles/{role.GetProperty("id").GetGuid()}/users/{userId}", null);

        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, "alice", Password), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));

        var access = OidcClient.Decode(tokens.GetProperty("access_token").GetString()!);
        Assert.Equal("at+jwt", access.Typ);
        Assert.Equal($"http://localhost/tenants/{realm.TenantSlug}/realms/main", access.Issuer);
        Assert.Equal(["flonixo-api"], access.Audiences);
        Assert.Equal(userId.ToString(), access.Subject);
        Assert.Contains(access.Claims, c => c.Type == "roles" && c.Value == "editor");
        Assert.Equal("alice@example.com", access.GetPayloadValue<string>("email"));

        var id = OidcClient.Decode(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal(["spa"], id.Audiences);
        Assert.Equal(p.Nonce, id.GetPayloadValue<string>("nonce"));

        // UserInfo
        var userInfo = await UserInfoAsync(browser, realm, tokens.GetProperty("access_token").GetString()!);
        Assert.Equal(HttpStatusCode.OK, userInfo.StatusCode);
        Assert.Equal("alice", (await userInfo.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("preferred_username").GetString());

        // SSO: a second authorization request reuses the session without showing the login page.
        var p2 = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);
        var ssoCode = OidcClient.CodeFrom(await OidcClient.AuthorizeAsync(browser, p2), p2);
        Assert.False(string.IsNullOrEmpty(ssoCode));

        // Refresh rotation and reuse detection.
        var firstRefresh = tokens.GetProperty("refresh_token").GetString()!;
        var rotated = await OidcClient.JsonAsync(await OidcClient.RefreshAsync(browser, realm.TenantSlug, "main", "spa", firstRefresh));
        var secondRefresh = rotated.GetProperty("refresh_token").GetString()!;
        Assert.NotEqual(firstRefresh, secondRefresh);

        var reuse = await OidcClient.JsonAsync(await OidcClient.RefreshAsync(browser, realm.TenantSlug, "main", "spa", firstRefresh), HttpStatusCode.BadRequest);
        Assert.Equal("invalid_grant", reuse.GetProperty("error").GetString());
        await OidcClient.JsonAsync(await OidcClient.RefreshAsync(browser, realm.TenantSlug, "main", "spa", secondRefresh), HttpStatusCode.BadRequest);

        // RP-initiated logout ends the session: userinfo with the old access token is rejected.
        var logout = await browser.GetAsync(QueryHelpers.AddQueryString($"{OidcClient.Base(realm.TenantSlug, "main")}/logout", new Dictionary<string, string?>
        {
            ["id_token_hint"] = tokens.GetProperty("id_token").GetString(),
            ["post_logout_redirect_uri"] = "https://app.test/",
            ["state"] = "bye",
        }));
        Assert.Equal(HttpStatusCode.Redirect, logout.StatusCode);
        Assert.Equal("https://app.test/?state=bye", logout.Headers.Location!.ToString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await UserInfoAsync(browser, realm, tokens.GetProperty("access_token").GetString()!)).StatusCode);

        // After logout the login page is shown again.
        var p3 = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);
        Assert.Equal(HttpStatusCode.OK, (await OidcClient.AuthorizeAsync(browser, p3)).StatusCode);

        var audit = await admin.GetAsync($"{realm.Path}/audit-events?pageSize=100");
        var actions = audit.GetProperty("items").EnumerateArray().Select(e => e.GetProperty("action").GetString()).ToList();
        Assert.Contains("login.success", actions);
        Assert.Contains("token.refresh_reuse_detected", actions);
        Assert.Contains("logout", actions);
    }

    [Fact]
    public async Task Mapped_user_attributes_and_amr_reach_the_access_token()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.PostAsync($"{realm.Path}/clients", new
        {
            clientId = "web",
            type = "public",
            redirectUris = new[] { Redirect },
            allowedScopes = new[] { "openid", "profile", "email" },
            audiences = new[] { "flonixo-api" },
            userAttributeClaims = new[] { "flonixo_user_id", "missing_attribute" },
            userIdClaim = "platform_user_id",
        });
        var internalId = Guid.NewGuid().ToString();
        var bob = await admin.PostAsync($"{realm.Path}/users", new
        {
            username = "bob",
            password = Password,
            attributes = new Dictionary<string, string> { ["flonixo_user_id"] = internalId, ["unmapped"] = "x" },
        });

        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "web", Redirect);
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, "bob", Password), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));

        var access = OidcClient.Decode(tokens.GetProperty("access_token").GetString()!);
        Assert.Equal(internalId, access.GetPayloadValue<string>("flonixo_user_id"));
        Assert.Equal("web", access.GetPayloadValue<string>("azp"));
        Assert.Equal(bob.GetProperty("id").GetGuid().ToString(), access.GetPayloadValue<string>("platform_user_id"));
        Assert.Contains(access.Claims, c => c.Type == "amr" && c.Value == "pwd");
        Assert.DoesNotContain(access.Claims, c => c.Type is "unmapped" or "missing_attribute");

        var id = OidcClient.Decode(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal(internalId, id.GetPayloadValue<string>("flonixo_user_id"));
    }

    [Fact]
    public async Task Unregistered_redirect_uri_shows_error_page_and_never_redirects()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);

        foreach (var evil in new[] { "https://evil.test/callback", Redirect + "/", Redirect + "?x=1", "https://app.test/callback#x" })
        {
            var p = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", evil);
            var response = await OidcClient.AuthorizeAsync(factory.Browser(), p);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Null(response.Headers.Location);
        }
    }

    [Fact]
    public async Task Pkce_is_mandatory_and_codes_are_single_use()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        await admin.CreateUserAsync(realm, "bob", Password);
        var browser = factory.Browser();

        // Missing PKCE → error is returned to the (verified) redirect URI.
        var noPkce = await browser.GetAsync($"{OidcClient.Base(realm.TenantSlug, "main")}/auth?response_type=code&client_id=spa&redirect_uri={Uri.EscapeDataString(Redirect)}&scope=openid&state=s");
        Assert.Equal(HttpStatusCode.Redirect, noPkce.StatusCode);
        Assert.Contains("error=invalid_request", noPkce.Headers.Location!.Query, StringComparison.Ordinal);

        var p = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, "bob", Password), p);

        var wrongVerifier = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code, new string('a', 50)), HttpStatusCode.BadRequest);
        Assert.Equal("invalid_grant", wrongVerifier.GetProperty("error").GetString());

        var p2 = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);
        var code2 = OidcClient.CodeFrom(await OidcClient.AuthorizeAsync(browser, p2), p2);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p2, code2));
        await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p2, code2), HttpStatusCode.BadRequest);

        // Replaying the code revoked the refresh token issued from it.
        await OidcClient.JsonAsync(await OidcClient.RefreshAsync(browser, realm.TenantSlug, "main", "spa", tokens.GetProperty("refresh_token").GetString()!), HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Prompt_none_without_session_returns_login_required()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        var p = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);

        var response = await OidcClient.AuthorizeAsync(factory.Browser(), p, prompt: "none");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("error=login_required", response.Headers.Location!.Query, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Wrong_passwords_lock_the_account_with_a_generic_message()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync(new { maxLoginFailures = 2, lockoutSeconds = 600, passwordMinLength = 12, accessTokenLifetimeSeconds = 300, idTokenLifetimeSeconds = 300, refreshTokenLifetimeSeconds = 1800, authorizationCodeLifetimeSeconds = 60, ssoSessionIdleSeconds = 1800, ssoSessionMaxSeconds = 36000 });
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        await admin.CreateUserAsync(realm, "carol", Password);
        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect);

        for (var attempt = 0; attempt < 2; attempt++)
        {
            var failed = await OidcClient.SubmitLoginAsync(browser, p, "carol", "Wrong-Password-000");
            Assert.Equal(HttpStatusCode.BadRequest, failed.StatusCode);
            Assert.Contains("Invalid username or password.", await failed.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        }

        var locked = await OidcClient.SubmitLoginAsync(browser, p, "carol", Password);
        Assert.Equal(HttpStatusCode.BadRequest, locked.StatusCode);
        Assert.Contains("Invalid username or password.", await locked.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var unknownUser = await OidcClient.SubmitLoginAsync(browser, p, "nobody", Password);
        Assert.Contains("Invalid username or password.", await unknownUser.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Client_credentials_and_introspection_for_confidential_clients()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        var created = await admin.PostAsync($"{realm.Path}/clients", new
        {
            clientId = "backend",
            type = "confidential",
            allowedGrantTypes = new[] { "client_credentials" },
            allowedScopes = new[] { "orders.read" },
            audiences = new[] { "orders-api" },
        });
        var secret = created.GetProperty("clientSecret").GetString()!;
        var stored = await admin.GetAsync($"{realm.Path}/clients/{created.GetProperty("client").GetProperty("id").GetGuid()}");
        Assert.False(stored.TryGetProperty("clientSecret", out _), "secrets are shown only once");

        var http = factory.CreateClient();
        var token = await OidcClient.ClientCredentialsAsync(http, realm.TenantSlug, "main", "backend", secret, "orders.read");
        var jwt = OidcClient.Decode(token);
        Assert.Equal("backend", jwt.Subject);
        Assert.Equal(["orders-api"], jwt.Audiences);

        using (var bad = new HttpRequestMessage(HttpMethod.Post, $"{OidcClient.Base(realm.TenantSlug, "main")}/token"))
        {
            bad.Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["client_id"] = "backend", ["client_secret"] = "wrong" });
            Assert.Equal(HttpStatusCode.Unauthorized, (await http.SendAsync(bad)).StatusCode);
        }

        using var introspect = new HttpRequestMessage(HttpMethod.Post, $"{OidcClient.Base(realm.TenantSlug, "main")}/token/introspect");
        introspect.Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = token, ["client_id"] = "backend", ["client_secret"] = secret });
        var result = await OidcClient.JsonAsync(await http.SendAsync(introspect));
        Assert.True(result.GetProperty("active").GetBoolean());
        Assert.Equal("backend", result.GetProperty("client_id").GetString());

        // Public clients cannot use client_credentials.
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        var publicAttempt = await http.PostAsync($"{OidcClient.Base(realm.TenantSlug, "main")}/token",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["client_id"] = "spa" }));
        Assert.Equal("unauthorized_client", (await OidcClient.JsonAsync(publicAttempt, HttpStatusCode.BadRequest)).GetProperty("error").GetString());
    }

    [Fact]
    public async Task Cors_allows_only_registered_origins()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        var http = factory.CreateClient();

        async Task<string?> AllowedOrigin(string origin)
        {
            using var request = new HttpRequestMessage(HttpMethod.Options, $"{OidcClient.Base(realm.TenantSlug, "main")}/token");
            request.Headers.Add("Origin", origin);
            var response = await http.SendAsync(request);
            return response.Headers.TryGetValues("Access-Control-Allow-Origin", out var values) ? values.Single() : null;
        }

        Assert.Equal("https://app.test", await AllowedOrigin("https://app.test"));
        Assert.Null(await AllowedOrigin("https://evil.test"));
    }

    private static Task<HttpResponseMessage> UserInfoAsync(HttpClient http, Admin.RealmRef realm, string accessToken)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, $"{OidcClient.Base(realm.TenantSlug, realm.RealmSlug)}/userinfo");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        return http.SendAsync(request);
    }
}
