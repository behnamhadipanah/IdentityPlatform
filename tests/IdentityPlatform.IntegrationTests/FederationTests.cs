using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

/// <summary>
/// OpenID Connect identity brokering, with one realm of this host acting as the external provider of another
/// (the broker's HTTP client is wired to the test server).
/// </summary>
[Collection(PlatformCollection.Name)]
public partial class FederationTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryPattern();

    private sealed record Env(Admin Admin, Admin.RealmRef Upstream, Admin.RealmRef Realm, string Alias);

    [Fact]
    public async Task First_sign_in_creates_and_links_a_user_and_later_sign_ins_reuse_it()
    {
        var env = await SetupAsync(trustEmail: false);
        await env.Admin.CreateUserAsync(env.Upstream, "ext-alice", Password, "alice@ext.test");

        var provider = await env.Admin.GetAsync($"{env.Realm.Path}/identity-providers/{env.Alias}");
        Assert.Equal($"http://localhost/tenants/{env.Realm.TenantSlug}/realms/main/broker/{env.Alias}/endpoint", provider.GetProperty("redirectUri").GetString());
        Assert.True(provider.GetProperty("oidc").GetProperty("hasClientSecret").GetBoolean());
        Assert.False(provider.GetProperty("oidc").TryGetProperty("clientSecret", out _));

        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters(env.Realm.TenantSlug, env.Realm.RealmSlug, "app", Redirect);
        var page = await OidcClient.AuthorizeAsync(browser, p);
        var html = await page.Content.ReadAsStringAsync();
        Assert.Contains("Corp SSO", html, StringComparison.Ordinal);
        Assert.Contains($"/broker/{env.Alias}/login?", html, StringComparison.Ordinal);

        var code = OidcClient.CodeFrom(await SignInThroughProviderAsync(browser, env, p, "ext-alice"), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(factory.CreateClient(), p, code));
        var idToken = OidcClient.Decode(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal("ext-alice", idToken.GetPayloadValue<string>("preferred_username"));
        Assert.Equal("alice@ext.test", idToken.GetPayloadValue<string>("email"));
        Assert.False(idToken.GetPayloadValue<bool>("email_verified"));
        Assert.Contains("fed", OidcClient.Decode(tokens.GetProperty("access_token").GetString()!).GetPayloadValue<string[]>("amr"));
        var userId = idToken.Subject;

        var links = await env.Admin.GetAsync($"{env.Realm.Path}/users/{userId}/federated-identities");
        Assert.Equal(env.Alias, Assert.Single(links.EnumerateArray()).GetProperty("alias").GetString());

        // The account API lists the link, and refuses to remove it: it is this user's only way to sign in.
        var account = factory.CreateClient();
        account.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", tokens.GetProperty("access_token").GetString());
        var accountPath = $"/tenants/{env.Realm.TenantSlug}/realms/main/account/linked-accounts";
        var linked = Assert.Single((await OidcClient.JsonAsync(await account.GetAsync(accountPath))).EnumerateArray());
        Assert.True(linked.GetProperty("linked").GetBoolean());
        Assert.Equal("ext-alice", linked.GetProperty("username").GetString());
        var refused = await OidcClient.JsonAsync(await account.DeleteAsync($"{accountPath}/{env.Alias}"), HttpStatusCode.BadRequest);
        Assert.Equal("federation.last_credential", refused.GetProperty("code").GetString());

        // A new browser: the provider's session is gone too, so the user signs in there again and lands on the same local user.
        var again = new OidcClient.AuthorizeParameters(env.Realm.TenantSlug, env.Realm.RealmSlug, "app", Redirect);
        var second = factory.Browser();
        var secondCode = OidcClient.CodeFrom(await SignInThroughProviderAsync(second, env, again, "ext-alice", hint: true), again);
        var secondTokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(factory.CreateClient(), again, secondCode));
        Assert.Equal(userId, OidcClient.Decode(secondTokens.GetProperty("id_token").GetString()!).Subject);
        var users = await env.Admin.GetAsync($"{env.Realm.Path}/users?search=alice");
        Assert.Single(users.GetProperty("items").EnumerateArray());
    }

    [Fact]
    public async Task An_existing_account_with_the_same_email_is_linked_only_after_its_owner_signs_in()
    {
        var env = await SetupAsync(trustEmail: false);
        var localId = await env.Admin.CreateUserAsync(env.Realm, "bob", Password, "bob@ext.test");
        await env.Admin.CreateUserAsync(env.Upstream, "bob-at-corp", Password, "bob@ext.test");

        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters(env.Realm.TenantSlug, env.Realm.RealmSlug, "app", Redirect);
        var back = await SignInThroughProviderAsync(browser, env, p, "bob-at-corp");
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        Assert.StartsWith($"/tenants/{env.Realm.TenantSlug}/realms/main/protocol/openid-connect/auth?", back.Headers.Location!.ToString(), StringComparison.Ordinal);
        Assert.Empty((await env.Admin.GetAsync($"{env.Realm.Path}/users/{localId}/federated-identities")).EnumerateArray());

        var login = await browser.GetAsync(back.Headers.Location);
        var html = await login.Content.ReadAsStringAsync();
        Assert.Contains("Sign in to it once to link your Corp SSO account", html, StringComparison.Ordinal);
        Assert.Contains("value=\"bob@ext.test\"", html, StringComparison.Ordinal);

        // The owner signs in with the local password: the account gets linked.
        var signedIn = await OidcClient.SubmitLoginAsync(browser, p, "bob", Password);
        OidcClient.CodeFrom(signedIn, p);
        var links = await env.Admin.GetAsync($"{env.Realm.Path}/users/{localId}/federated-identities");
        Assert.Equal("bob-at-corp", Assert.Single(links.EnumerateArray()).GetProperty("username").GetString());

        // From now on the provider sign-in goes straight to bob.
        var next = new OidcClient.AuthorizeParameters(env.Realm.TenantSlug, env.Realm.RealmSlug, "app", Redirect);
        var code = OidcClient.CodeFrom(await SignInThroughProviderAsync(factory.Browser(), env, next, "bob-at-corp"), next);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(factory.CreateClient(), next, code));
        Assert.Equal(localId.ToString(), OidcClient.Decode(tokens.GetProperty("id_token").GetString()!).Subject);
    }

    [Fact]
    public async Task A_trusted_verified_email_links_automatically_and_a_forged_state_is_refused()
    {
        var env = await SetupAsync(trustEmail: true);
        var localId = await env.Admin.CreateUserAsync(env.Realm, "carol", Password, "carol@ext.test");
        await env.Admin.CreateUserAsync(env.Upstream, "carol-corp", Password, "carol@ext.test");

        var p = new OidcClient.AuthorizeParameters(env.Realm.TenantSlug, env.Realm.RealmSlug, "app", Redirect);
        var code = OidcClient.CodeFrom(await SignInThroughProviderAsync(factory.Browser(), env, p, "carol-corp"), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(factory.CreateClient(), p, code));
        Assert.Equal(localId.ToString(), OidcClient.Decode(tokens.GetProperty("id_token").GetString()!).Subject);

        // A callback with a state this browser never started is refused, and so is one with no broker cookie at all.
        var browser = factory.Browser();
        var start = await browser.GetAsync(QueryHelpers.AddQueryString(
            $"/tenants/{env.Realm.TenantSlug}/realms/main/broker/{env.Alias}/login", p.Query().Where(q => q.Value is not null)));
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var forged = await browser.GetAsync($"/tenants/{env.Realm.TenantSlug}/realms/main/broker/{env.Alias}/endpoint?code=abc&state=forged");
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        var stranger = await factory.Browser().GetAsync($"/tenants/{env.Realm.TenantSlug}/realms/main/broker/{env.Alias}/endpoint?code=abc&state=x");
        Assert.Equal(HttpStatusCode.BadRequest, stranger.StatusCode);

        // A provider error comes back as a message on the sign-in page.
        var cancel = factory.Browser();
        var started = await cancel.GetAsync(QueryHelpers.AddQueryString(
            $"/tenants/{env.Realm.TenantSlug}/realms/main/broker/{env.Alias}/login", p.Query().Where(q => q.Value is not null)));
        var state = QueryHelpers.ParseQuery(started.Headers.Location!.Query)["state"].ToString();
        var denied = await cancel.GetAsync($"/tenants/{env.Realm.TenantSlug}/realms/main/broker/{env.Alias}/endpoint?error=access_denied&state={state}");
        Assert.Equal(HttpStatusCode.Redirect, denied.StatusCode);
        var notice = await (await cancel.GetAsync(denied.Headers.Location)).Content.ReadAsStringAsync();
        Assert.Contains("Sign-in with Corp SSO was cancelled", notice, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Provider_settings_are_validated_and_the_alias_is_unique()
    {
        var env = await SetupAsync(trustEmail: false);
        var path = $"{env.Realm.Path}/identity-providers";
        var insecure = await env.Admin.PostAsync(path, Provider("other", "http://idp.example.com", "x"), HttpStatusCode.BadRequest);
        Assert.Equal("identity_provider.authorizationUrl.insecure", insecure.GetProperty("code").GetString());
        var duplicate = await env.Admin.PostAsync(path, Provider(env.Alias, "https://idp.example.com", "x"), HttpStatusCode.Conflict);
        Assert.Equal("identity_provider.alias.taken", duplicate.GetProperty("code").GetString());
        var badAlias = await env.Admin.PostAsync(path, Provider("Bad Alias", "https://idp.example.com", "x"), HttpStatusCode.BadRequest);
        Assert.Equal("identity_provider.alias.invalid", badAlias.GetProperty("code").GetString());

        // Updating without a secret keeps the stored one; deleting removes the provider.
        var updated = await OidcClient.JsonAsync(await env.Admin.Http.PutAsJsonAsync($"{path}/{env.Alias}", new
        {
            displayName = "Corp",
            hideOnLogin = true,
            oidc = Oidc($"http://localhost/tenants/{env.Upstream.TenantSlug}/realms/main", null),
        }));
        Assert.True(updated.GetProperty("hideOnLogin").GetBoolean());
        Assert.True(updated.GetProperty("oidc").GetProperty("hasClientSecret").GetBoolean());
        Assert.Equal(HttpStatusCode.NoContent, (await env.Admin.Http.DeleteAsync($"{path}/{env.Alias}")).StatusCode);
        await env.Admin.GetAsync($"{path}/{env.Alias}", HttpStatusCode.NotFound);
    }

    /// <summary>
    /// Starts at the broker's login URL, signs in at the upstream realm and returns the broker callback's response.
    /// With <paramref name="hint"/>, starts with kc_idp_hint on the realm's own authorization endpoint instead.
    /// </summary>
    private static async Task<HttpResponseMessage> SignInThroughProviderAsync(
        HttpClient browser, Env env, OidcClient.AuthorizeParameters p, string username, bool hint = false)
    {
        var query = p.Query().Where(q => q.Value is not null).ToList();
        HttpResponseMessage start;
        if (hint)
        {
            var hinted = await browser.GetAsync(QueryHelpers.AddQueryString($"{OidcClient.Base(p.Tenant, p.Realm)}/auth",
                query.Append(new KeyValuePair<string, string?>("kc_idp_hint", env.Alias))));
            Assert.Equal(HttpStatusCode.Redirect, hinted.StatusCode);
            start = await browser.GetAsync(hinted.Headers.Location);
        }
        else
        {
            start = await browser.GetAsync(QueryHelpers.AddQueryString($"/tenants/{p.Tenant}/realms/{p.Realm}/broker/{env.Alias}/login", query));
        }

        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var upstreamAuth = start.Headers.Location!;
        Assert.StartsWith($"http://localhost/tenants/{env.Upstream.TenantSlug}/realms/main/protocol/openid-connect/auth?", upstreamAuth.ToString(), StringComparison.Ordinal);
        var upstreamQuery = QueryHelpers.ParseQuery(upstreamAuth.Query);
        Assert.Equal("S256", upstreamQuery["code_challenge_method"].ToString());

        var loginPage = await browser.GetAsync(upstreamAuth.PathAndQuery);
        var html = await loginPage.Content.ReadAsStringAsync();
        var form = upstreamQuery.ToDictionary(q => q.Key, q => q.Value.ToString());
        form["__RequestVerificationToken"] = WebUtility.HtmlDecode(AntiforgeryPattern().Match(html).Groups[1].Value);
        form["username"] = username;
        form["password"] = Password;
        var upstreamDone = await browser.PostAsync(upstreamAuth.AbsolutePath, new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.Redirect, upstreamDone.StatusCode);
        var callback = upstreamDone.Headers.Location!;
        Assert.StartsWith($"http://localhost/tenants/{p.Tenant}/realms/{p.Realm}/broker/{env.Alias}/endpoint?", callback.ToString(), StringComparison.Ordinal);
        return await browser.GetAsync(callback.PathAndQuery);
    }

    private async Task<Env> SetupAsync(bool trustEmail)
    {
        var admin = await Admin.CreateAsync(factory);
        var upstream = await admin.CreateRealmAsync();
        var realm = await admin.CreateRealmAsync();
        const string alias = "corp";
        var broker = await admin.PostAsync($"{upstream.Path}/clients", new
        {
            clientId = "broker",
            type = "confidential",
            redirectUris = new[] { $"http://localhost/tenants/{realm.TenantSlug}/realms/main/broker/{alias}/endpoint" },
            allowedGrantTypes = new[] { "authorization_code" },
            allowedScopes = new[] { "openid", "profile", "email" },
        });
        await admin.CreateSpaClientAsync(realm, "app", Redirect, ["account"]);

        var issuer = $"http://localhost/tenants/{upstream.TenantSlug}/realms/main";
        var discovered = await admin.PostAsync($"{realm.Path}/identity-providers/discover", new { issuer }, HttpStatusCode.OK);
        Assert.Equal($"{issuer}/protocol/openid-connect/certs", discovered.GetProperty("jwksUrl").GetString());
        await admin.PostAsync($"{realm.Path}/identity-providers", new
        {
            alias,
            displayName = "Corp SSO",
            trustEmail,
            oidc = Oidc(issuer, broker.GetProperty("clientSecret").GetString()),
        });
        return new Env(admin, upstream, realm, alias);
    }

    private static object Oidc(string issuer, string? secret) => new
    {
        issuer,
        authorizationUrl = $"{issuer}/protocol/openid-connect/auth",
        tokenUrl = $"{issuer}/protocol/openid-connect/token",
        jwksUrl = $"{issuer}/protocol/openid-connect/certs",
        userInfoUrl = $"{issuer}/protocol/openid-connect/userinfo",
        clientId = "broker",
        clientSecret = secret,
    };

    private static object Provider(string alias, string baseUrl, string secret) => new
    {
        alias,
        displayName = "Other",
        oidc = new
        {
            issuer = baseUrl,
            authorizationUrl = $"{baseUrl}/auth",
            tokenUrl = $"{baseUrl}/token",
            jwksUrl = $"{baseUrl}/certs",
            clientId = "x",
            clientSecret = secret,
        },
    };
}
