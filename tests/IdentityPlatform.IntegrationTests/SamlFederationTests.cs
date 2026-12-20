using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.IntegrationTests;

/// <summary>
/// SAML identity brokering, with one realm of this host as the external SAML IdP of another (the broker's HTTP
/// client is wired to the test server for metadata).
/// </summary>
[Collection(PlatformCollection.Name)]
public partial class SamlFederationTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";
    private const string Alias = "corp-saml";

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryPattern();

    [GeneratedRegex("<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\">")]
    private static partial Regex HiddenFieldPattern();

    [GeneratedRegex("<form method=\"post\" action=\"([^\"]+)\" id=\"saml-post\"")]
    private static partial Regex PostActionPattern();

    private sealed record Env(Admin Admin, Admin.RealmRef Upstream, Admin.RealmRef Realm)
    {
        public string RealmBase => $"/tenants/{Realm.TenantSlug}/realms/main";

        public string Acs => $"http://localhost{RealmBase}/broker/{Alias}/endpoint";
    }

    private sealed record Posted(string Action, Dictionary<string, string> Fields);

    [Fact]
    public async Task Sign_in_through_a_saml_provider_creates_a_linked_user()
    {
        var env = await SetupAsync();
        await env.Admin.CreateUserAsync(env.Upstream, "erin", Password, "erin@corp.test");

        var provider = await env.Admin.GetAsync($"{env.Realm.Path}/identity-providers/{Alias}");
        Assert.Equal("saml", provider.GetProperty("type").GetString());
        Assert.Equal(JsonValueKind.Null, provider.GetProperty("oidc").ValueKind);
        Assert.Equal($"http://localhost{env.RealmBase}", provider.GetProperty("saml").GetProperty("serviceProviderEntityId").GetString());

        // SP metadata for the provider's administrator.
        var spMetadata = await factory.CreateClient().GetStringAsync($"{env.RealmBase}/broker/{Alias}/endpoint/descriptor");
        Assert.Contains("SPSSODescriptor", spMetadata, StringComparison.Ordinal);
        Assert.Contains(env.Acs, spMetadata, StringComparison.Ordinal);

        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters(env.Realm.TenantSlug, env.Realm.RealmSlug, "app", Redirect);
        var page = await (await OidcClient.AuthorizeAsync(browser, p)).Content.ReadAsStringAsync();
        Assert.Contains("Corp SAML", page, StringComparison.Ordinal);

        var posted = await SignInAtUpstreamAsync(browser, env, p, "erin");
        Assert.Equal(env.Acs, posted.Action);
        var done = await browser.PostAsync(new Uri(posted.Action).PathAndQuery, new FormUrlEncodedContent(posted.Fields));
        var code = OidcClient.CodeFrom(done, p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(factory.CreateClient(), p, code));
        var idToken = OidcClient.Decode(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal("erin", idToken.GetPayloadValue<string>("preferred_username"));
        Assert.Equal("erin@corp.test", idToken.GetPayloadValue<string>("email"));
        var links = await env.Admin.GetAsync($"{env.Realm.Path}/users/{idToken.Subject}/federated-identities");
        Assert.Equal(Alias, Assert.Single(links.EnumerateArray()).GetProperty("alias").GetString());
    }

    [Fact]
    public async Task The_cross_site_post_is_resubmitted_and_a_foreign_or_tampered_response_is_refused()
    {
        var env = await SetupAsync();
        await env.Admin.CreateUserAsync(env.Upstream, "frank", Password, "frank@corp.test");
        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters(env.Realm.TenantSlug, env.Realm.RealmSlug, "app", Redirect);
        var posted = await SignInAtUpstreamAsync(browser, env, p, "frank");
        var path = new Uri(posted.Action).PathAndQuery;

        // Without the broker cookie (as in a cross-site POST) the page posts the fields again from this origin.
        var stranger = factory.Browser();
        var again = await stranger.PostAsync(path, new FormUrlEncodedContent(posted.Fields));
        var html = await again.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        Assert.Equal(path, WebUtility.HtmlDecode(PostActionPattern().Match(html).Groups[1].Value));
        var resubmitted = Fields(html);
        Assert.Equal("1", resubmitted["ip_resubmit"]);
        // A browser that never started this sign-in still has no cookie on the second post: refused.
        var refused = await stranger.PostAsync(path, new FormUrlEncodedContent(resubmitted));
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);

        // A tampered response (another NameID) fails the signature check and comes back as a notice.
        var xml = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(posted.Fields["SAMLResponse"]));
        var tampered = new Dictionary<string, string>(posted.Fields)
        {
            ["SAMLResponse"] = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(xml.Replace(">frank<", ">admin<", StringComparison.Ordinal))),
        };
        var failed = await browser.PostAsync(path, new FormUrlEncodedContent(tampered));
        Assert.Equal(HttpStatusCode.Redirect, failed.StatusCode);
        var notice = await (await browser.GetAsync(failed.Headers.Location)).Content.ReadAsStringAsync();
        Assert.Contains("Sign-in with Corp SAML failed", notice, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_new_provider_certificate_is_picked_up_from_its_metadata_and_assertions_cannot_be_replayed()
    {
        var env = await SetupAsync();
        await env.Admin.CreateUserAsync(env.Upstream, "gina", Password, "gina@corp.test");
        var before = (await env.Admin.GetAsync($"{env.Realm.Path}/identity-providers/{Alias}")).GetProperty("saml").GetProperty("signingCertificates").GetArrayLength();

        // The provider rotates its key: responses are now signed with a certificate the broker does not know yet.
        await env.Admin.PostAsync($"{env.Upstream.Path}/keys/rotate", new { }, HttpStatusCode.OK);
        var browser = factory.Browser();
        var p = new OidcClient.AuthorizeParameters(env.Realm.TenantSlug, env.Realm.RealmSlug, "app", Redirect);
        var posted = await SignInAtUpstreamAsync(browser, env, p, "gina");
        var done = await browser.PostAsync(new Uri(posted.Action).PathAndQuery, new FormUrlEncodedContent(posted.Fields));
        OidcClient.CodeFrom(done, p);
        var saml = (await env.Admin.GetAsync($"{env.Realm.Path}/identity-providers/{Alias}")).GetProperty("saml");
        Assert.True(saml.GetProperty("signingCertificates").GetArrayLength() > before);
        Assert.NotEqual(JsonValueKind.Null, saml.GetProperty("metadataRefreshedAt").ValueKind);

        // The same assertion presented again (with a matching request ID) is refused.
        using var scope = factory.Services.CreateScope();
        var broker = scope.ServiceProvider.GetRequiredService<IIdentityBroker>();
        var realmScope = new RealmScope(env.Realm.TenantId, env.Realm.RealmId);
        var xml = System.Text.Encoding.UTF8.GetString(Convert.FromBase64String(posted.Fields["SAMLResponse"]));
        var requestId = Regex.Match(xml, "InResponseTo=\"([^\"]+)\"").Groups[1].Value;
        var replay = await broker.CompleteSamlAsync(realmScope, Alias,
            new SamlBrokerCallback(posted.Fields["SAMLResponse"], env.Acs, $"http://localhost{env.RealmBase}", requestId), CancellationToken.None);
        Assert.True(replay.IsFailure);
        Assert.Contains("already used", replay.Error!.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Metadata_import_and_settings_are_validated()
    {
        var env = await SetupAsync();
        var path = $"{env.Realm.Path}/identity-providers";
        var badMetadata = await env.Admin.PostAsync($"{path}/import-saml-metadata", new { metadataXml = "<x/>" }, HttpStatusCode.BadRequest);
        Assert.Equal("identity_provider.metadata.invalid", badMetadata.GetProperty("code").GetString());
        var noCertificate = await env.Admin.PostAsync(path, new
        {
            alias = "other",
            type = "saml",
            saml = new { entityId = "https://idp.example.com", singleSignOnUrl = "https://idp.example.com/sso", signingCertificates = Array.Empty<string>() },
        }, HttpStatusCode.BadRequest);
        Assert.Equal("identity_provider.signing_certificates.invalid", noCertificate.GetProperty("code").GetString());
        var insecure = await env.Admin.PostAsync(path, new
        {
            alias = "other",
            type = "saml",
            saml = new { entityId = "https://idp.example.com", singleSignOnUrl = "http://idp.example.com/sso", signingCertificates = new[] { "x" } },
        }, HttpStatusCode.BadRequest);
        Assert.Equal("identity_provider.singleSignOnUrl.insecure", insecure.GetProperty("code").GetString());
    }

    /// <summary>Starts at the broker, signs in at the upstream SAML IdP and returns the form it posts back to the ACS URL.</summary>
    private static async Task<Posted> SignInAtUpstreamAsync(HttpClient browser, Env env, OidcClient.AuthorizeParameters p, string username)
    {
        var start = await browser.GetAsync(QueryHelpers.AddQueryString($"{env.RealmBase}/broker/{Alias}/login", p.Query().Where(q => q.Value is not null)));
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var sso = start.Headers.Location!;
        Assert.StartsWith($"http://localhost/tenants/{env.Upstream.TenantSlug}/realms/main/protocol/saml?SAMLRequest=", sso.ToString(), StringComparison.Ordinal);
        Assert.Contains("&Signature=", sso.ToString(), StringComparison.Ordinal);

        var toLogin = await browser.GetAsync(sso.PathAndQuery);
        Assert.Equal(HttpStatusCode.Redirect, toLogin.StatusCode);
        var loginUrl = toLogin.Headers.Location!.ToString();
        var html = await (await browser.GetAsync(loginUrl)).Content.ReadAsStringAsync();
        var form = new Dictionary<string, string>
        {
            ["saml_request"] = QueryHelpers.ParseQuery(loginUrl.Split('?', 2)[1])["saml_request"].ToString(),
            ["__RequestVerificationToken"] = WebUtility.HtmlDecode(AntiforgeryPattern().Match(html).Groups[1].Value),
            ["username"] = username,
            ["password"] = Password,
        };
        var answer = await browser.PostAsync(loginUrl.Split('?', 2)[0], new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        var page = await answer.Content.ReadAsStringAsync();
        return new Posted(WebUtility.HtmlDecode(PostActionPattern().Match(page).Groups[1].Value), Fields(page));
    }

    private static Dictionary<string, string> Fields(string html) =>
        HiddenFieldPattern().Matches(html).ToDictionary(m => m.Groups[1].Value, m => WebUtility.HtmlDecode(m.Groups[2].Value));

    private async Task<Env> SetupAsync()
    {
        var admin = await Admin.CreateAsync(factory);
        var upstream = await admin.CreateRealmAsync();
        var realm = await admin.CreateRealmAsync();
        var env = new Env(admin, upstream, realm);
        await admin.CreateSpaClientAsync(realm, "app", Redirect);

        // The upstream IdP knows the realm as a SAML client that must sign its requests with the realm's certificate.
        var spEntityId = $"http://localhost{env.RealmBase}";
        var realmCertificate = await RealmCertificateAsync($"{env.RealmBase}/protocol/saml/descriptor");
        await admin.PostAsync($"{upstream.Path}/clients", new
        {
            clientId = spEntityId,
            displayName = "Shop",
            protocol = "saml",
            redirectUris = new[] { env.Acs },
            saml = new { nameIdFormat = "persistent", requireSignedRequests = true, signingCertificate = realmCertificate },
        });

        var upstreamMetadata = $"http://localhost/tenants/{upstream.TenantSlug}/realms/main/protocol/saml/descriptor";
        var imported = await admin.PostAsync($"{realm.Path}/identity-providers/import-saml-metadata", new { metadataUrl = upstreamMetadata }, HttpStatusCode.OK);
        Assert.Equal($"http://localhost/tenants/{upstream.TenantSlug}/realms/main", imported.GetProperty("entityId").GetString());
        await admin.PostAsync($"{realm.Path}/identity-providers", new
        {
            alias = Alias,
            displayName = "Corp SAML",
            type = "saml",
            saml = new
            {
                entityId = imported.GetProperty("entityId").GetString(),
                singleSignOnUrl = imported.GetProperty("singleSignOnUrl").GetString(),
                signingCertificates = imported.GetProperty("signingCertificates"),
                metadataUrl = upstreamMetadata,
                usernameAttribute = "username",
            },
        });
        return env;
    }

    private async Task<string> RealmCertificateAsync(string descriptorPath)
    {
        var xml = await factory.CreateClient().GetStringAsync(descriptorPath);
        return Regex.Match(xml, "<ds:X509Certificate>([^<]+)</ds:X509Certificate>").Groups[1].Value;
    }
}
