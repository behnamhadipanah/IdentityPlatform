using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Protocol.Application;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

/// <summary>The SAML 2.0 identity provider: metadata, SSO with signed assertions, request checks and logout.</summary>
[Collection(PlatformCollection.Name)]
public partial class SamlTests(PlatformFactory factory)
{
    private const string EntityId = "https://sp.test/metadata";
    private const string Acs = "https://sp.test/acs";
    private const string Slo = "https://sp.test/slo";
    private const string Password = "Correct-Horse-Battery-1";

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryPattern();

    [GeneratedRegex("name=\"(SAMLResponse|RelayState)\" value=\"([^\"]+)\"")]
    private static partial Regex PostFieldPattern();

    [GeneratedRegex("<form method=\"post\" action=\"([^\"]+)\" id=\"saml-post\"")]
    private static partial Regex PostActionPattern();

    private sealed record Env(Admin Admin, Admin.RealmRef Realm, X509Certificate2 IdpCertificate)
    {
        public string Issuer => $"http://localhost/tenants/{Realm.TenantSlug}/realms/main";

        public string Endpoint => $"{Issuer}/protocol/saml";

        public string Path => $"/tenants/{Realm.TenantSlug}/realms/main/protocol/saml";
    }

    private sealed record PostedMessage(string Action, XmlDocument Document, string? RelayState);

    [Fact]
    public async Task Metadata_lists_the_signing_certificate_and_endpoints()
    {
        var env = await SetupAsync(new { nameIdFormat = "email", singleLogoutUrl = Slo });
        var metadata = await factory.CreateClient().GetAsync($"{env.Path}/descriptor");
        Assert.Equal(HttpStatusCode.OK, metadata.StatusCode);
        Assert.StartsWith("application/samlmetadata+xml", metadata.Content.Headers.ContentType!.ToString(), StringComparison.Ordinal);
        var xml = Load(await metadata.Content.ReadAsStringAsync());
        Assert.Equal(env.Issuer, xml.DocumentElement!.GetAttribute("entityID"));
        Assert.Equal(2, xml.GetElementsByTagName("SingleSignOnService", Saml.MetadataNs).Count);
        Assert.Equal(env.Endpoint, ((XmlElement)xml.GetElementsByTagName("SingleSignOnService", Saml.MetadataNs)[0]!).GetAttribute("Location"));
        Assert.NotNull(env.IdpCertificate.GetRSAPublicKey());
    }

    [Fact]
    public async Task Sign_in_posts_a_signed_assertion_to_the_registered_acs_and_sso_skips_the_form()
    {
        var env = await SetupAsync(new { nameIdFormat = "email" });
        var browser = factory.Browser();
        var requestId = Saml.NewId();
        var login = await browser.GetAsync($"{env.Path}?{RedirectQuery(AuthnRequest(env, requestId), "state-1")}");
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.StartsWith($"/tenants/{env.Realm.TenantSlug}/realms/main/protocol/openid-connect/auth?saml_request=", login.Headers.Location!.ToString(), StringComparison.Ordinal);

        var posted = await SignInAsync(browser, login.Headers.Location!, "alice");
        Assert.Equal(Acs, posted.Action);
        Assert.Equal("state-1", posted.RelayState);
        var response = posted.Document.DocumentElement!;
        Assert.Equal("Response", response.LocalName);
        Assert.Equal(Acs, response.GetAttribute("Destination"));
        Assert.Equal(requestId, response.GetAttribute("InResponseTo"));
        Assert.Equal(Saml.StatusSuccess, StatusOf(posted.Document));
        Assert.True(VerifySignature(response, env.IdpCertificate), "response signature");

        var assertion = (XmlElement)posted.Document.GetElementsByTagName("Assertion", Saml.AssertionNs)[0]!;
        Assert.True(VerifySignature(assertion, env.IdpCertificate), "assertion signature");
        Assert.Equal(env.Issuer, Text(assertion, "Issuer"));
        Assert.Equal("alice@sp.test", Text(assertion, "NameID"));
        Assert.Equal(SamlNameIdFormats.Urns["email"], ((XmlElement)assertion.GetElementsByTagName("NameID", Saml.AssertionNs)[0]!).GetAttribute("Format"));
        var confirmation = (XmlElement)assertion.GetElementsByTagName("SubjectConfirmationData", Saml.AssertionNs)[0]!;
        Assert.Equal(Acs, confirmation.GetAttribute("Recipient"));
        Assert.Equal(requestId, confirmation.GetAttribute("InResponseTo"));
        Assert.Equal(EntityId, Text(assertion, "Audience"));
        var notOnOrAfter = DateTimeOffset.Parse(confirmation.GetAttribute("NotOnOrAfter"), System.Globalization.CultureInfo.InvariantCulture);
        Assert.InRange(notOnOrAfter - DateTimeOffset.UtcNow, TimeSpan.FromMinutes(3), TimeSpan.FromMinutes(6));
        Assert.Equal("alice", Attribute(assertion, "username"));
        Assert.Equal("Test", Attribute(assertion, "firstName"));

        // A second request in the same browser is answered from the SSO session, without the login form.
        var again = await browser.GetAsync($"{env.Path}?{RedirectQuery(AuthnRequest(env, Saml.NewId()), null)}");
        var sso = await PostedAsync(await browser.GetAsync(again.Headers.Location));
        Assert.Equal(Saml.StatusSuccess, StatusOf(sso.Document));
        Assert.Null(sso.RelayState);
    }

    [Fact]
    public async Task Replayed_misaddressed_stale_and_foreign_requests_are_refused()
    {
        var env = await SetupAsync(new { nameIdFormat = "username" });
        var browser = factory.Browser();
        var query = RedirectQuery(AuthnRequest(env, Saml.NewId()), null);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync($"{env.Path}?{query}")).StatusCode);
        await AssertRefusedAsync(browser, $"{env.Path}?{query}", "already used");

        await AssertRefusedAsync(browser, $"{env.Path}?{RedirectQuery(AuthnRequest(env, Saml.NewId(), acs: "https://evil.test/acs"), null)}", "not registered");
        await AssertRefusedAsync(browser, $"{env.Path}?{RedirectQuery(AuthnRequest(env, Saml.NewId(), destination: "https://other.test/saml"), null)}", "different destination");
        await AssertRefusedAsync(browser, $"{env.Path}?{RedirectQuery(AuthnRequest(env, Saml.NewId(), issued: DateTimeOffset.UtcNow.AddMinutes(-30)), null)}", "expired");
        await AssertRefusedAsync(browser, $"{env.Path}?{RedirectQuery(AuthnRequest(env, Saml.NewId(), issuer: "https://unknown.test"), null)}", "Unknown or disabled");
        await AssertRefusedAsync(browser, $"{env.Path}?SAMLRequest=not-xml", "not valid");

        // An XML document with a DTD is refused before anything else looks at it (XXE, entity expansion).
        var dtd = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY e \"boom\">]><samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\">&e;</samlp:AuthnRequest>";
        await AssertRefusedAsync(browser, $"{env.Path}?{RedirectQuery(dtd, null)}", "not valid");

        // The SAML client cannot be used for OpenID Connect, and a forged saml_request handle is refused.
        var oidc = await browser.GetAsync($"/tenants/{env.Realm.TenantSlug}/realms/main/protocol/openid-connect/auth?client_id={Uri.EscapeDataString(EntityId)}&redirect_uri={Uri.EscapeDataString(Acs)}&response_type=code");
        Assert.Equal(HttpStatusCode.BadRequest, oidc.StatusCode);
        Assert.Contains("SAML client", await oidc.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var forged = await browser.GetAsync($"/tenants/{env.Realm.TenantSlug}/realms/main/protocol/openid-connect/auth?saml_request=forged");
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
    }

    [Fact]
    public async Task Signed_requests_are_verified_for_both_bindings()
    {
        using var spKey = RSA.Create(2048);
        using var spCertificate = SelfSigned(spKey, "CN=sp.test");
        using var otherKey = RSA.Create(2048);
        using var otherCertificate = SelfSigned(otherKey, "CN=attacker.test");
        var env = await SetupAsync(new
        {
            nameIdFormat = "persistent",
            signResponse = false,
            signAssertions = true,
            requireSignedRequests = true,
            signingCertificate = Convert.ToBase64String(spCertificate.RawData),
        });
        var browser = factory.Browser();

        await AssertRefusedAsync(browser, $"{env.Path}?{RedirectQuery(AuthnRequest(env, Saml.NewId()), null)}", "must sign");
        var wrongKey = Saml.SignRedirect("SAMLRequest", Saml.EncodeRedirect(AuthnRequest(env, Saml.NewId())), "rs", otherCertificate);
        await AssertRefusedAsync(browser, $"{env.Path}?{wrongKey}", "signature is not valid");
        var tampered = Saml.SignRedirect("SAMLRequest", Saml.EncodeRedirect(AuthnRequest(env, Saml.NewId())), "rs", spCertificate).Replace("RelayState=rs", "RelayState=xx", StringComparison.Ordinal);
        await AssertRefusedAsync(browser, $"{env.Path}?{tampered}", "signature is not valid");

        var signed = Saml.SignRedirect("SAMLRequest", Saml.EncodeRedirect(AuthnRequest(env, Saml.NewId())), "rs", spCertificate);
        var redirect = await browser.GetAsync($"{env.Path}?{signed}");
        Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
        var posted = await SignInAsync(browser, redirect.Headers.Location!, "alice");
        var assertion = (XmlElement)posted.Document.GetElementsByTagName("Assertion", Saml.AssertionNs)[0]!;
        Assert.True(VerifySignature(assertion, env.IdpCertificate));
        Assert.Null(Saml.Child(posted.Document.DocumentElement!, Saml.DsigNs, "Signature"));
        Assert.True(Guid.TryParse(Text(assertion, "NameID"), out _));

        // HTTP-POST binding: an enveloped signature over the request. Changing a signed attribute breaks it.
        var document = Load(AuthnRequest(env, Saml.NewId()));
        Saml.Sign(document.DocumentElement!, spCertificate);
        Assert.Equal(HttpStatusCode.Redirect, (await PostRequestAsync(browser, env, document.OuterXml)).StatusCode);

        var altered = Load(AuthnRequest(env, Saml.NewId()));
        Saml.Sign(altered.DocumentElement!, spCertificate);
        altered.DocumentElement!.SetAttribute("ForceAuthn", "true");
        var refused = await PostRequestAsync(browser, env, altered.OuterXml);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("signature is not valid", await refused.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Passive_requests_without_a_session_get_NoPassive_and_logout_ends_the_session()
    {
        var env = await SetupAsync(new { nameIdFormat = "username", singleLogoutUrl = Slo });
        var browser = factory.Browser();
        var passive = await browser.GetAsync($"{env.Path}?{RedirectQuery(AuthnRequest(env, Saml.NewId(), passive: true), null)}");
        var noPassive = await PostedAsync(await browser.GetAsync(passive.Headers.Location));
        Assert.Equal(Saml.StatusResponder, StatusOf(noPassive.Document));
        Assert.Contains(Saml.StatusNoPassive, noPassive.Document.OuterXml, StringComparison.Ordinal);
        Assert.True(VerifySignature(noPassive.Document.DocumentElement!, env.IdpCertificate));

        var start = await browser.GetAsync($"{env.Path}?{RedirectQuery(AuthnRequest(env, Saml.NewId()), null)}");
        var signedIn = await SignInAsync(browser, start.Headers.Location!, "alice");
        var sessionIndex = ((XmlElement)signedIn.Document.GetElementsByTagName("AuthnStatement", Saml.AssertionNs)[0]!).GetAttribute("SessionIndex");

        var logoutId = Saml.NewId();
        var logout = await browser.GetAsync($"{env.Path}?{RedirectQuery(LogoutRequest(env, logoutId, sessionIndex), "after")}");
        var logoutResponse = await PostedAsync(logout);
        Assert.Equal(Slo, logoutResponse.Action);
        Assert.Equal("after", logoutResponse.RelayState);
        Assert.Equal("LogoutResponse", logoutResponse.Document.DocumentElement!.LocalName);
        Assert.Equal(logoutId, logoutResponse.Document.DocumentElement.GetAttribute("InResponseTo"));
        Assert.True(VerifySignature(logoutResponse.Document.DocumentElement, env.IdpCertificate));

        var afterLogout = await browser.GetAsync($"{env.Path}?{RedirectQuery(AuthnRequest(env, Saml.NewId(), passive: true), null)}");
        var result = await PostedAsync(await browser.GetAsync(afterLogout.Headers.Location));
        Assert.Contains(Saml.StatusNoPassive, result.Document.OuterXml, StringComparison.Ordinal);
    }

    private async Task<Env> SetupAsync(object saml)
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateUserAsync(realm, "alice", Password, "alice@sp.test");
        var client = await admin.PostAsync($"{realm.Path}/clients", new
        {
            clientId = EntityId,
            displayName = "Test SP",
            protocol = "saml",
            redirectUris = new[] { Acs },
            saml,
        });
        Assert.Equal("saml", client.GetProperty("client").GetProperty("protocol").GetString());
        Assert.Equal(JsonValueKind.Object, client.GetProperty("client").GetProperty("saml").ValueKind);

        var metadata = Load(await factory.CreateClient().GetStringAsync($"/tenants/{realm.TenantSlug}/realms/main/protocol/saml/descriptor"));
        var certificate = metadata.GetElementsByTagName("X509Certificate", Saml.DsigNs)[0]!.InnerText;
        return new Env(admin, realm, X509CertificateLoader.LoadCertificate(Convert.FromBase64String(certificate)));
    }

    private static string AuthnRequest(
        Env env, string id, string acs = Acs, string? destination = null, DateTimeOffset? issued = null, string issuer = EntityId, bool passive = false) =>
        $"""<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{Saml.Instant(issued ?? DateTimeOffset.UtcNow)}" Destination="{destination ?? env.Endpoint}" AssertionConsumerServiceURL="{acs}" ProtocolBinding="{Saml.PostBinding}"{(passive ? " IsPassive=\"true\"" : string.Empty)}><saml:Issuer>{issuer}</saml:Issuer></samlp:AuthnRequest>""";

    private static string LogoutRequest(Env env, string id, string sessionIndex) =>
        $"""<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{Saml.Instant(DateTimeOffset.UtcNow)}" Destination="{env.Endpoint}"><saml:Issuer>{EntityId}</saml:Issuer><saml:NameID>alice</saml:NameID><samlp:SessionIndex>{sessionIndex}</samlp:SessionIndex></samlp:LogoutRequest>""";

    private static string RedirectQuery(string xml, string? relayState)
    {
        var query = $"SAMLRequest={Uri.EscapeDataString(Saml.EncodeRedirect(xml))}";
        return relayState is null ? query : $"{query}&RelayState={Uri.EscapeDataString(relayState)}";
    }

    private static Task<HttpResponseMessage> PostRequestAsync(HttpClient browser, Env env, string xml) =>
        browser.PostAsync(env.Path, new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["SAMLRequest"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(xml)),
        }));

    private static async Task AssertRefusedAsync(HttpClient browser, string url, string message)
    {
        var response = await browser.GetAsync(url);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains(message, await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    /// <summary>Fills in the login form reached through the saml_request handle and returns the posted SAML response.</summary>
    private static async Task<PostedMessage> SignInAsync(HttpClient browser, Uri loginUrl, string username)
    {
        var page = await browser.GetAsync(loginUrl);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var html = await page.Content.ReadAsStringAsync();
        var handle = QueryHelpers.ParseQuery(loginUrl.ToString().Split('?', 2)[1])["saml_request"].ToString();
        Assert.Contains("name=\"saml_request\"", html, StringComparison.Ordinal);
        var form = new Dictionary<string, string>
        {
            ["saml_request"] = handle,
            ["__RequestVerificationToken"] = WebUtility.HtmlDecode(AntiforgeryPattern().Match(html).Groups[1].Value),
            ["username"] = username,
            ["password"] = Password,
        };
        return await PostedAsync(await browser.PostAsync(loginUrl.ToString().Split('?', 2)[0], new FormUrlEncodedContent(form)));
    }

    private static async Task<PostedMessage> PostedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains("/protocol/saml/autopost.js", html, StringComparison.Ordinal);
        var fields = PostFieldPattern().Matches(html).ToDictionary(m => m.Groups[1].Value, m => WebUtility.HtmlDecode(m.Groups[2].Value));
        var action = WebUtility.HtmlDecode(PostActionPattern().Match(html).Groups[1].Value);
        var document = Load(Encoding.UTF8.GetString(Convert.FromBase64String(fields["SAMLResponse"])));
        return new PostedMessage(action, document, fields.GetValueOrDefault("RelayState"));
    }

    private static XmlDocument Load(string xml)
    {
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.LoadXml(xml);
        return document;
    }

    private static bool VerifySignature(XmlElement element, X509Certificate2 certificate)
    {
        var signature = Saml.Child(element, Saml.DsigNs, "Signature");
        if (signature is null)
        {
            return false;
        }

        var signed = new SignedXml(element);
        signed.LoadXml(signature);
        return signed.SignedInfo!.References.Count == 1
            && ((Reference)signed.SignedInfo.References[0]!).Uri == "#" + element.GetAttribute("ID")
            && signed.CheckSignature(certificate, verifySignatureOnly: true);
    }

    private static string StatusOf(XmlDocument document) =>
        ((XmlElement)document.GetElementsByTagName("StatusCode", Saml.ProtocolNs)[0]!).GetAttribute("Value");

    private static string Text(XmlElement element, string name) => element.GetElementsByTagName(name, Saml.AssertionNs)[0]!.InnerText;

    private static string? Attribute(XmlElement assertion, string name) =>
        assertion.GetElementsByTagName("Attribute", Saml.AssertionNs).OfType<XmlElement>()
            .FirstOrDefault(a => a.GetAttribute("Name") == name)?.GetElementsByTagName("AttributeValue", Saml.AssertionNs)[0]?.InnerText;

    private static X509Certificate2 SelfSigned(RSA key, string subject)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
    }
}
