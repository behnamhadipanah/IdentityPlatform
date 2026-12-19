using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public partial class RegistrationTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryPattern();

    [GeneratedRegex(@"https?://\S+/verify-email\?token=\S+")]
    private static partial Regex VerificationLink();

    [Fact]
    public async Task Registration_is_refused_unless_the_realm_allows_it()
    {
        var (_, p) = await RealmWithClientAsync(new { });
        var page = await factory.Browser().GetAsync(RegistrationUrl(p));
        Assert.Equal(HttpStatusCode.Forbidden, page.StatusCode);

        var login = await (await OidcClient.AuthorizeAsync(factory.Browser(), p)).Content.ReadAsStringAsync();
        Assert.DoesNotContain("Create an account", login, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_email_verification_registration_signs_the_user_in()
    {
        var (_, p) = await RealmWithClientAsync(new { registrationAllowed = true });
        var browser = factory.Browser();

        var login = await (await OidcClient.AuthorizeAsync(browser, p)).Content.ReadAsStringAsync();
        Assert.Contains("Create an account", login, StringComparison.Ordinal);

        var response = await SubmitRegistrationAsync(browser, p, "carol", "carol@example.com", Password, Password);
        var code = OidcClient.CodeFrom(response, p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));
        var id = OidcClient.Decode(tokens.GetProperty("id_token").GetString()!);
        Assert.Equal("carol", id.GetPayloadValue<string>("preferred_username"));
        Assert.False(id.GetPayloadValue<bool>("email_verified"));
    }

    [Fact]
    public async Task Registration_rejects_mismatched_passwords_weak_passwords_and_taken_usernames()
    {
        var (_, p) = await RealmWithClientAsync(new { registrationAllowed = true });
        var browser = factory.Browser();

        var mismatch = await SubmitRegistrationAsync(browser, p, "dave", "dave@example.com", Password, Password + "x");
        Assert.Equal(HttpStatusCode.BadRequest, mismatch.StatusCode);
        Assert.Contains("do not match", await mismatch.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var weak = await SubmitRegistrationAsync(browser, p, "dave", "dave@example.com", "short", "short");
        Assert.Equal(HttpStatusCode.BadRequest, weak.StatusCode);

        Assert.Equal(HttpStatusCode.Redirect, (await SubmitRegistrationAsync(factory.Browser(), p, "dave", "dave@example.com", Password, Password)).StatusCode);
        var taken = await SubmitRegistrationAsync(factory.Browser(), p, "dave", "other@example.com", Password, Password);
        Assert.Equal(HttpStatusCode.BadRequest, taken.StatusCode);
        Assert.Contains("already registered", await taken.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_email_verification_the_user_signs_in_only_after_opening_the_link()
    {
        var (_, p) = await RealmWithClientAsync(new { registrationAllowed = true, verifyEmail = true });
        var browser = factory.Browser();

        var registered = await SubmitRegistrationAsync(browser, p, "erin", "erin@example.com", Password, Password);
        Assert.Equal(HttpStatusCode.OK, registered.StatusCode);
        Assert.Contains("Check your email", await registered.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var firstLink = VerificationLink().Match(factory.Emails.LastTo("erin@example.com").TextBody).Value;
        Assert.StartsWith($"http://localhost/tenants/{p.Tenant}/realms/main/protocol/openid-connect/verify-email?token=", firstLink, StringComparison.Ordinal);

        // Signing in before verifying is refused and sends a fresh link.
        var blocked = await OidcClient.SubmitLoginAsync(browser, p, "erin", Password);
        Assert.Equal(HttpStatusCode.BadRequest, blocked.StatusCode);
        Assert.Contains("Verify your email", await blocked.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var link = VerificationLink().Match(factory.Emails.LastTo("erin@example.com").TextBody).Value;
        Assert.NotEqual(firstLink, link);

        var verified = await browser.GetAsync(new Uri(link).PathAndQuery);
        Assert.Equal(HttpStatusCode.OK, verified.StatusCode);
        var verifiedHtml = await verified.Content.ReadAsStringAsync();
        Assert.Contains("Email verified", verifiedHtml, StringComparison.Ordinal);
        Assert.Contains("Continue to sign in", verifiedHtml, StringComparison.Ordinal);

        // The link is single use.
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync(new Uri(link).PathAndQuery)).StatusCode);

        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, "erin", Password), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));
        Assert.True(OidcClient.Decode(tokens.GetProperty("id_token").GetString()!).GetPayloadValue<bool>("email_verified"));
    }

    [Fact]
    public async Task Verification_link_with_an_unknown_token_is_rejected()
    {
        var (_, p) = await RealmWithClientAsync(new { registrationAllowed = true, verifyEmail = true });
        var response = await factory.Browser().GetAsync($"{OidcClient.Base(p.Tenant, p.Realm)}/verify-email?token=not-a-real-token");
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private async Task<(Admin.RealmRef Realm, OidcClient.AuthorizeParameters Parameters)> RealmWithClientAsync(object settings)
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync(settings);
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        return (realm, new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect));
    }

    private static string RegistrationUrl(OidcClient.AuthorizeParameters p) =>
        QueryHelpers.AddQueryString($"{OidcClient.Base(p.Tenant, p.Realm)}/registrations", p.Query().Where(q => q.Value is not null));

    private static async Task<HttpResponseMessage> SubmitRegistrationAsync(
        HttpClient browser, OidcClient.AuthorizeParameters p, string username, string email, string password, string confirm)
    {
        var page = await browser.GetAsync(RegistrationUrl(p));
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var token = WebUtility.HtmlDecode(AntiforgeryPattern().Match(await page.Content.ReadAsStringAsync()).Groups[1].Value);
        var form = p.Query().Where(q => q.Value is not null).ToDictionary(q => q.Key, q => q.Value!);
        form["__RequestVerificationToken"] = token;
        form["username"] = username;
        form["email"] = email;
        form["firstName"] = "Test";
        form["lastName"] = "User";
        form["password"] = password;
        form["confirmPassword"] = confirm;
        return await browser.PostAsync($"{OidcClient.Base(p.Tenant, p.Realm)}/registrations", new FormUrlEncodedContent(form));
    }
}
