using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public partial class PasskeyTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryPattern();

    [GeneratedRegex("name=\"login_ticket\" value=\"([^\"]+)\"")]
    private static partial Regex TicketPattern();

    [GeneratedRegex("name=\"passkey_state\" value=\"([^\"]+)\"")]
    private static partial Regex StatePattern();

    [GeneratedRegex("<script type=\"application/json\" id=\"passkey-options\">(.*?)</script>", RegexOptions.Singleline)]
    private static partial Regex OptionsPattern();

    [Fact]
    public async Task User_sets_up_a_passkey_as_second_step_then_signs_in_with_it_without_a_password()
    {
        var (admin, realm, p) = await SetupAsync(new { requireMfa = true, passkeysEnabled = true });
        var userId = await admin.CreateUserAsync(realm, "lena", Password);
        var authenticator = new SoftAuthenticator();

        // Password, then set-up: the page offers a passkey instead of an authenticator app.
        var browser = factory.Browser();
        var setupHtml = await (await OidcClient.SubmitLoginAsync(browser, p, "lena", Password)).Content.ReadAsStringAsync();
        Assert.Contains("data-passkey=\"create\"", setupHtml, StringComparison.Ordinal);
        Assert.Contains("<script src=\"passkeys.js\" defer></script>", setupHtml, StringComparison.Ordinal);
        Assert.DoesNotContain(":null", Options(setupHtml), StringComparison.Ordinal);
        Assert.Contains("\"residentKey\":\"required\"", Options(setupHtml), StringComparison.Ordinal);
        var created = await SubmitPasskeyAsync(browser, p, setupHtml, authenticator.Create(Options(setupHtml)), withTicket: true);
        var access = await AccessTokenAsync(browser, p, OidcClient.CodeFrom(created, p));
        Assert.Equal("2", access.GetPayloadValue<string>("acr"));
        Assert.Contains(access.Claims, c => c.Type == "amr" && c.Value == "hwk");
        Assert.Contains(access.Claims, c => c.Type == "amr" && c.Value == "pwd");

        var listed = await admin.GetAsync($"{realm.Path}/users/{userId}/credentials/passkeys");
        Assert.Equal(1, listed.GetArrayLength());

        // Passwordless: "Sign in with a passkey" on the login page.
        var second = factory.Browser();
        var loginHtml = await (await OidcClient.AuthorizeAsync(second, p)).Content.ReadAsStringAsync();
        Assert.Contains("Sign in with a passkey", loginHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("allowCredentials\":[{", Options(loginHtml), StringComparison.Ordinal);
        var signedIn = await SubmitPasskeyAsync(second, p, loginHtml, authenticator.Get(Options(loginHtml)), withTicket: false);
        var passwordless = await AccessTokenAsync(second, p, OidcClient.CodeFrom(signedIn, p));
        Assert.Equal(userId.ToString(), passwordless.Subject);
        Assert.Equal("2", passwordless.GetPayloadValue<string>("acr"));
        Assert.DoesNotContain(passwordless.Claims, c => c.Type == "amr" && c.Value == "pwd");

        // Password sign-in now asks for the passkey (no authenticator app was set up, so no code field).
        var third = factory.Browser();
        var promptHtml = await (await OidcClient.SubmitLoginAsync(third, p, "lena", Password)).Content.ReadAsStringAsync();
        Assert.Contains("Use a passkey", promptHtml, StringComparison.Ordinal);
        Assert.DoesNotContain("name=\"otp\"", promptHtml, StringComparison.Ordinal);
        OidcClient.CodeFrom(await SubmitPasskeyAsync(third, p, promptHtml, authenticator.Get(Options(promptHtml)), withTicket: true), p);

        // Admin removes the passkey: the user is asked to set up a second step again.
        var passkeyId = listed[0].GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.NoContent, (await admin.Http.DeleteAsync($"{realm.Path}/users/{userId}/credentials/passkeys/{passkeyId}")).StatusCode);
        var again = await (await OidcClient.SubmitLoginAsync(factory.Browser(), p, "lena", Password)).Content.ReadAsStringAsync();
        Assert.Contains("Set up two-step verification", again, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Bad_signature_and_another_users_passkey_are_refused()
    {
        var (admin, realm, p) = await SetupAsync(new { requireMfa = true, passkeysEnabled = true });
        await admin.CreateUserAsync(realm, "mona", Password);
        await admin.CreateUserAsync(realm, "nils", Password);
        var monaKey = new SoftAuthenticator();
        var nilsKey = new SoftAuthenticator();
        foreach (var (user, key) in new[] { ("mona", monaKey), ("nils", nilsKey) })
        {
            var b = factory.Browser();
            var html = await (await OidcClient.SubmitLoginAsync(b, p, user, Password)).Content.ReadAsStringAsync();
            OidcClient.CodeFrom(await SubmitPasskeyAsync(b, p, html, key.Create(Options(html)), withTicket: true), p);
        }

        var browser = factory.Browser();
        var loginHtml = await (await OidcClient.AuthorizeAsync(browser, p)).Content.ReadAsStringAsync();
        var tampered = await SubmitPasskeyAsync(browser, p, loginHtml, monaKey.Get(Options(loginHtml), tamper: true), withTicket: false);
        Assert.Equal(HttpStatusCode.BadRequest, tampered.StatusCode);
        Assert.Contains("Passkey sign-in failed", await tampered.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // After mona's password, nils's passkey does not count as mona's second step. The challenge is signed
        // with nils's key for the options shown to mona (allowCredentials lists only mona's passkey, so drop it).
        var monaBrowser = factory.Browser();
        var prompt = await (await OidcClient.SubmitLoginAsync(monaBrowser, p, "mona", Password)).Content.ReadAsStringAsync();
        var options = Regex.Replace(Options(prompt), "\"allowCredentials\":\\[.*?\\]", "\"allowCredentials\":[]");
        var wrongUser = await SubmitPasskeyAsync(monaBrowser, p, prompt, nilsKey.Get(options), withTicket: true);
        Assert.Equal(HttpStatusCode.BadRequest, wrongUser.StatusCode);
        Assert.Contains("could not be verified", await wrongUser.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // A forged ceremony state is refused.
        var forged = await SubmitPasskeyAsync(browser, p, loginHtml.Replace(StatePattern().Match(loginHtml).Groups[1].Value, "forged", StringComparison.Ordinal),
            monaKey.Get(Options(loginHtml)), withTicket: false);
        Assert.Contains("took too long", await forged.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Passkeys_are_off_by_default_and_the_script_is_served_under_csp()
    {
        var (_, _, p) = await SetupAsync(new { });
        var browser = factory.Browser();
        var login = await OidcClient.AuthorizeAsync(browser, p);
        var html = await login.Content.ReadAsStringAsync();
        Assert.DoesNotContain("passkey", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("script-src 'self'", login.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);

        var script = await browser.GetAsync($"{OidcClient.Base(p.Tenant, p.Realm)}/passkeys.js");
        Assert.Equal(HttpStatusCode.OK, script.StatusCode);
        Assert.Equal("text/javascript", script.Content.Headers.ContentType!.MediaType);
        Assert.Contains("navigator.credentials", await script.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    private async Task<(Admin Admin, Admin.RealmRef Realm, OidcClient.AuthorizeParameters P)> SetupAsync(object settings)
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync(settings);
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        return (admin, realm, new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect));
    }

    private static async Task<Microsoft.IdentityModel.JsonWebTokens.JsonWebToken> AccessTokenAsync(HttpClient browser, OidcClient.AuthorizeParameters p, string code) =>
        OidcClient.Decode((await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code))).GetProperty("access_token").GetString()!);

    private static string Options(string html) => OptionsPattern().Match(html).Groups[1].Value;

    private static Task<HttpResponseMessage> SubmitPasskeyAsync(HttpClient browser, OidcClient.AuthorizeParameters p, string pageHtml, string response, bool withTicket)
    {
        var form = p.Query().Where(q => q.Value is not null).ToDictionary(q => q.Key, q => q.Value!);
        form["__RequestVerificationToken"] = WebUtility.HtmlDecode(AntiforgeryPattern().Match(pageHtml).Groups[1].Value);
        if (withTicket)
        {
            form["login_ticket"] = WebUtility.HtmlDecode(TicketPattern().Match(pageHtml).Groups[1].Value);
        }

        form["passkey_state"] = WebUtility.HtmlDecode(StatePattern().Match(pageHtml).Groups[1].Value);
        form["passkey_response"] = response;
        return browser.PostAsync($"{OidcClient.Base(p.Tenant, p.Realm)}/auth", new FormUrlEncodedContent(form));
    }
}
