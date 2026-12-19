using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public partial class PasswordResetTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";
    private const string NewPassword = "Another-Horse-Battery-2";

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryPattern();

    [GeneratedRegex(@"https?://\S+/reset-password\?token=\S+")]
    private static partial Regex ResetLink();

    [Fact]
    public async Task Reset_is_refused_unless_the_realm_allows_it()
    {
        var (_, _, p) = await SetupAsync(new { });
        Assert.Equal(HttpStatusCode.Forbidden, (await factory.Browser().GetAsync(Url(p, "forgot-password"))).StatusCode);
        var login = await (await OidcClient.AuthorizeAsync(factory.Browser(), p)).Content.ReadAsStringAsync();
        Assert.DoesNotContain("Forgot password?", login, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Reset_link_changes_the_password_unlocks_and_ends_sessions()
    {
        var (admin, realm, p) = await SetupAsync(new { resetPasswordAllowed = true, maxLoginFailures = 2 });
        var email = $"frank{Guid.NewGuid():N}@example.com";
        var hook = $"https://app.test/{Guid.NewGuid():N}/recovery-events";
        await admin.PostAsync($"{realm.Path}/webhooks", new { url = hook, eventTypes = new[] { "SEND_RESET_PASSWORD", "RESET_PASSWORD" } });
        var userId = await admin.CreateUserAsync(realm, "frank", Password, email);

        // An existing session in another browser.
        var other = factory.Browser();
        OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(other, p, "frank", Password), p);

        // Lock the account.
        var browser = factory.Browser();
        for (var i = 0; i < 3; i++)
        {
            await OidcClient.SubmitLoginAsync(browser, p, "frank", "wrong-password-123");
        }

        Assert.Contains("Forgot password?", await (await OidcClient.AuthorizeAsync(browser, p)).Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var sent = await SubmitAsync(browser, Url(p, "forgot-password"), p.Query(), new() { ["username"] = email });
        Assert.Equal(HttpStatusCode.OK, sent.StatusCode);
        var link = ResetLink().Match(factory.Emails.LastTo(email).TextBody).Value;
        Assert.NotEmpty(link);

        var path = new Uri(link).PathAndQuery;
        var mismatch = await SubmitAsync(browser, path, null, new() { ["token"] = Token(link), ["password"] = NewPassword, ["confirmPassword"] = "x" }, path);
        Assert.Equal(HttpStatusCode.BadRequest, mismatch.StatusCode);

        var changed = await SubmitAsync(browser, $"{OidcClient.Base(p.Tenant, p.Realm)}/reset-password", null,
            new() { ["token"] = Token(link), ["password"] = NewPassword, ["confirmPassword"] = NewPassword }, path);
        Assert.Equal(HttpStatusCode.OK, changed.StatusCode);
        Assert.Contains("Password changed", await changed.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var events = await factory.Webhooks.WaitForAsync(hook, 2);
        Assert.Equal(
            ["RESET_PASSWORD", "SEND_RESET_PASSWORD"],
            events.Select(e => System.Text.Json.JsonDocument.Parse(e.Body).RootElement.GetProperty("eventType").GetString()).Order());
        Assert.All(events, e => Assert.Contains(userId.ToString(), e.Text, StringComparison.Ordinal));

        // Single use.
        Assert.Equal(HttpStatusCode.BadRequest, (await browser.GetAsync(path)).StatusCode);

        // Old password no longer works, new one does even though the account had been locked.
        Assert.Equal(HttpStatusCode.BadRequest, (await OidcClient.SubmitLoginAsync(factory.Browser(), p, "frank", Password)).StatusCode);
        OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(factory.Browser(), p, "frank", NewPassword), p);

        // The other browser's session was revoked: prompt=none now needs a login.
        var silent = await OidcClient.AuthorizeAsync(other, p, prompt: "none");
        Assert.Contains("error=login_required", silent.Headers.Location!.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unknown_accounts_get_the_same_answer_and_no_email()
    {
        var (_, _, p) = await SetupAsync(new { resetPasswordAllowed = true });
        var before = factory.Emails.Sent.Count;
        var response = await SubmitAsync(factory.Browser(), Url(p, "forgot-password"), p.Query(), new() { ["username"] = "nobody@example.com" });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("If an account matches", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(before, factory.Emails.Sent.Count);
    }

    private async Task<(Admin Admin, Admin.RealmRef Realm, OidcClient.AuthorizeParameters P)> SetupAsync(object settings)
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync(settings);
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        return (admin, realm, new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect));
    }

    private static string Url(OidcClient.AuthorizeParameters p, string endpoint) =>
        QueryHelpers.AddQueryString($"{OidcClient.Base(p.Tenant, p.Realm)}/{endpoint}", p.Query().Where(q => q.Value is not null));

    private static string Token(string link) => QueryHelpers.ParseQuery(new Uri(link).Query)["token"].ToString();

    /// <summary>GETs <paramref name="formPage"/> (or <paramref name="url"/>) for the antiforgery token, then POSTs the form to <paramref name="url"/>.</summary>
    private static async Task<HttpResponseMessage> SubmitAsync(
        HttpClient browser, string url, Dictionary<string, string?>? query, Dictionary<string, string> fields, string? formPage = null)
    {
        var page = await browser.GetAsync(formPage ?? url);
        var token = WebUtility.HtmlDecode(AntiforgeryPattern().Match(await page.Content.ReadAsStringAsync()).Groups[1].Value);
        var form = query?.Where(q => q.Value is not null).ToDictionary(q => q.Key, q => q.Value!) ?? [];
        form["__RequestVerificationToken"] = token;
        foreach (var (k, v) in fields)
        {
            form[k] = v;
        }

        return await browser.PostAsync(new Uri(url, UriKind.Relative).OriginalString.Split('?')[0], new FormUrlEncodedContent(form));
    }
}
