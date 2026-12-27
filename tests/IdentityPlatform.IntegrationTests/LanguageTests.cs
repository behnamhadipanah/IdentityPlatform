using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

/// <summary>English and Persian on the login pages, in problem details and in email.</summary>
[Collection(PlatformCollection.Name)]
public partial class LanguageTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryPattern();

    [Fact]
    public async Task The_built_in_login_page_follows_ui_locales_through_a_failed_sign_in()
    {
        var (_, _, p) = await SetupAsync(new { registrationAllowed = true });
        var browser = factory.Browser();

        var english = await PageAsync(await OidcClient.AuthorizeAsync(browser, p));
        Assert.Contains("<html lang=\"en\" dir=\"ltr\">", english, StringComparison.Ordinal);
        Assert.Contains(">فارسی</a>", english, StringComparison.Ordinal);

        var query = p.Query();
        query["ui_locales"] = "fa-IR en";
        var persian = await PageAsync(await browser.GetAsync(QueryHelpers.AddQueryString(Endpoint(p, "auth"), query)));
        Assert.Contains("<html lang=\"fa\" dir=\"rtl\">", persian, StringComparison.Ordinal);
        Assert.Contains("نام کاربری یا ایمیل", persian, StringComparison.Ordinal);
        Assert.Contains(">English</a>", persian, StringComparison.Ordinal);

        // The browser prefers English; the form still answers in the language of the page.
        var form = query.ToDictionary(q => q.Key, q => q.Value!);
        form["username"] = "nobody";
        form["password"] = "wrong-password-123";
        form["__RequestVerificationToken"] = AntiforgeryPattern().Match(persian).Groups[1].Value;
        using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint(p, "auth")) { Content = new FormUrlEncodedContent(form) };
        request.Headers.AcceptLanguage.ParseAdd("en");
        var failed = await browser.SendAsync(request);
        Assert.Equal(HttpStatusCode.BadRequest, failed.StatusCode);
        Assert.Contains("نام کاربری یا رمز عبور درست نیست.", await PageAsync(failed), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Problem_titles_follow_accept_language_and_codes_do_not()
    {
        var (admin, realm, _) = await SetupAsync(new { });
        var body = new { username = "sara", password = "short", email = (string?)null };

        var english = await ProblemAsync(admin, realm, body, "de");
        var persian = await ProblemAsync(admin, realm, body, "fa-IR,fa;q=0.9,en;q=0.8");

        Assert.Equal("Password must be at least 12 characters.", english.GetProperty("title").GetString());
        Assert.Equal("رمز عبور باید دست‌کم ۱۲ نویسه باشد.", persian.GetProperty("title").GetString());
        Assert.Equal(english.GetProperty("code").GetString(), persian.GetProperty("code").GetString());
    }

    [Fact]
    public async Task A_persian_reset_request_sends_a_persian_email_whose_link_opens_in_persian()
    {
        var (admin, realm, p) = await SetupAsync(new { resetPasswordAllowed = true });
        var email = $"nima{Guid.NewGuid():N}@example.com";
        await admin.CreateUserAsync(realm, "nima", Password, email);
        var browser = factory.Browser();
        var query = p.Query();
        query["ui_locales"] = "fa";

        var page = await PageAsync(await browser.GetAsync(QueryHelpers.AddQueryString(Endpoint(p, "forgot-password"), query)));
        var form = query.ToDictionary(q => q.Key, q => q.Value!);
        form["username"] = email;
        form["__RequestVerificationToken"] = AntiforgeryPattern().Match(page).Groups[1].Value;
        Assert.Contains("ایمیل خود را ببینید", await PageAsync(await browser.PostAsync(Endpoint(p, "forgot-password"), new FormUrlEncodedContent(form))), StringComparison.Ordinal);

        var message = factory.Emails.LastTo(email);
        Assert.Equal("بازنشانی رمز عبور Main", message.Subject);
        Assert.Contains("تا ۳۰ دقیقه آینده", message.TextBody, StringComparison.Ordinal);
        var link = message.TextBody.Split('\n').Single(l => l.StartsWith("http", StringComparison.Ordinal));
        Assert.Contains("<html lang=\"fa\" dir=\"rtl\">", await PageAsync(await browser.GetAsync(new Uri(link).PathAndQuery)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Discovery_lists_the_languages()
    {
        var (_, _, p) = await SetupAsync(new { });
        var discovery = await factory.Browser().GetFromJsonAsync<JsonElement>($"/tenants/{p.Tenant}/realms/{p.Realm}/.well-known/openid-configuration");
        Assert.Equal(["en", "fa"], discovery.GetProperty("ui_locales_supported").EnumerateArray().Select(l => l.GetString()));
    }

    private static string Endpoint(OidcClient.AuthorizeParameters p, string page) => $"{OidcClient.Base(p.Tenant, p.Realm)}/{page}";

    private static async Task<string> PageAsync(HttpResponseMessage response) => WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync());

    private static async Task<JsonElement> ProblemAsync(Admin admin, Admin.RealmRef realm, object body, string acceptLanguage)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{realm.Path}/users") { Content = JsonContent.Create(body) };
        request.Headers.AcceptLanguage.ParseAdd(acceptLanguage);
        return await OidcClient.JsonAsync(await admin.Http.SendAsync(request), HttpStatusCode.BadRequest);
    }

    private async Task<(Admin Admin, Admin.RealmRef Realm, OidcClient.AuthorizeParameters P)> SetupAsync(object settings)
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync(settings);
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        return (admin, realm, new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect));
    }
}
