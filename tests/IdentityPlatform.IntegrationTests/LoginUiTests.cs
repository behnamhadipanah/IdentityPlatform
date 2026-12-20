using System.Net;
using System.Text.Json;
using IdentityPlatform.Directory.Domain;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

/// <summary>The hosted login in JSON mode (driven by the Angular login app) and serving that app.</summary>
[Collection(PlatformCollection.Name)]
public class LoginUiTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [Fact]
    public async Task Json_mode_walks_password_sign_in_and_returns_the_client_redirect()
    {
        var (admin, realm, p) = await SetupAsync(new { registrationAllowed = true, resetPasswordAllowed = true });
        await admin.CreateUserAsync(realm, "lena", Password);
        var browser = Json(factory.Browser());

        var login = await StepAsync(await browser.GetAsync(AuthUrl(p)));
        Assert.Equal("login", login.GetProperty("step").GetString());
        Assert.True(login.GetProperty("registrationAllowed").GetBoolean());
        Assert.True(login.GetProperty("resetPasswordAllowed").GetBoolean());
        Assert.Equal("Main", login.GetProperty("realm").GetProperty("name").GetString());

        var wrong = await browser.PostAsync(Endpoint(p, "auth"), Form(p, login, ("username", "lena"), ("password", "nope-nope-nope")));
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        var retry = await StepAsync(wrong);
        Assert.Equal("Invalid username or password.", retry.GetProperty("error").GetString());
        Assert.Equal("lena", retry.GetProperty("username").GetString());

        var done = await StepAsync(await browser.PostAsync(Endpoint(p, "auth"), Form(p, retry, ("username", "lena"), ("password", Password))));
        Assert.Equal("redirect", done.GetProperty("step").GetString());
        var location = done.GetProperty("location").GetString()!;
        Assert.StartsWith(Redirect + "?", location, StringComparison.Ordinal);
        Assert.Equal(p.State, QueryHelpers.ParseQuery(new Uri(location).Query)["state"].ToString());

        // The SSO session now answers the next authorization request without a form.
        var again = await StepAsync(await browser.GetAsync(AuthUrl(p)));
        Assert.Equal("redirect", again.GetProperty("step").GetString());
    }

    [Fact]
    public async Task Json_mode_describes_two_step_set_up_and_accepts_the_code()
    {
        var (admin, realm, p) = await SetupAsync(new { requireMfa = true });
        await admin.CreateUserAsync(realm, "milo", Password);
        var browser = Json(factory.Browser());
        var login = await StepAsync(await browser.GetAsync(AuthUrl(p)));

        var setup = await StepAsync(await browser.PostAsync(Endpoint(p, "auth"), Form(p, login, ("username", "milo"), ("password", Password))));
        Assert.Equal("otp-setup", setup.GetProperty("step").GetString());
        Assert.StartsWith("data:image/svg+xml;base64,", setup.GetProperty("qrCode").GetString(), StringComparison.Ordinal);
        var secret = Totp.FromBase32(setup.GetProperty("secret").GetString()!)!;
        var ticket = setup.GetProperty("loginTicket").GetString()!;

        var code = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow));
        var done = await StepAsync(await browser.PostAsync(Endpoint(p, "auth"), Form(p, setup, ("login_ticket", ticket), ("otp", code))));
        Assert.Equal("redirect", done.GetProperty("step").GetString());
        Assert.StartsWith(Redirect + "?", done.GetProperty("location").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Json_mode_covers_registration_and_forgot_password_and_messages()
    {
        var (_, _, p) = await SetupAsync(new { registrationAllowed = true, resetPasswordAllowed = true });
        var browser = Json(factory.Browser());

        var register = await StepAsync(await browser.GetAsync(QueryHelpers.AddQueryString(Endpoint(p, "registrations"), Query(p))));
        Assert.Equal("register", register.GetProperty("step").GetString());
        Assert.True(register.GetProperty("passwordMinLength").GetInt32() > 0);
        var mismatch = await StepAsync(await browser.PostAsync(Endpoint(p, "registrations"), Form(p, register,
            ("username", "nina"), ("email", "nina@example.test"), ("password", Password), ("confirmPassword", Password + "x"))));
        Assert.Equal("The passwords do not match.", mismatch.GetProperty("error").GetString());
        Assert.Equal("nina", mismatch.GetProperty("values").GetProperty("username").GetString());
        var created = await StepAsync(await browser.PostAsync(Endpoint(p, "registrations"), Form(p, mismatch,
            ("username", "nina"), ("email", "nina@example.test"), ("password", Password), ("confirmPassword", Password))));
        Assert.Equal("redirect", created.GetProperty("step").GetString());

        var forgot = await StepAsync(await Json(factory.Browser()).GetAsync(QueryHelpers.AddQueryString(Endpoint(p, "forgot-password"), Query(p))));
        Assert.Equal("forgot-password", forgot.GetProperty("step").GetString());

        var badLink = await StepAsync(await Json(factory.Browser()).GetAsync(Endpoint(p, "reset-password") + "?token=nope"));
        Assert.Equal("message", badLink.GetProperty("step").GetString());
        Assert.Equal("Link not valid", badLink.GetProperty("title").GetString());
    }

    [Fact]
    public async Task Json_posts_still_need_the_antiforgery_token()
    {
        var (admin, realm, p) = await SetupAsync(new { });
        await admin.CreateUserAsync(realm, "omar", Password);
        var browser = Json(factory.Browser());
        await browser.GetAsync(AuthUrl(p));
        var form = Query(p).ToDictionary(q => q.Key, q => q.Value!);
        form["username"] = "omar";
        form["password"] = Password;
        var response = await browser.PostAsync(Endpoint(p, "auth"), new FormUrlEncodedContent(form));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("message", (await StepAsync(response)).GetProperty("step").GetString());
    }

    [Fact]
    public async Task With_a_login_app_browsers_are_sent_to_it_and_it_is_served_with_a_strict_csp()
    {
        var root = System.IO.Directory.CreateTempSubdirectory("login-ui");
        await File.WriteAllTextAsync(Path.Combine(root.FullName, "index.html"), "<!doctype html><title>login app</title>");
        await File.WriteAllTextAsync(Path.Combine(root.FullName, "main.js"), "console.log(1)");
        await using var withApp = factory.WithWebHostBuilder(b =>
        {
            b.UseSetting("LoginUi:Path", "/login");
            b.UseSetting("LoginUi:RootPath", root.FullName);
        });
        var (_, _, p) = await SetupAsync(new { registrationAllowed = true });
        var browser = withApp.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = true });

        var auth = await browser.GetAsync(AuthUrl(p));
        Assert.Equal(HttpStatusCode.Redirect, auth.StatusCode);
        var target = auth.Headers.Location!.ToString();
        Assert.StartsWith($"/login/?tenant={p.Tenant}&realm={p.Realm}&", target, StringComparison.Ordinal);
        Assert.Contains("client_id=spa", target, StringComparison.Ordinal);
        Assert.Contains("code_challenge=", target, StringComparison.Ordinal);

        var register = await browser.GetAsync(QueryHelpers.AddQueryString(Endpoint(p, "registrations"), Query(p)));
        Assert.StartsWith($"/login/register?tenant={p.Tenant}", register.Headers.Location!.ToString(), StringComparison.Ordinal);

        // Errors that end at the client are still plain redirects to the client.
        var none = await browser.GetAsync(AuthUrl(p, "none"));
        Assert.StartsWith(Redirect, none.Headers.Location!.ToString(), StringComparison.Ordinal);

        var page = await browser.GetAsync(target);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("login app", await page.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        var csp = page.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Contains("script-src 'self'", csp, StringComparison.Ordinal);
        Assert.Contains("connect-src 'self'", csp, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/login/forgot-password?tenant=x")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/login/main.js")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync("/login/missing.js")).StatusCode);
    }

    private async Task<(Admin Admin, Admin.RealmRef Realm, OidcClient.AuthorizeParameters P)> SetupAsync(object settings)
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync(settings);
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        return (admin, realm, new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect));
    }

    private static HttpClient Json(HttpClient browser)
    {
        browser.DefaultRequestHeaders.Add("X-IdentityPlatform-Login", "json");
        return browser;
    }

    private static IEnumerable<KeyValuePair<string, string?>> Query(OidcClient.AuthorizeParameters p, string? prompt = null) =>
        p.Query(prompt).Where(q => q.Value is not null);

    private static string AuthUrl(OidcClient.AuthorizeParameters p, string? prompt = null) =>
        QueryHelpers.AddQueryString(Endpoint(p, "auth"), Query(p, prompt));

    private static string Endpoint(OidcClient.AuthorizeParameters p, string name) => $"{OidcClient.Base(p.Tenant, p.Realm)}/{name}";

    private static FormUrlEncodedContent Form(OidcClient.AuthorizeParameters p, JsonElement step, params (string Name, string Value)[] fields)
    {
        var form = Query(p).ToDictionary(q => q.Key, q => q.Value!);
        var antiforgery = step.GetProperty("antiforgery");
        form[antiforgery.GetProperty("field").GetString()!] = antiforgery.GetProperty("token").GetString()!;
        foreach (var (name, value) in fields)
        {
            form[name] = value;
        }

        return new FormUrlEncodedContent(form);
    }

    private static async Task<JsonElement> StepAsync(HttpResponseMessage response)
    {
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        return JsonDocument.Parse(await response.Content.ReadAsStringAsync()).RootElement.Clone();
    }
}
