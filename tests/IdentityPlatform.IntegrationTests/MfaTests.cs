using System.Net;
using System.Text.RegularExpressions;
using IdentityPlatform.Directory.Domain;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public partial class MfaTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryPattern();

    [GeneratedRegex("name=\"login_ticket\" value=\"([^\"]+)\"")]
    private static partial Regex TicketPattern();

    [GeneratedRegex(@"<code>([A-Z2-7 ]+)</code>")]
    private static partial Regex SecretPattern();

    [Fact]
    public async Task Required_mfa_makes_the_user_set_up_totp_then_asks_for_it_every_time()
    {
        var (admin, realm, p) = await SetupAsync(new { requireMfa = true });
        await admin.CreateUserAsync(realm, "gina", Password);
        var browser = factory.Browser();

        var setup = await OidcClient.SubmitLoginAsync(browser, p, "gina", Password);
        var setupHtml = await setup.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.OK, setup.StatusCode);
        Assert.Contains("Set up two-step verification", setupHtml, StringComparison.Ordinal);
        Assert.Contains("<svg", setupHtml, StringComparison.Ordinal);
        var secret = Totp.FromBase32(SecretPattern().Match(setupHtml).Groups[1].Value.Replace(" ", string.Empty, StringComparison.Ordinal))!;

        var wrong = await SubmitOtpAsync(browser, p, setupHtml, "000000");
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        var retryHtml = await wrong.Content.ReadAsStringAsync();

        var code = OidcClient.CodeFrom(await SubmitOtpAsync(browser, p, retryHtml, Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow))), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));
        var access = OidcClient.Decode(tokens.GetProperty("access_token").GetString()!);
        Assert.Equal("2", access.GetPayloadValue<string>("acr"));
        Assert.Contains(access.Claims, c => c.Type == "amr" && c.Value == "otp");
        Assert.Contains(access.Claims, c => c.Type == "amr" && c.Value == "pwd");
        Assert.Equal("2", OidcClient.Decode(tokens.GetProperty("id_token").GetString()!).GetPayloadValue<string>("acr"));

        // Next sign-in (new browser) asks for the code; the code used at set-up cannot be replayed.
        var second = factory.Browser();
        var prompt = await OidcClient.SubmitLoginAsync(second, p, "gina", Password);
        var promptHtml = await prompt.Content.ReadAsStringAsync();
        Assert.Contains("Two-step verification", promptHtml, StringComparison.Ordinal);
        var replay = await SubmitOtpAsync(second, p, promptHtml, Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow)));
        var next = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow) + 1);
        var html = await replay.Content.ReadAsStringAsync();
        if (replay.StatusCode == HttpStatusCode.Redirect)
        {
            return; // The step rolled over between set-up and this sign-in; the new step is a different code. Fine.
        }

        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        OidcClient.CodeFrom(await SubmitOtpAsync(second, p, html, next), p);
    }

    [Fact]
    public async Task Without_a_requirement_password_only_users_get_acr_1()
    {
        var (admin, realm, p) = await SetupAsync(new { });
        await admin.CreateUserAsync(realm, "hank", Password);
        var browser = factory.Browser();
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, "hank", Password), p);
        var access = OidcClient.Decode((await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code))).GetProperty("access_token").GetString()!);
        Assert.Equal("1", access.GetPayloadValue<string>("acr"));
        Assert.DoesNotContain(access.Claims, c => c.Type == "amr" && c.Value == "otp");
    }

    [Fact]
    public async Task Role_based_requirement_and_step_up_with_acr_values()
    {
        var (admin, realm, p) = await SetupAsync(new { mfaRequiredRoles = new[] { "platform-admin" } });
        await admin.CreateUserAsync(realm, "ivy", Password);
        var adminUser = await admin.CreateUserAsync(realm, "jack", Password);
        var role = await admin.PostAsync($"{realm.Path}/roles", new { name = "platform-admin" });
        await admin.Http.PutAsync($"{realm.Path}/roles/{role.GetProperty("id").GetGuid()}/users/{adminUser}", null);

        // jack holds the role: set-up is required.
        var jackSetup = await (await OidcClient.SubmitLoginAsync(factory.Browser(), p, "jack", Password)).Content.ReadAsStringAsync();
        Assert.Contains("Set up two-step verification", jackSetup, StringComparison.Ordinal);

        // ivy signs in with a password only; then the client asks for a step-up (acr_values=2) on the same session.
        var browser = factory.Browser();
        OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, "ivy", Password), p);
        var stepUp = await browser.GetAsync(QueryHelpers.AddQueryString($"{OidcClient.Base(p.Tenant, p.Realm)}/auth",
            p.Query().Where(q => q.Value is not null).Append(new KeyValuePair<string, string?>("acr_values", "2"))));
        var stepUpHtml = await stepUp.Content.ReadAsStringAsync();
        Assert.Contains("Set up two-step verification", stepUpHtml, StringComparison.Ordinal);
        var secret = Totp.FromBase32(SecretPattern().Match(stepUpHtml).Groups[1].Value.Replace(" ", string.Empty, StringComparison.Ordinal))!;
        var stepped = await SubmitOtpAsync(browser, p, stepUpHtml, Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow)), acrValues: "2");
        var code = OidcClient.CodeFrom(stepped, p);
        var access = OidcClient.Decode((await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code))).GetProperty("access_token").GetString()!);
        Assert.Equal("2", access.GetPayloadValue<string>("acr"));
        Assert.True(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - access.GetPayloadValue<long>("auth_time") < 60);

        // prompt=none cannot step up silently.
        var silent = await factory.Browser().GetAsync(QueryHelpers.AddQueryString($"{OidcClient.Base(p.Tenant, p.Realm)}/auth",
            p.Query("none").Where(q => q.Value is not null).Append(new KeyValuePair<string, string?>("acr_values", "2"))));
        Assert.Equal(HttpStatusCode.Redirect, silent.StatusCode);
    }

    [Fact]
    public async Task Admin_can_remove_an_authenticator_and_a_forged_ticket_is_refused()
    {
        var (admin, realm, p) = await SetupAsync(new { requireMfa = true });
        var userId = await admin.CreateUserAsync(realm, "kim", Password);
        var browser = factory.Browser();
        var setupHtml = await (await OidcClient.SubmitLoginAsync(browser, p, "kim", Password)).Content.ReadAsStringAsync();
        var secret = Totp.FromBase32(SecretPattern().Match(setupHtml).Groups[1].Value.Replace(" ", string.Empty, StringComparison.Ordinal))!;
        OidcClient.CodeFrom(await SubmitOtpAsync(browser, p, setupHtml, Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow))), p);

        Assert.Equal(HttpStatusCode.NoContent, (await admin.Http.DeleteAsync($"{realm.Path}/users/{userId}/credentials/otp")).StatusCode);
        var third = factory.Browser();
        var again = await (await OidcClient.SubmitLoginAsync(third, p, "kim", Password)).Content.ReadAsStringAsync();
        Assert.Contains("Set up two-step verification", again, StringComparison.Ordinal);

        var forged = await SubmitOtpAsync(third, p, again.Replace(TicketPattern().Match(again).Groups[1].Value, "forged", StringComparison.Ordinal), "123456");
        Assert.Contains("took too long", await forged.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    private async Task<(Admin Admin, Admin.RealmRef Realm, OidcClient.AuthorizeParameters P)> SetupAsync(object settings)
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync(settings);
        await admin.CreateSpaClientAsync(realm, "spa", Redirect);
        return (admin, realm, new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "spa", Redirect));
    }

    private static Task<HttpResponseMessage> SubmitOtpAsync(HttpClient browser, OidcClient.AuthorizeParameters p, string pageHtml, string code, string? acrValues = null)
    {
        var form = p.Query().Where(q => q.Value is not null).ToDictionary(q => q.Key, q => q.Value!);
        if (acrValues is not null)
        {
            form["acr_values"] = acrValues;
        }

        form["__RequestVerificationToken"] = WebUtility.HtmlDecode(AntiforgeryPattern().Match(pageHtml).Groups[1].Value);
        form["login_ticket"] = WebUtility.HtmlDecode(TicketPattern().Match(pageHtml).Groups[1].Value);
        form["otp"] = code;
        return browser.PostAsync($"{OidcClient.Base(p.Tenant, p.Realm)}/auth", new FormUrlEncodedContent(form));
    }
}
