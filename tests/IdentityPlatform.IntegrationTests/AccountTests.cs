using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using IdentityPlatform.Directory.Domain;

namespace IdentityPlatform.IntegrationTests;

[Collection(PlatformCollection.Name)]
public class AccountTests(PlatformFactory factory)
{
    private const string Redirect = "https://app.test/callback";
    private const string Password = "Correct-Horse-Battery-1";

    [Fact]
    public async Task Only_user_tokens_with_the_account_audience_are_accepted()
    {
        var (admin, realm) = await SetupAsync();
        await admin.CreateUserAsync(realm, "amy", Password);
        await admin.CreateSpaClientAsync(realm, "other-spa", Redirect);

        var other = new OidcClient.AuthorizeParameters(realm.TenantSlug, realm.RealmSlug, "other-spa", Redirect);
        var (_, otherToken) = await SignInAsync(other, "amy");
        Assert.Equal(HttpStatusCode.Unauthorized, (await Account(otherToken).GetAsync(Path(realm))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Account(null).GetAsync(Path(realm))).StatusCode);

        // A token from another realm with the same audience is refused too.
        var (admin2, realm2) = await SetupAsync();
        await admin2.CreateUserAsync(realm2, "amy", Password);
        var (_, foreign) = await SignInAsync(Console(realm2), "amy");
        Assert.Equal(HttpStatusCode.Unauthorized, (await Account(foreign).GetAsync(Path(realm))).StatusCode);
    }

    [Fact]
    public async Task User_reads_and_updates_their_profile_and_a_new_email_is_unverified()
    {
        var (admin, realm) = await SetupAsync();
        await admin.CreateUserAsync(realm, "bob", Password, "bob@example.test");
        var (_, token) = await SignInAsync(Console(realm), "bob");
        var http = Account(token);

        var profile = await OidcClient.JsonAsync(await http.GetAsync(Path(realm)));
        Assert.Equal("bob", profile.GetProperty("username").GetString());
        Assert.True(profile.GetProperty("emailVerified").GetBoolean());

        var updated = await OidcClient.JsonAsync(await http.PutAsJsonAsync(Path(realm), new { firstName = "Robert", email = "robert@example.test" }));
        Assert.Equal("Robert", updated.GetProperty("firstName").GetString());
        Assert.Equal("User", updated.GetProperty("lastName").GetString());
        Assert.Equal("robert@example.test", updated.GetProperty("email").GetString());
        Assert.False(updated.GetProperty("emailVerified").GetBoolean());

        Assert.Equal(HttpStatusCode.BadRequest, (await http.PutAsJsonAsync(Path(realm), new { email = "not-an-email" })).StatusCode);
    }

    [Fact]
    public async Task Changing_the_password_needs_the_current_one_and_signs_out_other_sessions()
    {
        var (admin, realm) = await SetupAsync();
        await admin.CreateUserAsync(realm, "cat", Password);
        var (_, token) = await SignInAsync(Console(realm), "cat");
        var (otherBrowser, otherToken) = await SignInAsync(Console(realm), "cat");
        var http = Account(token);

        var wrong = await http.PostAsJsonAsync($"{Path(realm)}/password", new { currentPassword = "nope-nope-nope", newPassword = "Another-Long-Pass-2" });
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        var weak = await http.PostAsJsonAsync($"{Path(realm)}/password", new { currentPassword = Password, newPassword = "short" });
        Assert.Equal(HttpStatusCode.BadRequest, weak.StatusCode);

        var ok = await http.PostAsJsonAsync($"{Path(realm)}/password", new { currentPassword = Password, newPassword = "Another-Long-Pass-2" });
        Assert.Equal(HttpStatusCode.NoContent, ok.StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync(Path(realm))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Account(otherToken).GetAsync(Path(realm))).StatusCode);
        otherBrowser.Dispose();

        await SignInAsync(Console(realm), "cat", "Another-Long-Pass-2");
    }

    [Fact]
    public async Task User_lists_and_revokes_their_own_sessions_only()
    {
        var (admin, realm) = await SetupAsync();
        await admin.CreateUserAsync(realm, "dan", Password);
        await admin.CreateUserAsync(realm, "eve", Password);
        var (_, token) = await SignInAsync(Console(realm), "dan");
        var (_, second) = await SignInAsync(Console(realm), "dan");
        var (_, eveToken) = await SignInAsync(Console(realm), "eve");
        var http = Account(token);

        var sessions = (await OidcClient.JsonAsync(await http.GetAsync($"{Path(realm)}/sessions"))).EnumerateArray().ToList();
        Assert.Equal(2, sessions.Count);
        Assert.Single(sessions, s => s.GetProperty("current").GetBoolean());
        var otherId = sessions.Single(s => !s.GetProperty("current").GetBoolean()).GetProperty("id").GetGuid();

        var eveSession = (await OidcClient.JsonAsync(await Account(eveToken).GetAsync($"{Path(realm)}/sessions"))).EnumerateArray().Single().GetProperty("id").GetGuid();
        Assert.Equal(HttpStatusCode.NotFound, (await http.DeleteAsync($"{Path(realm)}/sessions/{eveSession}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await Account(eveToken).GetAsync(Path(realm))).StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await http.DeleteAsync($"{Path(realm)}/sessions/{otherId}")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Account(second).GetAsync(Path(realm))).StatusCode);

        var (_, third) = await SignInAsync(Console(realm), "dan");
        var revoked = await OidcClient.JsonAsync(await http.DeleteAsync($"{Path(realm)}/sessions"));
        Assert.Equal(1, revoked.GetProperty("revoked").GetInt32());
        Assert.Equal(HttpStatusCode.Unauthorized, (await Account(third).GetAsync(Path(realm))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await http.GetAsync(Path(realm))).StatusCode);
    }

    [Fact]
    public async Task User_sets_up_and_removes_an_authenticator_with_a_setup_token_bound_to_them()
    {
        var (admin, realm) = await SetupAsync();
        await admin.CreateUserAsync(realm, "fay", Password);
        await admin.CreateUserAsync(realm, "gus", Password);
        var (_, token) = await SignInAsync(Console(realm), "fay");
        var (_, gusToken) = await SignInAsync(Console(realm), "gus");
        var http = Account(token);

        var before = await OidcClient.JsonAsync(await http.GetAsync($"{Path(realm)}/credentials"));
        Assert.False(before.GetProperty("otp").GetProperty("configured").GetBoolean());

        var setup = await OidcClient.JsonAsync(await http.PostAsync($"{Path(realm)}/credentials/otp/setup", null));
        Assert.StartsWith("data:image/svg+xml;base64,", setup.GetProperty("qrCode").GetString(), StringComparison.Ordinal);
        Assert.StartsWith("otpauth://totp/", setup.GetProperty("otpauthUri").GetString(), StringComparison.Ordinal);
        var secret = Totp.FromBase32(setup.GetProperty("secret").GetString()!)!;
        var setupToken = setup.GetProperty("setupToken").GetString();
        var code = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow));

        // gus cannot use fay's setup (and so cannot plant her secret on his account or the reverse).
        var stolen = await Account(gusToken).PostAsJsonAsync($"{Path(realm)}/credentials/otp", new { setupToken, code });
        Assert.Equal(HttpStatusCode.BadRequest, stolen.StatusCode);
        var wrong = await http.PostAsJsonAsync($"{Path(realm)}/credentials/otp", new { setupToken, code = "000000" });
        Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);

        Assert.Equal(HttpStatusCode.NoContent, (await http.PostAsJsonAsync($"{Path(realm)}/credentials/otp", new { setupToken, code })).StatusCode);
        var after = await OidcClient.JsonAsync(await http.GetAsync($"{Path(realm)}/credentials"));
        Assert.True(after.GetProperty("otp").GetProperty("configured").GetBoolean());

        Assert.Equal(HttpStatusCode.NoContent, (await http.DeleteAsync($"{Path(realm)}/credentials/otp")).StatusCode);
        var removed = await OidcClient.JsonAsync(await http.GetAsync($"{Path(realm)}/credentials"));
        Assert.False(removed.GetProperty("otp").GetProperty("configured").GetBoolean());
        Assert.Equal(HttpStatusCode.NotFound, (await http.DeleteAsync($"{Path(realm)}/credentials/passkeys/{Guid.NewGuid()}")).StatusCode);
    }

    [Fact]
    public async Task Preflight_allows_the_console_origin_with_put_and_delete()
    {
        var (_, realm) = await SetupAsync();
        using var request = new HttpRequestMessage(HttpMethod.Options, $"{Path(realm)}/sessions");
        request.Headers.Add("Origin", "https://app.test");
        request.Headers.Add("Access-Control-Request-Method", "DELETE");
        var response = await factory.CreateClient().SendAsync(request);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Equal("https://app.test", response.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.Contains("DELETE", response.Headers.GetValues("Access-Control-Allow-Methods").Single(), StringComparison.Ordinal);
    }

    private async Task<(Admin Admin, Admin.RealmRef Realm)> SetupAsync()
    {
        var admin = await Admin.CreateAsync(factory);
        var realm = await admin.CreateRealmAsync();
        await admin.CreateSpaClientAsync(realm, "account-console", Redirect, ["account"]);
        return (admin, realm);
    }

    private static OidcClient.AuthorizeParameters Console(Admin.RealmRef realm) =>
        new(realm.TenantSlug, realm.RealmSlug, "account-console", Redirect);

    private static string Path(Admin.RealmRef realm) => $"/tenants/{realm.TenantSlug}/realms/{realm.RealmSlug}/account";

    private async Task<(HttpClient Browser, string AccessToken)> SignInAsync(OidcClient.AuthorizeParameters p, string username, string password = Password)
    {
        var browser = factory.Browser();
        var code = OidcClient.CodeFrom(await OidcClient.SubmitLoginAsync(browser, p, username, password), p);
        var tokens = await OidcClient.JsonAsync(await OidcClient.ExchangeCodeAsync(browser, p, code));
        return (browser, tokens.GetProperty("access_token").GetString()!);
    }

    private HttpClient Account(string? token)
    {
        var client = factory.CreateClient();
        if (token is not null)
        {
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return client;
    }
}
