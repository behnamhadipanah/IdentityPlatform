using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using IdentityPlatform.Protocol.Application;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace IdentityPlatform.IntegrationTests;

/// <summary>Drives the hosted login and token endpoints the way a browser + SPA would.</summary>
public static partial class OidcClient
{
    [GeneratedRegex("name=\"__RequestVerificationToken\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryPattern();

    public static string Base(string tenant, string realm) => $"/tenants/{tenant}/realms/{realm}/protocol/openid-connect";

    public sealed record AuthorizeParameters(string Tenant, string Realm, string ClientId, string RedirectUri, string Scope = "openid profile email")
    {
        public string Verifier { get; } = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(48));
        public string State { get; } = Guid.NewGuid().ToString("N");
        public string Nonce { get; } = Guid.NewGuid().ToString("N");

        public Dictionary<string, string?> Query(string? prompt = null) => new()
        {
            ["response_type"] = "code",
            ["client_id"] = ClientId,
            ["redirect_uri"] = RedirectUri,
            ["scope"] = Scope,
            ["state"] = State,
            ["nonce"] = Nonce,
            ["code_challenge"] = Pkce.ComputeChallenge(Verifier),
            ["code_challenge_method"] = "S256",
            ["prompt"] = prompt,
        };
    }

    public static Task<HttpResponseMessage> AuthorizeAsync(HttpClient browser, AuthorizeParameters p, string? prompt = null) =>
        browser.GetAsync(QueryHelpers.AddQueryString($"{Base(p.Tenant, p.Realm)}/auth", p.Query(prompt).Where(q => q.Value is not null)));

    /// <summary>Submits the login form. Returns the raw response (302 on success, 400 with the form on failure).</summary>
    public static async Task<HttpResponseMessage> SubmitLoginAsync(HttpClient browser, AuthorizeParameters p, string username, string password)
    {
        var page = await AuthorizeAsync(browser, p);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var html = await page.Content.ReadAsStringAsync();
        var token = WebUtility.HtmlDecode(AntiforgeryPattern().Match(html).Groups[1].Value);
        Assert.False(string.IsNullOrEmpty(token), "login page has no antiforgery token");

        var form = p.Query().Where(q => q.Value is not null).ToDictionary(q => q.Key, q => q.Value!);
        form["__RequestVerificationToken"] = token;
        form["username"] = username;
        form["password"] = password;
        return await browser.PostAsync($"{Base(p.Tenant, p.Realm)}/auth", new FormUrlEncodedContent(form));
    }

    public static string CodeFrom(HttpResponseMessage redirect, AuthorizeParameters p)
    {
        Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
        var location = redirect.Headers.Location!.ToString();
        Assert.StartsWith(p.RedirectUri + "?", location, StringComparison.Ordinal);
        var query = QueryHelpers.ParseQuery(new Uri(location).Query);
        Assert.Equal(p.State, query["state"].ToString());
        Assert.Equal($"http://localhost/tenants/{p.Tenant}/realms/{p.Realm}", query["iss"].ToString());
        return query["code"].ToString();
    }

    public static Task<HttpResponseMessage> ExchangeCodeAsync(HttpClient client, AuthorizeParameters p, string code, string? verifier = null) =>
        client.PostAsync($"{Base(p.Tenant, p.Realm)}/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = p.RedirectUri,
            ["code_verifier"] = verifier ?? p.Verifier,
            ["client_id"] = p.ClientId,
        }));

    public static Task<HttpResponseMessage> RefreshAsync(HttpClient client, string tenant, string realm, string clientId, string refreshToken) =>
        client.PostAsync($"{Base(tenant, realm)}/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"] = clientId,
        }));

    public static async Task<string> ClientCredentialsAsync(HttpClient client, string tenant, string realm, string clientId, string secret, string? scope = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{Base(tenant, realm)}/token");
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{clientId}:{secret}")));
        var form = new Dictionary<string, string> { ["grant_type"] = "client_credentials" };
        if (scope is not null)
        {
            form["scope"] = scope;
        }

        request.Content = new FormUrlEncodedContent(form);
        var response = await client.SendAsync(request);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_token").GetString()!;
    }

    public static async Task<JsonElement> JsonAsync(HttpResponseMessage response, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(expected == response.StatusCode, $"Expected {expected} but got {(int)response.StatusCode}: {body}");
        return JsonSerializer.Deserialize<JsonElement>(body);
    }

    public static JsonWebToken Decode(string jwt) => new(jwt);
}
