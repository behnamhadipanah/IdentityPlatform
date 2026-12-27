using System.Text.Json.Nodes;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Protocol.Api;

/// <summary>
/// Where the themeable Angular login app is served. When <see cref="Path"/> is set, browsers that would get a hosted
/// login page (sign-in, registration, forgot/reset password) are sent to the app instead, which drives the same
/// endpoints in JSON mode. The app must be served on the issuer's origin: the SSO cookie, antiforgery cookie and
/// passkeys (WebAuthn relying party) only work there.
/// </summary>
public sealed class LoginUiOptions
{
    public const string Section = "LoginUi";

    /// <summary>Path of the login app on the issuer's origin, e.g. "/login". Empty keeps the built-in pages.</summary>
    public string? Path { get; set; }

    /// <summary>Folder with the built app (dist/login/browser). When set, the API serves it at <see cref="Path"/>.</summary>
    public string? RootPath { get; set; }

    public string? NormalizedPath => string.IsNullOrWhiteSpace(Path) ? null : "/" + Path.Trim().Trim('/');
}

/// <summary>
/// JSON mode of the hosted login. A request with the header <c>X-IdentityPlatform-Login: json</c> gets the step it is
/// on (login, otp, otp-setup, register, forgot-password, reset-password, message, redirect) as JSON instead of an
/// HTML page, with a fresh antiforgery token for the next form post. Everything else (validation, lockout, tickets,
/// sessions) is the same code path as the HTML pages. The custom header also keeps other origins out: it needs a CORS
/// preflight, which only allows <c>Authorization</c> and <c>Content-Type</c>.
/// </summary>
internal static partial class OidcEndpoints
{
    public const string LoginUiHeader = "X-IdentityPlatform-Login";

    private static readonly Dictionary<string, string> LoginUiPages = new(StringComparer.Ordinal)
    {
        [$"{Oidc}/auth"] = "",
        [$"{Oidc}/registrations"] = "register",
        [$"{Oidc}/forgot-password"] = "forgot-password",
        [$"{Oidc}/reset-password"] = "reset-password",
    };

    private static bool WantsJson(HttpContext http) =>
        string.Equals(http.Request.Headers[LoginUiHeader].ToString(), "json", StringComparison.OrdinalIgnoreCase);

    /// <summary>A hosted login page, or its JSON description in JSON mode.</summary>
    private static IResult View(HttpContext http, string html, Func<JsonObject> json, int status)
    {
        if (!WantsJson(http))
        {
            return Html(html, status);
        }

        var body = json();
        var tokens = http.RequestServices.GetRequiredService<IAntiforgery>().GetAndStoreTokens(http);
        body["antiforgery"] = new JsonObject { ["field"] = tokens.FormFieldName, ["token"] = tokens.RequestToken };
        if (http.Items.TryGetValue(typeof(RealmDescriptor), out var item) && item is RealmDescriptor realm)
        {
            body["realm"] = new JsonObject { ["name"] = realm.DisplayName, ["issuer"] = realm.Issuer };
        }

        NoStore(http);
        return Results.Json(body, statusCode: status);
    }

    private static IResult MessageView(HttpContext http, string title, string message, int status, string? linkText = null, string? linkUrl = null)
    {
        title = UiText.T(title);
        message = UiText.T(message);
        linkText = UiText.T(linkText);
        return View(
            http,
            linkText is null || linkUrl is null ? LoginPages.Message(title, message) : LoginPages.MessageWithLink(title, message, linkText, linkUrl),
            () => new JsonObject
            {
                ["step"] = "message",
                ["title"] = title,
                ["message"] = message,
                ["link"] = linkText is null || linkUrl is null ? null : new JsonObject { ["text"] = linkText, ["url"] = linkUrl },
            },
            status);
    }

    private static JsonObject? PasskeyJson(PasskeyPrompt? prompt) => prompt is null ? null : new JsonObject
    {
        ["state"] = prompt.State,
        ["ceremony"] = prompt.Ceremony,
        ["label"] = prompt.Label,
        ["options"] = JsonNode.Parse(prompt.OptionsJson),
    };

    private static bool IsLoginPage(HttpContext http, RealmDescriptor realm) => IsLoginPage(http, realm, out _);

    private static bool IsLoginPage(HttpContext http, RealmDescriptor realm, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? page)
    {
        var issuerPath = new Uri(realm.Issuer).AbsolutePath;
        var path = http.Request.Path.Value ?? string.Empty;
        page = null;
        return path.StartsWith(issuerPath, StringComparison.Ordinal) && LoginUiPages.TryGetValue(path[issuerPath.Length..], out page);
    }

    /// <summary>
    /// Runs after every realm endpoint. In JSON mode a redirect (to the client, or between login pages) becomes
    /// <c>{ step: "redirect", location }</c> so the app can navigate. With the login app configured, a browser that
    /// would get a hosted login page is sent to the app with the same query.
    /// </summary>
    private static IResult? AdaptLoginResult(HttpContext http, RealmDescriptor realm, object? result)
    {
        if (WantsJson(http))
        {
            return result is RedirectHttpResult redirect
                ? Results.Json(new JsonObject { ["step"] = "redirect", ["location"] = redirect.Url })
                : null;
        }

        if (!HttpMethods.IsGet(http.Request.Method) || result is not ContentHttpResult { ContentType: { } type } || !type.StartsWith("text/html", StringComparison.Ordinal))
        {
            return null;
        }

        var loginPath = http.RequestServices.GetRequiredService<IOptions<LoginUiOptions>>().Value.NormalizedPath;
        if (loginPath is null || !IsLoginPage(http, realm, out var page))
        {
            return null;
        }

        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(http.Request.QueryString.Value)
            .Where(q => q.Key is not "tenant" and not "realm")
            .Select(q => new KeyValuePair<string, string?>(q.Key, q.Value.ToString()))
            .Prepend(new KeyValuePair<string, string?>("realm", realm.RealmSlug))
            .Prepend(new KeyValuePair<string, string?>("tenant", realm.TenantSlug));
        var target = page.Length == 0 ? $"{loginPath}/" : $"{loginPath}/{page}";
        return Results.Redirect(Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(target, query));
    }
}
