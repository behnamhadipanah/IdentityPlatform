using System.Text;
using System.Text.Encodings.Web;

namespace IdentityPlatform.Protocol.Application;

/// <summary>
/// Minimal server-rendered pages for the hosted login. The Angular Login UI will replace the visuals later;
/// the security behaviour (CSRF token, no third-party resources, framing denied) stays here.
/// </summary>
public static class LoginPages
{
    private const string Style = """
        body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f4f5f7;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center;color:#1f2328}
        main{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.12);width:100%;max-width:360px}
        h1{font-size:1.25rem;margin:0 0 .25rem}p.sub{color:#59636e;margin:0 0 1.5rem;font-size:.9rem}
        label{display:block;font-size:.85rem;margin:.75rem 0 .25rem}input[type=text],input[type=password],input[type=email]{width:100%;box-sizing:border-box;padding:.6rem;border:1px solid #d1d9e0;border-radius:6px;font-size:1rem}
        button{margin-top:1.25rem;width:100%;padding:.7rem;border:0;border-radius:6px;background:#1f6feb;color:#fff;font-size:1rem;cursor:pointer}
        p.alt{text-align:center;font-size:.9rem;margin:1rem 0 0}a{color:#1f6feb}
        .error{background:#ffebe9;color:#82071e;padding:.6rem;border-radius:6px;font-size:.9rem;margin-bottom:.5rem}
        """;

    public static string Login(
        string realmName, string actionPath, IReadOnlyDictionary<string, string?> parameters, string antiforgeryField, string antiforgeryToken,
        string? username, string? error, string? registerUrl = null)
    {
        var e = HtmlEncoder.Default;
        var hidden = HiddenParameters(parameters);
        var errorHtml = ErrorHtml(error);
        var register = registerUrl is null ? string.Empty : $"<p class=\"alt\">New here? <a href=\"{e.Encode(registerUrl)}\">Create an account</a></p>";
        return Page($"Sign in to {realmName}", $"""
            <h1>Sign in</h1><p class="sub">{e.Encode(realmName)}</p>
            {errorHtml}
            <form method="post" action="{e.Encode(actionPath)}" autocomplete="on">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              {hidden}
              <label for="username">Username or email</label>
              <input id="username" name="username" type="text" autocomplete="username" required autofocus value="{e.Encode(username ?? string.Empty)}">
              <label for="password">Password</label>
              <input id="password" name="password" type="password" autocomplete="current-password" required>
              <button type="submit">Sign in</button>
            </form>
            {register}
            """);
    }

    public sealed record RegistrationValues(string? Username, string? Email, string? FirstName, string? LastName);

    public static string Register(
        string realmName, string actionPath, IReadOnlyDictionary<string, string?> parameters, string antiforgeryField, string antiforgeryToken,
        RegistrationValues values, string? error, string loginUrl, int passwordMinLength)
    {
        var e = HtmlEncoder.Default;
        return Page($"Create an account for {realmName}", $"""
            <h1>Create an account</h1><p class="sub">{e.Encode(realmName)}</p>
            {ErrorHtml(error)}
            <form method="post" action="{e.Encode(actionPath)}" autocomplete="on">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              {HiddenParameters(parameters)}
              <label for="firstName">First name</label>
              <input id="firstName" name="firstName" type="text" autocomplete="given-name" maxlength="100" value="{e.Encode(values.FirstName ?? string.Empty)}">
              <label for="lastName">Last name</label>
              <input id="lastName" name="lastName" type="text" autocomplete="family-name" maxlength="100" value="{e.Encode(values.LastName ?? string.Empty)}">
              <label for="email">Email</label>
              <input id="email" name="email" type="email" autocomplete="email" required maxlength="254" value="{e.Encode(values.Email ?? string.Empty)}">
              <label for="username">Username</label>
              <input id="username" name="username" type="text" autocomplete="username" required maxlength="100" value="{e.Encode(values.Username ?? string.Empty)}">
              <label for="password">Password (at least {passwordMinLength} characters)</label>
              <input id="password" name="password" type="password" autocomplete="new-password" required minlength="{passwordMinLength}">
              <label for="confirmPassword">Confirm password</label>
              <input id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" required>
              <button type="submit">Create account</button>
            </form>
            <p class="alt">Already have an account? <a href="{e.Encode(loginUrl)}">Sign in</a></p>
            """);
    }

    /// <summary>A message page with one link, for example "Continue to sign in".</summary>
    public static string MessageWithLink(string title, string message, string linkText, string linkUrl)
    {
        var e = HtmlEncoder.Default;
        return Page(title, $"<h1>{e.Encode(title)}</h1><p class=\"sub\">{e.Encode(message)}</p><p class=\"alt\"><a href=\"{e.Encode(linkUrl)}\">{e.Encode(linkText)}</a></p>");
    }

    private static string HiddenParameters(IReadOnlyDictionary<string, string?> parameters)
    {
        var e = HtmlEncoder.Default;
        var hidden = new StringBuilder();
        foreach (var name in AuthorizationRequestValidator.ForwardedParameters)
        {
            if (parameters.TryGetValue(name, out var value) && !string.IsNullOrEmpty(value))
            {
                hidden.Append(System.Globalization.CultureInfo.InvariantCulture, $"<input type=\"hidden\" name=\"{e.Encode(name)}\" value=\"{e.Encode(value)}\">");
            }
        }

        return hidden.ToString();
    }

    private static string ErrorHtml(string? error) =>
        error is null ? string.Empty : $"<div class=\"error\" role=\"alert\">{HtmlEncoder.Default.Encode(error)}</div>";

    public static string Message(string title, string message) =>
        Page(title, $"<h1>{HtmlEncoder.Default.Encode(title)}</h1><p class=\"sub\">{HtmlEncoder.Default.Encode(message)}</p>");

    public static string ConfirmLogout(string actionPath, string antiforgeryField, string antiforgeryToken)
    {
        var e = HtmlEncoder.Default;
        return Page("Sign out", $"""
            <h1>Sign out?</h1><p class="sub">You will be signed out of all applications that use this sign-in.</p>
            <form method="post" action="{e.Encode(actionPath)}">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              <input type="hidden" name="confirm" value="true">
              <button type="submit">Sign out</button>
            </form>
            """);
    }

    private static string Page(string title, string body) => $"""
        <!DOCTYPE html>
        <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <meta name="referrer" content="no-referrer"><title>{HtmlEncoder.Default.Encode(title)}</title><style>{Style}</style></head>
        <body><main>{body}</main></body></html>
        """;
}
