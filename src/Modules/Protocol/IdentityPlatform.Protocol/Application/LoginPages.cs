using System.Text;
using System.Text.Encodings.Web;
using IdentityPlatform.BuildingBlocks;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.Protocol.Application;

/// <summary>
/// Minimal server-rendered pages for the hosted login. The Angular Login UI will replace the visuals later;
/// the security behaviour (CSRF token, no third-party resources, framing denied) stays here.
/// </summary>
/// <summary>
/// A passkey option on a page: the protected ceremony state, the WebAuthn options (JSON, page-safe), which
/// ceremony to run and the button label.
/// </summary>
public sealed record PasskeyPrompt(string State, string OptionsJson, string Ceremony, string Label);

/// <summary>An external identity provider offered on the sign-in page.</summary>
public sealed record LoginProviderLink(string Alias, string DisplayName, string LoginUrl);

public static class LoginPages
{
    private const string Style = """
        body{font-family:system-ui,-apple-system,Segoe UI,Roboto,Tahoma,sans-serif;background:#f4f5f7;margin:0;display:flex;min-height:100vh;align-items:center;justify-content:center;color:#1f2328}
        main{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 1px 3px rgba(0,0,0,.12);width:100%;max-width:360px}
        h1{font-size:1.25rem;margin:0 0 .25rem}p.sub{color:#59636e;margin:0 0 1.5rem;font-size:.9rem}
        label{display:block;font-size:.85rem;margin:.75rem 0 .25rem}input[type=text],input[type=password],input[type=email]{width:100%;box-sizing:border-box;padding:.6rem;border:1px solid #d1d9e0;border-radius:6px;font-size:1rem}
        button{margin-top:1.25rem;width:100%;padding:.7rem;border:0;border-radius:6px;background:#1f6feb;color:#fff;font-size:1rem;cursor:pointer}
        .qr svg{display:block;margin:0 auto;width:200px;height:200px}code{word-break:break-all}
        p.alt{text-align:center;font-size:.9rem;margin:1rem 0 0}a{color:#1f6feb}
        button.secondary{background:#fff;color:#1f6feb;border:1px solid #1f6feb}p.or{text-align:center;color:#59636e;font-size:.85rem;margin:1.25rem 0 0}
        a.button{display:block;box-sizing:border-box;text-align:center;text-decoration:none;margin-top:.75rem;padding:.7rem;border-radius:6px;font-size:1rem}
        a.button.secondary{background:#fff;color:#1f6feb;border:1px solid #1f6feb}
        .info{background:#ddf4ff;color:#0a3069;padding:.6rem;border-radius:6px;font-size:.9rem;margin-bottom:.5rem}
        .error{background:#ffebe9;color:#82071e;padding:.6rem;border-radius:6px;font-size:.9rem;margin-bottom:.5rem}
        [dir=rtl] input:not(#firstName,#lastName),[dir=rtl] code{direction:ltr}
        """;

    public static string Login(
        string realmName, string actionPath, IReadOnlyDictionary<string, string?> parameters, string antiforgeryField, string antiforgeryToken,
        string? username, string? error, string? registerUrl = null, string? forgotPasswordUrl = null, PasskeyPrompt? passkey = null,
        IReadOnlyList<LoginProviderLink>? providers = null, string? info = null)
    {
        var e = HtmlEncoder.Default;
        var hidden = HiddenParameters(parameters);
        var infoHtml = info is null ? string.Empty : $"<div class=\"info\" role=\"status\">{e.Encode(info)}</div>";
        var providerHtml = providers is not { Count: > 0 }
            ? string.Empty
            : $"<p class=\"or\">{e.Encode(UiText.T("Or sign in with"))}</p>" + string.Concat(providers.Select(p =>
                $"<a class=\"button secondary\" href=\"{e.Encode(p.LoginUrl)}\">{e.Encode(p.DisplayName)}</a>"));
        var errorHtml = ErrorHtml(error);
        var forgot = forgotPasswordUrl is null ? string.Empty : $"<p class=\"alt\"><a href=\"{e.Encode(forgotPasswordUrl)}\">{e.Encode(UiText.T("Forgot password?"))}</a></p>";
        var register = registerUrl is null ? string.Empty : $"<p class=\"alt\">{e.Encode(UiText.T("New here?"))} <a href=\"{e.Encode(registerUrl)}\">{e.Encode(UiText.T("Create an account"))}</a></p>";
        return Page(UiText.Format("Sign in to {0}", realmName), $"""
            <h1>{e.Encode(UiText.T("Sign in"))}</h1><p class="sub">{e.Encode(realmName)}</p>
            {infoHtml}
            {errorHtml}
            <form method="post" action="{e.Encode(actionPath)}" autocomplete="on">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              {hidden}
              <label for="username">{e.Encode(UiText.T("Username or email"))}</label>
              <input id="username" name="username" type="text" autocomplete="username" required autofocus value="{e.Encode(username ?? string.Empty)}">
              <label for="password">{e.Encode(UiText.T("Password"))}</label>
              <input id="password" name="password" type="password" autocomplete="current-password" required>
              <button type="submit">{e.Encode(UiText.T("Sign in"))}</button>
            </form>
            {PasskeyBlock(actionPath, parameters, antiforgeryField, antiforgeryToken, passkey)}
            {providerHtml}
            {forgot}
            {register}
            {LanguageLink(actionPath, parameters)}
            """, passkey is not null);
    }

    public sealed record RegistrationValues(string? Username, string? Email, string? FirstName, string? LastName);

    public static string Register(
        string realmName, string actionPath, IReadOnlyDictionary<string, string?> parameters, string antiforgeryField, string antiforgeryToken,
        RegistrationValues values, string? error, string loginUrl, int passwordMinLength)
    {
        var e = HtmlEncoder.Default;
        return Page(UiText.Format("Create an account for {0}", realmName), $"""
            <h1>{e.Encode(UiText.T("Create an account"))}</h1><p class="sub">{e.Encode(realmName)}</p>
            {ErrorHtml(error)}
            <form method="post" action="{e.Encode(actionPath)}" autocomplete="on">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              {HiddenParameters(parameters)}
              <label for="firstName">{e.Encode(UiText.T("First name"))}</label>
              <input id="firstName" name="firstName" type="text" autocomplete="given-name" maxlength="100" value="{e.Encode(values.FirstName ?? string.Empty)}">
              <label for="lastName">{e.Encode(UiText.T("Last name"))}</label>
              <input id="lastName" name="lastName" type="text" autocomplete="family-name" maxlength="100" value="{e.Encode(values.LastName ?? string.Empty)}">
              <label for="email">{e.Encode(UiText.T("Email"))}</label>
              <input id="email" name="email" type="email" autocomplete="email" required maxlength="254" value="{e.Encode(values.Email ?? string.Empty)}">
              <label for="username">{e.Encode(UiText.T("Username"))}</label>
              <input id="username" name="username" type="text" autocomplete="username" required maxlength="100" value="{e.Encode(values.Username ?? string.Empty)}">
              <label for="password">{e.Encode(UiText.Format("Password (at least {0} characters)", passwordMinLength))}</label>
              <input id="password" name="password" type="password" autocomplete="new-password" required minlength="{passwordMinLength}">
              <label for="confirmPassword">{e.Encode(UiText.T("Confirm password"))}</label>
              <input id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" required>
              <button type="submit">{e.Encode(UiText.T("Create account"))}</button>
            </form>
            <p class="alt">{e.Encode(UiText.T("Already have an account?"))} <a href="{e.Encode(loginUrl)}">{e.Encode(UiText.T("Sign in"))}</a></p>
            {LanguageLink(actionPath, parameters)}
            """);
    }

    public static string ForgotPassword(
        string realmName, string actionPath, IReadOnlyDictionary<string, string?> parameters, string antiforgeryField, string antiforgeryToken, string loginUrl, string? error)
    {
        var e = HtmlEncoder.Default;
        return Page(UiText.Format("Reset your password for {0}", realmName), $"""
            <h1>{e.Encode(UiText.T("Forgot your password?"))}</h1><p class="sub">{e.Encode(UiText.T("Enter your username or email. If an account matches, we will email you a link to choose a new password."))}</p>
            {ErrorHtml(error)}
            <form method="post" action="{e.Encode(actionPath)}">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              {HiddenParameters(parameters)}
              <label for="username">{e.Encode(UiText.T("Username or email"))}</label>
              <input id="username" name="username" type="text" autocomplete="username" required autofocus maxlength="254">
              <button type="submit">{e.Encode(UiText.T("Send reset link"))}</button>
            </form>
            <p class="alt"><a href="{e.Encode(loginUrl)}">{e.Encode(UiText.T("Back to sign in"))}</a></p>
            {LanguageLink(actionPath, parameters)}
            """);
    }

    public static string ResetPassword(string realmName, string actionPath, string token, string antiforgeryField, string antiforgeryToken, int passwordMinLength, string? error)
    {
        var e = HtmlEncoder.Default;
        return Page(UiText.Format("Choose a new password for {0}", realmName), $"""
            <h1>{e.Encode(UiText.T("Choose a new password"))}</h1><p class="sub">{e.Encode(realmName)}</p>
            {ErrorHtml(error)}
            <form method="post" action="{e.Encode(actionPath)}">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              <input type="hidden" name="token" value="{e.Encode(token)}">
              <label for="password">{e.Encode(UiText.Format("New password (at least {0} characters)", passwordMinLength))}</label>
              <input id="password" name="password" type="password" autocomplete="new-password" required minlength="{passwordMinLength}" autofocus>
              <label for="confirmPassword">{e.Encode(UiText.T("Confirm new password"))}</label>
              <input id="confirmPassword" name="confirmPassword" type="password" autocomplete="new-password" required>
              <button type="submit">{e.Encode(UiText.T("Change password"))}</button>
            </form>
            """);
    }

    public static string Otp(
        string realmName, string actionPath, IReadOnlyDictionary<string, string?> parameters, string antiforgeryField, string antiforgeryToken,
        string ticket, string? error, PasskeyPrompt? passkey = null, bool showOtp = true)
    {
        var e = HtmlEncoder.Default;
        var otpForm = !showOtp ? string.Empty : $"""
            <form method="post" action="{e.Encode(actionPath)}">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              {HiddenParameters(parameters)}
              <input type="hidden" name="login_ticket" value="{e.Encode(ticket)}">
              <label for="otp">{e.Encode(UiText.T("Code"))}</label>
              <input id="otp" name="otp" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required autofocus>
              <button type="submit">{e.Encode(UiText.T("Verify"))}</button>
            </form>
            """;
        var intro = UiText.T(showOtp ? "Enter the 6-digit code from your authenticator app." : "Confirm it's you with your passkey.");
        return Page(UiText.Format("Two-step verification for {0}", realmName), $"""
            <h1>{e.Encode(UiText.T("Two-step verification"))}</h1><p class="sub">{e.Encode(intro)}</p>
            {ErrorHtml(error)}
            {otpForm}
            {PasskeyBlock(actionPath, parameters, antiforgeryField, antiforgeryToken, passkey, ticket, separator: showOtp)}
            """, passkey is not null);
    }

    public static string OtpSetup(
        string realmName, string actionPath, IReadOnlyDictionary<string, string?> parameters, string antiforgeryField, string antiforgeryToken,
        string ticket, string secretBase32, string qrSvg, string? error, PasskeyPrompt? passkey = null)
    {
        var e = HtmlEncoder.Default;
        var grouped = string.Join(' ', Enumerable.Range(0, (secretBase32.Length + 3) / 4).Select(i => secretBase32.Substring(i * 4, Math.Min(4, secretBase32.Length - i * 4))));
        return Page(UiText.Format("Set up two-step verification for {0}", realmName), $"""
            <h1>{e.Encode(UiText.T("Set up two-step verification"))}</h1>
            <p class="sub">{e.Encode(UiText.T("This account needs a second step at sign-in. Scan the code with an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, FreeOTP...), then enter the 6-digit code it shows."))}</p>
            {ErrorHtml(error)}
            <div class="qr" aria-hidden="true">{qrSvg}</div>
            <p class="sub">{e.Encode(UiText.T("Can't scan? Enter this key:"))} <code>{e.Encode(grouped)}</code></p>
            <form method="post" action="{e.Encode(actionPath)}">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              {HiddenParameters(parameters)}
              <input type="hidden" name="login_ticket" value="{e.Encode(ticket)}">
              <label for="otp">{e.Encode(UiText.T("Code from the app"))}</label>
              <input id="otp" name="otp" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required autofocus>
              <button type="submit">{e.Encode(UiText.T("Turn on"))}</button>
            </form>
            {PasskeyBlock(actionPath, parameters, antiforgeryField, antiforgeryToken, passkey, ticket)}
            """, passkey is not null);
    }

    /// <summary>A message page with one link, for example "Continue to sign in".</summary>
    public static string MessageWithLink(string title, string message, string linkText, string linkUrl)
    {
        var e = HtmlEncoder.Default;
        return Page(title, $"<h1>{e.Encode(title)}</h1><p class=\"sub\">{e.Encode(message)}</p><p class=\"alt\"><a href=\"{e.Encode(linkUrl)}\">{e.Encode(linkText)}</a></p>");
    }

    /// <summary>Opens the same page in the other language, under that language's own name.</summary>
    private static string LanguageLink(string pagePath, IReadOnlyDictionary<string, string?> parameters)
    {
        var (code, name, dir) = UiText.IsPersian ? (UiText.English, "English", "ltr") : (UiText.Persian, "فارسی", "rtl");
        var query = AuthorizationRequestValidator.ForwardedParameters
            .Where(n => n != "ui_locales" && parameters.TryGetValue(n, out var value) && !string.IsNullOrEmpty(value))
            .Select(n => new KeyValuePair<string, string?>(n, parameters[n]))
            .Append(new KeyValuePair<string, string?>("ui_locales", code));
        return $"<p class=\"alt\"><a lang=\"{code}\" dir=\"{dir}\" href=\"{HtmlEncoder.Default.Encode(QueryHelpers.AddQueryString(pagePath, query))}\">{HtmlEncoder.Default.Encode(name)}</a></p>";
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

    /// <summary>
    /// A passkey form: hidden until the passkey script finds WebAuthn support, then it runs the ceremony with the
    /// options in the JSON data block and posts the browser's response.
    /// </summary>
    private static string PasskeyBlock(
        string actionPath, IReadOnlyDictionary<string, string?> parameters, string antiforgeryField, string antiforgeryToken,
        PasskeyPrompt? passkey, string? ticket = null, bool separator = true)
    {
        if (passkey is null)
        {
            return string.Empty;
        }

        var e = HtmlEncoder.Default;
        var ticketField = ticket is null ? string.Empty : $"<input type=\"hidden\" name=\"login_ticket\" value=\"{e.Encode(ticket)}\">";
        var or = separator ? $"<p class=\"or\">{e.Encode(UiText.T("or"))}</p>" : string.Empty;
        return $"""
            <script type="application/json" id="passkey-options">{passkey.OptionsJson}</script>
            <form method="post" action="{e.Encode(actionPath)}" data-passkey="{e.Encode(passkey.Ceremony)}" data-options="passkey-options" hidden>
              {or}
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              {HiddenParameters(parameters)}
              {ticketField}
              <input type="hidden" name="passkey_state" value="{e.Encode(passkey.State)}">
              <input type="hidden" name="passkey_response" value="">
              <div class="error" role="alert" data-passkey-status hidden>{e.Encode(UiText.T("The passkey request was cancelled or failed. Try again."))}</div>
              <button type="submit" class="{(separator ? "secondary" : string.Empty)}">{e.Encode(passkey.Label)}</button>
            </form>
            """;
    }

    private static string ErrorHtml(string? error) =>
        error is null ? string.Empty : $"<div class=\"error\" role=\"alert\">{HtmlEncoder.Default.Encode(error)}</div>";

    public static string Message(string title, string message) =>
        Page(title, $"<h1>{HtmlEncoder.Default.Encode(title)}</h1><p class=\"sub\">{HtmlEncoder.Default.Encode(message)}</p>");

    public static string ConfirmLogout(string actionPath, string antiforgeryField, string antiforgeryToken)
    {
        var e = HtmlEncoder.Default;
        return Page(UiText.T("Sign out"), $"""
            <h1>{e.Encode(UiText.T("Sign out?"))}</h1><p class="sub">{e.Encode(UiText.T("You will be signed out of all applications that use this sign-in."))}</p>
            <form method="post" action="{e.Encode(actionPath)}">
              <input type="hidden" name="{e.Encode(antiforgeryField)}" value="{e.Encode(antiforgeryToken)}">
              <input type="hidden" name="confirm" value="true">
              <button type="submit">{e.Encode(UiText.T("Sign out"))}</button>
            </form>
            """);
    }

    /// <summary>
    /// The SAML HTTP-POST binding: a form that posts the message to the service provider. A same-origin script
    /// submits it (CSP allows no inline script); without scripts the user presses Continue.
    /// </summary>
    public static string SamlPost(string action, IReadOnlyDictionary<string, string> fields, string scriptSrc, string message = "Returning you to the application.")
    {
        var e = HtmlEncoder.Default;
        var inputs = string.Concat(fields.Select(f => $"<input type=\"hidden\" name=\"{e.Encode(f.Key)}\" value=\"{e.Encode(f.Value)}\">"));
        return Page(UiText.T("Signing in"), $"""
            <h1>{e.Encode(UiText.T("Signing in"))}</h1><p class="sub">{e.Encode(UiText.T(message))}</p>
            <form method="post" action="{e.Encode(action)}" id="saml-post">{inputs}<button type="submit">{e.Encode(UiText.T("Continue"))}</button></form>
            """, scriptSrc: scriptSrc);
    }

    private static string Page(string title, string body, bool passkeyScript = false, string? scriptSrc = null) => $"""
        <!DOCTYPE html>
        <html lang="{UiText.Language}" dir="{(UiText.IsPersian ? "rtl" : "ltr")}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <meta name="referrer" content="no-referrer"><title>{HtmlEncoder.Default.Encode(title)}</title><style>{Style}</style>{(passkeyScript ? "<script src=\"passkeys.js\" defer></script>" : string.Empty)}{(scriptSrc is null ? string.Empty : $"<script src=\"{HtmlEncoder.Default.Encode(scriptSrc)}\" defer></script>")}</head>
        <body><main>{body}</main></body></html>
        """;
}
