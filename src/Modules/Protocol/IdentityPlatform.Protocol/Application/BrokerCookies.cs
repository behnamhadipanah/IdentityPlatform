using System.Text.Json;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;

namespace IdentityPlatform.Protocol.Application;

/// <summary>State of one redirect to an external provider: what to check on the way back and the request to resume.</summary>
public sealed record BrokerState(
    Guid TenantId, Guid RealmId, string Alias, string State, string Nonce, string CodeVerifier, Dictionary<string, string?> Parameters);

/// <summary>
/// An external account waiting to be linked: its email matches an existing user, so that user must sign in once
/// (password, passkey or another linked provider) to prove the accounts belong together.
/// </summary>
public sealed record PendingLink(
    Guid TenantId, Guid RealmId, Guid UserId, string Alias, string DisplayName, string Subject, string? Username, string? Email);

/// <summary>A message for the next sign-in page, such as why a provider sign-in failed.</summary>
public sealed record LoginNotice(Guid TenantId, Guid RealmId, string Message);

/// <summary>
/// Short-lived broker cookies, encrypted and authenticated with Data Protection (time-limited), HttpOnly,
/// SameSite=Lax (the provider's redirect back is a top-level GET) and scoped to the realm's path.
/// </summary>
public sealed class BrokerCookies(IDataProtectionProvider provider)
{
    public const string StateCookie = "idp_broker";
    public const string LinkCookie = "idp_broker_link";
    public const string NoticeCookie = "idp_notice";

    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private readonly ITimeLimitedDataProtector _protector =
        provider.CreateProtector("IdentityPlatform.Protocol.BrokerCookies.v1").ToTimeLimitedDataProtector();

    public void Write<T>(HttpContext http, RealmDescriptor realm, string name, T value) =>
        http.Response.Cookies.Append(name, _protector.Protect($"{name}:{JsonSerializer.Serialize(value)}", Lifetime), Options(realm, persist: true));

    public T? Read<T>(HttpContext http, string name)
        where T : class
    {
        if (!http.Request.Cookies.TryGetValue(name, out var value) || string.IsNullOrEmpty(value) || value.Length > 8000)
        {
            return null;
        }

        try
        {
            var payload = _protector.Unprotect(value);
            // The cookie name is inside the protected payload, so one cookie cannot be replayed as another.
            return payload.StartsWith(name + ":", StringComparison.Ordinal) ? JsonSerializer.Deserialize<T>(payload[(name.Length + 1)..]) : null;
        }
        catch (Exception exception) when (exception is System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }

    public void Clear(HttpContext http, RealmDescriptor realm, string name)
    {
        if (http.Request.Cookies.ContainsKey(name))
        {
            http.Response.Cookies.Delete(name, Options(realm, persist: false));
        }
    }

    private static CookieOptions Options(RealmDescriptor realm, bool persist)
    {
        var issuer = new Uri(realm.Issuer);
        return new CookieOptions
        {
            HttpOnly = true,
            Secure = issuer.Scheme == Uri.UriSchemeHttps,
            SameSite = SameSiteMode.Lax,
            Path = issuer.AbsolutePath,
            MaxAge = persist ? Lifetime : null,
            IsEssential = true,
        };
    }
}
