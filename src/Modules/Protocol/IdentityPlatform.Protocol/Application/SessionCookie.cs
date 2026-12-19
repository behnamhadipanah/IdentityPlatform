using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;

namespace IdentityPlatform.Protocol.Application;

/// <summary>
/// The SSO cookie holds only the session id, encrypted and authenticated with Data Protection and bound to the
/// realm. It is HttpOnly, SameSite=Lax, Secure on https issuers and scoped to the realm's path.
/// </summary>
public sealed class SessionCookie(IDataProtectionProvider provider)
{
    public const string Name = "idp_session";

    private readonly IDataProtector _protector = provider.CreateProtector("IdentityPlatform.Protocol.SessionCookie.v1");

    public Guid? Read(HttpContext http, RealmDescriptor realm)
    {
        if (!http.Request.Cookies.TryGetValue(Name, out var value) || string.IsNullOrEmpty(value))
        {
            return null;
        }

        try
        {
            var payload = _protector.Unprotect(value).Split(':');
            return payload.Length == 2 && payload[0] == realm.RealmId.ToString("N") && Guid.TryParse(payload[1], out var sessionId)
                ? sessionId
                : null;
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    public void Write(HttpContext http, RealmDescriptor realm, Guid sessionId, DateTimeOffset expires) =>
        http.Response.Cookies.Append(Name, _protector.Protect($"{realm.RealmId:N}:{sessionId}"), Options(realm, expires));

    public void Clear(HttpContext http, RealmDescriptor realm) =>
        http.Response.Cookies.Delete(Name, Options(realm, null));

    private static CookieOptions Options(RealmDescriptor realm, DateTimeOffset? expires)
    {
        var issuer = new Uri(realm.Issuer);
        return new CookieOptions
        {
            HttpOnly = true,
            Secure = issuer.Scheme == Uri.UriSchemeHttps,
            SameSite = SameSiteMode.Lax,
            Path = issuer.AbsolutePath,
            Expires = expires,
            IsEssential = true,
        };
    }
}
