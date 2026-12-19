using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

namespace IdentityPlatform.Protocol.Application;

/// <summary>
/// State carried between the password step and the second-factor step of one sign-in: who passed the first
/// factor, for which realm and client, and (during set-up) the new authenticator secret. It travels in a hidden
/// form field, encrypted and authenticated with Data Protection, and expires after five minutes.
/// </summary>
public sealed record LoginTicket(
    Guid TenantId, Guid RealmId, Guid UserId, string ClientId, string[] Methods, string? NewOtpSecret, Guid? PreviousSessionId);

public sealed class LoginTicketProtector(IDataProtectionProvider provider)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    private readonly ITimeLimitedDataProtector _protector =
        provider.CreateProtector("IdentityPlatform.Protocol.LoginTicket.v1").ToTimeLimitedDataProtector();

    public string Protect(LoginTicket ticket) => _protector.Protect(JsonSerializer.Serialize(ticket), Lifetime);

    public LoginTicket? Unprotect(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 4000)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<LoginTicket>(_protector.Unprotect(value));
        }
        catch (Exception exception) when (exception is System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }
}
