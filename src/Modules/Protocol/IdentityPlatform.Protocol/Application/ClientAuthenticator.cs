using System.Net;
using System.Text;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Http;

namespace IdentityPlatform.Protocol.Application;

public sealed record ClientAuthentication(ClientDescriptor? Client, string? Error, string? Description)
{
    public bool Succeeded => Client is not null;
}

/// <summary>
/// Client authentication at the token, revocation and introspection endpoints:
/// client_secret_basic, client_secret_post, or none (public clients, client_id only).
/// </summary>
public sealed class ClientAuthenticator(IClientRegistry clients, IAuditLog audit)
{
    public async Task<ClientAuthentication> AuthenticateAsync(RealmDescriptor realm, HttpContext http, IFormCollection form, CancellationToken ct)
    {
        string? clientId = null;
        string? secret = null;
        var header = http.Request.Headers.Authorization.ToString();
        if (header.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(header[6..].Trim()));
                var separator = decoded.IndexOf(':', StringComparison.Ordinal);
                if (separator > 0)
                {
                    // RFC 6749 2.3.1: both parts are application/x-www-form-urlencoded.
                    clientId = WebUtility.UrlDecode(decoded[..separator]);
                    secret = WebUtility.UrlDecode(decoded[(separator + 1)..]);
                }
            }
            catch (FormatException)
            {
                return Fail("Malformed Basic authorization header.");
            }

            if (form.ContainsKey("client_secret"))
            {
                return new ClientAuthentication(null, OAuthErrors.InvalidRequest, "Use only one client authentication method.");
            }
        }
        else
        {
            clientId = Value(form, "client_id");
            secret = Value(form, "client_secret");
        }

        if (string.IsNullOrEmpty(clientId))
        {
            return Fail("Client authentication is required.");
        }

        if (form.TryGetValue("client_id", out var formClientId) && !string.IsNullOrEmpty(formClientId) && formClientId != clientId)
        {
            return new ClientAuthentication(null, OAuthErrors.InvalidRequest, "client_id does not match the authenticated client.");
        }

        var client = await clients.FindAsync(realm.Scope, clientId, ct);
        if (client is null || !client.Enabled)
        {
            return await AuditedFail(realm, clientId, "unknown_or_disabled", ct);
        }

        if (client.IsConfidential)
        {
            if (string.IsNullOrEmpty(secret) || !await clients.VerifySecretAsync(realm.Scope, clientId, secret, ct))
            {
                return await AuditedFail(realm, clientId, "bad_secret", ct);
            }
        }
        else if (!string.IsNullOrEmpty(secret))
        {
            return Fail("Public clients must not send a secret.");
        }

        return new ClientAuthentication(client, null, null);
    }

    private async Task<ClientAuthentication> AuditedFail(RealmDescriptor realm, string clientId, string reason, CancellationToken ct)
    {
        await audit.RecordAsync(new AuditEntry("client.authentication_failed", AuditOutcome.Failure, realm.TenantId, realm.RealmId, "client", clientId,
            new Dictionary<string, string?> { ["reason"] = reason }, "client", clientId), ct);
        return Fail("Client authentication failed.");
    }

    private static ClientAuthentication Fail(string description) => new(null, OAuthErrors.InvalidClient, description);

    private static string? Value(IFormCollection form, string key) =>
        form.TryGetValue(key, out var value) && !string.IsNullOrEmpty(value) ? value.ToString() : null;
}
