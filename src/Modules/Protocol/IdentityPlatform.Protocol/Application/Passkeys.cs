using System.Text.Json;
using System.Text.Json.Nodes;
using Fido2NetLib;
using Fido2NetLib.Objects;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.DataProtection;

namespace IdentityPlatform.Protocol.Application;

/// <summary>Which WebAuthn ceremony a passkey form runs.</summary>
public static class PasskeyCeremonies
{
    /// <summary>navigator.credentials.get: sign in with an existing passkey.</summary>
    public const string Assert = "get";

    /// <summary>navigator.credentials.create: register a new passkey.</summary>
    public const string Register = "create";
}

/// <summary>
/// One WebAuthn ceremony in progress: the options (with their challenge) sent to the browser, bound to the realm
/// and client. Carried in a hidden form field, encrypted and authenticated, valid for five minutes.
/// </summary>
public sealed record PasskeyState(Guid TenantId, Guid RealmId, string ClientId, string Ceremony, string OptionsJson);

public sealed class PasskeyStateProtector(IDataProtectionProvider provider)
{
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);
    private readonly ITimeLimitedDataProtector _protector =
        provider.CreateProtector("IdentityPlatform.Protocol.PasskeyState.v1").ToTimeLimitedDataProtector();

    public string Protect(PasskeyState state) => _protector.Protect(JsonSerializer.Serialize(state), Lifetime);

    public PasskeyState? Unprotect(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 16000)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<PasskeyState>(_protector.Unprotect(value));
        }
        catch (Exception exception) when (exception is System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }
}

/// <summary>
/// WebAuthn (passkeys) relying party for a realm, built on fido2-net-lib. The relying party id is the host of the
/// realm issuer and the only accepted origin is the issuer's origin, so a passkey works for every realm served
/// from the same host but never for another site. Attestation is not requested ("none"): the platform trusts the
/// key the user registers while signed in, as browsers and password managers expect for passkeys.
/// </summary>
public static class Passkeys
{
    private const int MaxResponseLength = 16000;

    /// <summary>
    /// True when the realm turns passkeys on and its issuer has a host name. Browsers refuse WebAuthn for an IP
    /// address (for example http://127.0.0.1:8081), so passkeys are not offered there; use http://localhost locally.
    /// </summary>
    public static bool Available(RealmDescriptor realm) =>
        realm.Policies.PasskeysEnabled && new Uri(realm.Issuer).HostNameType == UriHostNameType.Dns;

    public static Fido2 RelyingParty(RealmDescriptor realm)
    {
        var issuer = new Uri(realm.Issuer);
        return new Fido2(new Fido2Configuration
        {
            RPID = issuer.Host,
            RPName = realm.DisplayName,
            Origins = new HashSet<string>(StringComparer.Ordinal) { issuer.GetLeftPart(UriPartial.Authority) },
        }, null);
    }

    public static byte[] UserHandle(Guid userId) => userId.ToByteArray();

    /// <summary>
    /// Options for signing in. With no allowed credentials the browser offers every passkey it holds for this
    /// site (discoverable credentials) and the user must be verified, so the passkey alone is multi-factor.
    /// </summary>
    public static AssertionOptions NewAssertion(RealmDescriptor realm, IReadOnlyList<byte[]> allowedCredentialIds)
    {
        var verification = allowedCredentialIds.Count == 0 ? UserVerificationRequirement.Required : UserVerificationRequirement.Preferred;
        return RelyingParty(realm).GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = allowedCredentialIds.Select(id => new PublicKeyCredentialDescriptor(id)).ToArray(),
            UserVerification = verification,
        });
    }

    /// <summary>Options for registering a discoverable passkey, excluding the ones the user already has.</summary>
    public static CredentialCreateOptions NewRegistration(RealmDescriptor realm, UserClaims user, IReadOnlyList<byte[]> existingCredentialIds) =>
        RelyingParty(realm).RequestNewCredential(new RequestNewCredentialParams
        {
            User = new Fido2User { Id = UserHandle(user.Id), Name = user.Email ?? user.Username, DisplayName = user.Name ?? user.Username },
            ExcludeCredentials = existingCredentialIds.Select(id => new PublicKeyCredentialDescriptor(id)).ToArray(),
            AuthenticatorSelection = new AuthenticatorSelection
            {
                ResidentKey = ResidentKeyRequirement.Required,
                UserVerification = UserVerificationRequirement.Preferred,
            },
            AttestationPreference = AttestationConveyancePreference.None,
        });

    /// <summary>
    /// Checks a sign-in response and returns the user it belongs to. When <paramref name="expectedUserId"/> is set
    /// (second step after a password) the passkey must belong to that user.
    /// </summary>
    public static async Task<Guid?> VerifyAssertionAsync(
        RealmDescriptor realm, IUserDirectory directory, string optionsJson, string? responseJson, Guid? expectedUserId, CancellationToken ct)
    {
        var response = Parse<AuthenticatorAssertionRawResponse>(responseJson);
        if (response is null)
        {
            return null;
        }

        var stored = await directory.FindPasskeyAsync(realm.Scope, response.RawId, ct);
        if (stored is null || (expectedUserId is { } expected && stored.UserId != expected))
        {
            return null;
        }

        try
        {
            var result = await RelyingParty(realm).MakeAssertionAsync(new MakeAssertionParams
            {
                AssertionResponse = response,
                OriginalOptions = AssertionOptions.FromJson(optionsJson),
                StoredPublicKey = stored.PublicKey,
                StoredSignatureCounter = (uint)stored.SignCount,
                IsUserHandleOwnerOfCredentialIdCallback = (args, _) => Task.FromResult(
                    args.UserHandle.AsSpan().SequenceEqual(UserHandle(stored.UserId)) && args.CredentialId.AsSpan().SequenceEqual(stored.CredentialId)),
            }, ct);
            await directory.RecordPasskeyUseAsync(realm.Scope, stored.CredentialId, result.SignCount, ct);
            return stored.UserId;
        }
        catch (Fido2VerificationException)
        {
            return null;
        }
    }

    /// <summary>Checks a registration response and stores the new passkey for the user.</summary>
    public static async Task<Result> RegisterAsync(
        RealmDescriptor realm, IUserDirectory directory, Guid userId, string optionsJson, string? responseJson, string name, CancellationToken ct)
    {
        var invalid = Error.Validation("passkey.invalid", "The passkey could not be registered. Try again.");
        var response = Parse<AuthenticatorAttestationRawResponse>(responseJson);
        if (response is null)
        {
            return invalid;
        }

        var options = CredentialCreateOptions.FromJson(optionsJson);
        if (!options.User.Id.AsSpan().SequenceEqual(UserHandle(userId)))
        {
            return invalid;
        }

        RegisteredPublicKeyCredential credential;
        try
        {
            credential = await RelyingParty(realm).MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                AttestationResponse = response,
                OriginalOptions = options,
                IsCredentialIdUniqueToUserCallback = async (args, token) => await directory.FindPasskeyAsync(realm.Scope, args.CredentialId, token) is null,
            }, ct);
        }
        catch (Fido2VerificationException)
        {
            return invalid;
        }

        return await directory.AddPasskeyAsync(realm.Scope, userId,
            new NewPasskey(credential.Id, credential.PublicKey, credential.SignCount, credential.AaGuid, name), ct);
    }

    /// <summary>
    /// Options as JSON for the page, without null members (browsers reject null for enum members) and safe to place
    /// inside a script data block.
    /// </summary>
    public static string ForPage(string optionsJson)
    {
        var node = JsonNode.Parse(optionsJson)!;
        RemoveNulls(node);
        return node.ToJsonString().Replace("<", "\\u003c", StringComparison.Ordinal);
    }

    private static void RemoveNulls(JsonNode? node)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var key in obj.Where(p => p.Value is null).Select(p => p.Key).ToList())
                {
                    obj.Remove(key);
                }

                foreach (var child in obj.Select(p => p.Value))
                {
                    RemoveNulls(child);
                }

                break;
            case JsonArray array:
                foreach (var child in array)
                {
                    RemoveNulls(child);
                }

                break;
        }
    }

    private static T? Parse<T>(string? json) where T : class
    {
        if (string.IsNullOrEmpty(json) || json.Length > MaxResponseLength)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<T>(json);
        }
        catch (Exception exception) when (exception is JsonException or FormatException or NotSupportedException)
        {
            return null;
        }
    }
}
