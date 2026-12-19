using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

namespace IdentityPlatform.IntegrationTests;

/// <summary>
/// A software WebAuthn authenticator for tests: ES256 keys, "none" attestation, discoverable credentials and user
/// verification, producing the same JSON the hosted login's passkey script posts.
/// </summary>
public sealed class SoftAuthenticator(string origin = "http://localhost")
{
    private readonly Dictionary<string, (ECDsa Key, byte[] UserHandle, string RpId)> _credentials = [];
    private uint _counter;

    public string Create(string optionsJson)
    {
        using var options = JsonDocument.Parse(optionsJson);
        var root = options.RootElement;
        var rpId = root.GetProperty("rp").GetProperty("id").GetString()!;
        var userHandle = WebEncoders.Base64UrlDecode(root.GetProperty("user").GetProperty("id").GetString()!);
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var credentialId = RandomNumberGenerator.GetBytes(32);
        var id = WebEncoders.Base64UrlEncode(credentialId);
        _credentials[id] = (key, userHandle, rpId);

        var parameters = key.ExportParameters(false);
        var cose = new CborWriter();
        cose.WriteStartMap(5);
        cose.WriteInt32(1); cose.WriteInt32(2);   // kty: EC2
        cose.WriteInt32(3); cose.WriteInt32(-7);  // alg: ES256
        cose.WriteInt32(-1); cose.WriteInt32(1);  // crv: P-256
        cose.WriteInt32(-2); cose.WriteByteString(parameters.Q.X!);
        cose.WriteInt32(-3); cose.WriteByteString(parameters.Q.Y!);
        cose.WriteEndMap();

        var authData = new List<byte>(AuthData(rpId, 0x45)); // UP | UV | AT
        authData.AddRange(new byte[16]); // AAGUID
        authData.Add((byte)(credentialId.Length >> 8));
        authData.Add((byte)credentialId.Length);
        authData.AddRange(credentialId);
        authData.AddRange(cose.Encode());

        var attestation = new CborWriter();
        attestation.WriteStartMap(3);
        attestation.WriteTextString("fmt"); attestation.WriteTextString("none");
        attestation.WriteTextString("attStmt"); attestation.WriteStartMap(0); attestation.WriteEndMap();
        attestation.WriteTextString("authData"); attestation.WriteByteString(authData.ToArray());
        attestation.WriteEndMap();

        return JsonSerializer.Serialize(new
        {
            id,
            rawId = id,
            type = "public-key",
            clientExtensionResults = new { },
            response = new
            {
                attestationObject = WebEncoders.Base64UrlEncode(attestation.Encode()),
                clientDataJSON = WebEncoders.Base64UrlEncode(ClientData("webauthn.create", root.GetProperty("challenge").GetString()!)),
                transports = new[] { "internal" },
            },
        });
    }

    /// <summary>Signs a sign-in challenge with the first credential the options allow (any, when discoverable).</summary>
    public string Get(string optionsJson, bool tamper = false)
    {
        using var options = JsonDocument.Parse(optionsJson);
        var root = options.RootElement;
        var allowed = root.TryGetProperty("allowCredentials", out var list) ? list.EnumerateArray().Select(c => c.GetProperty("id").GetString()!).ToHashSet() : [];
        var (id, credential) = _credentials.First(c => allowed.Count == 0 || allowed.Contains(c.Key));
        var authData = AuthData(credential.RpId, 0x05, ++_counter); // UP | UV
        var clientData = ClientData("webauthn.get", root.GetProperty("challenge").GetString()!);
        var signature = credential.Key.SignData(authData.Concat(SHA256.HashData(clientData)).ToArray(), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        if (tamper)
        {
            signature[^1] ^= 0xFF;
        }

        return JsonSerializer.Serialize(new
        {
            id,
            rawId = id,
            type = "public-key",
            clientExtensionResults = new { },
            response = new
            {
                authenticatorData = WebEncoders.Base64UrlEncode(authData),
                clientDataJSON = WebEncoders.Base64UrlEncode(clientData),
                signature = WebEncoders.Base64UrlEncode(signature),
                userHandle = WebEncoders.Base64UrlEncode(credential.UserHandle),
            },
        });
    }

    private static byte[] AuthData(string rpId, byte flags, uint counter = 0)
    {
        var data = new List<byte>(SHA256.HashData(Encoding.UTF8.GetBytes(rpId))) { flags };
        data.AddRange([(byte)(counter >> 24), (byte)(counter >> 16), (byte)(counter >> 8), (byte)counter]);
        return data.ToArray();
    }

    private byte[] ClientData(string type, string challenge) =>
        JsonSerializer.SerializeToUtf8Bytes(new { type, challenge, origin, crossOrigin = false });
}
