using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;

namespace IdentityPlatform.Clients.Application;

/// <summary>
/// Client secrets are 256-bit random values. Because they are high-entropy (not user chosen), a single SHA-256 is an
/// adequate one-way hash; comparison is constant time.
/// </summary>
public static class ClientSecrets
{
    public static string Generate() => Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(32));

    public static byte[] Hash(string secret) => SHA256.HashData(Encoding.UTF8.GetBytes(secret));

    public static bool Verify(string secret, byte[]? expectedHash) =>
        expectedHash is not null && CryptographicOperations.FixedTimeEquals(Hash(secret), expectedHash);
}
