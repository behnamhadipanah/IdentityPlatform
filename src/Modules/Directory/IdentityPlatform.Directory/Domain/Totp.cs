using System.Security.Cryptography;

namespace IdentityPlatform.Directory.Domain;

/// <summary>
/// RFC 6238 time-based one-time passwords: HMAC-SHA1, 6 digits, 30-second steps (what authenticator apps and
/// Keycloak use by default). Secrets are 160 random bits, shown to the user as unpadded Base32.
/// </summary>
public static class Totp
{
    public const int Digits = 6;
    public const int StepSeconds = 30;
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(20);

    public static long StepAt(DateTimeOffset time) => time.ToUnixTimeSeconds() / StepSeconds;

    public static string Code(byte[] secret, long step)
    {
        Span<byte> counter = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(counter, step);
        Span<byte> hash = stackalloc byte[20];
#pragma warning disable CA5350 // RFC 6238 / authenticator apps use HMAC-SHA1; HMAC-SHA1 is not affected by SHA-1 collisions.
        HMACSHA1.HashData(secret, counter, hash);
#pragma warning restore CA5350
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        return (binary % 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Returns the matching step within one step of clock drift that is newer than <paramref name="lastUsedStep"/>,
    /// or null. A code can therefore never be used twice.
    /// </summary>
    public static long? Match(byte[] secret, string? code, DateTimeOffset now, long lastUsedStep)
    {
        if (code is null)
        {
            return null;
        }

        // Persian and Arabic keyboards type their own digits.
        code = string.Concat(code.Where(c => c != ' ').Select(c => char.IsDigit(c) ? (char)('0' + (int)char.GetNumericValue(c)) : c));
        if (code.Length != Digits || !code.All(char.IsAsciiDigit))
        {
            return null;
        }

        var current = StepAt(now);
        for (var step = current - 1; step <= current + 1; step++)
        {
            if (step > lastUsedStep && CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(Code(secret, step)), System.Text.Encoding.ASCII.GetBytes(code)))
            {
                return step;
            }
        }

        return null;
    }

    public static string ToBase32(byte[] data)
    {
        var result = new System.Text.StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                result.Append(Base32Alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }

        if (bits > 0)
        {
            result.Append(Base32Alphabet[(buffer << (5 - bits)) & 31]);
        }

        return result.ToString();
    }

    public static byte[]? FromBase32(string? text)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 128)
        {
            return null;
        }

        var bytes = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (var c in text.ToUpperInvariant())
        {
            var value = Base32Alphabet.IndexOf(c, StringComparison.Ordinal);
            if (value < 0)
            {
                return null;
            }

            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8)
            {
                bytes.Add((byte)((buffer >> (bits - 8)) & 0xFF));
                bits -= 8;
            }
        }

        return bytes.ToArray();
    }
}

/// <summary>A user's TOTP authenticator. The secret is encrypted with Data Protection; never returned by the API.</summary>
public sealed class OtpCredential
{
    private OtpCredential()
    {
    }

    public OtpCredential(Guid userId, string protectedSecret, long enrolledStep, DateTimeOffset now)
    {
        UserId = userId;
        ProtectedSecret = protectedSecret;
        LastUsedStep = enrolledStep;
        CreatedAt = now;
    }

    public Guid UserId { get; private set; }
    public string ProtectedSecret { get; private set; } = default!;

    /// <summary>Highest time step already accepted (replay protection).</summary>
    public long LastUsedStep { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    public void MarkUsed(long step) => LastUsedStep = step;
}
