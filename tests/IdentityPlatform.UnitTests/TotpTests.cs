using IdentityPlatform.Directory.Domain;

namespace IdentityPlatform.UnitTests;

public class TotpTests
{
    // RFC 6238 Appendix B, SHA-1 secret "12345678901234567890"; the 8-digit values truncated to 6 digits.
    private static readonly byte[] RfcSecret = "12345678901234567890"u8.ToArray();

    [Theory]
    [InlineData(59, "287082")]
    [InlineData(1111111109, "081804")]
    [InlineData(1111111111, "050471")]
    [InlineData(1234567890, "005924")]
    [InlineData(2000000000, "279037")]
    public void Codes_match_the_rfc_6238_vectors(long unixSeconds, string expected) =>
        Assert.Equal(expected, Totp.Code(RfcSecret, Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(unixSeconds))));

    [Fact]
    public void A_code_is_accepted_once_within_one_step_of_drift()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var step = Totp.StepAt(now);
        Assert.Equal(step - 1, Totp.Match(RfcSecret, Totp.Code(RfcSecret, step - 1), now, long.MinValue));
        Assert.Equal(step + 1, Totp.Match(RfcSecret, Totp.Code(RfcSecret, step + 1), now, long.MinValue));
        Assert.Null(Totp.Match(RfcSecret, Totp.Code(RfcSecret, step - 2), now, long.MinValue));
        Assert.Null(Totp.Match(RfcSecret, Totp.Code(RfcSecret, step), now, lastUsedStep: step));
        Assert.Equal(step, Totp.Match(RfcSecret, string.Concat(Totp.Code(RfcSecret, step).Select(c => (char)(c - '0' + '۰'))), now, long.MinValue));
        Assert.Null(Totp.Match(RfcSecret, "12345", now, long.MinValue));
        Assert.Null(Totp.Match(RfcSecret, "abcdef", now, long.MinValue));
    }

    [Fact]
    public void Base32_round_trips()
    {
        var secret = Totp.NewSecret();
        Assert.Equal(secret, Totp.FromBase32(Totp.ToBase32(secret)));
        Assert.Equal("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Totp.ToBase32(RfcSecret));
        Assert.Null(Totp.FromBase32("not base32!"));
    }
}
