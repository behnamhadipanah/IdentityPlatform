using IdentityPlatform.Protocol.Application;

namespace IdentityPlatform.UnitTests;

public class PkceTests
{
    // RFC 7636 Appendix B test vector.
    private const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    [Fact]
    public void Computes_rfc7636_challenge() => Assert.Equal(Challenge, Pkce.ComputeChallenge(Verifier));

    [Fact]
    public void Verifies_matching_verifier() => Assert.True(Pkce.Verify(Verifier, Challenge));

    [Theory]
    [InlineData("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl")]
    [InlineData("short")]
    [InlineData(null)]
    public void Rejects_wrong_or_malformed_verifier(string? verifier) => Assert.False(Pkce.Verify(verifier, Challenge));

    [Fact]
    public void Challenge_must_be_s256_shaped()
    {
        Assert.True(Pkce.IsValidChallenge(Challenge));
        Assert.False(Pkce.IsValidChallenge("plain-value"));
    }

    [Fact]
    public void Opaque_handles_are_unique_and_hashed()
    {
        var a = OpaqueHandle.Create();
        var b = OpaqueHandle.Create();
        Assert.NotEqual(a, b);
        Assert.Equal(32, OpaqueHandle.Hash(a).Length);
    }
}
