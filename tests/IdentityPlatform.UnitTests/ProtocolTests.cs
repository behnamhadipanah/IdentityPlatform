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

public class PasskeyAvailabilityTests
{
    [Theory]
    [InlineData("https://id.example.com/tenants/t/realms/r", true, true)]
    [InlineData("http://localhost:8081/tenants/t/realms/r", true, true)]
    [InlineData("http://127.0.0.1:8081/tenants/t/realms/r", true, false)]
    [InlineData("http://[::1]:8081/tenants/t/realms/r", true, false)]
    [InlineData("https://id.example.com/tenants/t/realms/r", false, false)]
    public void Passkeys_need_the_setting_and_a_host_name(string issuer, bool enabled, bool expected)
    {
        var realm = new IdentityPlatform.Tenancy.Contracts.RealmDescriptor(
            Guid.NewGuid(), "t", Guid.NewGuid(), "r", "Realm", issuer, true,
            new IdentityPlatform.Tenancy.Contracts.RealmPolicies(300, 300, 1800, 60, 1800, 36000, 8, 5, 900, PasskeysEnabled: enabled));
        Assert.Equal(expected, IdentityPlatform.Protocol.Application.Passkeys.Available(realm));
    }
}
