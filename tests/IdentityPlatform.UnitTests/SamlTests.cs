using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Clients.Domain;
using IdentityPlatform.Federation.Application;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.Federation.Domain;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.UnitTests;

public class SamlXmlTests
{
    private const string Request =
        """<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_abc" Version="2.0"><saml:Issuer>https://sp.test</saml:Issuer></samlp:AuthnRequest>""";

    [Fact]
    public void Refuses_documents_with_a_dtd()
    {
        var xml = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>";
        Assert.Null(Saml.Load(Encoding.UTF8.GetBytes(xml)));
    }

    [Fact]
    public void Redirect_encoding_round_trips_and_refuses_oversized_messages()
    {
        var decoded = Saml.DecodeRedirect(Saml.EncodeRedirect(Request));
        Assert.Equal(Request, Encoding.UTF8.GetString(decoded!));

        // A small compressed message that inflates past the limit (compression bomb).
        Assert.Null(Saml.DecodeRedirect(Saml.EncodeRedirect(new string('a', Saml.MaxMessageBytes + 1))));
        Assert.Null(Saml.DecodeRedirect("%%%"));
    }

    [Fact]
    public void Verifies_an_enveloped_signature_and_refuses_tampering_and_wrapping()
    {
        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=sp.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var other = RSA.Create(2048);
        using var otherCertificate = new CertificateRequest("CN=other", other, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        var signed = Signed(certificate);
        Assert.True(Saml.VerifyEnvelopedSignature(signed, certificate));
        Assert.False(Saml.VerifyEnvelopedSignature(signed, otherCertificate));

        // The signature sits after the Issuer, as the schema requires.
        Assert.Equal("Signature", signed.DocumentElement!.ChildNodes[1]!.LocalName);

        var tampered = Signed(certificate);
        tampered.DocumentElement!.SetAttribute("ForceAuthn", "true");
        Assert.False(Saml.VerifyEnvelopedSignature(tampered, certificate));

        // Signature wrapping: a second element carrying the signed ID makes the reference ambiguous.
        var wrapped = Signed(certificate);
        var copy = (XmlElement)wrapped.DocumentElement!.CloneNode(deep: true);
        wrapped.DocumentElement.AppendChild(copy);
        Assert.False(Saml.VerifyEnvelopedSignature(wrapped, certificate));

        var unsigned = Saml.Load(Encoding.UTF8.GetBytes(Request))!;
        Assert.False(Saml.VerifyEnvelopedSignature(unsigned, certificate));
    }

    [Fact]
    public void Redirect_signatures_cover_the_message_and_relay_state()
    {
        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=sp.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var query = Saml.SignRedirect("SAMLRequest", Saml.EncodeRedirect(Request), "relay", certificate);
        Assert.True(Saml.VerifyRedirectSignature(query, "SAMLRequest", certificate));
        Assert.False(Saml.VerifyRedirectSignature(query.Replace("RelayState=relay", "RelayState=other", StringComparison.Ordinal), "SAMLRequest", certificate));
        Assert.False(Saml.VerifyRedirectSignature(query.Replace(Uri.EscapeDataString(Saml.RsaSha256), Uri.EscapeDataString("http://www.w3.org/2000/09/xmldsig#rsa-sha1"), StringComparison.Ordinal), "SAMLRequest", certificate));
    }

    private static XmlDocument Signed(X509Certificate2 certificate)
    {
        var document = Saml.Load(Encoding.UTF8.GetBytes(Request))!;
        Saml.Sign(document.DocumentElement!, certificate);
        return Saml.Load(Encoding.UTF8.GetBytes(document.OuterXml))!;
    }
}

public class SamlClientTests
{
    private static readonly RealmScope Scope = new(Guid.NewGuid(), Guid.NewGuid());
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static Client.Settings Saml(SamlClientConfig config, IReadOnlyList<string>? grants = null) =>
        new(null, ["https://sp.test/acs"], null, grants, null, null, null, Saml: config);

    [Fact]
    public void A_saml_client_is_public_without_grants_or_scopes()
    {
        var client = Client.Register(Scope, "https://sp.test/metadata", ClientType.Confidential, Saml(new SamlClientConfig()), Now, ClientProtocols.Saml).Value;
        var descriptor = client.ToDescriptor();
        Assert.True(descriptor.IsSaml);
        Assert.False(descriptor.IsConfidential);
        Assert.Empty(descriptor.AllowedGrantTypes);
        Assert.Equal(SamlNameIdFormats.Username, descriptor.Saml!.NameIdFormat);
    }

    [Fact]
    public void Refuses_invalid_saml_settings()
    {
        static string Code(Result<Client> result) => result.Error!.Code;
        Assert.Equal("client.saml.name_id_format", Code(Client.Register(Scope, "sp", ClientType.Public, Saml(new SamlClientConfig { NameIdFormat = "x" }), Now, ClientProtocols.Saml)));
        Assert.Equal("client.saml.unsigned", Code(Client.Register(Scope, "sp", ClientType.Public, Saml(new SamlClientConfig { SignAssertions = false, SignResponse = false }), Now, ClientProtocols.Saml)));
        Assert.Equal("client.saml.certificate_required", Code(Client.Register(Scope, "sp", ClientType.Public, Saml(new SamlClientConfig { RequireSignedRequests = true }), Now, ClientProtocols.Saml)));
        Assert.Equal("client.saml.certificate", Code(Client.Register(Scope, "sp", ClientType.Public, Saml(new SamlClientConfig { SigningCertificate = "bm90IGEgY2VydA==" }), Now, ClientProtocols.Saml)));
        Assert.True(Client.Register(Scope, "sp", ClientType.Public, Saml(new SamlClientConfig(), [GrantTypes.AuthorizationCode]), Now, ClientProtocols.Saml).IsFailure);
        Assert.Equal("client.protocol.invalid", Code(Client.Register(Scope, "sp", ClientType.Public, Saml(new SamlClientConfig()), Now, "ws-fed")));
    }
}

public class SamlServiceProviderTests
{
    private const string IdpEntityId = "https://idp.test";
    private const string SpEntityId = "https://sp.test/realms/main";
    private const string Acs = "https://sp.test/realms/main/broker/corp/endpoint";
    private const string RequestId = "_request-1";
    private static readonly DateTimeOffset Now = new(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);

    private static X509Certificate2 Certificate()
    {
        using var key = RSA.Create(2048);
        var created = new CertificateRequest("CN=idp.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(Now.AddDays(-1), Now.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
    }

    /// <summary>A response from this platform's own IdP code, addressed as the arguments say.</summary>
    private static XmlDocument Response(X509Certificate2 certificate, string audience = SpEntityId, string acs = Acs, string? inResponseTo = RequestId,
        bool signAssertion = true, bool signResponse = false)
    {
        var client = new ClientDescriptor(Guid.NewGuid(), audience, "SP", false, true, [acs], [], [], [], [], [], [],
            Protocol: ClientProtocols.Saml, Saml: new SamlClientSettings(SamlNameIdFormats.Persistent, signResponse, signAssertion, false, null, null));
        var context = new SamlAuthnContext(Guid.NewGuid(), Guid.NewGuid(), audience, acs, inResponseTo, null, false, false);
        var subject = new SamlSubject("user-42", SamlNameIdFormats.Urns[SamlNameIdFormats.Persistent], Guid.NewGuid(), Now, false,
        [
            new("username", ["dana"]), new("email", ["dana@idp.test"]), new("firstName", ["Dana"]),
        ]);
        var document = SamlMessages.Success(IdpEntityId, client, context, subject, Now, certificate);
        return Saml.Load(Encoding.UTF8.GetBytes(document.OuterXml))!;
    }

    private static Result<ValidatedSamlResponse> Validate(XmlDocument document, X509Certificate2 certificate, DateTimeOffset? now = null, bool wantAssertionsSigned = true) =>
        SamlServiceProvider.Validate(document, "corp", new SamlProviderConfig { EntityId = IdpEntityId, UsernameAttribute = "username", WantAssertionsSigned = wantAssertionsSigned },
            trustEmail: false, new SamlBrokerCallback(string.Empty, Acs, SpEntityId, RequestId), [certificate], now ?? Now);

    [Fact]
    public void Accepts_a_valid_response_and_maps_the_user()
    {
        using var certificate = Certificate();
        var result = Validate(Response(certificate), certificate);
        Assert.True(result.IsSuccess, result.Error?.Message);
        Assert.Equal("user-42", result.Value.Identity.Subject);
        Assert.Equal("dana", result.Value.Identity.Username);
        Assert.Equal("dana@idp.test", result.Value.Identity.Email);
        Assert.False(result.Value.Identity.EmailVerified);
    }

    [Fact]
    public void Refuses_wrong_audience_recipient_request_and_expired_assertions()
    {
        using var certificate = Certificate();
        Assert.Contains("service provider", Validate(Response(certificate, audience: "https://other.test"), certificate).Error!.Message, StringComparison.Ordinal);
        Assert.True(Validate(Response(certificate, acs: "https://evil.test/acs"), certificate).IsFailure);
        Assert.Contains("InResponseTo", Validate(Response(certificate, inResponseTo: "_other"), certificate).Error!.Message, StringComparison.Ordinal);
        Assert.True(Validate(Response(certificate), certificate, Now.AddMinutes(10)).IsFailure);
    }

    [Fact]
    public void Requires_a_signature_from_a_known_certificate()
    {
        using var certificate = Certificate();
        using var other = Certificate();
        Assert.Equal(FederationErrors.InvalidSignature, Validate(Response(certificate), other).Error!.Code);

        // Only the response is signed: enough unless the provider must sign its assertions.
        var responseOnly = Response(certificate, signAssertion: false, signResponse: true);
        Assert.Equal(FederationErrors.InvalidSignature, Validate(responseOnly, certificate).Error!.Code);
        Assert.True(Validate(responseOnly, certificate, wantAssertionsSigned: false).IsSuccess);
    }

    [Fact]
    public void Reads_idp_metadata_with_every_signing_certificate()
    {
        using var first = Certificate();
        using var second = Certificate();
        var xml = SamlMessages.Metadata(IdpEntityId, "https://idp.test/saml", [first, second]);
        var parsed = SamlServiceProvider.ParseMetadata(Encoding.UTF8.GetBytes(xml), "https://idp.test/metadata");
        Assert.True(parsed.IsSuccess, parsed.Error?.Message);
        Assert.Equal(IdpEntityId, parsed.Value.EntityId);
        Assert.Equal("https://idp.test/saml", parsed.Value.SingleSignOnUrl);
        Assert.Equal(2, parsed.Value.SigningCertificates.Count);
        Assert.True(SamlServiceProvider.ParseMetadata(Encoding.UTF8.GetBytes("<x/>"), null).IsFailure);
    }
}
