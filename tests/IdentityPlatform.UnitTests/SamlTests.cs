using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Clients.Domain;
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
