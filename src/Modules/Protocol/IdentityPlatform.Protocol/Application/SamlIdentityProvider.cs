using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Xml;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using Microsoft.AspNetCore.DataProtection;

namespace IdentityPlatform.Protocol.Application;

/// <summary>
/// A validated SAML AuthnRequest, carried through the login pages as the <c>saml_request</c> parameter (encrypted and
/// authenticated with Data Protection, ten minutes). The ACS URL inside it was checked against the client's
/// registered URLs, so the response can only go there.
/// </summary>
public sealed record SamlAuthnContext(
    Guid TenantId, Guid RealmId, string ClientId, string AcsUrl, string? RequestId, string? RelayState, bool ForceAuthn, bool IsPassive);

public sealed class SamlRequestProtector(IDataProtectionProvider provider)
{
    public const int MaxLength = 4000;
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);
    private readonly ITimeLimitedDataProtector _protector =
        provider.CreateProtector("IdentityPlatform.Protocol.SamlRequest.v1").ToTimeLimitedDataProtector();

    public string Protect(SamlAuthnContext context) => _protector.Protect(JsonSerializer.Serialize(context), Lifetime);

    public SamlAuthnContext? Unprotect(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaxLength)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<SamlAuthnContext>(_protector.Unprotect(value));
        }
        catch (Exception exception) when (exception is System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            return null;
        }
    }
}

/// <summary>Who the assertion is about.</summary>
public sealed record SamlSubject(
    string NameId, string NameIdFormat, Guid SessionId, DateTimeOffset AuthnInstant, bool MultiFactor, IReadOnlyList<KeyValuePair<string, IReadOnlyList<string>>> Attributes);

/// <summary>Builds the SAML messages the identity provider sends.</summary>
public static class SamlMessages
{
    public static readonly TimeSpan AssertionLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(1);

    /// <summary>A successful Response with one bearer assertion, signed as the client asks (at least one of the two).</summary>
    public static XmlDocument Success(
        string issuer, ClientDescriptor client, SamlAuthnContext request, SamlSubject subject, DateTimeOffset now, X509Certificate2 certificate)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        var response = StartResponse(document, "Response", issuer, request.AcsUrl, request.RequestId, now);
        AppendStatus(document, response, Saml.StatusSuccess, null, null);

        var assertion = document.CreateElement("saml", "Assertion", Saml.AssertionNs);
        assertion.SetAttribute("ID", Saml.NewId());
        assertion.SetAttribute("Version", "2.0");
        assertion.SetAttribute("IssueInstant", Saml.Instant(now));
        response.AppendChild(assertion);
        AppendText(document, assertion, "Issuer", issuer);

        var subjectElement = Append(document, assertion, "Subject");
        var nameId = AppendText(document, subjectElement, "NameID", subject.NameId);
        nameId.SetAttribute("Format", subject.NameIdFormat);
        var confirmation = Append(document, subjectElement, "SubjectConfirmation");
        confirmation.SetAttribute("Method", Saml.BearerConfirmation);
        var confirmationData = Append(document, confirmation, "SubjectConfirmationData");
        if (request.RequestId is not null)
        {
            confirmationData.SetAttribute("InResponseTo", request.RequestId);
        }

        confirmationData.SetAttribute("NotOnOrAfter", Saml.Instant(now + AssertionLifetime));
        confirmationData.SetAttribute("Recipient", request.AcsUrl);

        var conditions = Append(document, assertion, "Conditions");
        conditions.SetAttribute("NotBefore", Saml.Instant(now - ClockSkew));
        conditions.SetAttribute("NotOnOrAfter", Saml.Instant(now + AssertionLifetime));
        AppendText(document, Append(document, conditions, "AudienceRestriction"), "Audience", client.ClientId);

        var authn = Append(document, assertion, "AuthnStatement");
        authn.SetAttribute("AuthnInstant", Saml.Instant(subject.AuthnInstant));
        authn.SetAttribute("SessionIndex", subject.SessionId.ToString());
        authn.SetAttribute("SessionNotOnOrAfter", Saml.Instant(now + TimeSpan.FromHours(10)));
        AppendText(document, Append(document, authn, "AuthnContext"), "AuthnContextClassRef", subject.MultiFactor ? Saml.UnspecifiedContext : Saml.PasswordContext);

        var values = subject.Attributes.Where(a => a.Value.Count > 0).ToList();
        if (values.Count > 0)
        {
            var statement = Append(document, assertion, "AttributeStatement");
            foreach (var (name, attributeValues) in values)
            {
                var attribute = Append(document, statement, "Attribute");
                attribute.SetAttribute("Name", name);
                attribute.SetAttribute("NameFormat", Saml.AttributeNameFormatBasic);
                foreach (var value in attributeValues)
                {
                    AppendText(document, attribute, "AttributeValue", value);
                }
            }
        }

        var settings = client.Saml;
        if (settings?.SignAssertions != false)
        {
            Saml.Sign(assertion, certificate);
        }

        if (settings?.SignResponse == true || settings is null)
        {
            Saml.Sign(response, certificate);
        }

        return document;
    }

    /// <summary>A signed Response that carries only a status, for a request the IdP refuses (NoPassive, RequestDenied).</summary>
    public static XmlDocument Failure(
        string issuer, SamlAuthnContext request, string status, string? subStatus, string? message, DateTimeOffset now, X509Certificate2 certificate)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        var response = StartResponse(document, "Response", issuer, request.AcsUrl, request.RequestId, now);
        AppendStatus(document, response, status, subStatus, message);
        Saml.Sign(response, certificate);
        return document;
    }

    public static XmlDocument LogoutResponse(string issuer, string destination, string? inResponseTo, string status, DateTimeOffset now, X509Certificate2 certificate)
    {
        var document = new XmlDocument { PreserveWhitespace = true };
        var response = StartResponse(document, "LogoutResponse", issuer, destination, inResponseTo, now);
        AppendStatus(document, response, status, null, null);
        Saml.Sign(response, certificate);
        return document;
    }

    /// <summary>IdP metadata. Every published key is listed so service providers can follow a key rollover.</summary>
    public static string Metadata(string issuer, string endpoint, IEnumerable<X509Certificate2> certificates)
    {
        var document = new XmlDocument();
        var entity = document.CreateElement("md", "EntityDescriptor", Saml.MetadataNs);
        entity.SetAttribute("entityID", issuer);
        document.AppendChild(entity);
        var idp = document.CreateElement("md", "IDPSSODescriptor", Saml.MetadataNs);
        idp.SetAttribute("WantAuthnRequestsSigned", "false");
        idp.SetAttribute("protocolSupportEnumeration", Saml.ProtocolNs);
        entity.AppendChild(idp);

        foreach (var certificate in certificates)
        {
            var key = document.CreateElement("md", "KeyDescriptor", Saml.MetadataNs);
            key.SetAttribute("use", "signing");
            var keyInfo = document.CreateElement("ds", "KeyInfo", Saml.DsigNs);
            var data = document.CreateElement("ds", "X509Data", Saml.DsigNs);
            var cert = document.CreateElement("ds", "X509Certificate", Saml.DsigNs);
            cert.InnerText = Convert.ToBase64String(certificate.RawData);
            data.AppendChild(cert);
            keyInfo.AppendChild(data);
            key.AppendChild(keyInfo);
            idp.AppendChild(key);
        }

        foreach (var binding in new[] { Saml.PostBinding, Saml.RedirectBinding })
        {
            var slo = document.CreateElement("md", "SingleLogoutService", Saml.MetadataNs);
            slo.SetAttribute("Binding", binding);
            slo.SetAttribute("Location", endpoint);
            idp.AppendChild(slo);
        }

        foreach (var format in SamlNameIdFormats.Urns.Values.Distinct())
        {
            var element = document.CreateElement("md", "NameIDFormat", Saml.MetadataNs);
            element.InnerText = format;
            idp.AppendChild(element);
        }

        foreach (var binding in new[] { Saml.PostBinding, Saml.RedirectBinding })
        {
            var sso = document.CreateElement("md", "SingleSignOnService", Saml.MetadataNs);
            sso.SetAttribute("Binding", binding);
            sso.SetAttribute("Location", endpoint);
            idp.AppendChild(sso);
        }

        return document.OuterXml;
    }

    /// <summary>
    /// Metadata of the realm as a service provider of one external SAML provider: entity ID = issuer, the broker
    /// endpoint as ACS (HTTP-POST), and the realm's certificates for its signed AuthnRequests (all published keys).
    /// </summary>
    public static string ServiceProviderMetadata(string entityId, string acsUrl, bool wantAssertionsSigned, IEnumerable<X509Certificate2> certificates)
    {
        var document = new XmlDocument();
        var entity = document.CreateElement("md", "EntityDescriptor", Saml.MetadataNs);
        entity.SetAttribute("entityID", entityId);
        document.AppendChild(entity);
        var sp = document.CreateElement("md", "SPSSODescriptor", Saml.MetadataNs);
        sp.SetAttribute("AuthnRequestsSigned", "true");
        sp.SetAttribute("WantAssertionsSigned", wantAssertionsSigned ? "true" : "false");
        sp.SetAttribute("protocolSupportEnumeration", Saml.ProtocolNs);
        entity.AppendChild(sp);
        foreach (var certificate in certificates)
        {
            var key = document.CreateElement("md", "KeyDescriptor", Saml.MetadataNs);
            key.SetAttribute("use", "signing");
            var keyInfo = document.CreateElement("ds", "KeyInfo", Saml.DsigNs);
            var data = document.CreateElement("ds", "X509Data", Saml.DsigNs);
            var cert = document.CreateElement("ds", "X509Certificate", Saml.DsigNs);
            cert.InnerText = Convert.ToBase64String(certificate.RawData);
            data.AppendChild(cert);
            keyInfo.AppendChild(data);
            key.AppendChild(keyInfo);
            sp.AppendChild(key);
        }

        var acs = document.CreateElement("md", "AssertionConsumerService", Saml.MetadataNs);
        acs.SetAttribute("Binding", Saml.PostBinding);
        acs.SetAttribute("Location", acsUrl);
        acs.SetAttribute("index", "0");
        acs.SetAttribute("isDefault", "true");
        sp.AppendChild(acs);
        return document.OuterXml;
    }

    private static XmlElement StartResponse(XmlDocument document, string name, string issuer, string destination, string? inResponseTo, DateTimeOffset now)
    {
        var response = document.CreateElement("samlp", name, Saml.ProtocolNs);
        response.SetAttribute("xmlns:saml", Saml.AssertionNs);
        response.SetAttribute("ID", Saml.NewId());
        response.SetAttribute("Version", "2.0");
        response.SetAttribute("IssueInstant", Saml.Instant(now));
        response.SetAttribute("Destination", destination);
        if (inResponseTo is not null)
        {
            response.SetAttribute("InResponseTo", inResponseTo);
        }

        document.AppendChild(response);
        AppendText(document, response, "Issuer", issuer);
        return response;
    }

    private static void AppendStatus(XmlDocument document, XmlElement response, string status, string? subStatus, string? message)
    {
        var statusElement = document.CreateElement("samlp", "Status", Saml.ProtocolNs);
        var code = document.CreateElement("samlp", "StatusCode", Saml.ProtocolNs);
        code.SetAttribute("Value", status);
        if (subStatus is not null)
        {
            var inner = document.CreateElement("samlp", "StatusCode", Saml.ProtocolNs);
            inner.SetAttribute("Value", subStatus);
            code.AppendChild(inner);
        }

        statusElement.AppendChild(code);
        if (message is not null)
        {
            var text = document.CreateElement("samlp", "StatusMessage", Saml.ProtocolNs);
            text.InnerText = message;
            statusElement.AppendChild(text);
        }

        response.AppendChild(statusElement);
    }

    private static XmlElement Append(XmlDocument document, XmlElement parent, string name)
    {
        var element = document.CreateElement("saml", name, Saml.AssertionNs);
        parent.AppendChild(element);
        return element;
    }

    private static XmlElement AppendText(XmlDocument document, XmlElement parent, string name, string text)
    {
        var element = Append(document, parent, name);
        element.InnerText = text;
        return element;
    }
}
