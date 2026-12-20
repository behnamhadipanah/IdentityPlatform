using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.Federation.Domain;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Federation.Application;

/// <summary>What an IdP metadata document says about the provider.</summary>
public sealed record DiscoveredSamlSettings(string EntityId, string SingleSignOnUrl, IReadOnlyList<string> SigningCertificates, string? MetadataUrl);

/// <summary>A response that passed every check: who it is about, and how long its assertion ID must be remembered.</summary>
public sealed record ValidatedSamlResponse(ExternalIdentity Identity, string AssertionId, DateTimeOffset ExpiresAt);

/// <summary>
/// The realm as a SAML 2.0 service provider of an external identity provider: signed AuthnRequests with the
/// HTTP-Redirect binding, and strict validation of the Response posted back to the ACS URL.
/// </summary>
public static class SamlServiceProvider
{
    /// <summary>Largest metadata document read.</summary>
    public const int MaxMetadataBytes = 512 * 1024;

    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(2);

    /// <summary>The SSO URL with a signed AuthnRequest (HTTP-Redirect binding); RelayState carries the broker state.</summary>
    public static string BuildRequestUrl(SamlProviderConfig saml, BrokerLoginRequest request, string serviceProviderEntityId, X509Certificate2 certificate, DateTimeOffset now)
    {
        var document = new XmlDocument();
        var authn = document.CreateElement("samlp", "AuthnRequest", Saml.ProtocolNs);
        authn.SetAttribute("xmlns:saml", Saml.AssertionNs);
        authn.SetAttribute("ID", request.SamlRequestId);
        authn.SetAttribute("Version", "2.0");
        authn.SetAttribute("IssueInstant", Saml.Instant(now));
        authn.SetAttribute("Destination", saml.SingleSignOnUrl);
        authn.SetAttribute("AssertionConsumerServiceURL", request.RedirectUri);
        authn.SetAttribute("ProtocolBinding", Saml.PostBinding);
        document.AppendChild(authn);
        var issuer = document.CreateElement("saml", "Issuer", Saml.AssertionNs);
        issuer.InnerText = serviceProviderEntityId;
        authn.AppendChild(issuer);
        var policy = document.CreateElement("samlp", "NameIDPolicy", Saml.ProtocolNs);
        policy.SetAttribute("Format", SamlProviderConfig.NameIdFormats[saml.NameIdFormat]);
        policy.SetAttribute("AllowCreate", "true");
        authn.AppendChild(policy);

        var query = Saml.SignRedirect("SAMLRequest", Saml.EncodeRedirect(authn.OuterXml), request.State, certificate);
        return saml.SingleSignOnUrl + (saml.SingleSignOnUrl.Contains('?', StringComparison.Ordinal) ? "&" : "?") + query;
    }

    /// <summary>
    /// Checks a Response posted to the ACS URL. Every check must pass: version, destination, InResponseTo, issuer,
    /// success status, exactly one plain (not encrypted) assertion, a signature by one of the provider's
    /// certificates (on the assertion when <see cref="SamlProviderConfig.WantAssertionsSigned"/>), a bearer
    /// confirmation for this ACS that has not expired, the validity window and an audience restriction for this
    /// service provider. Only the verified assertion is read.
    /// </summary>
    public static Result<ValidatedSamlResponse> Validate(
        XmlDocument document, string alias, SamlProviderConfig saml, bool trustEmail, SamlBrokerCallback callback, IReadOnlyList<X509Certificate2> certificates,
        DateTimeOffset now)
    {
        static Error Invalid(string reason) => Error.Validation(FederationErrors.InvalidResponse, reason);

        var response = document.DocumentElement;
        if (response is null || response.NamespaceURI != Saml.ProtocolNs || response.LocalName != "Response" || response.GetAttribute("Version") != "2.0")
        {
            return Invalid("Not a SAML 2.0 Response.");
        }

        var destination = response.GetAttribute("Destination");
        if (destination.Length > 0 && destination != callback.AcsUrl)
        {
            return Invalid("Destination is not this ACS URL.");
        }

        if (response.GetAttribute("InResponseTo") != callback.RequestId)
        {
            return Invalid("InResponseTo does not match the request.");
        }

        if (Saml.ChildText(response, Saml.AssertionNs, "Issuer") is { Length: > 0 } responseIssuer && responseIssuer != saml.EntityId)
        {
            return Invalid("The response comes from another issuer.");
        }

        var status = Saml.Child(response, Saml.ProtocolNs, "Status");
        var statusCode = status is null ? null : Saml.Child(status, Saml.ProtocolNs, "StatusCode")?.GetAttribute("Value");
        if (statusCode != Saml.StatusSuccess)
        {
            return Error.Validation(FederationErrors.ProviderError, $"The provider answered {statusCode ?? "without a status"}.");
        }

        if (Saml.Child(response, Saml.AssertionNs, "EncryptedAssertion") is not null)
        {
            return Invalid("Encrypted assertions are not supported.");
        }

        var assertions = response.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == "Assertion" && e.NamespaceURI == Saml.AssertionNs).ToList();
        if (assertions.Count != 1)
        {
            return Invalid("The response must hold exactly one assertion.");
        }

        var assertion = assertions[0];
        var responseSigned = Saml.Child(response, Saml.DsigNs, "Signature") is not null && certificates.Any(c => Saml.VerifyEnvelopedSignature(response, c));
        var assertionSigned = Saml.Child(assertion, Saml.DsigNs, "Signature") is not null && certificates.Any(c => Saml.VerifyEnvelopedSignature(assertion, c));
        if (saml.WantAssertionsSigned ? !assertionSigned : !(assertionSigned || responseSigned))
        {
            return Error.Validation(FederationErrors.InvalidSignature, "No valid signature from the provider's certificates.");
        }

        if (Saml.ChildText(assertion, Saml.AssertionNs, "Issuer") != saml.EntityId)
        {
            return Invalid("The assertion comes from another issuer.");
        }

        var subject = Saml.Child(assertion, Saml.AssertionNs, "Subject");
        var nameIdElement = subject is null ? null : Saml.Child(subject, Saml.AssertionNs, "NameID");
        var nameId = nameIdElement?.InnerText.Trim();
        var bearer = subject?.ChildNodes.OfType<XmlElement>()
            .Where(e => e.LocalName == "SubjectConfirmation" && e.NamespaceURI == Saml.AssertionNs && e.GetAttribute("Method") == Saml.BearerConfirmation)
            .Select(e => Saml.Child(e, Saml.AssertionNs, "SubjectConfirmationData"))
            .FirstOrDefault(d => d is not null
                && d.GetAttribute("Recipient") == callback.AcsUrl
                && (d.GetAttribute("InResponseTo") is "" || d.GetAttribute("InResponseTo") == callback.RequestId)
                && Saml.ParseInstant(d.GetAttribute("NotOnOrAfter")) is { } until && until > now - ClockSkew
                && (Saml.ParseInstant(d.GetAttribute("NotBefore")) is not { } from || from <= now + ClockSkew));
        if (bearer is null)
        {
            return Invalid("No bearer confirmation for this ACS URL that is still valid.");
        }

        var conditions = Saml.Child(assertion, Saml.AssertionNs, "Conditions");
        if (conditions is null)
        {
            return Invalid("The assertion has no conditions.");
        }

        if ((Saml.ParseInstant(conditions.GetAttribute("NotBefore")) is { } notBefore && notBefore > now + ClockSkew)
            || (Saml.ParseInstant(conditions.GetAttribute("NotOnOrAfter")) is { } notOnOrAfter && notOnOrAfter <= now - ClockSkew))
        {
            return Invalid("The assertion is expired or not yet valid.");
        }

        var restrictions = conditions.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == "AudienceRestriction" && e.NamespaceURI == Saml.AssertionNs).ToList();
        if (restrictions.Count == 0 || restrictions.Any(r => r.ChildNodes.OfType<XmlElement>()
                .All(a => a.LocalName != "Audience" || a.NamespaceURI != Saml.AssertionNs || a.InnerText.Trim() != callback.ServiceProviderEntityId)))
        {
            return Invalid("The assertion is not meant for this service provider.");
        }

        var assertionId = assertion.GetAttribute("ID");
        if (string.IsNullOrEmpty(assertionId) || assertionId.Length > 256)
        {
            return Invalid("The assertion has no valid ID.");
        }

        var attributes = ReadAttributes(assertion);
        string? Attribute(string? name) => string.IsNullOrWhiteSpace(name) ? null : attributes.GetValueOrDefault(name);

        var principal = string.IsNullOrWhiteSpace(saml.PrincipalAttribute) ? nameId : Attribute(saml.PrincipalAttribute);
        if (string.IsNullOrEmpty(principal) || principal.Length > 255)
        {
            return Invalid("The assertion does not identify the user.");
        }

        var emailNameId = nameIdElement?.GetAttribute("Format") == SamlProviderConfig.NameIdFormats["email"] ? nameId : null;
        var email = Attribute(saml.EmailAttribute) ?? emailNameId;
        var transient = nameIdElement?.GetAttribute("Format") == SamlProviderConfig.NameIdFormats["transient"];
        var username = string.IsNullOrWhiteSpace(saml.UsernameAttribute) ? (transient ? null : nameId) : Attribute(saml.UsernameAttribute);
        var expires = Saml.ParseInstant(bearer.GetAttribute("NotOnOrAfter"))!.Value + ClockSkew;
        var identity = new ExternalIdentity(
            alias, principal, username, email is { Length: <= 254 } ? email : null, trustEmail && email is not null,
            Attribute(saml.FirstNameAttribute), Attribute(saml.LastNameAttribute));
        return new ValidatedSamlResponse(identity, assertionId, expires);
    }

    /// <summary>The first value of each attribute of the assertion.</summary>
    private static Dictionary<string, string> ReadAttributes(XmlElement assertion)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var statement in assertion.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == "AttributeStatement" && e.NamespaceURI == Saml.AssertionNs))
        {
            foreach (var attribute in statement.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == "Attribute" && e.NamespaceURI == Saml.AssertionNs))
            {
                var value = Saml.ChildText(attribute, Saml.AssertionNs, "AttributeValue");
                foreach (var name in new[] { attribute.GetAttribute("Name"), attribute.GetAttribute("FriendlyName") })
                {
                    if (name.Length > 0 && !string.IsNullOrEmpty(value))
                    {
                        values.TryAdd(name, value);
                    }
                }
            }
        }

        return values;
    }

    /// <summary>Reads an IdP metadata document: entity ID, the HTTP-Redirect SSO URL and the signing certificates.</summary>
    public static Result<DiscoveredSamlSettings> ParseMetadata(byte[] bytes, string? metadataUrl)
    {
        static Error Invalid(string reason) => Error.Validation("identity_provider.metadata.invalid", reason);

        var document = Saml.Load(bytes, MaxMetadataBytes);
        var root = document?.DocumentElement;
        if (root is null || root.NamespaceURI != Saml.MetadataNs)
        {
            return Invalid("Not a SAML metadata document.");
        }

        // A document of several entities (a federation) is refused: pick the provider's own metadata.
        var entity = root.LocalName == "EntityDescriptor" ? root : null;
        var idp = entity is null ? null : Saml.Child(entity, Saml.MetadataNs, "IDPSSODescriptor");
        if (entity is null || idp is null)
        {
            return Invalid("The document has no identity provider (IDPSSODescriptor).");
        }

        var sso = idp.ChildNodes.OfType<XmlElement>()
            .FirstOrDefault(e => e.LocalName == "SingleSignOnService" && e.NamespaceURI == Saml.MetadataNs && e.GetAttribute("Binding") == Saml.RedirectBinding)
            ?.GetAttribute("Location");
        if (string.IsNullOrEmpty(sso))
        {
            return Invalid("The provider offers no HTTP-Redirect single sign-on service.");
        }

        var certificates = idp.ChildNodes.OfType<XmlElement>()
            .Where(e => e.LocalName == "KeyDescriptor" && e.NamespaceURI == Saml.MetadataNs && e.GetAttribute("use") is "" or "signing")
            .SelectMany(k => k.GetElementsByTagName("X509Certificate", Saml.DsigNs).OfType<XmlElement>())
            .Select(c => string.Concat(c.InnerText.Where(ch => !char.IsWhiteSpace(ch))))
            .Where(c => c.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .Take(SamlProviderConfig.MaxCertificates)
            .ToList();
        if (certificates.Count == 0)
        {
            return Invalid("The metadata lists no signing certificate.");
        }

        return new DiscoveredSamlSettings(entity.GetAttribute("entityID"), sso, certificates, metadataUrl);
    }

    public static byte[] AssertionHash(string alias, string assertionId) => SHA256.HashData(Encoding.UTF8.GetBytes($"{alias}\n{assertionId}"));
}
