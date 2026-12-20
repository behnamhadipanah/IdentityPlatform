using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;

namespace IdentityPlatform.BuildingBlocks;

/// <summary>SAML 2.0 names used by the identity provider.</summary>
public static class Saml
{
    public const string ProtocolNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    public const string AssertionNs = "urn:oasis:names:tc:SAML:2.0:assertion";
    public const string MetadataNs = "urn:oasis:names:tc:SAML:2.0:metadata";
    public const string DsigNs = SignedXml.XmlDsigNamespaceUrl;

    public const string RedirectBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    public const string PostBinding = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    public const string BearerConfirmation = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
    public const string AttributeNameFormatBasic = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic";

    public const string StatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";
    public const string StatusRequester = "urn:oasis:names:tc:SAML:2.0:status:Requester";
    public const string StatusResponder = "urn:oasis:names:tc:SAML:2.0:status:Responder";
    public const string StatusRequestDenied = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied";
    public const string StatusNoPassive = "urn:oasis:names:tc:SAML:2.0:status:NoPassive";
    public const string StatusAuthnFailed = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed";

    public const string PasswordContext = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
    public const string UnspecifiedContext = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified";

    public const string RsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
    public const string RsaSha384 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
    public const string RsaSha512 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";

    /// <summary>Signature algorithms accepted on requests. RSA-SHA1 is refused.</summary>
    public static readonly IReadOnlyDictionary<string, HashAlgorithmName> AcceptedSignatureAlgorithms = new Dictionary<string, HashAlgorithmName>(StringComparer.Ordinal)
    {
        [RsaSha256] = HashAlgorithmName.SHA256,
        [RsaSha384] = HashAlgorithmName.SHA384,
        [RsaSha512] = HashAlgorithmName.SHA512,
    };

    private static readonly string[] AcceptedDigests =
    [
        SignedXml.XmlDsigSHA256Url, SignedXml.XmlDsigSHA384Url, SignedXml.XmlDsigSHA512Url,
    ];

    /// <summary>Largest SAML message accepted, after decoding and inflating.</summary>
    public const int MaxMessageBytes = 64 * 1024;

    public static string NewId() => "_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(20));

    public static string Instant(DateTimeOffset value) =>
        value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fff'Z'", CultureInfo.InvariantCulture);

    /// <summary>Loads XML with DTDs and external entities refused (XXE, billion laughs).</summary>
    public static XmlDocument? Load(byte[] bytes, int maxBytes = MaxMessageBytes)
    {
        if (bytes.Length == 0 || bytes.Length > maxBytes)
        {
            return null;
        }

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = maxBytes,
            IgnoreProcessingInstructions = true,
        };
        try
        {
            using var stream = new MemoryStream(bytes);
            using var reader = XmlReader.Create(stream, settings);
            var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
            document.Load(reader);
            return document;
        }
        catch (XmlException)
        {
            return null;
        }
    }

    /// <summary>Decodes a message sent with the HTTP-POST binding (base64).</summary>
    public static byte[]? DecodePost(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > MaxMessageBytes * 2)
        {
            return null;
        }

        try
        {
            return Convert.FromBase64String(value);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>Decodes a message sent with the HTTP-Redirect binding (base64 of raw DEFLATE).</summary>
    public static byte[]? DecodeRedirect(string? value)
    {
        var compressed = DecodePost(value);
        if (compressed is null)
        {
            return null;
        }

        try
        {
            using var input = new DeflateStream(new MemoryStream(compressed), CompressionMode.Decompress);
            using var output = new MemoryStream();
            var buffer = new byte[8192];
            int read;
            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
            {
                output.Write(buffer, 0, read);
                if (output.Length > MaxMessageBytes)
                {
                    return null;
                }
            }

            return output.ToArray();
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    public static string EncodeRedirect(string xml)
    {
        using var output = new MemoryStream();
        using (var deflate = new DeflateStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            deflate.Write(Encoding.UTF8.GetBytes(xml));
        }

        return Convert.ToBase64String(output.ToArray());
    }

    /// <summary>
    /// Verifies the enveloped signature of the document's root element. Guards against signature wrapping: the
    /// signature must be a direct child of the root, reference the root by its ID, and the ID must be unique.
    /// </summary>
    public static bool VerifyEnvelopedSignature(XmlDocument document, X509Certificate2 certificate) =>
        document.DocumentElement is { } root && VerifyEnvelopedSignature(root, certificate);

    /// <summary>
    /// Verifies the enveloped signature of <paramref name="root"/> (a message or an assertion inside one): the signature
    /// must be its direct child and reference it by an ID that occurs once in the whole document.
    /// </summary>
    public static bool VerifyEnvelopedSignature(XmlElement root, X509Certificate2 certificate)
    {
        var document = root.OwnerDocument;
        var id = root.GetAttribute("ID");
        if (string.IsNullOrEmpty(id))
        {
            return false;
        }

        var signatures = root.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == "Signature" && e.NamespaceURI == DsigNs).ToList();
        if (signatures.Count != 1 || CountIds(document, id) != 1)
        {
            return false;
        }

        try
        {
            var signed = new SignedXml(root);
            signed.LoadXml(signatures[0]);
            if (signed.SignedInfo is not { } info || info.References.Count != 1 || info.References[0] is not Reference reference
                || reference.Uri != "#" + id || info.SignatureMethod is not { } method || !AcceptedSignatureAlgorithms.ContainsKey(method)
                || !AcceptedDigests.Contains(reference.DigestMethod, StringComparer.Ordinal))
            {
                return false;
            }

            using var key = certificate.GetRSAPublicKey();
            return key is not null && signed.CheckSignature(key);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies a HTTP-Redirect binding signature over the raw, still URL-encoded query parameters, in the order the
    /// binding fixes: <c>SAMLRequest|SAMLResponse</c>, <c>RelayState</c>, <c>SigAlg</c>.
    /// </summary>
    public static bool VerifyRedirectSignature(string? rawQuery, string messageParameter, X509Certificate2 certificate)
    {
        var raw = ParseRawQuery(rawQuery);
        if (!raw.TryGetValue(messageParameter, out var message) || !raw.TryGetValue("SigAlg", out var sigAlgRaw) || !raw.TryGetValue("Signature", out var signatureRaw))
        {
            return false;
        }

        var sigAlg = Uri.UnescapeDataString(sigAlgRaw.Replace('+', ' '));
        if (!AcceptedSignatureAlgorithms.TryGetValue(sigAlg, out var hash))
        {
            return false;
        }

        var signedText = $"{messageParameter}={message}";
        if (raw.TryGetValue("RelayState", out var relay))
        {
            signedText += $"&RelayState={relay}";
        }

        signedText += $"&SigAlg={sigAlgRaw}";
        try
        {
            var signature = Convert.FromBase64String(Uri.UnescapeDataString(signatureRaw.Replace('+', ' ')));
            using var key = certificate.GetRSAPublicKey();
            return key is not null && key.VerifyData(Encoding.UTF8.GetBytes(signedText), signature, hash, RSASignaturePadding.Pkcs1);
        }
        catch (Exception exception) when (exception is FormatException or CryptographicException)
        {
            return false;
        }
    }

    /// <summary>Signs a HTTP-Redirect binding message and returns the query string (without "?").</summary>
    public static string SignRedirect(string messageParameter, string encodedMessage, string? relayState, X509Certificate2 certificate)
    {
        var query = $"{messageParameter}={Uri.EscapeDataString(encodedMessage)}";
        if (relayState is not null)
        {
            query += $"&RelayState={Uri.EscapeDataString(relayState)}";
        }

        query += $"&SigAlg={Uri.EscapeDataString(RsaSha256)}";
        using var key = certificate.GetRSAPrivateKey() ?? throw new InvalidOperationException("The certificate has no RSA private key.");
        var signature = key.SignData(Encoding.UTF8.GetBytes(query), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return query + $"&Signature={Uri.EscapeDataString(Convert.ToBase64String(signature))}";
    }

    /// <summary>
    /// Adds an enveloped signature (exclusive C14N, RSA-SHA256, SHA-256 digest) to <paramref name="element"/>, placed
    /// right after its Issuer as the schema requires.
    /// </summary>
    public static void Sign(XmlElement element, X509Certificate2 certificate)
    {
        var id = element.GetAttribute("ID");
        using var key = certificate.GetRSAPrivateKey() ?? throw new InvalidOperationException("The certificate has no RSA private key.");
        var signed = new SignedXml(element) { SigningKey = key };
        signed.SignedInfo!.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        signed.SignedInfo.SignatureMethod = RsaSha256;
        var reference = new Reference("#" + id) { DigestMethod = SignedXml.XmlDsigSHA256Url };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        var keyInfo = new KeyInfo();
        keyInfo.AddClause(new KeyInfoX509Data(certificate));
        signed.KeyInfo = keyInfo;
        signed.ComputeSignature();
        var signature = element.OwnerDocument.ImportNode(signed.GetXml(), true);
        var issuer = element.ChildNodes.OfType<XmlElement>().FirstOrDefault(e => e.LocalName == "Issuer" && e.NamespaceURI == AssertionNs);
        if (issuer is null)
        {
            element.PrependChild(signature);
        }
        else
        {
            element.InsertAfter(signature, issuer);
        }
    }

    /// <summary>Parses an SP certificate saved on a SAML client (base64 DER, PEM armour allowed).</summary>
    public static X509Certificate2? ParseCertificate(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var body = string.Concat(value
            .Replace("-----BEGIN CERTIFICATE-----", string.Empty, StringComparison.Ordinal)
            .Replace("-----END CERTIFICATE-----", string.Empty, StringComparison.Ordinal)
            .Where(c => !char.IsWhiteSpace(c)));
        try
        {
            return X509CertificateLoader.LoadCertificate(Convert.FromBase64String(body));
        }
        catch (Exception exception) when (exception is FormatException or CryptographicException)
        {
            return null;
        }
    }

    public static XmlElement? Child(XmlElement parent, string ns, string localName) =>
        parent.ChildNodes.OfType<XmlElement>().FirstOrDefault(e => e.LocalName == localName && e.NamespaceURI == ns);

    public static string? ChildText(XmlElement parent, string ns, string localName) => Child(parent, ns, localName)?.InnerText.Trim();

    public static DateTimeOffset? ParseInstant(string? value) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed)
            ? parsed
            : null;

    private static int CountIds(XmlDocument document, string id) =>
        document.SelectNodes("//*[@ID or @Id or @id]")!.OfType<XmlElement>()
            .Count(e => e.GetAttribute("ID") == id || e.GetAttribute("Id") == id || e.GetAttribute("id") == id);

    private static Dictionary<string, string> ParseRawQuery(string? rawQuery)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in (rawQuery ?? string.Empty).TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = part.IndexOf('=', StringComparison.Ordinal);
            var name = separator < 0 ? part : part[..separator];
            // Duplicate parameters are ambiguous for the signature: the first one wins and the rest are ignored.
            result.TryAdd(name, separator < 0 ? string.Empty : part[(separator + 1)..]);
        }

        return result;
    }
}
