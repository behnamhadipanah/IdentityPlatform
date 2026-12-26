using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.Options;

namespace IdentityPlatform.Api;

public sealed class KeyRingOptions
{
    public const string Section = "DataProtection";

    /// <summary>Directory of the key ring. It must be persistent and shared by all instances.</summary>
    public string? KeysPath { get; set; }

    /// <summary>PEM file with an RSA certificate and its unencrypted private key. New key ring keys are encrypted with it.</summary>
    public string? CertificatePath { get; set; }

    /// <summary>Certificates used before <see cref="CertificatePath"/>; they only decrypt keys that are already in the ring.</summary>
    public string[] PreviousCertificatePaths { get; set; } = [];

    /// <summary>Lets Production start with a key ring that is not encrypted at rest.</summary>
    public bool AllowUnprotectedKeys { get; set; }
}

/// <summary>
/// Encrypts the Data Protection key ring at rest. The key ring decrypts realm signing keys, TOTP secrets and
/// identity-provider secrets, so a copy of the volume and the database must not be enough to read them.
/// </summary>
internal static partial class KeyRingProtection
{
    private static readonly XNamespace Schema = "http://schemas.asp.net/2015/03/dataProtection";

    public static void AddKeyRing(this IServiceCollection services, IConfiguration configuration, IHostEnvironment environment)
    {
        var options = configuration.GetSection(KeyRingOptions.Section).Get<KeyRingOptions>() ?? new KeyRingOptions();
        if (environment.IsProduction())
        {
            RequireProductionSettings(options, configuration["Audit:IntegrityKey"]);
        }

        var builder = services.AddDataProtection().SetApplicationName("IdentityPlatform");
        if (!string.IsNullOrWhiteSpace(options.KeysPath))
        {
            builder.PersistKeysToFileSystem(new DirectoryInfo(options.KeysPath));
        }

        if (!string.IsNullOrWhiteSpace(options.CertificatePath))
        {
            builder.ProtectKeysWithCertificate(LoadCertificate(options.CertificatePath));
        }

        if (options.PreviousCertificatePaths.Length > 0)
        {
            builder.UnprotectKeysWithAnyCertificate([.. options.PreviousCertificatePaths.Select(LoadCertificate)]);
        }
    }

    /// <summary>
    /// Encrypts keys that were stored before protection was configured, then checks that every key can be read. Without
    /// the check a wrong certificate would go unnoticed: Data Protection would start a new key, and the platform would
    /// replace every realm signing key it can no longer decrypt.
    /// </summary>
    public static void PrepareKeyRing(IServiceProvider services, ILogger logger)
    {
        var options = services.GetRequiredService<IConfiguration>().GetSection(KeyRingOptions.Section).Get<KeyRingOptions>();
        if (string.IsNullOrWhiteSpace(options?.KeysPath))
        {
            return;
        }

        var directory = System.IO.Directory.CreateDirectory(options.KeysPath);
        if (services.GetRequiredService<IOptions<KeyManagementOptions>>().Value.XmlEncryptor is { } encryptor)
        {
            foreach (var file in directory.EnumerateFiles("*.xml").ToList())
            {
                if (EncryptFile(file.FullName, encryptor))
                {
                    LogEncrypted(logger, file.Name);
                }
            }
        }

        foreach (var key in services.GetRequiredService<IKeyManager>().GetAllKeys())
        {
            try
            {
                _ = key.Descriptor;
            }
            catch (Exception e)
            {
                throw new InvalidOperationException(
                    $"Key {key.KeyId} in the Data Protection key ring ({options.KeysPath}) cannot be decrypted. Set DataProtection:CertificatePath "
                    + "to the certificate that encrypted it, or list that certificate in DataProtection:PreviousCertificatePaths. If the certificate "
                    + "is lost for good, move the key file away: realm signing keys are then replaced and users must enroll MFA again.", e);
            }
        }
    }

    private static void RequireProductionSettings(KeyRingOptions options, string? auditKey)
    {
        if (string.IsNullOrWhiteSpace(auditKey))
        {
            throw new InvalidOperationException(
                "Audit:IntegrityKey is required in Production. Create one with: openssl rand -base64 32");
        }

        if (options.AllowUnprotectedKeys)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(options.KeysPath) || string.IsNullOrWhiteSpace(options.CertificatePath))
        {
            throw new InvalidOperationException(
                "DataProtection:KeysPath and DataProtection:CertificatePath are required in Production, so that the key ring is kept and encrypted "
                + "at rest (docs/operations/deployment.md). DataProtection:AllowUnprotectedKeys=true turns this check off.");
        }
    }

    private static X509Certificate2 LoadCertificate(string path)
    {
        try
        {
            var certificate = X509Certificate2.CreateFromPemFile(path);
            using var rsa = certificate.GetRSAPrivateKey();
            return rsa is not null ? certificate : throw new CryptographicException("The certificate has no RSA private key.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        {
            throw new InvalidOperationException(
                $"The key ring certificate {path} cannot be loaded. It must be a PEM file with an RSA certificate and its unencrypted private key, "
                + $"readable by the user the API runs as. {e.Message}", e);
        }
    }

    /// <summary>Replaces the plain-text secrets of one key file, the way Data Protection itself stores an encrypted key.</summary>
    private static bool EncryptFile(string path, IXmlEncryptor encryptor)
    {
        var document = XDocument.Load(path);
        var secrets = document.Descendants().Where(e => (bool?)e.Attribute(Schema + "requiresEncryption") == true).ToList();
        if (secrets.Count == 0)
        {
            return false;
        }

        foreach (var secret in secrets)
        {
            var encrypted = encryptor.Encrypt(new XElement(secret));
            secret.ReplaceWith(new XElement(Schema + "encryptedSecret",
                new XAttribute("decryptorType", encrypted.DecryptorType.AssemblyQualifiedName!), encrypted.EncryptedElement));
        }

        // The ring only reads *.xml, and the rename is atomic: a crash leaves either the old file or the new one.
        var temporary = path + ".tmp";
        using (var stream = new FileStream(temporary, FileMode.Create, FileAccess.Write))
        {
            document.Save(stream);
            stream.Flush(flushToDisk: true);
        }

        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(temporary, File.GetUnixFileMode(path));
        }

        File.Move(temporary, path, overwrite: true);
        return true;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Encrypted the key ring file {File}, which was stored in plain text")]
    private static partial void LogEncrypted(ILogger logger, string file);
}
