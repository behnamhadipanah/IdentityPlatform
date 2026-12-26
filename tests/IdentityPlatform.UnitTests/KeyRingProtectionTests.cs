using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using IdentityPlatform.Api;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Internal;
using Microsoft.Extensions.Logging.Abstractions;

namespace IdentityPlatform.UnitTests;

public sealed class KeyRingProtectionTests : IDisposable
{
    private readonly DirectoryInfo _directory = System.IO.Directory.CreateTempSubdirectory("keyring-tests-");

    private string Ring => Path.Combine(_directory.FullName, "ring");

    public void Dispose() => _directory.Delete(recursive: true);

    [Fact]
    public void New_keys_are_encrypted_with_the_certificate()
    {
        Start(("CertificatePath", NewCertificate("a"))).CreateProtector("test").Protect("secret");

        AssertRingIsEncrypted();
    }

    [Fact]
    public void Existing_plain_text_keys_are_encrypted_and_still_decrypt_old_data()
    {
        var protectedBefore = Start().CreateProtector("test").Protect("secret");
        Assert.Contains("<masterKey", ReadRing(), StringComparison.Ordinal);

        var certificate = NewCertificate("a");
        var after = Start(("CertificatePath", certificate));

        AssertRingIsEncrypted();
        if (!OperatingSystem.IsWindows())
        {
            foreach (var file in System.IO.Directory.GetFiles(Ring))
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
            }
        }

        Assert.Equal("secret", after.CreateProtector("test").Unprotect(protectedBefore));
        // A later start reads the converted files, without converting them again.
        var ring = ReadRing();
        Assert.Equal("secret", Start(("CertificatePath", certificate)).CreateProtector("test").Unprotect(protectedBefore));
        Assert.Equal(ring, ReadRing());
    }

    [Fact]
    public void Startup_fails_when_the_ring_was_encrypted_with_another_certificate()
    {
        var first = NewCertificate("a");
        var protectedBefore = Start(("CertificatePath", first)).CreateProtector("test").Protect("secret");
        var second = NewCertificate("b");

        Assert.Contains("cannot be decrypted", Assert.Throws<InvalidOperationException>(() => Start(("CertificatePath", second))).Message, StringComparison.Ordinal);
        Assert.Contains("cannot be decrypted", Assert.Throws<InvalidOperationException>(() => Start()).Message, StringComparison.Ordinal);

        var rotated = Start(("CertificatePath", second), ("PreviousCertificatePaths:0", first));
        Assert.Equal("secret", rotated.CreateProtector("test").Unprotect(protectedBefore));
    }

    [Fact]
    public void A_missing_certificate_file_is_reported()
    {
        var error = Assert.Throws<InvalidOperationException>(() => Start(("CertificatePath", Path.Combine(_directory.FullName, "missing.pem"))));
        Assert.Contains("missing.pem", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Production_requires_the_audit_key_and_an_encrypted_ring()
    {
        var certificate = NewCertificate("a");

        Assert.Contains("Audit:IntegrityKey", Assert.Throws<InvalidOperationException>(
            () => Start(Environments.Production, null, ("CertificatePath", certificate))).Message, StringComparison.Ordinal);
        Assert.Contains("DataProtection:CertificatePath", Assert.Throws<InvalidOperationException>(
            () => Start(Environments.Production, "key")).Message, StringComparison.Ordinal);

        Start(Environments.Production, "key", ("AllowUnprotectedKeys", "true"));
        Start(Environments.Production, "key", ("CertificatePath", certificate));
    }

    private IDataProtectionProvider Start(params (string Key, string Value)[] settings) => Start("Testing", null, settings);

    /// <summary>Does what the host does at startup.</summary>
    private IDataProtectionProvider Start(string environment, string? auditKey, params (string Key, string Value)[] settings)
    {
        var values = settings.ToDictionary(s => $"DataProtection:{s.Key}", string? (s) => s.Value);
        values["DataProtection:KeysPath"] = Ring;
        values["Audit:IntegrityKey"] = auditKey;
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        var services = new ServiceCollection().AddLogging().AddSingleton<IConfiguration>(configuration);
        services.AddKeyRing(configuration, new HostingEnvironment { EnvironmentName = environment });
        var provider = services.BuildServiceProvider();
        KeyRingProtection.PrepareKeyRing(provider, NullLogger.Instance);
        return provider.GetRequiredService<IDataProtectionProvider>();
    }

    private void AssertRingIsEncrypted()
    {
        var ring = ReadRing();
        Assert.Contains("<encryptedSecret", ring, StringComparison.Ordinal);
        Assert.DoesNotContain("<masterKey", ring, StringComparison.Ordinal);
    }

    private string ReadRing() => string.Concat(System.IO.Directory.GetFiles(Ring).Order(StringComparer.Ordinal).Select(File.ReadAllText));

    private string NewCertificate(string name)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var path = Path.Combine(_directory.FullName, name + ".pem");
        File.WriteAllText(path, certificate.ExportCertificatePem() + "\n" + rsa.ExportPkcs8PrivateKeyPem());
        return path;
    }
}
