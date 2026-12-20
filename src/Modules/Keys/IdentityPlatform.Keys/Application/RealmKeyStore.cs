using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Keys.Contracts;
using IdentityPlatform.Keys.Domain;
using IdentityPlatform.Keys.Infrastructure;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.Tokens;

namespace IdentityPlatform.Keys.Application;

public sealed record SigningKeyDto(string KeyId, string Algorithm, string Status, DateTimeOffset CreatedAt, DateTimeOffset? DeactivatedAt, DateTimeOffset? RetiredAt);

public sealed partial class RealmKeyStore(
    KeysDbContext db, IDataProtectionProvider dataProtection, IMemoryCache cache, IClock clock, IAuditLog audit, ILogger<RealmKeyStore> logger) : IRealmKeyStore
{
    public const string Algorithm = SecurityAlgorithms.RsaSha256;
    private const int KeySize = 2048;
    private static readonly TimeSpan CacheDuration = TimeSpan.FromMinutes(5);

    private readonly IDataProtector _protector = dataProtection.CreateProtector("IdentityPlatform.Keys.SigningKey.v1");

    public async Task<SigningCredentials> GetSigningCredentialsAsync(RealmScope scope, CancellationToken cancellationToken)
    {
        var key = await cache.GetOrCreateAsync(CacheKey("signing", scope), async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = CacheDuration;
            var active = await db.SigningKeys.AsNoTracking()
                .FirstOrDefaultAsync(k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId && k.Status == SigningKeyStatus.Active, cancellationToken)
                ?? await CreateActiveKeyAsync(scope, cancellationToken);
            try
            {
                return ToPrivateKey(active);
            }
            catch (CryptographicException)
            {
                // The Data Protection key ring that encrypted this key is gone (for example a lost volume). The key can
                // no longer sign, so replace it; its public part stays published so issued tokens keep validating.
                LogUnreadableKey(logger, active.KeyId, scope.RealmId);
                var replacement = await ReplaceUnreadableKeyAsync(scope, active.KeyId, cancellationToken);
                return ToPrivateKey(replacement);
            }
        });
        return new SigningCredentials(key!, Algorithm);
    }

    public async Task<X509Certificate2> GetSigningCertificateAsync(RealmScope scope, CancellationToken cancellationToken)
    {
        var active = await db.SigningKeys
            .FirstOrDefaultAsync(k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId && k.Status == SigningKeyStatus.Active, cancellationToken);
        if (active is null)
        {
            await GetSigningCredentialsAsync(scope, cancellationToken);
            active = await db.SigningKeys.FirstAsync(
                k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId && k.Status == SigningKeyStatus.Active, cancellationToken);
        }

        using var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(_protector.Unprotect(active.ProtectedPrivateKey), out _);
        var der = await EnsureCertificateAsync(active, rsa, cancellationToken);
        using var certificate = X509CertificateLoader.LoadCertificate(der);
        return certificate.CopyWithPrivateKey(rsa);
    }

    public async Task<IReadOnlyList<X509Certificate2>> GetPublicCertificatesAsync(RealmScope scope, CancellationToken cancellationToken)
    {
        await GetPublicJwksAsync(scope, cancellationToken);
        var rows = await db.SigningKeys
            .Where(k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId && k.Status != SigningKeyStatus.Retired)
            .OrderBy(k => k.Status).ThenByDescending(k => k.CreatedAt)
            .ToListAsync(cancellationToken);
        var certificates = new List<X509Certificate2>();
        foreach (var row in rows)
        {
            if (row.Certificate is null)
            {
                try
                {
                    using var rsa = RSA.Create();
                    rsa.ImportPkcs8PrivateKey(_protector.Unprotect(row.ProtectedPrivateKey), out _);
                    await EnsureCertificateAsync(row, rsa, cancellationToken);
                }
                catch (CryptographicException)
                {
                    continue;
                }
            }

            certificates.Add(X509CertificateLoader.LoadCertificate(row.Certificate!));
        }

        return certificates;
    }

    /// <summary>Creates and stores the key's self-signed certificate the first time it is needed (valid 10 years).</summary>
    private async Task<byte[]> EnsureCertificateAsync(SigningKey key, RSA rsa, CancellationToken cancellationToken)
    {
        if (key.Certificate is { } existing)
        {
            return existing;
        }

        var request = new CertificateRequest($"CN=IdentityPlatform realm {key.RealmId:N}, OU={key.KeyId}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var serial = SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(key.KeyId))[..16];
        serial[0] &= 0x7F;
        var notBefore = key.CreatedAt.AddMinutes(-5);
        using var certificate = request.Create(new X500DistinguishedName($"CN=IdentityPlatform realm {key.RealmId:N}, OU={key.KeyId}"),
            X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1), notBefore, notBefore.AddYears(10), serial);
        key.SetCertificate(certificate.Export(X509ContentType.Cert));
        await db.SaveChangesAsync(cancellationToken);
        return key.Certificate!;
    }

    public async Task<IReadOnlyList<SecurityKey>> GetValidationKeysAsync(RealmScope scope, CancellationToken cancellationToken) =>
        (await GetPublicJwksAsync(scope, cancellationToken)).Cast<SecurityKey>().ToList();

    public async Task<IReadOnlyList<JsonWebKey>> GetPublicJwksAsync(RealmScope scope, CancellationToken cancellationToken)
    {
        var keys = await cache.GetOrCreateAsync(CacheKey("public", scope), async entry =>
        {
            entry.AbsoluteExpirationRelativeToNow = CacheDuration;
            var rows = await db.SigningKeys.AsNoTracking()
                .Where(k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId && k.Status != SigningKeyStatus.Retired)
                .OrderByDescending(k => k.CreatedAt)
                .ToListAsync(cancellationToken);
            if (rows.Count == 0)
            {
                rows.Add(await CreateActiveKeyAsync(scope, cancellationToken));
            }

            return rows.Select(k => new JsonWebKey(k.PublicJwk)).ToList();
        });
        return keys!;
    }

    public async Task<IReadOnlyList<SigningKeyDto>> ListAsync(RealmScope scope, CancellationToken cancellationToken) =>
        await db.SigningKeys.AsNoTracking()
            .Where(k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId)
            .OrderByDescending(k => k.CreatedAt)
            .Select(k => new SigningKeyDto(k.KeyId, k.Algorithm, k.Status.ToString(), k.CreatedAt, k.DeactivatedAt, k.RetiredAt))
            .ToListAsync(cancellationToken);

    /// <summary>Creates a new active key; the previous active key becomes passive and stays published.</summary>
    public async Task<SigningKeyDto> RotateAsync(RealmScope scope, CancellationToken cancellationToken)
    {
        var current = await db.SigningKeys
            .Where(k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId && k.Status == SigningKeyStatus.Active)
            .ToListAsync(cancellationToken);
        foreach (var key in current)
        {
            key.Deactivate(clock.UtcNow);
        }

        await db.SaveChangesAsync(cancellationToken);
        var created = await CreateActiveKeyAsync(scope, cancellationToken);
        Invalidate(scope);
        await audit.RecordAsync(new AuditEntry("key.rotated", AuditOutcome.Success, scope.TenantId, scope.RealmId, "signing_key", created.KeyId), cancellationToken);
        return new SigningKeyDto(created.KeyId, created.Algorithm, created.Status.ToString(), created.CreatedAt, null, null);
    }

    public async Task<Result> RetireAsync(RealmScope scope, string keyId, CancellationToken cancellationToken)
    {
        var key = await db.SigningKeys.FirstOrDefaultAsync(k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId && k.KeyId == keyId, cancellationToken);
        if (key is null)
        {
            return Error.NotFound("key.not_found", "Signing key not found.");
        }

        var retired = key.Retire(clock.UtcNow);
        if (retired.IsFailure)
        {
            return retired;
        }

        await db.SaveChangesAsync(cancellationToken);
        Invalidate(scope);
        await audit.RecordAsync(new AuditEntry("key.retired", AuditOutcome.Success, scope.TenantId, scope.RealmId, "signing_key", keyId), cancellationToken);
        return Result.Success();
    }

    private async Task<SigningKey> CreateActiveKeyAsync(RealmScope scope, CancellationToken cancellationToken)
    {
        using var rsa = RSA.Create(KeySize);
        var keyId = Base64UrlEncoder.Encode(RandomNumberGenerator.GetBytes(16));
        var parameters = rsa.ExportParameters(includePrivateParameters: false);
        var jwk = new Dictionary<string, string>
        {
            ["kty"] = "RSA",
            ["use"] = "sig",
            ["alg"] = Algorithm,
            ["kid"] = keyId,
            ["n"] = Base64UrlEncoder.Encode(parameters.Modulus),
            ["e"] = Base64UrlEncoder.Encode(parameters.Exponent),
        };
        var entity = new SigningKey(scope, keyId, Algorithm, JsonSerializer.Serialize(jwk), _protector.Protect(rsa.ExportPkcs8PrivateKey()), clock.UtcNow);
        db.SigningKeys.Add(entity);
        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            // Another request created the active key concurrently; use that one.
            db.ChangeTracker.Clear();
            return await db.SigningKeys.AsNoTracking()
                .FirstAsync(k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId && k.Status == SigningKeyStatus.Active, cancellationToken);
        }

        return entity;
    }

    private async Task<SigningKey> ReplaceUnreadableKeyAsync(RealmScope scope, string keyId, CancellationToken cancellationToken)
    {
        var unreadable = await db.SigningKeys.FirstAsync(k => k.TenantId == scope.TenantId && k.RealmId == scope.RealmId && k.KeyId == keyId, cancellationToken);
        unreadable.Deactivate(clock.UtcNow);
        await db.SaveChangesAsync(cancellationToken);
        var replacement = await CreateActiveKeyAsync(scope, cancellationToken);
        cache.Remove(CacheKey("public", scope));
        await audit.RecordAsync(new AuditEntry("key.unreadable_replaced", AuditOutcome.Success, scope.TenantId, scope.RealmId, "signing_key", replacement.KeyId,
            new Dictionary<string, string?> { ["replacedKeyId"] = keyId }), cancellationToken);
        return replacement;
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Signing key {KeyId} of realm {RealmId} cannot be decrypted (Data Protection key ring missing or changed); replacing it with a new key.")]
    private static partial void LogUnreadableKey(ILogger logger, string keyId, Guid realmId);

    private RsaSecurityKey ToPrivateKey(SigningKey key)
    {
        var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(_protector.Unprotect(key.ProtectedPrivateKey), out _);
        return new RsaSecurityKey(rsa) { KeyId = key.KeyId };
    }

    private void Invalidate(RealmScope scope)
    {
        cache.Remove(CacheKey("signing", scope));
        cache.Remove(CacheKey("public", scope));
    }

    private static string CacheKey(string kind, RealmScope scope) => $"keys:{kind}:{scope.TenantId}:{scope.RealmId}";
}
