using System.Security.Cryptography;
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
