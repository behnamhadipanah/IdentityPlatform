using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Keys.Domain;

public enum SigningKeyStatus
{
    /// <summary>Signs new tokens and is published.</summary>
    Active,

    /// <summary>No longer signs, still published so existing tokens validate.</summary>
    Passive,

    /// <summary>Not published; tokens signed with it no longer validate.</summary>
    Retired,
}

public sealed class SigningKey : RealmScopedEntity
{
    private SigningKey()
    {
    }

    public SigningKey(RealmScope scope, string keyId, string algorithm, string publicJwk, byte[] protectedPrivateKey, DateTimeOffset now)
    {
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        KeyId = keyId;
        Algorithm = algorithm;
        PublicJwk = publicJwk;
        ProtectedPrivateKey = protectedPrivateKey;
        Status = SigningKeyStatus.Active;
        CreatedAt = now;
    }

    public string KeyId { get; private set; } = default!;
    public string Algorithm { get; private set; } = default!;

    /// <summary>Public part as JWK JSON.</summary>
    public string PublicJwk { get; private set; } = default!;

    /// <summary>PKCS#8 private key encrypted with ASP.NET Core Data Protection. Never stored in plain text.</summary>
    public byte[] ProtectedPrivateKey { get; private set; } = default!;
    /// <summary>Self-signed X.509 certificate (DER) for the key, for SAML metadata and XML signatures. Created on first use.</summary>
    public byte[]? Certificate { get; private set; }
    public SigningKeyStatus Status { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset? DeactivatedAt { get; private set; }
    public DateTimeOffset? RetiredAt { get; private set; }

    public void SetCertificate(byte[] der) => Certificate ??= der;

    public void Deactivate(DateTimeOffset now)
    {
        if (Status == SigningKeyStatus.Active)
        {
            Status = SigningKeyStatus.Passive;
            DeactivatedAt = now;
        }
    }

    public Result Retire(DateTimeOffset now)
    {
        if (Status == SigningKeyStatus.Active)
        {
            return Error.Conflict("key.active", "Rotate the key before retiring it.");
        }

        Status = SigningKeyStatus.Retired;
        RetiredAt = now;
        return Result.Success();
    }
}
