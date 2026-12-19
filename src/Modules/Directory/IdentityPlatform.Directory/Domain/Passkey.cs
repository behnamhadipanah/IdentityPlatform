namespace IdentityPlatform.Directory.Domain;

/// <summary>
/// A WebAuthn public-key credential ("passkey") registered by a user. Only the public key is stored; the private
/// key never leaves the user's authenticator. Credential ids are unique within a realm.
/// </summary>
public sealed class PasskeyCredential
{
    public const int MaxNameLength = 100;

    private PasskeyCredential()
    {
    }

    public PasskeyCredential(
        Guid tenantId, Guid realmId, Guid userId, byte[] credentialId, byte[] publicKey, long signCount, Guid aaGuid, string name, DateTimeOffset now)
    {
        Id = Guid.CreateVersion7();
        TenantId = tenantId;
        RealmId = realmId;
        UserId = userId;
        CredentialId = credentialId;
        PublicKey = publicKey;
        SignCount = signCount;
        AaGuid = aaGuid;
        Name = name.Length > MaxNameLength ? name[..MaxNameLength] : name;
        CreatedAt = now;
    }

    public Guid Id { get; private set; }
    public Guid TenantId { get; private set; }
    public Guid RealmId { get; private set; }
    public Guid UserId { get; private set; }
    public byte[] CredentialId { get; private set; } = [];
    public byte[] PublicKey { get; private set; } = [];

    /// <summary>Signature counter last reported by the authenticator (0 for authenticators that do not count).</summary>
    public long SignCount { get; private set; }

    public Guid AaGuid { get; private set; }
    public string Name { get; private set; } = default!;
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset? LastUsedAt { get; private set; }

    public void MarkUsed(long signCount, DateTimeOffset now)
    {
        SignCount = signCount;
        LastUsedAt = now;
    }
}
