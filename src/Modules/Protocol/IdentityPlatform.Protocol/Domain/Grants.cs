using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Protocol.Domain;

/// <summary>Single-use authorization code. Only the SHA-256 of the code is stored.</summary>
public sealed class AuthorizationCode : RealmScopedEntity
{
    private AuthorizationCode()
    {
    }

    public AuthorizationCode(
        RealmScope scope, byte[] codeHash, string clientId, Guid userId, Guid sessionId, string redirectUri,
        IEnumerable<string> scopes, string? nonce, string codeChallenge, DateTimeOffset authTime, DateTimeOffset now, TimeSpan lifetime)
    {
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        CodeHash = codeHash;
        ClientId = clientId;
        UserId = userId;
        SessionId = sessionId;
        RedirectUri = redirectUri;
        Scopes = scopes.ToList();
        Nonce = nonce;
        CodeChallenge = codeChallenge;
        AuthTime = authTime;
        CreatedAt = now;
        ExpiresAt = now + lifetime;
    }

    public byte[] CodeHash { get; private set; } = default!;
    public string ClientId { get; private set; } = default!;
    public Guid UserId { get; private set; }
    public Guid SessionId { get; private set; }
    public string RedirectUri { get; private set; } = default!;
    public List<string> Scopes { get; private set; } = [];
    public string? Nonce { get; private set; }
    public string CodeChallenge { get; private set; } = default!;
    public DateTimeOffset AuthTime { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset ExpiresAt { get; private set; }
    public DateTimeOffset? ConsumedAt { get; private set; }

    /// <summary>Refresh-token family issued from this code, revoked if the code is replayed.</summary>
    public Guid? RefreshFamilyId { get; private set; }
}

/// <summary>Opaque, rotating refresh token. Reuse of a consumed token revokes its whole family.</summary>
public sealed class RefreshToken : RealmScopedEntity
{
    private RefreshToken()
    {
    }

    public RefreshToken(
        RealmScope scope, byte[] tokenHash, Guid familyId, string clientId, Guid userId, Guid sessionId,
        IEnumerable<string> scopes, DateTimeOffset authTime, DateTimeOffset now, TimeSpan lifetime)
    {
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        TokenHash = tokenHash;
        FamilyId = familyId;
        ClientId = clientId;
        UserId = userId;
        SessionId = sessionId;
        Scopes = scopes.ToList();
        AuthTime = authTime;
        CreatedAt = now;
        ExpiresAt = now + lifetime;
    }

    public byte[] TokenHash { get; private set; } = default!;
    public Guid FamilyId { get; private set; }
    public string ClientId { get; private set; } = default!;
    public Guid UserId { get; private set; }
    public Guid SessionId { get; private set; }
    public List<string> Scopes { get; private set; } = [];
    public DateTimeOffset AuthTime { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset ExpiresAt { get; private set; }
    public DateTimeOffset? ConsumedAt { get; private set; }
    public DateTimeOffset? RevokedAt { get; private set; }
}
