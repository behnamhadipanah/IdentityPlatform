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

/// <summary>
/// One-time email verification link. Only the SHA-256 of the token is stored. It remembers the authorization
/// request that led to registration so the user can continue to the application after verifying.
/// </summary>
public sealed class EmailVerificationTicket : RealmScopedEntity
{
    private EmailVerificationTicket()
    {
    }

    public EmailVerificationTicket(RealmScope scope, byte[] tokenHash, Guid userId, string email, string clientId, string returnQuery, DateTimeOffset now, TimeSpan lifetime)
    {
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        TokenHash = tokenHash;
        UserId = userId;
        Email = email;
        ClientId = clientId;
        ReturnQuery = returnQuery;
        CreatedAt = now;
        ExpiresAt = now + lifetime;
    }

    public byte[] TokenHash { get; private set; } = default!;
    public Guid UserId { get; private set; }

    /// <summary>The address the link was sent to. Verification fails if the user's address changed since.</summary>
    public string Email { get; private set; } = default!;
    public string ClientId { get; private set; } = default!;

    /// <summary>The validated authorization request parameters as a query string (no leading '?').</summary>
    public string ReturnQuery { get; private set; } = default!;
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset ExpiresAt { get; private set; }
    public DateTimeOffset? ConsumedAt { get; private set; }

    public bool IsUsable(DateTimeOffset now) => ConsumedAt is null && now < ExpiresAt;

    public void Consume(DateTimeOffset now) => ConsumedAt = now;
}

/// <summary>One-time password reset link (SHA-256 of the token stored, short lifetime, bound to the address).</summary>
public sealed class PasswordResetTicket : RealmScopedEntity
{
    private PasswordResetTicket()
    {
    }

    public PasswordResetTicket(RealmScope scope, byte[] tokenHash, Guid userId, string email, string returnQuery, DateTimeOffset now, TimeSpan lifetime)
    {
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        TokenHash = tokenHash;
        UserId = userId;
        Email = email;
        ReturnQuery = returnQuery;
        CreatedAt = now;
        ExpiresAt = now + lifetime;
    }

    public byte[] TokenHash { get; private set; } = default!;
    public Guid UserId { get; private set; }
    public string Email { get; private set; } = default!;
    public string ReturnQuery { get; private set; } = default!;
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset ExpiresAt { get; private set; }
    public DateTimeOffset? ConsumedAt { get; private set; }

    public bool IsUsable(DateTimeOffset now) => ConsumedAt is null && now < ExpiresAt;

    public void Consume(DateTimeOffset now) => ConsumedAt = now;
}

/// <summary>
/// A SAML request ID that was already accepted, kept until the request could no longer be valid. Only the SHA-256
/// of client id and request ID is stored; the unique index turns a replayed request into a conflict.
/// </summary>
public sealed class SamlRequestReplay : RealmScopedEntity
{
    private SamlRequestReplay()
    {
    }

    public SamlRequestReplay(RealmScope scope, byte[] requestHash, DateTimeOffset expiresAt)
    {
        TenantId = scope.TenantId;
        RealmId = scope.RealmId;
        RequestHash = requestHash;
        ExpiresAt = expiresAt;
    }

    public byte[] RequestHash { get; private set; } = default!;
    public DateTimeOffset ExpiresAt { get; private set; }
}
