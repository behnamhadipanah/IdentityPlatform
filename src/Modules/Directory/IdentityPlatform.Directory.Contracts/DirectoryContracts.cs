using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Directory.Contracts;

public enum PasswordCheckOutcome
{
    Success,
    InvalidCredentials,
    LockedOut,
    Disabled,
}

public sealed record PasswordCheckResult(PasswordCheckOutcome Outcome, Guid? UserId);

public sealed record UserClaims(
    Guid Id,
    string Username,
    string? Email,
    bool EmailVerified,
    string? FirstName,
    string? LastName,
    bool Enabled,
    IReadOnlyList<string> Groups,
    IReadOnlyDictionary<string, string> Attributes)
{
    public string? Name => string.Join(' ', new[] { FirstName, LastName }.Where(p => !string.IsNullOrWhiteSpace(p))) is { Length: > 0 } n ? n : null;
}

/// <summary>A user creating their own account on the hosted registration page.</summary>
public sealed record SelfRegistration(string Username, string Email, string? FirstName, string? LastName, string Password);

/// <summary>A passkey's public part, as needed to check a WebAuthn assertion.</summary>
public sealed record StoredPasskey(Guid UserId, byte[] CredentialId, byte[] PublicKey, long SignCount);

/// <summary>A passkey that passed WebAuthn registration, ready to be stored for a user.</summary>
public sealed record NewPasskey(byte[] CredentialId, byte[] PublicKey, long SignCount, Guid AaGuid, string Name);

/// <summary>Changes a user makes to their own profile. Null leaves a field unchanged; a new email must be verified again.</summary>
public sealed record ProfileUpdate(string? Email, string? FirstName, string? LastName);

/// <summary>A passkey as shown to its own user (no key material).</summary>
public sealed record AccountPasskey(Guid Id, string Name, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt);

/// <summary>
/// A user created from an external identity on its first sign-in, without a password. The first candidate username
/// that is valid and free is used.
/// </summary>
public sealed record FederatedUser(IReadOnlyList<string> UsernameCandidates, string? Email, bool EmailVerified, string? FirstName, string? LastName);

public interface IUserDirectory
{
    /// <summary>Creates a user for an external identity. Fails when the email belongs to another user or no candidate username is usable.</summary>
    Task<Result<Guid>> ProvisionAsync(RealmScope scope, FederatedUser federated, CancellationToken cancellationToken);

    /// <summary>True when the user has a password.</summary>
    Task<bool> HasPasswordAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);

    /// <summary>Applies a user's own profile change. Changing the email clears its verified flag.</summary>
    Task<Result<UserClaims>> UpdateProfileAsync(RealmScope scope, Guid userId, ProfileUpdate update, CancellationToken cancellationToken);

    /// <summary>Sets a new password after applying the realm password policy.</summary>
    Task<Result> SetPasswordAsync(RealmScope scope, Guid userId, string? password, CancellationToken ct);

    /// <summary>Removes the user's authenticator (no-op when there is none).</summary>
    Task<Result> RemoveOtpAsync(RealmScope scope, Guid userId, CancellationToken ct);

    /// <summary>The user's passkeys, oldest first.</summary>
    Task<IReadOnlyList<AccountPasskey>> GetPasskeysAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);

    /// <summary>Removes one of the user's passkeys.</summary>
    Task<Result> RemovePasskeyAsync(RealmScope scope, Guid userId, Guid passkeyId, CancellationToken ct);

    /// <summary>Creates a self-registered user (email not verified) after applying the realm password policy.</summary>
    Task<Result<Guid>> RegisterAsync(RealmScope scope, SelfRegistration registration, CancellationToken cancellationToken);

    /// <summary>True when the user has a TOTP authenticator.</summary>
    Task<bool> HasOtpAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);

    /// <summary>
    /// Checks a TOTP code (one step of drift, never the same step twice). A wrong code counts as a login failure
    /// for the realm lockout; a locked account always fails.
    /// </summary>
    Task<bool> VerifyOtpAsync(RealmScope scope, Guid userId, string? code, CancellationToken cancellationToken);

    /// <summary>Stores a new authenticator when <paramref name="code"/> matches <paramref name="base32Secret"/>.</summary>
    Task<Result> EnrollOtpAsync(RealmScope scope, Guid userId, string base32Secret, string? code, CancellationToken cancellationToken);

    /// <summary>Ids of the user's passkeys (for WebAuthn allow and exclude lists).</summary>
    Task<IReadOnlyList<byte[]>> GetPasskeyIdsAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);

    /// <summary>Finds a passkey of this realm by its credential id.</summary>
    Task<StoredPasskey?> FindPasskeyAsync(RealmScope scope, byte[] credentialId, CancellationToken cancellationToken);

    /// <summary>Stores a registered passkey. Fails when the credential id is already registered in the realm.</summary>
    Task<Result> AddPasskeyAsync(RealmScope scope, Guid userId, NewPasskey passkey, CancellationToken cancellationToken);

    /// <summary>Records a successful passkey sign-in with the authenticator's new signature counter.</summary>
    Task RecordPasskeyUseAsync(RealmScope scope, byte[] credentialId, long signCount, CancellationToken cancellationToken);

    /// <summary>Finds an enabled or disabled user by username or email (case-insensitive).</summary>
    Task<UserClaims?> FindByLoginAsync(RealmScope scope, string usernameOrEmail, CancellationToken cancellationToken);

    /// <summary>
    /// Sets a new password after the user proved control of their email: applies the password policy, clears a
    /// lockout and marks the email verified.
    /// </summary>
    Task<Result> ResetPasswordAsync(RealmScope scope, Guid userId, string password, CancellationToken cancellationToken);

    /// <summary>Marks the email verified when it still equals <paramref name="email"/>. False when the user or address changed.</summary>
    Task<bool> MarkEmailVerifiedAsync(RealmScope scope, Guid userId, string email, CancellationToken cancellationToken);

    /// <summary>Checks a password for a username or email, applying the realm's lockout policy.</summary>
    Task<PasswordCheckResult> CheckPasswordAsync(RealmScope scope, string usernameOrEmail, string password, CancellationToken cancellationToken);

    Task<UserClaims?> FindAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);

    Task<bool> ExistsAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);

    /// <summary>True when the group exists in the realm.</summary>
    Task<bool> GroupExistsAsync(RealmScope scope, Guid groupId, CancellationToken cancellationToken);

    /// <summary>Ids of the realm groups the user belongs to (empty for unknown users).</summary>
    Task<IReadOnlyList<Guid>> GetGroupIdsAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);
}

/// <summary>
/// Told when a user is deleted, so a module can remove what it keeps for that user (sessions, role assignments,
/// external links). Called after the user is gone; implementations must tolerate unknown ids.
/// </summary>
public interface IUserDeletionListener
{
    Task OnUserDeletedAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);
}

/// <summary>A SCIM call made by a provisioning client: the realm, the SCIM base URL (for meta.location) and the caller.</summary>
public sealed record ScimContext(RealmScope Scope, string BaseUrl, string ClientId);

/// <summary>List parameters of RFC 7644 section 3.4.2 (startIndex is 1-based).</summary>
public sealed record ScimQuery(string? Filter, int? StartIndex, int? Count, string? Attributes, string? ExcludedAttributes);

/// <summary>An HTTP status and SCIM JSON body (a resource, a ListResponse or an Error message).</summary>
public sealed record ScimResult(int Status, System.Text.Json.Nodes.JsonObject? Body, string? Location = null);

/// <summary>SCIM 2.0 (RFC 7643/7644) provisioning of the realm's users and groups.</summary>
public interface IScimProvisioning
{
    ScimResult ServiceProviderConfig(ScimContext context);

    ScimResult ResourceTypes(ScimContext context, string? name);

    ScimResult Schemas(ScimContext context, string? id);

    Task<ScimResult> CreateAsync(ScimContext context, string resourceType, System.Text.Json.Nodes.JsonObject body, CancellationToken ct);

    Task<ScimResult> GetAsync(ScimContext context, string resourceType, string id, ScimQuery query, CancellationToken ct);

    Task<ScimResult> ListAsync(ScimContext context, string resourceType, ScimQuery query, CancellationToken ct);

    Task<ScimResult> ReplaceAsync(ScimContext context, string resourceType, string id, System.Text.Json.Nodes.JsonObject body, CancellationToken ct);

    Task<ScimResult> PatchAsync(ScimContext context, string resourceType, string id, System.Text.Json.Nodes.JsonObject body, CancellationToken ct);

    Task<ScimResult> DeleteAsync(ScimContext context, string resourceType, string id, CancellationToken ct);
}

/// <summary>SCIM resource type names (the endpoint segment).</summary>
public static class ScimResourceTypes
{
    public const string Users = "Users";
    public const string Groups = "Groups";
}
