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

public interface IUserDirectory
{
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
}
