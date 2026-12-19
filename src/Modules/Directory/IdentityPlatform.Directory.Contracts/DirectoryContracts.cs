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

public interface IUserDirectory
{
    /// <summary>Checks a password for a username or email, applying the realm's lockout policy.</summary>
    Task<PasswordCheckResult> CheckPasswordAsync(RealmScope scope, string usernameOrEmail, string password, CancellationToken cancellationToken);

    Task<UserClaims?> FindAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);

    Task<bool> ExistsAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken);
}
