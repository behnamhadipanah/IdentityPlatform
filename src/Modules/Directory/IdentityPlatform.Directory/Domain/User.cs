using System.Net.Mail;
using System.Text.RegularExpressions;
using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Directory.Domain;

public sealed partial class User : RealmScopedEntity
{
    [GeneratedRegex("^[a-z0-9._@+-]{1,100}$")]
    private static partial Regex UsernamePattern();

    private User()
    {
    }

    /// <summary>Lower-case username, unique in the realm.</summary>
    public string Username { get; private set; } = default!;

    /// <summary>Lower-case email, unique in the realm when present.</summary>
    public string? Email { get; private set; }
    public bool EmailVerified { get; private set; }
    public string? FirstName { get; private set; }
    public string? LastName { get; private set; }
    public bool Enabled { get; private set; }
    public Dictionary<string, string> Attributes { get; private set; } = new();

    /// <summary>The provisioning client's own id for the user (SCIM externalId). Not unique.</summary>
    public string? ExternalId { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset UpdatedAt { get; private set; }

    public const int MaxExternalIdLength = 255;

    public sealed record Profile(string? Email, bool? EmailVerified, string? FirstName, string? LastName, IReadOnlyDictionary<string, string>? Attributes);

    public static Result<User> Create(RealmScope scope, string? username, Profile profile, DateTimeOffset now)
    {
        var normalized = username?.Trim().ToLowerInvariant();
        if (normalized is null || !UsernamePattern().IsMatch(normalized))
        {
            return Error.Validation("user.username.invalid", "username must be 1-100 characters of letters, digits, '.', '_', '@', '+' or '-'.");
        }

        var user = new User
        {
            TenantId = scope.TenantId,
            RealmId = scope.RealmId,
            Username = normalized,
            Enabled = true,
            CreatedAt = now,
        };
        var applied = user.Update(profile, now);
        return applied.IsFailure ? applied.Error! : user;
    }

    public Result Update(Profile profile, DateTimeOffset now)
    {
        if (profile.Email is not null)
        {
            var email = profile.Email.Trim().ToLowerInvariant();
            if (email.Length == 0)
            {
                Email = null;
                EmailVerified = false;
            }
            else if (email.Length > 254 || !MailAddress.TryCreate(email, out var parsed) || parsed.Address != email)
            {
                return Error.Validation("user.email.invalid", "email is not a valid address.");
            }
            else if (email != Email)
            {
                Email = email;
                EmailVerified = false;
            }
        }

        if (profile.EmailVerified is { } verified)
        {
            EmailVerified = verified && Email is not null;
        }

        if (profile.FirstName is not null)
        {
            FirstName = Limit(profile.FirstName);
        }

        if (profile.LastName is not null)
        {
            LastName = Limit(profile.LastName);
        }

        if (profile.Attributes is not null)
        {
            if (profile.Attributes.Count > 50 || profile.Attributes.Any(a => a.Key.Length is 0 or > 100 || a.Value.Length > 2000))
            {
                return Error.Validation("user.attributes.invalid", "At most 50 attributes; keys 1-100 and values up to 2000 characters.");
            }

            Attributes = new Dictionary<string, string>(profile.Attributes);
        }

        UpdatedAt = now;
        return Result.Success();
    }

    /// <summary>Changes the username (SCIM userName is mutable). The caller checks it is free in the realm.</summary>
    public Result Rename(string? username, DateTimeOffset now)
    {
        var normalized = username?.Trim().ToLowerInvariant();
        if (normalized is null || !UsernamePattern().IsMatch(normalized))
        {
            return Error.Validation("user.username.invalid", "username must be 1-100 characters of letters, digits, '.', '_', '@', '+' or '-'.");
        }

        Username = normalized;
        UpdatedAt = now;
        return Result.Success();
    }

    public Result SetExternalId(string? externalId, DateTimeOffset now)
    {
        var value = Text.Optional(externalId);
        if (value is { Length: > MaxExternalIdLength })
        {
            return Error.Validation("user.external_id.too_long", $"externalId must be at most {MaxExternalIdLength} characters.");
        }

        ExternalId = value;
        UpdatedAt = now;
        return Result.Success();
    }

    public void SetEnabled(bool enabled, DateTimeOffset now)
    {
        Enabled = enabled;
        UpdatedAt = now;
    }

    private static string? Limit(string value)
    {
        var trimmed = value.Trim();
        return trimmed.Length == 0 ? null : trimmed[..Math.Min(trimmed.Length, 100)];
    }
}

/// <summary>Password credential kept apart from the profile. Holds only a salted, slow hash.</summary>
public sealed class PasswordCredential
{
    private PasswordCredential()
    {
    }

    public PasswordCredential(Guid userId, string hash, DateTimeOffset now)
    {
        UserId = userId;
        Hash = hash;
        CreatedAt = now;
        UpdatedAt = now;
    }

    public Guid UserId { get; private set; }
    public string Hash { get; private set; } = default!;
    public int FailedAttempts { get; private set; }
    public DateTimeOffset? LockedUntil { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset UpdatedAt { get; private set; }

    public bool IsLocked(DateTimeOffset now) => LockedUntil is { } until && until > now;

    public void Replace(string hash, DateTimeOffset now)
    {
        Hash = hash;
        FailedAttempts = 0;
        LockedUntil = null;
        UpdatedAt = now;
    }

    public void RegisterFailure(int maxFailures, TimeSpan lockout, DateTimeOffset now)
    {
        FailedAttempts++;
        if (FailedAttempts >= maxFailures)
        {
            LockedUntil = now + lockout;
            FailedAttempts = 0;
        }
    }

    public void RegisterSuccess(string? rehash, DateTimeOffset now)
    {
        FailedAttempts = 0;
        LockedUntil = null;
        if (rehash is not null)
        {
            Hash = rehash;
            UpdatedAt = now;
        }
    }

    public void Unlock()
    {
        FailedAttempts = 0;
        LockedUntil = null;
    }
}

public sealed class Group : RealmScopedEntity
{
    private Group()
    {
    }

    public string Name { get; private set; } = default!;
    public string? Description { get; private set; }

    /// <summary>The provisioning client's own id for the group (SCIM externalId). Not unique.</summary>
    public string? ExternalId { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }

    /// <summary>Last change of the group or its members.</summary>
    public DateTimeOffset UpdatedAt { get; private set; }

    public static Result<Group> Create(RealmScope scope, string? name, string? description, DateTimeOffset now)
    {
        var validName = Text.Required(name, "name", 100);
        if (validName.IsFailure)
        {
            return validName.Error!;
        }

        return new Group
        {
            TenantId = scope.TenantId, RealmId = scope.RealmId, Name = validName.Value, Description = Text.Optional(description), CreatedAt = now, UpdatedAt = now,
        };
    }

    public Result SetExternalId(string? externalId)
    {
        var value = Text.Optional(externalId);
        if (value is { Length: > User.MaxExternalIdLength })
        {
            return Error.Validation("group.external_id.too_long", $"externalId must be at most {User.MaxExternalIdLength} characters.");
        }

        ExternalId = value;
        return Result.Success();
    }

    public void Touch(DateTimeOffset now) => UpdatedAt = now;

    public Result Update(string? name, string? description)
    {
        if (name is not null)
        {
            var validName = Text.Required(name, "name", 100);
            if (validName.IsFailure)
            {
                return validName.Error!;
            }

            Name = validName.Value;
        }

        if (description is not null)
        {
            Description = Text.Optional(description);
        }

        return Result.Success();
    }
}

public sealed class GroupMembership
{
    private GroupMembership()
    {
    }

    public GroupMembership(Guid groupId, Guid userId, DateTimeOffset now)
    {
        GroupId = groupId;
        UserId = userId;
        CreatedAt = now;
    }

    public Guid GroupId { get; private set; }
    public Guid UserId { get; private set; }
    public DateTimeOffset CreatedAt { get; private set; }
}
