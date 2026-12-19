using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Tenancy.Domain;

public enum RealmStatus
{
    Active,
    Suspended,
}

public sealed class RealmSettings
{
    public int AccessTokenLifetimeSeconds { get; set; } = 300;
    public int IdTokenLifetimeSeconds { get; set; } = 300;
    public int RefreshTokenLifetimeSeconds { get; set; } = 1800;
    public int AuthorizationCodeLifetimeSeconds { get; set; } = 60;
    public int SsoSessionIdleSeconds { get; set; } = 1800;
    public int SsoSessionMaxSeconds { get; set; } = 36000;
    public int PasswordMinLength { get; set; } = 12;
    public int MaxLoginFailures { get; set; } = 5;
    public int LockoutSeconds { get; set; } = 900;

    /// <summary>Shows "Create an account" on the hosted login and serves the registration page.</summary>
    public bool RegistrationAllowed { get; set; }

    /// <summary>Users must confirm their email address (link sent by email) before they can sign in.</summary>
    public bool VerifyEmail { get; set; }

    /// <summary>Shows "Forgot password?" on the hosted login and lets users reset their password by email.</summary>
    public bool ResetPasswordAllowed { get; set; }

    /// <summary>Every user must sign in with a second factor (TOTP), setting one up at their next sign-in if needed.</summary>
    public bool RequireMfa { get; set; }

    /// <summary>Users holding any of these realm roles must sign in with a second factor.</summary>
    public List<string> MfaRequiredRoles { get; set; } = [];

    /// <summary>
    /// Offers passkeys (WebAuthn) on the hosted login: "Sign in with a passkey", and a passkey as the second step
    /// or in place of an authenticator app when two-step verification is set up.
    /// </summary>
    public bool PasskeysEnabled { get; set; }

    public Result Validate()
    {
        static bool Between(int value, int min, int max) => value >= min && value <= max;

        if (!Between(AccessTokenLifetimeSeconds, 60, 86400)
            || !Between(IdTokenLifetimeSeconds, 60, 86400)
            || !Between(AuthorizationCodeLifetimeSeconds, 10, 600)
            || !Between(RefreshTokenLifetimeSeconds, 60, 31_536_000)
            || !Between(SsoSessionIdleSeconds, 60, 31_536_000)
            || !Between(SsoSessionMaxSeconds, SsoSessionIdleSeconds, 31_536_000))
        {
            return Error.Validation("realm.settings.lifetimes", "Token or session lifetimes are out of range.");
        }

        if (!Between(PasswordMinLength, 8, 256))
        {
            return Error.Validation("realm.settings.password", "Password minimum length must be between 8 and 256.");
        }

        if (MfaRequiredRoles.Count > 50 || MfaRequiredRoles.Any(r => string.IsNullOrWhiteSpace(r) || r.Length > 100))
        {
            return Error.Validation("realm.settings.mfa_roles", "At most 50 MFA roles, each 1-100 characters.");
        }

        if (!Between(MaxLoginFailures, 1, 100) || !Between(LockoutSeconds, 1, 86400))
        {
            return Error.Validation("realm.settings.lockout", "Lockout settings are out of range.");
        }

        return Result.Success();
    }
}

public sealed class Realm : Entity
{
    private Realm()
    {
    }

    public Guid TenantId { get; private set; }

    /// <summary>Immutable after creation because it is part of the issuer.</summary>
    public string Slug { get; private set; } = default!;
    public string DisplayName { get; private set; } = default!;
    public RealmStatus Status { get; private set; }
    public RealmSettings Settings { get; private set; } = new();
    public DateTimeOffset CreatedAt { get; private set; }
    public DateTimeOffset UpdatedAt { get; private set; }

    public static Result<Realm> Create(Guid tenantId, string? slug, string? displayName, DateTimeOffset now)
    {
        var validSlug = SharedKernel.Slug.Create(slug, "slug");
        if (validSlug.IsFailure)
        {
            return validSlug.Error!;
        }

        var name = Text.Required(displayName, "displayName");
        if (name.IsFailure)
        {
            return name.Error!;
        }

        return new Realm
        {
            TenantId = tenantId,
            Slug = validSlug.Value,
            DisplayName = name.Value,
            Status = RealmStatus.Active,
            CreatedAt = now,
            UpdatedAt = now,
        };
    }

    public Result Update(string? displayName, RealmSettings? settings, DateTimeOffset now)
    {
        if (displayName is not null)
        {
            var name = Text.Required(displayName, "displayName");
            if (name.IsFailure)
            {
                return name.Error!;
            }

            DisplayName = name.Value;
        }

        if (settings is not null)
        {
            var valid = settings.Validate();
            if (valid.IsFailure)
            {
                return valid;
            }

            Settings = settings;
        }

        UpdatedAt = now;
        return Result.Success();
    }

    public void ChangeStatus(RealmStatus status, DateTimeOffset now)
    {
        Status = status;
        UpdatedAt = now;
    }
}
