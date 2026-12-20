using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Directory.Domain;
using IdentityPlatform.Directory.Infrastructure;
using IdentityPlatform.Events.Contracts;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Directory.Application;

public sealed record UserDto(
    Guid Id, string Username, string? Email, bool EmailVerified, string? FirstName, string? LastName, bool Enabled,
    IReadOnlyDictionary<string, string> Attributes, bool HasPassword, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

public sealed record CreateUserRequest(
    string? Username, string? Email, bool? EmailVerified, string? FirstName, string? LastName,
    IReadOnlyDictionary<string, string>? Attributes, string? Password);

public sealed record UpdateUserRequest(string? Email, bool? EmailVerified, string? FirstName, string? LastName, IReadOnlyDictionary<string, string>? Attributes);

public sealed record SetPasswordRequest(string? Password);

public sealed record PasskeyDto(Guid Id, string Name, Guid AaGuid, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt);

public sealed record GroupDto(Guid Id, string Name, string? Description, DateTimeOffset CreatedAt);

public sealed record GroupRequest(string? Name, string? Description);

public sealed class DirectoryService(
    DirectoryDbContext db, IPasswordHasher<User> hasher, IRealmDirectory realms, IClock clock, IAuditLog audit,
    IDataProtectionProvider dataProtection, IRealmEventPublisher events, IEnumerable<IUserDeletionListener> deletionListeners) : IUserDirectory
{
    private IDataProtector OtpProtector => dataProtection.CreateProtector("IdentityPlatform.Directory.OtpSecret.v1");

    private static readonly Error UserNotFound = Error.NotFound("user.not_found", "User not found.");
    private static readonly Error GroupNotFound = Error.NotFound("group.not_found", "Group not found.");

    // Used to spend the same hashing time when the user does not exist, so response time does not reveal usernames.
    private static readonly Lazy<string> DummyHash = new(() => new PasswordHasher<User>().HashPassword(null!, "timing-equaliser-not-a-password"));

    public async Task<Result<UserDto>> CreateUserAsync(RealmScope scope, CreateUserRequest request, CancellationToken ct)
    {
        var user = User.Create(scope, request.Username, new User.Profile(request.Email, request.EmailVerified, request.FirstName, request.LastName, request.Attributes), clock.UtcNow);
        if (user.IsFailure)
        {
            return user.Error!;
        }

        var conflict = await FindConflictAsync(scope, user.Value.Username, user.Value.Email, null, ct);
        if (conflict is not null)
        {
            return conflict;
        }

        PasswordCredential? credential = null;
        if (request.Password is not null)
        {
            var policy = await ValidatePasswordAsync(scope, request.Password, ct);
            if (policy.IsFailure)
            {
                return policy.Error!;
            }

            credential = new PasswordCredential(user.Value.Id, hasher.HashPassword(user.Value, request.Password), clock.UtcNow);
        }

        db.Users.Add(user.Value);
        if (credential is not null)
        {
            db.PasswordCredentials.Add(credential);
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("user.created", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", user.Value.Id.ToString()), ct);
        return ToDto(user.Value, credential is not null);
    }

    public async Task<PagedResult<UserDto>> ListUsersAsync(RealmScope scope, PageRequest page, string? search, CancellationToken ct)
    {
        var query = ScopedUsers(scope).AsNoTracking();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim().ToLowerInvariant();
            query = query.Where(u => u.Username.Contains(term) || (u.Email != null && u.Email.Contains(term))
                || (u.FirstName != null && u.FirstName.ToLower().Contains(term)) || (u.LastName != null && u.LastName.ToLower().Contains(term)));
        }

        var total = await query.LongCountAsync(ct);
        var rows = await query.OrderBy(u => u.Username).Skip(page.Skip).Take(page.SafePageSize)
            .Select(u => new { User = u, HasPassword = db.PasswordCredentials.Any(p => p.UserId == u.Id) })
            .ToListAsync(ct);
        return new PagedResult<UserDto>(rows.Select(r => ToDto(r.User, r.HasPassword)).ToList(), page.SafePage, page.SafePageSize, total);
    }

    public async Task<Result<UserDto>> GetUserAsync(RealmScope scope, Guid userId, CancellationToken ct)
    {
        var user = await ScopedUsers(scope).AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, ct);
        return user is null ? UserNotFound : ToDto(user, await db.PasswordCredentials.AnyAsync(p => p.UserId == userId, ct));
    }

    public async Task<Result<UserDto>> UpdateUserAsync(RealmScope scope, Guid userId, UpdateUserRequest request, CancellationToken ct)
    {
        var user = await ScopedUsers(scope).FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return UserNotFound;
        }

        var updated = user.Update(new User.Profile(request.Email, request.EmailVerified, request.FirstName, request.LastName, request.Attributes), clock.UtcNow);
        if (updated.IsFailure)
        {
            return updated.Error!;
        }

        var conflict = await FindConflictAsync(scope, null, user.Email, user.Id, ct);
        if (conflict is not null)
        {
            return conflict;
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("user.updated", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString()), ct);
        return ToDto(user, await db.PasswordCredentials.AnyAsync(p => p.UserId == userId, ct));
    }

    public async Task<Result<UserClaims>> UpdateProfileAsync(RealmScope scope, Guid userId, ProfileUpdate update, CancellationToken cancellationToken)
    {
        var updated = await UpdateUserAsync(scope, userId, new UpdateUserRequest(update.Email, null, update.FirstName, update.LastName, null), cancellationToken);
        if (updated.IsFailure)
        {
            return updated.Error!;
        }

        return (await FindAsync(scope, userId, cancellationToken))!;
    }

    public async Task<IReadOnlyList<AccountPasskey>> GetPasskeysAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken) =>
        await db.PasskeyCredentials.AsNoTracking()
            .Where(p => p.TenantId == scope.TenantId && p.RealmId == scope.RealmId && p.UserId == userId)
            .OrderBy(p => p.CreatedAt)
            .Select(p => new AccountPasskey(p.Id, p.Name, p.CreatedAt, p.LastUsedAt))
            .ToListAsync(cancellationToken);

    public async Task<Result<UserDto>> SetUserEnabledAsync(RealmScope scope, Guid userId, bool enabled, CancellationToken ct)
    {
        var user = await ScopedUsers(scope).FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return UserNotFound;
        }

        user.SetEnabled(enabled, clock.UtcNow);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry(enabled ? "user.enabled" : "user.disabled", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString()), ct);
        return ToDto(user, await db.PasswordCredentials.AnyAsync(p => p.UserId == userId, ct));
    }

    public async Task<Result> SetPasswordAsync(RealmScope scope, Guid userId, string? password, CancellationToken ct)
    {
        var user = await ScopedUsers(scope).FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return UserNotFound;
        }

        var policy = await ValidatePasswordAsync(scope, password, ct);
        if (policy.IsFailure)
        {
            return policy;
        }

        var hash = hasher.HashPassword(user, password!);
        var credential = await db.PasswordCredentials.FirstOrDefaultAsync(p => p.UserId == userId, ct);
        if (credential is null)
        {
            db.PasswordCredentials.Add(new PasswordCredential(userId, hash, clock.UtcNow));
        }
        else
        {
            credential.Replace(hash, clock.UtcNow);
        }

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("user.password_set", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString()), ct);
        await events.PublishAsync(scope, RealmEventTypes.UpdatePassword, userId, ct);
        return Result.Success();
    }

    /// <summary>
    /// Deletes the user with their credentials and group memberships, then lets other modules remove their sessions,
    /// role assignments and external links.
    /// </summary>
    public async Task<Result> DeleteUserAsync(RealmScope scope, Guid userId, CancellationToken ct, IReadOnlyDictionary<string, string?>? details = null)
    {
        var user = await ScopedUsers(scope).FirstOrDefaultAsync(u => u.Id == userId, ct);
        if (user is null)
        {
            return UserNotFound;
        }

        var groupIds = await db.GroupMemberships.Where(m => m.UserId == userId).Select(m => m.GroupId).ToListAsync(ct);
        foreach (var group in await ScopedGroups(scope).Where(g => groupIds.Contains(g.Id)).ToListAsync(ct))
        {
            group.Touch(clock.UtcNow);
        }

        db.Users.Remove(user);
        await db.SaveChangesAsync(ct);
        foreach (var listener in deletionListeners)
        {
            await listener.OnUserDeletedAsync(scope, userId, ct);
        }

        await audit.RecordAsync(new AuditEntry("user.deleted", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(), details), ct);
        return Result.Success();
    }

    private static readonly IReadOnlyDictionary<string, string?> ScimDetails = new Dictionary<string, string?> { ["source"] = "scim" };

    /// <summary>Audit entry for a change made through SCIM.</summary>
    internal Task RecordScimAsync(RealmScope scope, string action, string targetType, Guid id, CancellationToken ct, IReadOnlyDictionary<string, string?>? details = null) =>
        audit.RecordAsync(new AuditEntry(action, AuditOutcome.Success, scope.TenantId, scope.RealmId, targetType, id.ToString(), details ?? ScimDetails), ct);

    public async Task<Result> UnlockAsync(RealmScope scope, Guid userId, CancellationToken ct)
    {
        if (!await ScopedUsers(scope).AnyAsync(u => u.Id == userId, ct))
        {
            return UserNotFound;
        }

        var credential = await db.PasswordCredentials.FirstOrDefaultAsync(p => p.UserId == userId, ct);
        credential?.Unlock();
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("user.unlocked", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString()), ct);
        return Result.Success();
    }

    public async Task<Result<GroupDto>> CreateGroupAsync(RealmScope scope, GroupRequest request, CancellationToken ct)
    {
        var group = Group.Create(scope, request.Name, request.Description, clock.UtcNow);
        if (group.IsFailure)
        {
            return group.Error!;
        }

        if (await ScopedGroups(scope).AnyAsync(g => g.Name == group.Value.Name, ct))
        {
            return Error.Conflict("group.name_taken", "A group with this name already exists in the realm.");
        }

        db.Groups.Add(group.Value);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("group.created", AuditOutcome.Success, scope.TenantId, scope.RealmId, "group", group.Value.Id.ToString()), ct);
        return ToDto(group.Value);
    }

    public async Task<PagedResult<GroupDto>> ListGroupsAsync(RealmScope scope, PageRequest page, CancellationToken ct)
    {
        var query = ScopedGroups(scope).AsNoTracking();
        var total = await query.LongCountAsync(ct);
        var items = await query.OrderBy(g => g.Name).Skip(page.Skip).Take(page.SafePageSize).ToListAsync(ct);
        return new PagedResult<GroupDto>(items.Select(ToDto).ToList(), page.SafePage, page.SafePageSize, total);
    }

    public async Task<Result<GroupDto>> UpdateGroupAsync(RealmScope scope, Guid groupId, GroupRequest request, CancellationToken ct)
    {
        var group = await ScopedGroups(scope).FirstOrDefaultAsync(g => g.Id == groupId, ct);
        if (group is null)
        {
            return GroupNotFound;
        }

        var updated = group.Update(request.Name, request.Description);
        if (updated.IsFailure)
        {
            return updated.Error!;
        }

        if (await ScopedGroups(scope).AnyAsync(g => g.Name == group.Name && g.Id != groupId, ct))
        {
            return Error.Conflict("group.name_taken", "A group with this name already exists in the realm.");
        }

        group.Touch(clock.UtcNow);
        await db.SaveChangesAsync(ct);
        return ToDto(group);
    }

    public async Task<Result> DeleteGroupAsync(RealmScope scope, Guid groupId, CancellationToken ct)
    {
        var group = await ScopedGroups(scope).FirstOrDefaultAsync(g => g.Id == groupId, ct);
        if (group is null)
        {
            return GroupNotFound;
        }

        db.Groups.Remove(group);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("group.deleted", AuditOutcome.Success, scope.TenantId, scope.RealmId, "group", groupId.ToString()), ct);
        return Result.Success();
    }

    public async Task<Result<IReadOnlyList<UserDto>>> ListMembersAsync(RealmScope scope, Guid groupId, CancellationToken ct)
    {
        if (!await ScopedGroups(scope).AnyAsync(g => g.Id == groupId, ct))
        {
            return GroupNotFound;
        }

        var users = await (from m in db.GroupMemberships.AsNoTracking()
                           join u in ScopedUsers(scope).AsNoTracking() on m.UserId equals u.Id
                           where m.GroupId == groupId
                           orderby u.Username
                           select u).Take(500).ToListAsync(ct);
        return users.Select(u => ToDto(u, false)).ToList();
    }

    public async Task<Result> SetMembershipAsync(RealmScope scope, Guid groupId, Guid userId, bool member, CancellationToken ct)
    {
        var group = await ScopedGroups(scope).FirstOrDefaultAsync(g => g.Id == groupId, ct);
        if (group is null)
        {
            return GroupNotFound;
        }

        if (!await ScopedUsers(scope).AnyAsync(u => u.Id == userId, ct))
        {
            return UserNotFound;
        }

        var existing = await db.GroupMemberships.FirstOrDefaultAsync(m => m.GroupId == groupId && m.UserId == userId, ct);
        if (member && existing is null)
        {
            db.GroupMemberships.Add(new GroupMembership(groupId, userId, clock.UtcNow));
        }
        else if (!member && existing is not null)
        {
            db.GroupMemberships.Remove(existing);
        }

        group.Touch(clock.UtcNow);

        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry(member ? "group.member_added" : "group.member_removed", AuditOutcome.Success, scope.TenantId, scope.RealmId, "group", groupId.ToString(),
            new Dictionary<string, string?> { ["userId"] = userId.ToString() }), ct);
        return Result.Success();
    }

    public async Task<Result<Guid>> ProvisionAsync(RealmScope scope, FederatedUser federated, CancellationToken cancellationToken)
    {
        var profile = new User.Profile(federated.Email, federated.EmailVerified, federated.FirstName, federated.LastName, null);
        foreach (var candidate in federated.UsernameCandidates.Where(c => !string.IsNullOrWhiteSpace(c)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var user = User.Create(scope, candidate, profile, clock.UtcNow);
            if (user.IsFailure)
            {
                if (user.Error!.Code == "user.username.invalid")
                {
                    continue;
                }

                // An invalid email from the provider: create the user without it rather than refusing the sign-in.
                user = User.Create(scope, candidate, profile with { Email = null, EmailVerified = false }, clock.UtcNow);
                if (user.IsFailure)
                {
                    continue;
                }
            }

            var conflict = await FindConflictAsync(scope, user.Value.Username, user.Value.Email, null, cancellationToken);
            if (conflict is not null)
            {
                if (user.Value.Email is not null && await ScopedUsers(scope).AnyAsync(u => u.Email == user.Value.Email, cancellationToken))
                {
                    return conflict;
                }

                continue;
            }

            db.Users.Add(user.Value);
            await db.SaveChangesAsync(cancellationToken);
            await audit.RecordAsync(new AuditEntry("user.created", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", user.Value.Id.ToString(),
                new Dictionary<string, string?> { ["source"] = "identity_provider" }, "user", user.Value.Id.ToString()), cancellationToken);
            return user.Value.Id;
        }

        return Error.Conflict("user.username.taken", "No usable username for this account.");
    }

    public Task<bool> HasPasswordAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken) =>
        (from p in db.PasswordCredentials join u in ScopedUsers(scope) on p.UserId equals u.Id where p.UserId == userId select p).AnyAsync(cancellationToken);

    public async Task<Result<Guid>> RegisterAsync(RealmScope scope, SelfRegistration registration, CancellationToken cancellationToken)
    {
        var created = await CreateUserAsync(
            scope,
            new CreateUserRequest(registration.Username, registration.Email, false, registration.FirstName, registration.LastName, null, registration.Password),
            cancellationToken);
        if (created.IsFailure)
        {
            return created.Error!;
        }

        await audit.RecordAsync(new AuditEntry("user.registered", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", created.Value.Id.ToString(),
            null, "user", created.Value.Id.ToString()), cancellationToken);
        return created.Value.Id;
    }

    public Task<bool> HasOtpAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken) =>
        (from c in db.OtpCredentials join u in ScopedUsers(scope) on c.UserId equals u.Id where c.UserId == userId select c).AnyAsync(cancellationToken);

    public async Task<bool> VerifyOtpAsync(RealmScope scope, Guid userId, string? code, CancellationToken cancellationToken)
    {
        var otp = await (from c in db.OtpCredentials join u in ScopedUsers(scope) on c.UserId equals u.Id where c.UserId == userId select c)
            .FirstOrDefaultAsync(cancellationToken);
        var password = await db.PasswordCredentials.FirstOrDefaultAsync(p => p.UserId == userId, cancellationToken);
        var now = clock.UtcNow;
        if (otp is null || password?.IsLocked(now) == true)
        {
            return false;
        }

        var step = Totp.Match(OtpProtector.Unprotect(Convert.FromBase64String(otp.ProtectedSecret)), code, now, otp.LastUsedStep);
        if (step is null)
        {
            if (password is not null)
            {
                var realm = await realms.FindAsync(scope, cancellationToken);
                password.RegisterFailure(realm?.Policies.MaxLoginFailures ?? 5, TimeSpan.FromSeconds(realm?.Policies.LockoutSeconds ?? 900), now);
                await db.SaveChangesAsync(cancellationToken);
            }

            return false;
        }

        otp.MarkUsed(step.Value);
        await db.SaveChangesAsync(cancellationToken);
        return true;
    }

    public async Task<Result> EnrollOtpAsync(RealmScope scope, Guid userId, string base32Secret, string? code, CancellationToken cancellationToken)
    {
        if (!await ScopedUsers(scope).AnyAsync(u => u.Id == userId, cancellationToken))
        {
            return UserNotFound;
        }

        var secret = Totp.FromBase32(base32Secret);
        if (secret is not { Length: >= 16 })
        {
            return Error.Validation("otp.secret.invalid", "The authenticator secret is not valid.");
        }

        var step = Totp.Match(secret, code, clock.UtcNow, long.MinValue);
        if (step is null)
        {
            return Error.Validation("otp.code.invalid", "That code is not valid. Check the time on your phone and try the newest code.");
        }

        var existing = await db.OtpCredentials.FirstOrDefaultAsync(c => c.UserId == userId, cancellationToken);
        if (existing is not null)
        {
            db.OtpCredentials.Remove(existing);
        }

        db.OtpCredentials.Add(new OtpCredential(userId, Convert.ToBase64String(OtpProtector.Protect(secret)), step.Value, clock.UtcNow));
        await db.SaveChangesAsync(cancellationToken);
        await audit.RecordAsync(new AuditEntry("user.otp_enrolled", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(),
            null, "user", userId.ToString()), cancellationToken);
        return Result.Success();
    }

    /// <summary>Admin: removes the user's authenticator so they set up a new one at their next MFA sign-in.</summary>
    public async Task<Result> RemoveOtpAsync(RealmScope scope, Guid userId, CancellationToken ct)
    {
        if (!await ScopedUsers(scope).AnyAsync(u => u.Id == userId, ct))
        {
            return UserNotFound;
        }

        var existing = await db.OtpCredentials.FirstOrDefaultAsync(c => c.UserId == userId, ct);
        if (existing is not null)
        {
            db.OtpCredentials.Remove(existing);
            await db.SaveChangesAsync(ct);
            await audit.RecordAsync(new AuditEntry("user.otp_removed", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString()), ct);
        }

        return Result.Success();
    }

    public async Task<IReadOnlyList<byte[]>> GetPasskeyIdsAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken) =>
        await db.PasskeyCredentials.Where(p => p.TenantId == scope.TenantId && p.RealmId == scope.RealmId && p.UserId == userId)
            .OrderBy(p => p.CreatedAt).Select(p => p.CredentialId).Take(50).ToListAsync(cancellationToken);

    public async Task<StoredPasskey?> FindPasskeyAsync(RealmScope scope, byte[] credentialId, CancellationToken cancellationToken) =>
        await db.PasskeyCredentials.AsNoTracking()
            .Where(p => p.TenantId == scope.TenantId && p.RealmId == scope.RealmId && p.CredentialId == credentialId)
            .Select(p => new StoredPasskey(p.UserId, p.CredentialId, p.PublicKey, p.SignCount))
            .FirstOrDefaultAsync(cancellationToken);

    public async Task<Result> AddPasskeyAsync(RealmScope scope, Guid userId, NewPasskey passkey, CancellationToken cancellationToken)
    {
        if (!await ScopedUsers(scope).AnyAsync(u => u.Id == userId, cancellationToken))
        {
            return UserNotFound;
        }

        if (passkey.CredentialId.Length is 0 or > 1023 || passkey.PublicKey.Length is 0 or > 2048)
        {
            return Error.Validation("passkey.invalid", "The passkey is not valid.");
        }

        if (await db.PasskeyCredentials.AnyAsync(p => p.TenantId == scope.TenantId && p.RealmId == scope.RealmId && p.CredentialId == passkey.CredentialId, cancellationToken))
        {
            return Error.Conflict("passkey.exists", "This passkey is already registered.");
        }

        if (await db.PasskeyCredentials.CountAsync(p => p.UserId == userId, cancellationToken) >= 50)
        {
            return Error.Validation("passkey.limit", "This account already has the maximum number of passkeys.");
        }

        var name = string.IsNullOrWhiteSpace(passkey.Name) ? "Passkey" : passkey.Name.Trim();
        var entity = new PasskeyCredential(scope.TenantId, scope.RealmId, userId, passkey.CredentialId, passkey.PublicKey, passkey.SignCount, passkey.AaGuid, name, clock.UtcNow);
        db.PasskeyCredentials.Add(entity);
        await db.SaveChangesAsync(cancellationToken);
        await audit.RecordAsync(new AuditEntry("user.passkey_registered", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(),
            new Dictionary<string, string?> { ["passkeyId"] = entity.Id.ToString() }, "user", userId.ToString()), cancellationToken);
        return Result.Success();
    }

    public async Task RecordPasskeyUseAsync(RealmScope scope, byte[] credentialId, long signCount, CancellationToken cancellationToken)
    {
        var passkey = await db.PasskeyCredentials
            .FirstOrDefaultAsync(p => p.TenantId == scope.TenantId && p.RealmId == scope.RealmId && p.CredentialId == credentialId, cancellationToken);
        if (passkey is not null)
        {
            passkey.MarkUsed(signCount, clock.UtcNow);
            await db.SaveChangesAsync(cancellationToken);
        }
    }

    /// <summary>Admin: lists the user's passkeys (no key material).</summary>
    public async Task<Result<IReadOnlyList<PasskeyDto>>> ListPasskeysAsync(RealmScope scope, Guid userId, CancellationToken ct)
    {
        if (!await ScopedUsers(scope).AnyAsync(u => u.Id == userId, ct))
        {
            return UserNotFound;
        }

        var list = await db.PasskeyCredentials.AsNoTracking().Where(p => p.UserId == userId).OrderBy(p => p.CreatedAt)
            .Select(p => new PasskeyDto(p.Id, p.Name, p.AaGuid, p.CreatedAt, p.LastUsedAt)).ToListAsync(ct);
        return Result<IReadOnlyList<PasskeyDto>>.Ok(list);
    }

    /// <summary>Admin: removes one of the user's passkeys.</summary>
    public async Task<Result> RemovePasskeyAsync(RealmScope scope, Guid userId, Guid passkeyId, CancellationToken ct)
    {
        var passkey = await db.PasskeyCredentials.FirstOrDefaultAsync(
            p => p.Id == passkeyId && p.UserId == userId && p.TenantId == scope.TenantId && p.RealmId == scope.RealmId, ct);
        if (passkey is null)
        {
            return Error.NotFound("passkey.not_found", "Passkey not found.");
        }

        db.PasskeyCredentials.Remove(passkey);
        await db.SaveChangesAsync(ct);
        await audit.RecordAsync(new AuditEntry("user.passkey_removed", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(),
            new Dictionary<string, string?> { ["passkeyId"] = passkeyId.ToString() }), ct);
        return Result.Success();
    }

    public async Task<UserClaims?> FindByLoginAsync(RealmScope scope, string usernameOrEmail, CancellationToken cancellationToken)
    {
        var login = usernameOrEmail.Trim().ToLowerInvariant();
        if (login.Length is 0 or > 254)
        {
            return null;
        }

        var id = await ScopedUsers(scope).Where(u => u.Username == login || u.Email == login).Select(u => (Guid?)u.Id).FirstOrDefaultAsync(cancellationToken);
        return id is { } userId ? await FindAsync(scope, userId, cancellationToken) : null;
    }

    public async Task<Result> ResetPasswordAsync(RealmScope scope, Guid userId, string password, CancellationToken cancellationToken)
    {
        var set = await SetPasswordAsync(scope, userId, password, cancellationToken);
        if (set.IsFailure)
        {
            return set;
        }

        var credential = await db.PasswordCredentials.FirstOrDefaultAsync(p => p.UserId == userId, cancellationToken);
        credential?.Unlock();
        var user = await ScopedUsers(scope).FirstAsync(u => u.Id == userId, cancellationToken);
        if (user.Email is not null && !user.EmailVerified)
        {
            user.Update(new User.Profile(null, true, null, null, null), clock.UtcNow);
        }

        await db.SaveChangesAsync(cancellationToken);
        await audit.RecordAsync(new AuditEntry("user.password_reset", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(),
            null, "user", userId.ToString()), cancellationToken);
        return Result.Success();
    }

    public async Task<bool> MarkEmailVerifiedAsync(RealmScope scope, Guid userId, string email, CancellationToken cancellationToken)
    {
        var user = await ScopedUsers(scope).FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null || !string.Equals(user.Email, email, StringComparison.Ordinal))
        {
            return false;
        }

        if (!user.EmailVerified)
        {
            user.Update(new User.Profile(null, true, null, null, null), clock.UtcNow);
            await db.SaveChangesAsync(cancellationToken);
            await audit.RecordAsync(new AuditEntry("user.email_verified", AuditOutcome.Success, scope.TenantId, scope.RealmId, "user", userId.ToString(),
                null, "user", userId.ToString()), cancellationToken);
        }

        return true;
    }

    public async Task<bool> ExistsAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken) =>
        await ScopedUsers(scope).AnyAsync(u => u.Id == userId, cancellationToken);

    public async Task<bool> GroupExistsAsync(RealmScope scope, Guid groupId, CancellationToken cancellationToken) =>
        await ScopedGroups(scope).AnyAsync(g => g.Id == groupId, cancellationToken);

    public async Task<IReadOnlyList<Guid>> GetGroupIdsAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken) =>
        await (from m in db.GroupMemberships.AsNoTracking()
               join g in ScopedGroups(scope).AsNoTracking() on m.GroupId equals g.Id
               where m.UserId == userId
               select g.Id).ToListAsync(cancellationToken);

    /// <summary>Bootstrap helper: creates the user with the given password if the username is free.</summary>
    public async Task<Guid> EnsureUserAsync(RealmScope scope, string username, string password, string? email, CancellationToken ct)
    {
        var existing = await ScopedUsers(scope).FirstOrDefaultAsync(u => u.Username == username.ToLowerInvariant(), ct);
        if (existing is not null)
        {
            return existing.Id;
        }

        var created = await CreateUserAsync(scope, new CreateUserRequest(username, email, email is not null, null, null, null, password), ct);
        return created.IsSuccess
            ? created.Value.Id
            : throw new InvalidOperationException($"Could not create bootstrap user: {created.Error!.Message}");
    }

    public async Task<PasswordCheckResult> CheckPasswordAsync(RealmScope scope, string usernameOrEmail, string password, CancellationToken cancellationToken)
    {
        var login = usernameOrEmail.Trim().ToLowerInvariant();
        var user = await ScopedUsers(scope).FirstOrDefaultAsync(u => u.Username == login || u.Email == login, cancellationToken);
        var credential = user is null ? null : await db.PasswordCredentials.FirstOrDefaultAsync(p => p.UserId == user.Id, cancellationToken);
        if (user is null || credential is null)
        {
            hasher.VerifyHashedPassword(null!, DummyHash.Value, password);
            return new PasswordCheckResult(PasswordCheckOutcome.InvalidCredentials, null);
        }

        var now = clock.UtcNow;
        if (credential.IsLocked(now))
        {
            return new PasswordCheckResult(PasswordCheckOutcome.LockedOut, user.Id);
        }

        var verification = hasher.VerifyHashedPassword(user, credential.Hash, password);
        if (verification == PasswordVerificationResult.Failed)
        {
            var realm = await realms.FindAsync(scope, cancellationToken);
            var maxFailures = realm?.Policies.MaxLoginFailures ?? 5;
            var lockout = TimeSpan.FromSeconds(realm?.Policies.LockoutSeconds ?? 900);
            credential.RegisterFailure(maxFailures, lockout, now);
            await db.SaveChangesAsync(cancellationToken);
            return new PasswordCheckResult(credential.IsLocked(now) ? PasswordCheckOutcome.LockedOut : PasswordCheckOutcome.InvalidCredentials, user.Id);
        }

        if (!user.Enabled)
        {
            return new PasswordCheckResult(PasswordCheckOutcome.Disabled, user.Id);
        }

        credential.RegisterSuccess(verification == PasswordVerificationResult.SuccessRehashNeeded ? hasher.HashPassword(user, password) : null, now);
        await db.SaveChangesAsync(cancellationToken);
        return new PasswordCheckResult(PasswordCheckOutcome.Success, user.Id);
    }

    public async Task<UserClaims?> FindAsync(RealmScope scope, Guid userId, CancellationToken cancellationToken)
    {
        var user = await ScopedUsers(scope).AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        if (user is null)
        {
            return null;
        }

        var groups = await (from m in db.GroupMemberships.AsNoTracking()
                            join g in ScopedGroups(scope).AsNoTracking() on m.GroupId equals g.Id
                            where m.UserId == userId
                            orderby g.Name
                            select g.Name).ToListAsync(cancellationToken);
        return new UserClaims(user.Id, user.Username, user.Email, user.EmailVerified, user.FirstName, user.LastName, user.Enabled, groups, user.Attributes);
    }

    internal async Task<Result> ValidatePasswordAsync(RealmScope scope, string? password, CancellationToken ct)
    {
        var realm = await realms.FindAsync(scope, ct);
        var minLength = realm?.Policies.PasswordMinLength ?? 12;
        if (string.IsNullOrEmpty(password) || password.Length < minLength)
        {
            return Error.Validation("user.password.too_short", $"Password must be at least {minLength} characters.");
        }

        return password.Length > 256
            ? Error.Validation("user.password.too_long", "Password must be at most 256 characters.")
            : Result.Success();
    }

    internal async Task<Error?> FindConflictAsync(RealmScope scope, string? username, string? email, Guid? exceptUserId, CancellationToken ct)
    {
        if (username is not null && await ScopedUsers(scope).AnyAsync(u => u.Username == username && u.Id != exceptUserId, ct))
        {
            return Error.Conflict("user.username_taken", "Username is already in use in this realm.");
        }

        if (email is not null && await ScopedUsers(scope).AnyAsync(u => u.Email == email && u.Id != exceptUserId, ct))
        {
            return Error.Conflict("user.email_taken", "Email is already in use in this realm.");
        }

        return null;
    }

    private IQueryable<User> ScopedUsers(RealmScope scope) => db.Users.Where(u => u.TenantId == scope.TenantId && u.RealmId == scope.RealmId);

    private IQueryable<Group> ScopedGroups(RealmScope scope) => db.Groups.Where(g => g.TenantId == scope.TenantId && g.RealmId == scope.RealmId);

    private static UserDto ToDto(User u, bool hasPassword) =>
        new(u.Id, u.Username, u.Email, u.EmailVerified, u.FirstName, u.LastName, u.Enabled, u.Attributes, hasPassword, u.CreatedAt, u.UpdatedAt);

    private static GroupDto ToDto(Group g) => new(g.Id, g.Name, g.Description, g.CreatedAt);
}
