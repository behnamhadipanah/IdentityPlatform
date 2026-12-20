using System.Globalization;
using System.Text.Json.Nodes;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Directory.Domain;
using IdentityPlatform.Directory.Infrastructure;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace IdentityPlatform.Directory.Application.Scim;

/// <summary>
/// SCIM 2.0 users and groups over the realm directory (RFC 7643/7644). Users map to realm users: userName,
/// name.givenName/familyName, the primary email (kept verified: the provisioning client is trusted by the realm
/// admin), active, password (write-only) and externalId; displayName, title and the enterprise extension attributes
/// are kept as user attributes of the same name. Groups map to realm groups and their members.
/// </summary>
public sealed class ScimService(DirectoryDbContext db, DirectoryService directory, IPasswordHasher<User> hasher, IClock clock) : IScimProvisioning
{
    private const int DefaultCount = 100;
    private static readonly string[] ScimUserAttributes = ["displayName", "title"];
    private static readonly IReadOnlyDictionary<string, string?> ScimSource = new Dictionary<string, string?> { ["source"] = "scim" };

    public ScimResult ServiceProviderConfig(ScimContext context) => new(200, ScimSchemas.ServiceProviderConfig(context.BaseUrl));

    public ScimResult ResourceTypes(ScimContext context, string? name) => Single(ScimSchemas.ResourceTypes(context.BaseUrl), name, "ResourceType");

    public ScimResult Schemas(ScimContext context, string? id) => Single(ScimSchemas.All(context.BaseUrl), id, "Schema");

    public Task<ScimResult> CreateAsync(ScimContext context, string resourceType, JsonObject body, CancellationToken ct) =>
        Run(() => IsUsers(resourceType) ? CreateUserAsync(context, body, ct) : CreateGroupAsync(context, body, ct));

    public Task<ScimResult> GetAsync(ScimContext context, string resourceType, string id, ScimQuery query, CancellationToken ct) =>
        Run(async () =>
        {
            var resource = IsUsers(resourceType)
                ? UserJson(context, await LoadUserAsync(context, id, ct), await GroupsOfAsync([ParseId(id)], ct))
                : await GroupJsonAsync(context, await LoadGroupAsync(context, id, ct), !Excludes(query, "members"), ct);
            return new ScimResult(200, Project(resource, query));
        });

    public Task<ScimResult> ListAsync(ScimContext context, string resourceType, ScimQuery query, CancellationToken ct) =>
        Run(async () =>
        {
            var filter = string.IsNullOrWhiteSpace(query.Filter) ? null : ScimFilter.Parse(query.Filter);
            var startIndex = Math.Max(query.StartIndex ?? 1, 1);
            var count = Math.Clamp(query.Count ?? DefaultCount, 0, ScimSchemas.MaxResults);
            List<JsonObject> resources;
            long total;
            if (IsUsers(resourceType))
            {
                var users = Users(context);
                if (filter is not null)
                {
                    users = users.Where(ScimQueries.ForUsers(filter));
                }

                total = await users.LongCountAsync(ct);
                var page = count == 0 ? [] : await users.OrderBy(u => u.Username).ThenBy(u => u.Id).Skip(startIndex - 1).Take(count).ToListAsync(ct);
                var groups = Excludes(query, "groups") ? [] : await GroupsOfAsync(page.Select(u => u.Id).ToList(), ct);
                resources = page.Select(u => UserJson(context, u, groups)).ToList();
            }
            else
            {
                var groups = Groups(context);
                if (filter is not null)
                {
                    groups = groups.Where(ScimQueries.ForGroups(filter, db));
                }

                total = await groups.LongCountAsync(ct);
                var page = count == 0 ? [] : await groups.OrderBy(g => g.Name).ThenBy(g => g.Id).Skip(startIndex - 1).Take(count).ToListAsync(ct);
                resources = [];
                foreach (var group in page)
                {
                    resources.Add(await GroupJsonAsync(context, group, !Excludes(query, "members"), ct));
                }
            }

            return new ScimResult(200, new JsonObject
            {
                ["schemas"] = new JsonArray(ScimSchemas.ListResponse),
                ["totalResults"] = total,
                ["startIndex"] = startIndex,
                ["itemsPerPage"] = resources.Count,
                ["Resources"] = new JsonArray(resources.Select(r => (JsonNode)Project(r, query)).ToArray()),
            });
        });

    public Task<ScimResult> ReplaceAsync(ScimContext context, string resourceType, string id, JsonObject body, CancellationToken ct) =>
        Run(() => IsUsers(resourceType) ? ReplaceUserAsync(context, id, body, ct) : ReplaceGroupAsync(context, id, body, ct));

    public Task<ScimResult> PatchAsync(ScimContext context, string resourceType, string id, JsonObject body, CancellationToken ct) =>
        Run(async () =>
        {
            if (IsUsers(resourceType))
            {
                var user = await LoadUserAsync(context, id, ct);
                var resource = UserJson(context, user, []);
                ScimPatch.Apply(resource, body);
                return await SaveUserAsync(context, user, ReadUser(resource), ct);
            }

            var group = await LoadGroupAsync(context, id, ct);
            var current = await GroupJsonAsync(context, group, includeMembers: true, ct);
            ScimPatch.Apply(current, body);
            return await SaveGroupAsync(context, group, ReadGroup(current), ct);
        });

    public Task<ScimResult> DeleteAsync(ScimContext context, string resourceType, string id, CancellationToken ct) =>
        Run(async () =>
        {
            var result = IsUsers(resourceType)
                ? await directory.DeleteUserAsync(context.Scope, ParseId(id), ct, ScimSource)
                : await directory.DeleteGroupAsync(context.Scope, ParseId(id), ct);
            return result.IsFailure ? ErrorResult(result.Error!) : new ScimResult(204, null);
        });

    // ---------- Users ----------

    private sealed record UserInput(
        string UserName, string? ExternalId, string? GivenName, string? FamilyName, string? Email, bool? Active, string? Password,
        IReadOnlyDictionary<string, string?> ScimAttributes);

    private async Task<ScimResult> CreateUserAsync(ScimContext context, JsonObject body, CancellationToken ct)
    {
        var input = ReadUser(body);
        var created = User.Create(context.Scope, input.UserName, new User.Profile(input.Email, input.Email is not null, input.GivenName, input.FamilyName,
            MergeAttributes(new Dictionary<string, string>(), input.ScimAttributes)), clock.UtcNow);
        var user = Check(created);
        Check(user.SetExternalId(input.ExternalId, clock.UtcNow));
        if (input.Active is false)
        {
            user.SetEnabled(false, clock.UtcNow);
        }

        if (await directory.FindConflictAsync(context.Scope, user.Username, user.Email, null, ct) is { } conflict)
        {
            throw ScimException.Uniqueness(conflict.Message);
        }

        PasswordCredential? credential = null;
        if (input.Password is not null)
        {
            Check(await directory.ValidatePasswordAsync(context.Scope, input.Password, ct));
            credential = new PasswordCredential(user.Id, hasher.HashPassword(user, input.Password), clock.UtcNow);
        }

        db.Users.Add(user);
        if (credential is not null)
        {
            db.PasswordCredentials.Add(credential);
        }

        await SaveAsync(ct);
        await directory.RecordScimAsync(context.Scope, "user.created", "user", user.Id, ct);
        var resource = UserJson(context, user, []);
        return new ScimResult(201, resource, Location(resource));
    }

    private async Task<ScimResult> ReplaceUserAsync(ScimContext context, string id, JsonObject body, CancellationToken ct)
    {
        var user = await LoadUserAsync(context, id, ct);
        return await SaveUserAsync(context, user, ReadUser(body), ct);
    }

    private async Task<ScimResult> SaveUserAsync(ScimContext context, User user, UserInput input, CancellationToken ct)
    {
        var now = clock.UtcNow;
        var renamed = !string.Equals(user.Username, input.UserName.Trim(), StringComparison.OrdinalIgnoreCase);
        if (renamed)
        {
            Check(user.Rename(input.UserName, now));
        }

        Check(user.Update(new User.Profile(input.Email ?? string.Empty, input.Email is not null ? true : null, input.GivenName ?? string.Empty,
            input.FamilyName ?? string.Empty, MergeAttributes(user.Attributes, input.ScimAttributes)), now));
        Check(user.SetExternalId(input.ExternalId, now));
        var wasEnabled = user.Enabled;
        if (input.Active is { } active && active != user.Enabled)
        {
            user.SetEnabled(active, now);
        }

        if (await directory.FindConflictAsync(context.Scope, renamed ? user.Username : null, user.Email, user.Id, ct) is { } conflict)
        {
            throw ScimException.Uniqueness(conflict.Message);
        }

        await SaveAsync(ct);
        await directory.RecordScimAsync(context.Scope, "user.updated", "user", user.Id, ct);
        if (wasEnabled != user.Enabled)
        {
            await directory.RecordScimAsync(context.Scope, user.Enabled ? "user.enabled" : "user.disabled", "user", user.Id, ct);
        }

        if (input.Password is not null)
        {
            Check(await directory.SetPasswordAsync(context.Scope, user.Id, input.Password, ct));
        }

        return new ScimResult(200, UserJson(context, user, await GroupsOfAsync([user.Id], ct)));
    }

    private static UserInput ReadUser(JsonObject body)
    {
        var userName = ScimJson.String(ScimJson.Get(body, "userName"), "userName");
        if (string.IsNullOrWhiteSpace(userName))
        {
            throw ScimException.InvalidValue("userName is required.");
        }

        var name = ScimJson.Get(body, "name") as JsonObject;
        var scim = new Dictionary<string, string?>(StringComparer.Ordinal);
        foreach (var attribute in ScimUserAttributes)
        {
            scim[attribute] = ScimJson.String(ScimJson.Get(body, attribute), attribute);
        }

        var enterprise = ScimJson.Get(body, ScimSchemas.EnterpriseUser) as JsonObject;
        foreach (var attribute in ScimSchemas.EnterpriseAttributes)
        {
            scim[attribute] = enterprise is null ? null : ScimJson.String(ScimJson.Get(enterprise, attribute), attribute);
        }

        return new UserInput(
            userName,
            ScimJson.String(ScimJson.Get(body, "externalId"), "externalId"),
            name is null ? null : ScimJson.String(ScimJson.Get(name, "givenName"), "name.givenName"),
            name is null ? null : ScimJson.String(ScimJson.Get(name, "familyName"), "name.familyName"),
            PrimaryEmail(ScimJson.Get(body, "emails")),
            ScimJson.Bool(ScimJson.Get(body, "active"), "active"),
            ScimJson.String(ScimJson.Get(body, "password"), "password"),
            scim);
    }

    /// <summary>The primary email, or else the first one.</summary>
    private static string? PrimaryEmail(JsonNode? emails)
    {
        if (emails is null)
        {
            return null;
        }

        if (emails is not JsonArray array)
        {
            throw ScimException.InvalidValue("emails must be an array.");
        }

        var values = array.OfType<JsonObject>().ToList();
        var chosen = values.FirstOrDefault(e => ScimJson.Bool(ScimJson.Get(e, "primary"), "emails.primary") == true) ?? values.FirstOrDefault();
        var value = chosen is null ? null : ScimJson.String(ScimJson.Get(chosen, "value"), "emails.value");
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    private static Dictionary<string, string> MergeAttributes(IReadOnlyDictionary<string, string> current, IReadOnlyDictionary<string, string?> scim)
    {
        var merged = new Dictionary<string, string>(current);
        foreach (var (key, value) in scim)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                merged.Remove(key);
            }
            else
            {
                merged[key] = value.Trim();
            }
        }

        return merged;
    }

    private static JsonObject UserJson(ScimContext context, User user, IReadOnlyList<(Guid UserId, Guid GroupId, string Name)> groups)
    {
        var location = $"{context.BaseUrl}/Users/{user.Id}";
        var resource = new JsonObject
        {
            ["schemas"] = new JsonArray(ScimSchemas.CoreUser),
            ["id"] = user.Id.ToString(),
        };
        if (user.ExternalId is not null)
        {
            resource["externalId"] = user.ExternalId;
        }

        resource["userName"] = user.Username;
        var name = new JsonObject();
        if (user.FirstName is { } given)
        {
            name["givenName"] = given;
        }

        if (user.LastName is not null)
        {
            name["familyName"] = user.LastName;
        }

        if (name.Count > 0)
        {
            name["formatted"] = string.Join(' ', new[] { user.FirstName, user.LastName }.Where(p => p is not null));
            resource["name"] = name;
        }

        foreach (var attribute in ScimUserAttributes)
        {
            if (user.Attributes.TryGetValue(attribute, out var value))
            {
                resource[attribute] = value;
            }
        }

        resource["active"] = user.Enabled;
        if (user.Email is not null)
        {
            resource["emails"] = new JsonArray(new JsonObject { ["value"] = user.Email, ["type"] = "work", ["primary"] = true });
        }

        var memberOf = groups.Where(g => g.UserId == user.Id).ToList();
        if (memberOf.Count > 0)
        {
            resource["groups"] = new JsonArray(memberOf.Select(g => (JsonNode)new JsonObject
            {
                ["value"] = g.GroupId.ToString(),
                ["$ref"] = $"{context.BaseUrl}/Groups/{g.GroupId}",
                ["display"] = g.Name,
            }).ToArray());
        }

        var enterprise = new JsonObject();
        foreach (var attribute in ScimSchemas.EnterpriseAttributes)
        {
            if (user.Attributes.TryGetValue(attribute, out var value))
            {
                enterprise[attribute] = value;
            }
        }

        if (enterprise.Count > 0)
        {
            resource[ScimSchemas.EnterpriseUser] = enterprise;
            ((JsonArray)resource["schemas"]!).Add(ScimSchemas.EnterpriseUser);
        }

        resource["meta"] = Meta("User", user.CreatedAt, user.UpdatedAt, location);
        return resource;
    }

    private async Task<User> LoadUserAsync(ScimContext context, string id, CancellationToken ct)
    {
        var userId = ParseId(id);
        return await Users(context).FirstOrDefaultAsync(u => u.Id == userId, ct) ?? throw ScimException.NotFound($"User {id} not found.");
    }

    private async Task<IReadOnlyList<(Guid UserId, Guid GroupId, string Name)>> GroupsOfAsync(IReadOnlyList<Guid> userIds, CancellationToken ct)
    {
        if (userIds.Count == 0)
        {
            return [];
        }

        var rows = await (from m in db.GroupMemberships.AsNoTracking()
                          join g in db.Groups.AsNoTracking() on m.GroupId equals g.Id
                          where userIds.Contains(m.UserId)
                          orderby g.Name
                          select new { m.UserId, g.Id, g.Name }).ToListAsync(ct);
        return rows.Select(r => (r.UserId, r.Id, r.Name)).ToList();
    }

    // ---------- Groups ----------

    private sealed record GroupInput(string DisplayName, string? ExternalId, IReadOnlyList<Guid> Members);

    private async Task<ScimResult> CreateGroupAsync(ScimContext context, JsonObject body, CancellationToken ct)
    {
        var input = ReadGroup(body);
        var group = Check(Group.Create(context.Scope, input.DisplayName, null, clock.UtcNow));
        Check(group.SetExternalId(input.ExternalId));
        if (await Groups(context).AnyAsync(g => g.Name == group.Name, ct))
        {
            throw ScimException.Uniqueness("A group with this displayName already exists.");
        }

        await CheckMembersAsync(context, input.Members, ct);
        db.Groups.Add(group);
        foreach (var userId in input.Members)
        {
            db.GroupMemberships.Add(new GroupMembership(group.Id, userId, clock.UtcNow));
        }

        await SaveAsync(ct);
        await directory.RecordScimAsync(context.Scope, "group.created", "group", group.Id, ct);
        var resource = await GroupJsonAsync(context, group, includeMembers: true, ct);
        return new ScimResult(201, resource, Location(resource));
    }

    private async Task<ScimResult> ReplaceGroupAsync(ScimContext context, string id, JsonObject body, CancellationToken ct)
    {
        var group = await LoadGroupAsync(context, id, ct);
        return await SaveGroupAsync(context, group, ReadGroup(body), ct);
    }

    private async Task<ScimResult> SaveGroupAsync(ScimContext context, Group group, GroupInput input, CancellationToken ct)
    {
        Check(group.Update(input.DisplayName, null));
        Check(group.SetExternalId(input.ExternalId));
        if (await Groups(context).AnyAsync(g => g.Name == group.Name && g.Id != group.Id, ct))
        {
            throw ScimException.Uniqueness("A group with this displayName already exists.");
        }

        await CheckMembersAsync(context, input.Members, ct);
        var current = await db.GroupMemberships.Where(m => m.GroupId == group.Id).ToListAsync(ct);
        var wanted = input.Members.ToHashSet();
        var removed = current.Where(m => !wanted.Contains(m.UserId)).ToList();
        var added = wanted.Except(current.Select(m => m.UserId)).ToList();
        db.GroupMemberships.RemoveRange(removed);
        foreach (var userId in added)
        {
            db.GroupMemberships.Add(new GroupMembership(group.Id, userId, clock.UtcNow));
        }

        group.Touch(clock.UtcNow);
        await SaveAsync(ct);
        await directory.RecordScimAsync(context.Scope, "group.updated", "group", group.Id, ct,
            new Dictionary<string, string?> { ["source"] = "scim", ["membersAdded"] = added.Count.ToString(CultureInfo.InvariantCulture), ["membersRemoved"] = removed.Count.ToString(CultureInfo.InvariantCulture) });
        return new ScimResult(200, await GroupJsonAsync(context, group, includeMembers: true, ct));
    }

    private static GroupInput ReadGroup(JsonObject body)
    {
        var displayName = ScimJson.String(ScimJson.Get(body, "displayName"), "displayName");
        if (string.IsNullOrWhiteSpace(displayName))
        {
            throw ScimException.InvalidValue("displayName is required.");
        }

        var members = new List<Guid>();
        switch (ScimJson.Get(body, "members"))
        {
            case null:
                break;
            case JsonArray array:
                foreach (var member in array)
                {
                    if (member is not JsonObject m)
                    {
                        throw ScimException.InvalidValue("Each member must be an object with a value.");
                    }

                    var type = ScimJson.String(ScimJson.Get(m, "type"), "members.type");
                    if (type is not null && !string.Equals(type, "User", StringComparison.OrdinalIgnoreCase))
                    {
                        throw ScimException.InvalidValue("Only users can be group members.");
                    }

                    var value = ScimJson.String(ScimJson.Get(m, "value"), "members.value");
                    members.Add(Guid.TryParse(value, out var userId) ? userId : throw ScimException.InvalidValue($"Unknown member '{value}'."));
                }

                break;
            default:
                throw ScimException.InvalidValue("members must be an array.");
        }

        var distinct = members.Distinct().ToList();
        if (distinct.Count > ScimSchemas.MaxGroupMembers)
        {
            throw ScimException.InvalidValue($"A group can have at most {ScimSchemas.MaxGroupMembers} members.");
        }

        return new GroupInput(displayName, ScimJson.String(ScimJson.Get(body, "externalId"), "externalId"), distinct);
    }

    private async Task CheckMembersAsync(ScimContext context, IReadOnlyList<Guid> members, CancellationToken ct)
    {
        if (members.Count == 0)
        {
            return;
        }

        var known = await Users(context).Where(u => members.Contains(u.Id)).Select(u => u.Id).ToListAsync(ct);
        var unknown = members.Except(known).FirstOrDefault();
        if (unknown != Guid.Empty)
        {
            throw ScimException.InvalidValue($"Unknown member '{unknown}'.");
        }
    }

    private async Task<JsonObject> GroupJsonAsync(ScimContext context, Group group, bool includeMembers, CancellationToken ct)
    {
        var resource = new JsonObject
        {
            ["schemas"] = new JsonArray(ScimSchemas.CoreGroup),
            ["id"] = group.Id.ToString(),
        };
        if (group.ExternalId is not null)
        {
            resource["externalId"] = group.ExternalId;
        }

        resource["displayName"] = group.Name;
        if (includeMembers)
        {
            var groupId = group.Id;
            var members = await (from m in db.GroupMemberships.AsNoTracking()
                                 join u in db.Users.AsNoTracking() on m.UserId equals u.Id
                                 where m.GroupId == groupId
                                 orderby u.Username
                                 select new { u.Id, u.Username }).Take(ScimSchemas.MaxGroupMembers).ToListAsync(ct);
            resource["members"] = new JsonArray(members.Select(m => (JsonNode)new JsonObject
            {
                ["value"] = m.Id.ToString(),
                ["$ref"] = $"{context.BaseUrl}/Users/{m.Id}",
                ["display"] = m.Username,
                ["type"] = "User",
            }).ToArray());
        }

        resource["meta"] = Meta("Group", group.CreatedAt, group.UpdatedAt, $"{context.BaseUrl}/Groups/{group.Id}");
        return resource;
    }

    private async Task<Group> LoadGroupAsync(ScimContext context, string id, CancellationToken ct)
    {
        var groupId = ParseId(id);
        return await Groups(context).FirstOrDefaultAsync(g => g.Id == groupId, ct) ?? throw ScimException.NotFound($"Group {id} not found.");
    }

    // ---------- Shared ----------

    private IQueryable<User> Users(ScimContext context) =>
        db.Users.Where(u => u.TenantId == context.Scope.TenantId && u.RealmId == context.Scope.RealmId);

    private IQueryable<Group> Groups(ScimContext context) =>
        db.Groups.Where(g => g.TenantId == context.Scope.TenantId && g.RealmId == context.Scope.RealmId);

    private static bool IsUsers(string resourceType) => resourceType == ScimResourceTypes.Users;

    private static Guid ParseId(string id) => Guid.TryParse(id, out var parsed) ? parsed : Guid.Empty;

    private static JsonObject Meta(string resourceType, DateTimeOffset created, DateTimeOffset updated, string location) => new()
    {
        ["resourceType"] = resourceType,
        ["created"] = created.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture),
        ["lastModified"] = updated.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture),
        ["location"] = location,
    };

    private static string? Location(JsonObject resource) => (resource["meta"] as JsonObject)?["location"]?.GetValue<string>();

    private static bool Excludes(ScimQuery query, string attribute) =>
        Names(query.ExcludedAttributes).Contains(attribute.ToLowerInvariant())
        || (Names(query.Attributes) is { Count: > 0 } wanted && !wanted.Contains(attribute.ToLowerInvariant()));

    /// <summary>Top-level attribute names of an attributes or excludedAttributes parameter.</summary>
    private static HashSet<string> Names(string? list) =>
        string.IsNullOrWhiteSpace(list)
            ? []
            : list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(a => ScimFilter.SplitPath(ScimFilter.NormalizePath(a))[0].ToLowerInvariant())
                .ToHashSet(StringComparer.Ordinal);

    /// <summary>Applies attributes/excludedAttributes (RFC 7644 section 3.9) to the top-level attributes. id, schemas and meta stay.</summary>
    private static JsonObject Project(JsonObject resource, ScimQuery query)
    {
        var wanted = Names(query.Attributes);
        var excluded = Names(query.ExcludedAttributes);
        foreach (var key in resource.Select(p => p.Key).ToList())
        {
            var lower = key.ToLowerInvariant();
            if (lower is "id" or "schemas" or "meta")
            {
                continue;
            }

            if ((wanted.Count > 0 && !wanted.Contains(lower)) || excluded.Contains(lower))
            {
                resource.Remove(key);
            }
        }

        return resource;
    }

    private static ScimResult Single(IReadOnlyList<JsonObject> all, string? id, string what)
    {
        if (id is null)
        {
            return new ScimResult(200, new JsonObject
            {
                ["schemas"] = new JsonArray(ScimSchemas.ListResponse),
                ["totalResults"] = all.Count,
                ["startIndex"] = 1,
                ["itemsPerPage"] = all.Count,
                ["Resources"] = new JsonArray(all.Select(a => (JsonNode)a).ToArray()),
            });
        }

        var match = all.FirstOrDefault(a => string.Equals(a["id"]?.GetValue<string>(), id, StringComparison.OrdinalIgnoreCase));
        return match is null ? new ScimResult(404, ScimJson.Error(404, null, $"{what} {id} not found.")) : new ScimResult(200, match);
    }

    private static T Check<T>(Result<T> result) => result.IsFailure ? throw ToException(result.Error!) : result.Value;

    private static void Check(Result result)
    {
        if (result.IsFailure)
        {
            throw ToException(result.Error!);
        }
    }

    private static ScimException ToException(Error error) => error.Kind switch
    {
        ErrorKind.NotFound => ScimException.NotFound(error.Message),
        ErrorKind.Conflict => ScimException.Uniqueness(error.Message),
        _ => ScimException.InvalidValue(error.Message),
    };

    private static ScimResult ErrorResult(Error error)
    {
        var exception = ToException(error);
        return new ScimResult(exception.Status, ScimJson.Error(exception.Status, exception.ScimType, exception.Message));
    }

    private async Task SaveAsync(CancellationToken ct)
    {
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            // A concurrent request took the username, email or group name between the check and the insert.
            throw ScimException.Uniqueness("The resource conflicts with an existing one.");
        }
    }

    private static async Task<ScimResult> Run(Func<Task<ScimResult>> action)
    {
        try
        {
            return await action();
        }
        catch (ScimException e)
        {
            return new ScimResult(e.Status, ScimJson.Error(e.Status, e.ScimType, e.Message));
        }
    }
}
