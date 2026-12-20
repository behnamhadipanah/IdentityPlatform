using System.Text.Json;
using System.Text.Json.Serialization;
using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Api;

/// <summary>A resource description in the UMA protection API (Keycloak-compatible field names).</summary>
public sealed record UmaResourceDescription(
    [property: JsonPropertyName("name")] string? Name,
    [property: JsonPropertyName("displayName")] string? DisplayName,
    [property: JsonPropertyName("type")] string? Type,
    [property: JsonPropertyName("resource_scopes")] IReadOnlyList<string>? ResourceScopes,
    [property: JsonPropertyName("uris")] IReadOnlyList<string>? Uris,
    [property: JsonPropertyName("owner")] string? Owner,
    [property: JsonPropertyName("ownerManagedAccess")] bool OwnerManagedAccess,
    [property: JsonPropertyName("attributes")] IReadOnlyDictionary<string, string>? Attributes);

/// <summary>One permission asked for at the permission endpoint.</summary>
public sealed record UmaPermissionRequest(
    [property: JsonPropertyName("resource_id")] string? ResourceId,
    [property: JsonPropertyName("resource_scopes")] IReadOnlyList<string>? ResourceScopes);

/// <summary>An owner sharing a resource with another user of the realm, by username or email.</summary>
public sealed record AccountShareRequest(string? Username, IReadOnlyList<string>? Scopes);

/// <summary>
/// UMA 2.0 (Federated Authorization and Grant) on the realm issuer: discovery, the protection API for resource servers
/// (<c>/authz/protection/resource_set</c> and <c>/authz/protection/permission</c>, called with the resource server's own
/// client_credentials token), the <c>uma-ticket</c> grant at the token endpoint and owner sharing in the account API.
/// </summary>
internal static partial class OidcEndpoints
{
    private const string Protection = "/authz/protection";
    private const int MaxPermissionParameters = 50;

    private sealed record ResourceServerCaller(string ClientId);

    private static void MapUma(RouteGroupBuilder realmGroup)
    {
        realmGroup.MapGet("/.well-known/uma2-configuration", UmaDiscovery);

        var protection = realmGroup.MapGroup(Protection).WithTags("UMA protection API").DisableAntiforgery();
        protection.AddEndpointFilter(AuthenticateResourceServer);
        protection.MapPost("/resource_set", RegisterResource);
        protection.MapGet("/resource_set", ListResources);
        protection.MapGet("/resource_set/{id:guid}", GetResource);
        protection.MapPut("/resource_set/{id:guid}", UpdateResource);
        protection.MapDelete("/resource_set/{id:guid}", DeleteResource);
        protection.MapPost("/permission", CreateTicket).RequireRateLimiting(RateLimitPolicies.Protocol);
    }

    private static IResult UmaDiscovery(HttpContext http)
    {
        var realm = http.Realm();
        var o = realm.Issuer + Oidc;
        return Results.Json(new Dictionary<string, object>
        {
            ["issuer"] = realm.Issuer,
            ["authorization_endpoint"] = $"{o}/auth",
            ["token_endpoint"] = $"{o}/token",
            ["jwks_uri"] = $"{o}/certs",
            ["introspection_endpoint"] = $"{o}/token/introspect",
            ["resource_registration_endpoint"] = $"{realm.Issuer}{Protection}/resource_set",
            ["permission_endpoint"] = $"{realm.Issuer}{Protection}/permission",
            ["grant_types_supported"] = new[] { GrantTypes.AuthorizationCode, GrantTypes.ClientCredentials, GrantTypes.RefreshToken, GrantTypes.UmaTicket },
            ["token_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post", "none" },
            ["uma_profiles_supported"] = Array.Empty<string>(),
        });
    }

    // ---------- Protection API ----------

    private static ResourceServerCaller Server(this HttpContext http) => (ResourceServerCaller)http.Items[typeof(ResourceServerCaller)]!;

    /// <summary>The protection API takes a PAT: the resource server's own access token (client_credentials).</summary>
    private static async ValueTask<object?> AuthenticateResourceServer(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        NoStore(http);
        var realm = http.Realm();
        var header = http.Request.Headers.Authorization.ToString();
        var token = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header[7..].Trim() : null;
        var validated = await http.RequestServices.GetRequiredService<AccessTokenValidator>().ValidateAsync(realm, token, null, http.RequestAborted);
        if (validated is null || validated.Subject != validated.ClientId)
        {
            return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
        }

        var client = await http.RequestServices.GetRequiredService<IClientRegistry>().FindAsync(realm.Scope, validated.ClientId, http.RequestAborted);
        if (client is not { IsConfidential: true, Enabled: true })
        {
            return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
        }

        http.Items[typeof(ResourceServerCaller)] = new ResourceServerCaller(client.ClientId);
        return await next(context);
    }

    private static async Task<IResult> RegisterResource(HttpContext http, UmaResourceDescription body, IUmaService uma, IUserDirectory users, CancellationToken ct)
    {
        var realm = http.Realm();
        var input = await ToInputAsync(realm, body, users, ct);
        if (input.IsFailure)
        {
            return UmaProblem(input.Error!);
        }

        var created = await uma.RegisterResourceAsync(realm.Scope, http.Server().ClientId, input.Value, ct);
        return created.IsFailure
            ? UmaProblem(created.Error!)
            : Results.Json(ResourceJson(created.Value), statusCode: StatusCodes.Status201Created);
    }

    private static async Task<IResult> ListResources(HttpContext http, string? name, string? owner, IUmaService uma, IUserDirectory users, CancellationToken ct)
    {
        var realm = http.Realm();
        Guid? ownerId = null;
        if (owner is not null)
        {
            var resolved = await ResolveUserAsync(realm, owner, users, ct);
            if (resolved is null)
            {
                return Results.Json(Array.Empty<string>());
            }

            ownerId = resolved;
        }

        return Results.Json((await uma.ListResourceIdsAsync(realm.Scope, http.Server().ClientId, name, ownerId, ct)).Select(id => id.ToString()));
    }

    private static async Task<IResult> GetResource(HttpContext http, Guid id, IUmaService uma, CancellationToken ct)
    {
        var resource = await uma.GetResourceAsync(http.Realm().Scope, http.Server().ClientId, id, ct);
        return resource.IsFailure ? UmaProblem(resource.Error!) : Results.Json(ResourceJson(resource.Value));
    }

    private static async Task<IResult> UpdateResource(HttpContext http, Guid id, UmaResourceDescription body, IUmaService uma, IUserDirectory users, CancellationToken ct)
    {
        var realm = http.Realm();
        var input = await ToInputAsync(realm, body, users, ct);
        if (input.IsFailure)
        {
            return UmaProblem(input.Error!);
        }

        var updated = await uma.UpdateResourceAsync(realm.Scope, http.Server().ClientId, id, input.Value, ct);
        return updated.IsFailure ? UmaProblem(updated.Error!) : Results.Json(ResourceJson(updated.Value));
    }

    private static async Task<IResult> DeleteResource(HttpContext http, Guid id, IUmaService uma, CancellationToken ct)
    {
        var deleted = await uma.DeleteResourceAsync(http.Realm().Scope, http.Server().ClientId, id, ct);
        return deleted.IsFailure ? UmaProblem(deleted.Error!) : Results.NoContent();
    }

    /// <summary>Accepts one permission object or an array of them (UMA allows both) and answers with a ticket.</summary>
    private static async Task<IResult> CreateTicket(HttpContext http, IUmaService uma, CancellationToken ct)
    {
        List<UmaPermissionRequest>? requests;
        try
        {
            using var doc = await JsonDocument.ParseAsync(http.Request.Body, cancellationToken: ct);
            requests = doc.RootElement.ValueKind switch
            {
                JsonValueKind.Array => doc.RootElement.Deserialize<List<UmaPermissionRequest>>(),
                JsonValueKind.Object => [doc.RootElement.Deserialize<UmaPermissionRequest>()!],
                _ => null,
            };
        }
        catch (JsonException)
        {
            requests = null;
        }

        if (requests is null || requests.Any(r => string.IsNullOrWhiteSpace(r.ResourceId)))
        {
            return OAuthError(OAuthErrors.InvalidRequest, "Send a permission object or an array of them, each with resource_id.");
        }

        var ticket = await uma.CreateTicketAsync(
            http.Realm().Scope, http.Server().ClientId, requests.Select(r => new RequestedPermission(r.ResourceId!.Trim(), r.ResourceScopes ?? [])).ToList(), ct);
        return ticket.IsFailure ? UmaProblem(ticket.Error!) : Results.Json(new { ticket = ticket.Value }, statusCode: StatusCodes.Status201Created);
    }

    private static async Task<Result<UmaResourceInput>> ToInputAsync(RealmDescriptor realm, UmaResourceDescription body, IUserDirectory users, CancellationToken ct)
    {
        Guid? owner = null;
        if (!string.IsNullOrWhiteSpace(body.Owner))
        {
            owner = await ResolveUserAsync(realm, body.Owner, users, ct);
            if (owner is null)
            {
                return Error.NotFound("user.not_found", "Owner not found in this realm.");
            }
        }

        return new UmaResourceInput(body.Name, body.DisplayName, body.Type, body.ResourceScopes, body.Uris, owner, body.OwnerManagedAccess, body.Attributes);
    }

    /// <summary>A user id of this realm, or a username or email.</summary>
    private static async Task<Guid?> ResolveUserAsync(RealmDescriptor realm, string value, IUserDirectory users, CancellationToken ct)
    {
        if (Guid.TryParse(value, out var id))
        {
            return await users.ExistsAsync(realm.Scope, id, ct) ? id : null;
        }

        return value.Length <= 256 && await users.FindByLoginAsync(realm.Scope, value, ct) is { } user ? user.Id : null;
    }

    private static Dictionary<string, object?> ResourceJson(UmaResource r) => new()
    {
        ["_id"] = r.Id.ToString(),
        ["name"] = r.Name,
        ["displayName"] = r.DisplayName,
        ["type"] = r.Type,
        ["resource_scopes"] = r.Scopes,
        ["uris"] = r.Uris,
        ["owner"] = r.OwnerId?.ToString(),
        ["ownerManagedAccess"] = r.OwnerManagedAccess,
        ["attributes"] = r.Attributes,
    };

    private static IResult UmaProblem(Error error)
    {
        var (code, status) = error.Kind switch
        {
            ErrorKind.NotFound => (error.Code == "resource.not_found" ? "not_found" : OAuthErrors.InvalidRequest, StatusCodes.Status404NotFound),
            ErrorKind.Conflict => ("conflict", StatusCodes.Status409Conflict),
            _ => (error.Code switch
            {
                "uma.invalid_resource" => "invalid_resource_id",
                "uma.invalid_scope" => "invalid_scope",
                _ => OAuthErrors.InvalidRequest,
            }, StatusCodes.Status400BadRequest),
        };
        return OAuthError(code, error.Message, status);
    }

    // ---------- uma-ticket grant ----------

    /// <summary>
    /// Issues an RPT. The requesting party is the bearer of an access token from this realm (the token's client must
    /// allow the grant) or, without a bearer token, an authenticated confidential client acting for itself.
    /// <c>response_mode=decision</c> answers <c>{"result":true}</c> and <c>permissions</c> lists them, without a token.
    /// </summary>
    private static async Task<IResult> UmaTicketGrantAsync(HttpContext http, RealmDescriptor realm, IFormCollection form, CancellationToken ct)
    {
        var services = http.RequestServices;
        ClientDescriptor? client;
        string subject;
        Guid? userId = null;
        string? username = null;
        Guid? sessionId = null;
        IReadOnlyList<string> scopes = [];

        var header = http.Request.Headers.Authorization.ToString();
        if (header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
        {
            var validated = await services.GetRequiredService<AccessTokenValidator>().ValidateAsync(realm, header[7..].Trim(), null, ct);
            if (validated is null
                || (validated.SessionId is { } sid && await services.GetRequiredService<ISessionStore>().GetActiveAsync(realm.Scope, sid, touch: false, ct) is null))
            {
                return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
            }

            client = await services.GetRequiredService<IClientRegistry>().FindAsync(realm.Scope, validated.ClientId, ct);
            subject = validated.Subject;
            sessionId = validated.SessionId;
            scopes = validated.Scopes;
            if (validated.Subject != validated.ClientId)
            {
                if (!Guid.TryParse(validated.Subject, out var id)
                    || await services.GetRequiredService<IUserDirectory>().FindAsync(realm.Scope, id, ct) is not { Enabled: true } user)
                {
                    return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
                }

                userId = id;
                username = user.Username;
            }
        }
        else
        {
            var auth = await services.GetRequiredService<ClientAuthenticator>().AuthenticateAsync(realm, http, form, ct);
            if (!auth.Succeeded || !auth.Client!.IsConfidential)
            {
                return OAuthError(OAuthErrors.InvalidClient, "Authenticate as a confidential client, or send the requesting party's access token as a Bearer token.",
                    StatusCodes.Status401Unauthorized);
            }

            client = auth.Client;
            subject = client.ClientId;
        }

        if (client is not { Enabled: true } || !client.AllowsGrant(GrantTypes.UmaTicket))
        {
            return OAuthError(OAuthErrors.UnauthorizedClient, "The client is not allowed to use the uma-ticket grant.");
        }

        var permissionValues = form["permission"].Where(v => !string.IsNullOrWhiteSpace(v)).Select(v => v!).ToList();
        if (permissionValues.Count > MaxPermissionParameters)
        {
            return OAuthError(OAuthErrors.InvalidRequest, $"At most {MaxPermissionParameters} permission parameters.");
        }

        var permissions = new List<RequestedPermission>();
        foreach (var value in permissionValues)
        {
            var hash = value.IndexOf('#', StringComparison.Ordinal);
            var resource = (hash < 0 ? value : value[..hash]).Trim();
            if (resource.Length == 0)
            {
                return OAuthError(OAuthErrors.InvalidRequest, "Each permission needs a resource: resource or resource#scope1,scope2.");
            }

            var requestedScopes = hash < 0 ? [] : value[(hash + 1)..].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            permissions.Add(new RequestedPermission(resource, requestedScopes));
        }

        var request = new UmaAuthorizationRequest(
            client.ClientId, userId, form["ticket"].ToString(), form["audience"].ToString(), permissions,
            string.Equals(form["submit_request"].ToString(), "true", StringComparison.OrdinalIgnoreCase));
        var grant = await services.GetRequiredService<IUmaService>().AuthorizeAsync(realm.Scope, request, ct);
        if (grant.IsFailure)
        {
            return grant.Error!.Code switch
            {
                UmaErrors.InvalidTicket => OAuthError(OAuthErrors.InvalidGrant, grant.Error.Message),
                UmaErrors.RequestDenied => OAuthError("request_denied", grant.Error.Message, StatusCodes.Status403Forbidden),
                UmaErrors.RequestSubmitted => OAuthError("request_submitted", grant.Error.Message, StatusCodes.Status403Forbidden),
                _ => UmaProblem(grant.Error),
            };
        }

        switch (form["response_mode"].ToString())
        {
            case "decision":
                return Results.Json(new { result = true });
            case "permissions":
                return Results.Json(grant.Value.Permissions.Select(p => new { rsid = p.ResourceId.ToString(), rsname = p.ResourceName, scopes = p.Scopes }));
        }

        var rpt = await services.GetRequiredService<TokenIssuer>().IssueRptAsync(realm, client, subject, username, sessionId, scopes, grant.Value, ct);
        return TokenJson(rpt);
    }

    /// <summary>RFC 7662 introspection of an RPT also returns its permissions (UMA token introspection).</summary>
    private static void AddUmaPermissions(Dictionary<string, object> result, ValidatedAccessToken access)
    {
        if (access.Identity.FindFirst("authorization")?.Value is not { } json)
        {
            return;
        }

        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("permissions", out var permissions) && permissions.ValueKind == JsonValueKind.Array)
            {
                result["permissions"] = permissions.EnumerateArray().Select(p => new Dictionary<string, object?>
                {
                    ["resource_id"] = p.TryGetProperty("rsid", out var id) ? id.GetString() : null,
                    ["rsname"] = p.TryGetProperty("rsname", out var name) ? name.GetString() : null,
                    ["resource_scopes"] = p.TryGetProperty("scopes", out var s) ? s.EnumerateArray().Select(x => x.GetString()).ToArray() : [],
                    ["exp"] = access.ExpiresAt.ToUnixTimeSeconds(),
                }).ToList();
            }
        }
        catch (JsonException)
        {
            // Not an RPT: nothing to add.
        }
    }

    // ---------- Account: owner-managed sharing ----------

    private static void MapAccountSharing(RouteGroupBuilder account)
    {
        account.MapGet("/resources", ListOwnedResources);
        account.MapGet("/resources/shared-with-me", ListSharedWithMe);
        account.MapGet("/resources/pending-requests", ListPendingRequests);
        account.MapGet("/resources/{resourceId:guid}/permissions", ListResourceShares);
        account.MapPut("/resources/{resourceId:guid}/permissions", ShareResource);
        account.MapDelete("/resources/shares/{shareId:guid}", RevokeShare);
        account.MapPost("/resources/pending-requests/{shareId:guid}/approve", (HttpContext http, Guid shareId, IUmaService uma, CancellationToken ct) => DecideShareRequest(http, shareId, true, uma, ct));
        account.MapPost("/resources/pending-requests/{shareId:guid}/deny", (HttpContext http, Guid shareId, IUmaService uma, CancellationToken ct) => DecideShareRequest(http, shareId, false, uma, ct));
    }

    private static async Task<IResult> ListOwnedResources(HttpContext http, IUmaService uma, CancellationToken ct) =>
        Results.Json(await uma.ListOwnedResourcesAsync(http.Realm().Scope, http.Caller().UserId, ct));

    private static async Task<IResult> ListSharedWithMe(HttpContext http, IUmaService uma, IUserDirectory users, CancellationToken ct) =>
        Results.Json(await ShareJsonAsync(http, await uma.ListSharedWithMeAsync(http.Realm().Scope, http.Caller().UserId, ct), users, ct));

    private static async Task<IResult> ListPendingRequests(HttpContext http, IUmaService uma, IUserDirectory users, CancellationToken ct)
    {
        var shares = await uma.ListSharesAsync(http.Realm().Scope, http.Caller().UserId, null, ct);
        return Results.Json(await ShareJsonAsync(http, shares.Value.Where(s => !s.Granted).ToList(), users, ct));
    }

    private static async Task<IResult> ListResourceShares(HttpContext http, Guid resourceId, IUmaService uma, IUserDirectory users, CancellationToken ct)
    {
        var shares = await uma.ListSharesAsync(http.Realm().Scope, http.Caller().UserId, resourceId, ct);
        return shares.IsFailure ? UmaProblem(shares.Error!) : Results.Json(await ShareJsonAsync(http, shares.Value, users, ct));
    }

    private static async Task<IResult> ShareResource(HttpContext http, Guid resourceId, AccountShareRequest body, IUmaService uma, IUserDirectory users, CancellationToken ct)
    {
        var realm = http.Realm();
        var requester = string.IsNullOrWhiteSpace(body.Username) || body.Username.Length > 256
            ? null
            : await users.FindByLoginAsync(realm.Scope, body.Username.Trim(), ct);
        if (requester is null)
        {
            return OAuthError("user_not_found", "No user with this username or email in this realm.", StatusCodes.Status404NotFound);
        }

        var shared = await uma.ShareAsync(realm.Scope, http.Caller().UserId, resourceId, requester.Id, body.Scopes ?? [], ct);
        return shared.IsFailure ? UmaProblem(shared.Error!) : Results.NoContent();
    }

    private static async Task<IResult> RevokeShare(HttpContext http, Guid shareId, IUmaService uma, CancellationToken ct)
    {
        var revoked = await uma.RevokeShareAsync(http.Realm().Scope, http.Caller().UserId, shareId, ct);
        return revoked.IsFailure ? UmaProblem(revoked.Error!) : Results.NoContent();
    }

    private static async Task<IResult> DecideShareRequest(HttpContext http, Guid shareId, bool approve, IUmaService uma, CancellationToken ct)
    {
        var decided = await uma.DecideRequestAsync(http.Realm().Scope, http.Caller().UserId, shareId, approve, ct);
        return decided.IsFailure ? UmaProblem(decided.Error!) : Results.NoContent();
    }

    /// <summary>Shares with the other party's username, so the account console can show who has access.</summary>
    private static async Task<List<Dictionary<string, object?>>> ShareJsonAsync(HttpContext http, IReadOnlyList<ResourceShare> shares, IUserDirectory users, CancellationToken ct)
    {
        var scope = http.Realm().Scope;
        var names = new Dictionary<Guid, string?>();
        foreach (var id in shares.SelectMany(s => new[] { s.OwnerId, s.RequesterId }).Distinct())
        {
            names[id] = (await users.FindAsync(scope, id, ct))?.Username;
        }

        return shares.Select(s => new Dictionary<string, object?>
        {
            ["id"] = s.Id,
            ["resourceId"] = s.ResourceId,
            ["resourceName"] = s.ResourceName,
            ["owner"] = names.GetValueOrDefault(s.OwnerId),
            ["requester"] = names.GetValueOrDefault(s.RequesterId),
            ["scopes"] = s.Scopes,
            ["granted"] = s.Granted,
            ["createdAt"] = s.CreatedAt,
        }).ToList();
    }
}
