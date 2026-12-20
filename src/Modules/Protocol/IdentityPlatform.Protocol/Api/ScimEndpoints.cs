using System.Security.Claims;
using System.Text.Json;
using System.Text.Json.Nodes;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Protocol.Application;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Api;

/// <summary>
/// SCIM 2.0 service provider (RFC 7644) at <c>{issuer}/scim/v2</c>. Every call, discovery included, needs an access
/// token that a confidential, enabled client of the realm got for itself with the client_credentials grant and the
/// <c>scim</c> scope (which the client must be allowed). Requests and responses use <c>application/scim+json</c>.
/// </summary>
internal static partial class OidcEndpoints
{
    public const string ScimScope = "scim";
    private const string Scim = "/scim/v2";
    private const string ScimMediaType = "application/scim+json";

    private sealed record ScimCaller(ScimContext Context);

    /// <summary>Body of POST /{resource}/.search (RFC 7644 section 3.4.3).</summary>
    private sealed record ScimSearchRequest(
        IReadOnlyList<string>? Schemas, IReadOnlyList<string>? Attributes, IReadOnlyList<string>? ExcludedAttributes, string? Filter, int? StartIndex, int? Count);

    private static void MapScim(RouteGroupBuilder realmGroup)
    {
        var scim = realmGroup.MapGroup(Scim).WithTags("SCIM").DisableAntiforgery().RequireRateLimiting(RateLimitPolicies.Scim);
        scim.AddEndpointFilter(AuthenticateScimClient);

        scim.MapGet("/ServiceProviderConfig", (HttpContext http, IScimProvisioning scim) => ScimResponse(scim.ServiceProviderConfig(http.ScimContext())));
        scim.MapGet("/ResourceTypes", (HttpContext http, IScimProvisioning scim) => ScimResponse(scim.ResourceTypes(http.ScimContext(), null)));
        scim.MapGet("/ResourceTypes/{name}", (HttpContext http, string name, IScimProvisioning scim) => ScimResponse(scim.ResourceTypes(http.ScimContext(), name)));
        scim.MapGet("/Schemas", (HttpContext http, IScimProvisioning scim) => ScimResponse(scim.Schemas(http.ScimContext(), null)));
        scim.MapGet("/Schemas/{id}", (HttpContext http, string id, IScimProvisioning scim) => ScimResponse(scim.Schemas(http.ScimContext(), id)));

        foreach (var resourceType in new[] { ScimResourceTypes.Users, ScimResourceTypes.Groups })
        {
            var resources = scim.MapGroup($"/{resourceType}");
            resources.MapGet("/", async (HttpContext http, string? filter, int? startIndex, int? count, string? attributes, string? excludedAttributes, IScimProvisioning scim, CancellationToken ct) =>
                ScimResponse(await scim.ListAsync(http.ScimContext(), resourceType, new ScimQuery(filter, startIndex, count, attributes, excludedAttributes), ct)));
            resources.MapPost("/.search", async (HttpContext http, IScimProvisioning scim, CancellationToken ct) =>
            {
                var body = await ReadScimBodyAsync(http);
                if (body.Error is not null)
                {
                    return body.Error;
                }

                ScimSearchRequest? search;
                try
                {
                    search = body.Json.Deserialize<ScimSearchRequest>(new JsonSerializerOptions(JsonSerializerDefaults.Web));
                }
                catch (JsonException)
                {
                    return ScimError(StatusCodes.Status400BadRequest, "invalidSyntax", "The search request is not valid.");
                }

                var query = new ScimQuery(search?.Filter, search?.StartIndex, search?.Count,
                    search?.Attributes is { } a ? string.Join(',', a) : null, search?.ExcludedAttributes is { } e ? string.Join(',', e) : null);
                return ScimResponse(await scim.ListAsync(http.ScimContext(), resourceType, query, ct));
            });
            resources.MapPost("/", async (HttpContext http, IScimProvisioning scim, CancellationToken ct) =>
                await WithBodyAsync(http, body => scim.CreateAsync(http.ScimContext(), resourceType, body, ct)));
            resources.MapGet("/{id}", async (HttpContext http, string id, string? attributes, string? excludedAttributes, IScimProvisioning scim, CancellationToken ct) =>
                ScimResponse(await scim.GetAsync(http.ScimContext(), resourceType, id, new ScimQuery(null, null, null, attributes, excludedAttributes), ct)));
            resources.MapPut("/{id}", async (HttpContext http, string id, IScimProvisioning scim, CancellationToken ct) =>
                await WithBodyAsync(http, body => scim.ReplaceAsync(http.ScimContext(), resourceType, id, body, ct)));
            resources.MapPatch("/{id}", async (HttpContext http, string id, IScimProvisioning scim, CancellationToken ct) =>
                await WithBodyAsync(http, body => scim.PatchAsync(http.ScimContext(), resourceType, id, body, ct)));
            resources.MapDelete("/{id}", async (HttpContext http, string id, IScimProvisioning scim, CancellationToken ct) =>
                ScimResponse(await scim.DeleteAsync(http.ScimContext(), resourceType, id, ct)));
        }

        // Bulk is not offered (ServiceProviderConfig says so).
        scim.MapPost("/Bulk", () => ScimError(StatusCodes.Status501NotImplemented, null, "Bulk operations are not supported."));
    }

    private static ScimContext ScimContext(this HttpContext http) => ((ScimCaller)http.Items[typeof(ScimCaller)]!).Context;

    /// <summary>Accepts only a client_credentials token of a confidential, enabled client of this realm with the scim scope.</summary>
    private static async ValueTask<object?> AuthenticateScimClient(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        NoStore(http);
        var realm = http.Realm();
        var header = http.Request.Headers.Authorization.ToString();
        var token = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header[7..].Trim() : null;
        var validated = await http.RequestServices.GetRequiredService<AccessTokenValidator>().ValidateAsync(realm, token, null, http.RequestAborted);
        if (validated is null || validated.Subject != validated.ClientId)
        {
            return ScimChallenge("invalid_token", StatusCodes.Status401Unauthorized, "A client_credentials access token of this realm is required.");
        }

        var client = await http.RequestServices.GetRequiredService<IClientRegistry>().FindAsync(realm.Scope, validated.ClientId, http.RequestAborted);
        if (client is not { IsConfidential: true, Enabled: true })
        {
            return ScimChallenge("invalid_token", StatusCodes.Status401Unauthorized, "The client is unknown, disabled or not confidential.");
        }

        if (!validated.Scopes.Contains(ScimScope, StringComparer.Ordinal))
        {
            return ScimChallenge("insufficient_scope", StatusCodes.Status403Forbidden, $"The access token needs the '{ScimScope}' scope.");
        }

        // The audit log records the provisioning client as the actor.
        http.User = new ClaimsPrincipal(validated.Identity);
        http.Items[typeof(ScimCaller)] = new ScimCaller(new ScimContext(realm.Scope, realm.Issuer + Scim, client.ClientId));
        return await next(context);
    }

    private sealed record ScimBody(JsonObject Json, IResult? Error);

    private static async Task<ScimBody> ReadScimBodyAsync(HttpContext http)
    {
        var contentType = http.Request.ContentType ?? string.Empty;
        if (!contentType.StartsWith(ScimMediaType, StringComparison.OrdinalIgnoreCase) && !contentType.StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
        {
            return new ScimBody(new JsonObject(), ScimError(StatusCodes.Status415UnsupportedMediaType, null, $"Send {ScimMediaType}."));
        }

        if (http.Request.ContentLength > ScimMaxPayloadBytes)
        {
            return new ScimBody(new JsonObject(), ScimError(StatusCodes.Status413PayloadTooLarge, null, "The request is too large."));
        }

        try
        {
            using var limited = new MemoryStream();
            var buffer = new byte[16 * 1024];
            int read;
            while ((read = await http.Request.Body.ReadAsync(buffer, http.RequestAborted)) > 0)
            {
                if (limited.Length + read > ScimMaxPayloadBytes)
                {
                    return new ScimBody(new JsonObject(), ScimError(StatusCodes.Status413PayloadTooLarge, null, "The request is too large."));
                }

                limited.Write(buffer, 0, read);
            }

            limited.Position = 0;
            var node = await JsonNode.ParseAsync(limited, cancellationToken: http.RequestAborted, documentOptions: new JsonDocumentOptions { MaxDepth = 32 });
            return node is JsonObject json
                ? new ScimBody(json, null)
                : new ScimBody(new JsonObject(), ScimError(StatusCodes.Status400BadRequest, "invalidSyntax", "The body must be a JSON object."));
        }
        catch (JsonException)
        {
            return new ScimBody(new JsonObject(), ScimError(StatusCodes.Status400BadRequest, "invalidSyntax", "The body is not valid JSON."));
        }
    }

    private const int ScimMaxPayloadBytes = 1024 * 1024; // Keep in step with ScimSchemas.MaxPayloadBytes.

    private static async Task<IResult> WithBodyAsync(HttpContext http, Func<JsonObject, Task<ScimResult>> action)
    {
        var body = await ReadScimBodyAsync(http);
        return body.Error ?? ScimResponse(await action(body.Json));
    }

    private static IResult ScimResponse(ScimResult result)
    {
        if (result.Body is null)
        {
            return Results.StatusCode(result.Status);
        }

        var content = Results.Content(result.Body.ToJsonString(), ScimMediaType, statusCode: result.Status);
        return result.Location is null ? content : new LocationResult(content, result.Location);
    }

    private static IResult ScimError(int status, string? scimType, string detail)
    {
        var error = new JsonObject
        {
            ["schemas"] = new JsonArray("urn:ietf:params:scim:api:messages:2.0:Error"),
            ["status"] = status.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["detail"] = detail,
        };
        if (scimType is not null)
        {
            error["scimType"] = scimType;
        }

        return Results.Content(error.ToJsonString(), ScimMediaType, statusCode: status);
    }

    private static IResult ScimChallenge(string error, int status, string detail) => new ChallengeResult(ScimError(status, null, detail), error);

    private sealed class ChallengeResult(IResult inner, string error) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext)
        {
            httpContext.Response.Headers.WWWAuthenticate = $"Bearer error=\"{error}\", scope=\"{ScimScope}\"";
            return inner.ExecuteAsync(httpContext);
        }
    }

    private sealed class LocationResult(IResult inner, string location) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext)
        {
            httpContext.Response.Headers.Location = location;
            return inner.ExecuteAsync(httpContext);
        }
    }
}
