using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using System.Xml;
using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Keys.Contracts;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Protocol.Domain;
using IdentityPlatform.Protocol.Infrastructure;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Api;

/// <summary>
/// SAML 2.0 identity provider (Keycloak-compatible paths): metadata at <c>{issuer}/protocol/saml/descriptor</c>, and
/// one endpoint, <c>{issuer}/protocol/saml</c>, for AuthnRequest and LogoutRequest with the HTTP-Redirect or HTTP-POST
/// binding. A valid AuthnRequest becomes an encrypted <c>saml_request</c> handle on the normal sign-in pages, so
/// passwords, second factors, passkeys, identity brokering and the login app all work unchanged; once the user is
/// signed in, the response is a signed assertion posted to the client's registered ACS URL.
/// </summary>
internal static partial class OidcEndpoints
{
    private const string SamlPath = "/protocol/saml";

    /// <summary>How old an incoming request may be. Requests are remembered at least this long (replay check).</summary>
    private static readonly TimeSpan SamlRequestLifetime = TimeSpan.FromMinutes(5);

    private const int MaxRelayStateLength = 500;

    private const string AutoPostScript = """
        (function () {
          'use strict';
          var form = document.getElementById('saml-post');
          if (form) { form.submit(); }
        })();
        """;

    private static void MapSaml(RouteGroupBuilder group)
    {
        group.MapGet($"{SamlPath}/descriptor", SamlDescriptorAsync);
        group.MapMethods(SamlPath, ["GET", "POST"], SamlEndpointAsync).RequireRateLimiting(RateLimitPolicies.Protocol).DisableAntiforgery();
        group.MapGet($"{SamlPath}/autopost.js", (HttpContext http) =>
        {
            http.Response.Headers.CacheControl = "public, max-age=3600";
            return Results.Text(AutoPostScript, "text/javascript; charset=utf-8");
        });
    }

    private static string SamlEndpointUrl(RealmDescriptor realm) => realm.Issuer + SamlPath;

    private static async Task<IResult> SamlDescriptorAsync(HttpContext http, IRealmKeyStore keys, CancellationToken ct)
    {
        var realm = http.Realm();
        var certificates = await keys.GetPublicCertificatesAsync(realm.Scope, ct);
        try
        {
            http.Response.Headers.CacheControl = "public, max-age=300";
            return Results.Content(SamlMessages.Metadata(realm.Issuer, SamlEndpointUrl(realm), certificates), "application/samlmetadata+xml; charset=utf-8");
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    private static async Task<IResult> SamlEndpointAsync(HttpContext http, CancellationToken ct)
    {
        var realm = http.Realm();
        if (!realm.IsActive)
        {
            return MessageView(http, "Cannot sign in", "This realm is not accepting sign-ins.", StatusCodes.Status503ServiceUnavailable);
        }

        var isRedirect = HttpMethods.IsGet(http.Request.Method);
        var form = !isRedirect && http.Request.HasFormContentType ? await http.Request.ReadFormAsync(ct) : null;
        string? Param(string name)
        {
            var value = form is not null ? form[name].ToString() : http.Request.Query[name].ToString();
            return string.IsNullOrEmpty(value) ? null : value;
        }

        if (Param("SAMLResponse") is not null)
        {
            // The platform never starts a logout towards service providers, so a LogoutResponse has nothing to finish.
            return MessageView(http, "Signed out", "You have been signed out.", StatusCodes.Status200OK);
        }

        var encoded = Param("SAMLRequest");
        var bytes = isRedirect ? Saml.DecodeRedirect(encoded) : Saml.DecodePost(encoded);
        var root = bytes is null ? null : Saml.Load(bytes)?.DocumentElement;
        if (root is null || root.NamespaceURI != Saml.ProtocolNs || root.LocalName is not ("AuthnRequest" or "LogoutRequest"))
        {
            return SamlRequestError(http, "The SAML request is missing or not valid.");
        }

        var relayState = Param("RelayState");
        if (relayState is { Length: > MaxRelayStateLength })
        {
            return SamlRequestError(http, "RelayState is too long.");
        }

        var check = await CheckSamlRequestAsync(http, realm, root, isRedirect, Param("Signature") is not null, ct);
        if (check.Error is not null)
        {
            return SamlRequestError(http, check.Error);
        }

        return root.LocalName == "AuthnRequest"
            ? SamlAuthnRequest(http, realm, check.Client!, root, relayState)
            : await SamlLogoutRequestAsync(http, realm, check.Client!, root, check.Signed, relayState, ct);
    }

    private static IResult SamlRequestError(HttpContext http, string message) =>
        MessageView(http, "Cannot sign in", message, StatusCodes.Status400BadRequest);

    private sealed record SamlRequestCheck(ClientDescriptor? Client, bool Signed, string? Error);

    /// <summary>
    /// Checks what every request must satisfy: version, ID, freshness, destination, an enabled SAML client as issuer,
    /// the signature (always checked when one is present, required when the client says so) and replay.
    /// </summary>
    private static async Task<SamlRequestCheck> CheckSamlRequestAsync(
        HttpContext http, RealmDescriptor realm, XmlElement root, bool isRedirect, bool hasQuerySignature, CancellationToken ct)
    {
        static SamlRequestCheck Fail(string error) => new(null, false, error);

        var services = http.RequestServices;
        var now = services.GetRequiredService<IClock>().UtcNow;
        var id = root.GetAttribute("ID");
        if (root.GetAttribute("Version") != "2.0")
        {
            return Fail("Only SAML 2.0 requests are supported.");
        }

        if (string.IsNullOrEmpty(id) || id.Length > 256)
        {
            return Fail("The SAML request has no valid ID.");
        }

        if (Saml.ParseInstant(root.GetAttribute("IssueInstant")) is not { } issued
            || issued > now + SamlMessages.ClockSkew || issued < now - SamlRequestLifetime - SamlMessages.ClockSkew)
        {
            return Fail("The SAML request is expired or not yet valid. Check the service provider's clock.");
        }

        var destination = root.GetAttribute("Destination");
        if (destination.Length > 0 && destination != SamlEndpointUrl(realm))
        {
            return Fail("The SAML request was sent to a different destination.");
        }

        var issuer = Saml.ChildText(root, Saml.AssertionNs, "Issuer");
        var client = string.IsNullOrEmpty(issuer) ? null : await services.GetRequiredService<IClientRegistry>().FindAsync(realm.Scope, issuer, ct);
        if (client is null || !client.Enabled || !client.IsSaml)
        {
            return Fail("Unknown or disabled SAML client.");
        }

        var signed = false;
        using var certificate = Saml.ParseCertificate(client.Saml?.SigningCertificate);
        var hasSignature = isRedirect ? hasQuerySignature : Saml.Child(root, Saml.DsigNs, "Signature") is not null;
        if (hasSignature && certificate is not null)
        {
            signed = isRedirect
                ? Saml.VerifyRedirectSignature(http.Request.QueryString.Value, "SAMLRequest", certificate)
                : Saml.VerifyEnvelopedSignature(root.OwnerDocument, certificate);
            if (!signed)
            {
                return Fail("The SAML request signature is not valid.");
            }
        }

        if (client.Saml?.RequireSignedRequests == true && !signed)
        {
            return Fail("This client must sign its SAML requests.");
        }

        if (!await RememberSamlRequestAsync(services.GetRequiredService<ProtocolDbContext>(), realm, client.ClientId, id, now, ct))
        {
            return Fail("This SAML request was already used.");
        }

        return new SamlRequestCheck(client, signed, null);
    }

    /// <summary>Records the request ID; false when it was seen before (replay).</summary>
    private static async Task<bool> RememberSamlRequestAsync(ProtocolDbContext db, RealmDescriptor realm, string clientId, string requestId, DateTimeOffset now, CancellationToken ct)
    {
        await db.SamlRequestReplays.Where(r => r.ExpiresAt < now).OrderBy(r => r.ExpiresAt).Take(100).ExecuteDeleteAsync(ct);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"{clientId}\n{requestId}"));
        if (await db.SamlRequestReplays.AnyAsync(r => r.TenantId == realm.TenantId && r.RealmId == realm.RealmId && r.RequestHash == hash, ct))
        {
            return false;
        }

        var entry = new SamlRequestReplay(realm.Scope, hash, now + SamlRequestLifetime + (SamlMessages.ClockSkew * 2));
        db.SamlRequestReplays.Add(entry);
        try
        {
            await db.SaveChangesAsync(ct);
            return true;
        }
        catch (DbUpdateException)
        {
            db.Entry(entry).State = EntityState.Detached;
            return false;
        }
    }

    private static IResult SamlAuthnRequest(HttpContext http, RealmDescriptor realm, ClientDescriptor client, XmlElement root, string? relayState)
    {
        var acs = root.GetAttribute("AssertionConsumerServiceURL");
        if (acs.Length == 0)
        {
            acs = client.RedirectUris.Count > 0 ? client.RedirectUris[0] : string.Empty;
        }

        if (!client.HasRedirectUri(acs))
        {
            // Exact match only: the assertion must never go to a URL the client did not register.
            return SamlRequestError(http, "AssertionConsumerServiceURL is not registered for this client.");
        }

        var binding = root.GetAttribute("ProtocolBinding");
        if (binding.Length > 0 && binding != Saml.PostBinding)
        {
            return SamlRequestError(http, "Only the HTTP-POST binding is supported for responses.");
        }

        static bool Flag(string value) => value is "true" or "1";
        var context = new SamlAuthnContext(
            realm.TenantId, realm.RealmId, client.ClientId, acs, root.GetAttribute("ID"), relayState,
            Flag(root.GetAttribute("ForceAuthn")), Flag(root.GetAttribute("IsPassive")));
        var handle = http.RequestServices.GetRequiredService<SamlRequestProtector>().Protect(context);
        if (handle.Length > SamlRequestProtector.MaxLength)
        {
            return SamlRequestError(http, "The SAML request is too large.");
        }

        return Results.Redirect(QueryHelpers.AddQueryString($"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/auth", "saml_request", handle));
    }

    /// <summary>
    /// Ends the browser's SSO session. A session named by SessionIndex is only ended when the request was signed,
    /// so an unsigned request can sign out the browser that sends it and nobody else.
    /// </summary>
    private static async Task<IResult> SamlLogoutRequestAsync(
        HttpContext http, RealmDescriptor realm, ClientDescriptor client, XmlElement root, bool signed, string? relayState, CancellationToken ct)
    {
        var services = http.RequestServices;
        var sessions = services.GetRequiredService<ISessionStore>();
        var cookie = services.GetRequiredService<SessionCookie>();
        var revoked = new List<Guid>();
        if (cookie.Read(http, realm) is { } cookieSession)
        {
            await sessions.RevokeAsync(realm.Scope, cookieSession, "logout", ct);
            revoked.Add(cookieSession);
        }

        if (signed)
        {
            foreach (var index in root.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == "SessionIndex" && e.NamespaceURI == Saml.ProtocolNs))
            {
                if (Guid.TryParse(index.InnerText.Trim(), out var sessionId) && !revoked.Contains(sessionId)
                    && await sessions.GetActiveAsync(realm.Scope, sessionId, touch: false, ct) is not null)
                {
                    await sessions.RevokeAsync(realm.Scope, sessionId, "logout", ct);
                    revoked.Add(sessionId);
                }
            }
        }

        cookie.Clear(http, realm);
        await services.GetRequiredService<IAuditLog>().RecordAsync(new AuditEntry("logout", AuditOutcome.Success, realm.TenantId, realm.RealmId, "session",
            string.Join(',', revoked), new Dictionary<string, string?> { ["clientId"] = client.ClientId, ["protocol"] = ClientProtocols.Saml }), ct);

        if (client.Saml?.SingleLogoutUrl is not { } logoutUrl)
        {
            return MessageView(http, "Signed out", "You have been signed out.", StatusCodes.Status200OK);
        }

        using var certificate = await services.GetRequiredService<IRealmKeyStore>().GetSigningCertificateAsync(realm.Scope, ct);
        var response = SamlMessages.LogoutResponse(
            realm.Issuer, logoutUrl, root.GetAttribute("ID"), Saml.StatusSuccess, services.GetRequiredService<IClock>().UtcNow, certificate);
        return SamlPost(http, realm, logoutUrl, response, relayState);
    }

    /// <summary>
    /// The authorization step for a <c>saml_request</c> handle: the AuthnRequest was checked when it arrived, so only
    /// the handle, the realm and the client (still enabled, ACS still registered) are checked here.
    /// </summary>
    private static async Task<AuthorizationValidation> ValidateRequestAsync(
        HttpContext http, RealmDescriptor realm, IReadOnlyDictionary<string, string?> parameters, CancellationToken ct)
    {
        var clients = http.RequestServices.GetRequiredService<IClientRegistry>();
        if (!parameters.TryGetValue("saml_request", out var handle) || string.IsNullOrEmpty(handle))
        {
            return await AuthorizationRequestValidator.ValidateAsync(realm, parameters, clients, ct);
        }

        if (!realm.IsActive)
        {
            return new AuthorizationValidation.ShowError(OAuthErrors.TemporarilyUnavailable, "This realm is not accepting sign-ins.");
        }

        var context = http.RequestServices.GetRequiredService<SamlRequestProtector>().Unprotect(handle);
        if (context is null || context.TenantId != realm.TenantId || context.RealmId != realm.RealmId)
        {
            return new AuthorizationValidation.ShowError(OAuthErrors.InvalidRequest, "This sign-in request expired. Go back to the application and try again.");
        }

        var client = await clients.FindAsync(realm.Scope, context.ClientId, ct);
        if (client is null || !client.Enabled || !client.IsSaml || !client.HasRedirectUri(context.AcsUrl))
        {
            return new AuthorizationValidation.ShowError(OAuthErrors.InvalidClient, "Unknown or disabled SAML client.");
        }

        var prompt = context.IsPassive ? "none" : context.ForceAuthn ? "login" : null;
        return new AuthorizationValidation.Valid(
            new AuthorizationRequest(client, context.AcsUrl, [], null, null, string.Empty, prompt, null, null) { Saml = context });
    }

    /// <summary>Sends an error back to the client: an OAuth error redirect, or a SAML Response with an error status.</summary>
    private static async Task<IResult> RejectAsync(HttpContext http, RealmDescriptor realm, AuthorizationRequest request, string error, string description, CancellationToken ct)
    {
        if (request.Saml is not { } saml)
        {
            return RedirectWithError(realm, request.RedirectUri, error, description, request.State);
        }

        var subStatus = error is OAuthErrors.LoginRequired or "interaction_required" ? Saml.StatusNoPassive : Saml.StatusRequestDenied;
        var services = http.RequestServices;
        using var certificate = await services.GetRequiredService<IRealmKeyStore>().GetSigningCertificateAsync(realm.Scope, ct);
        var response = SamlMessages.Failure(realm.Issuer, saml, Saml.StatusResponder, subStatus, description, services.GetRequiredService<IClock>().UtcNow, certificate);
        return SamlPost(http, realm, saml.AcsUrl, response, saml.RelayState);
    }

    /// <summary>Issues the signed assertion for a signed-in user and posts it to the ACS URL.</summary>
    private static async Task<IResult> IssueSamlResponseAsync(
        HttpContext http, RealmDescriptor realm, AuthorizationRequest request, SessionInfo session, UserClaims user, CancellationToken ct)
    {
        var saml = request.Saml!;
        var client = request.Client;
        var services = http.RequestServices;
        var format = client.Saml?.NameIdFormat ?? SamlNameIdFormats.Username;
        var nameId = format switch
        {
            SamlNameIdFormats.Email => user.Email,
            SamlNameIdFormats.Persistent => user.Id.ToString(),
            SamlNameIdFormats.Transient => Saml.NewId(),
            _ => user.Username,
        };
        if (nameId is null)
        {
            return await RejectAsync(http, realm, request, OAuthErrors.AccessDenied, "The user has no email address for the NameID.", ct);
        }

        var roles = await services.GetRequiredService<IRoleQueries>().GetEffectiveRolesAsync(realm.Scope, PrincipalType.User, user.Id.ToString(), ct);
        var clientRoles = roles.ClientRoles.TryGetValue(client.ClientId, out var own) ? own : [];
        var attributes = new List<KeyValuePair<string, IReadOnlyList<string>>>
        {
            new("username", [user.Username]),
            new("email", user.Email is null ? [] : [user.Email]),
            new("firstName", user.FirstName is null ? [] : [user.FirstName]),
            new("lastName", user.LastName is null ? [] : [user.LastName]),
            new("roles", roles.RealmRoles.Concat(clientRoles).Distinct(StringComparer.Ordinal).ToList()),
            new("groups", user.Groups),
        };
        var mapped = new Dictionary<string, object>(StringComparer.Ordinal);
        TokenIssuer.AddAttributeClaims(mapped, user, client);
        attributes.AddRange(mapped
            .Where(m => attributes.All(a => a.Key != m.Key))
            .Select(m => new KeyValuePair<string, IReadOnlyList<string>>(m.Key, [m.Value.ToString() ?? string.Empty])));

        var subject = new SamlSubject(
            nameId, SamlNameIdFormats.Urns[format], session.Id, session.AuthenticatedAt, Acr.HasSecondFactor(session.AuthenticationMethods), attributes);
        using var certificate = await services.GetRequiredService<IRealmKeyStore>().GetSigningCertificateAsync(realm.Scope, ct);
        var response = SamlMessages.Success(realm.Issuer, client, saml, subject, services.GetRequiredService<IClock>().UtcNow, certificate);
        return SamlPost(http, realm, saml.AcsUrl, response, saml.RelayState);
    }

    /// <summary>
    /// The HTTP-POST binding. HTML gets an auto-submitting form; JSON mode gets
    /// <c>{ step: "saml-post", action, fields }</c> so the login app can post the form itself.
    /// </summary>
    private static IResult SamlPost(HttpContext http, RealmDescriptor realm, string action, XmlDocument message, string? relayState)
    {
        var name = message.DocumentElement!.LocalName is "Response" or "LogoutResponse" ? "SAMLResponse" : "SAMLRequest";
        var fields = new Dictionary<string, string>(StringComparer.Ordinal) { [name] = Convert.ToBase64String(Encoding.UTF8.GetBytes(message.OuterXml)) };
        if (relayState is not null)
        {
            fields["RelayState"] = relayState;
        }

        NoStore(http);
        if (WantsJson(http))
        {
            var json = new JsonObject();
            foreach (var (key, value) in fields)
            {
                json[key] = value;
            }

            return Results.Json(new JsonObject { ["step"] = "saml-post", ["action"] = action, ["fields"] = json });
        }

        var script = $"{new Uri(realm.Issuer).AbsolutePath}{SamlPath}/autopost.js";
        return new SamlPostResult(LoginPages.SamlPost(action, fields, script));
    }

    /// <summary>An HTML result that the login app hand-off (<see cref="AdaptLoginResult"/>) leaves alone.</summary>
    private sealed class SamlPostResult(string html) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext)
        {
            httpContext.Response.StatusCode = StatusCodes.Status200OK;
            httpContext.Response.ContentType = "text/html; charset=utf-8";
            return httpContext.Response.WriteAsync(html, httpContext.RequestAborted);
        }
    }
}
