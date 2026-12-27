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
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;

namespace IdentityPlatform.Protocol.Api;

/// <summary>OAuth 2.0 / OpenID Connect endpoints, one set per realm, under the realm issuer.</summary>
internal static partial class OidcEndpoints
{
    public const string BasePath = "/tenants/{tenant}/realms/{realm}";
    private const string Oidc = "/protocol/openid-connect";

    public static void Map(IEndpointRouteBuilder endpoints)
    {
        var group = endpoints.MapGroup(BasePath).WithTags("OpenID Connect").AllowAnonymous();
        group.AddEndpointFilter(ResolveRealm);

        group.MapGet("/.well-known/openid-configuration", Discovery);
        group.MapGet($"{Oidc}/certs", Jwks);
        group.MapGet($"{Oidc}/auth", AuthorizeGet).RequireRateLimiting(RateLimitPolicies.Protocol);
        group.MapPost($"{Oidc}/auth", AuthorizePost).RequireRateLimiting(RateLimitPolicies.Protocol).DisableAntiforgery();
        group.MapPost($"{Oidc}/token", Token).RequireRateLimiting(RateLimitPolicies.Protocol).DisableAntiforgery();
        group.MapMethods($"{Oidc}/userinfo", ["GET", "POST"], UserInfo).DisableAntiforgery();
        group.MapMethods($"{Oidc}/logout", ["GET", "POST"], Logout).DisableAntiforgery();
        group.MapPost($"{Oidc}/revoke", Revoke).RequireRateLimiting(RateLimitPolicies.Protocol).DisableAntiforgery();
        group.MapPost($"{Oidc}/token/introspect", Introspect).RequireRateLimiting(RateLimitPolicies.Protocol).DisableAntiforgery();
        MapRegistration(group);
        MapPasswordReset(group);
        MapPasskeys(group);
        MapAccount(group);
        MapUma(group);
        MapScim(group);
        MapBroker(group);
        MapSaml(group);
        group.MapMethods($"{Oidc}/{{endpoint}}", ["OPTIONS"], (string endpoint) => Results.NoContent());
        group.MapMethods($"{Oidc}/token/introspect", ["OPTIONS"], () => Results.NoContent());
    }

    private static RealmDescriptor Realm(this HttpContext http) => (RealmDescriptor)http.Items[typeof(RealmDescriptor)]!;

    private static async ValueTask<object?> ResolveRealm(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        var realms = http.RequestServices.GetRequiredService<IRealmDirectory>();
        var realm = await realms.FindBySlugsAsync(
            http.GetRouteValue("tenant")?.ToString() ?? string.Empty, http.GetRouteValue("realm")?.ToString() ?? string.Empty, http.RequestAborted);
        if (realm is null)
        {
            return Results.NotFound();
        }

        http.Items[typeof(RealmDescriptor)] = realm;
        await ApplyCorsAsync(http, realm);
        if (HttpMethods.IsPost(http.Request.Method) && http.Request.HasFormContentType && IsLoginPage(http, realm))
        {
            // The built-in pages carry the language the application asked for in their form.
            UiText.Use((await http.Request.ReadFormAsync(http.RequestAborted))["ui_locales"]);
        }

        var result = await next(context);
        return AdaptLoginResult(http, realm, result) ?? result;
    }

    /// <summary>CORS for browser clients: only origins registered on an enabled client of this realm.</summary>
    private static async Task ApplyCorsAsync(HttpContext http, RealmDescriptor realm)
    {
        var origin = http.Request.Headers.Origin.ToString();
        if (string.IsNullOrEmpty(origin) || origin.Length > 300)
        {
            return;
        }

        var clients = http.RequestServices.GetRequiredService<IClientRegistry>();
        if (await clients.IsOriginAllowedAsync(realm.Scope, origin, http.RequestAborted))
        {
            var headers = http.Response.Headers;
            headers.AccessControlAllowOrigin = origin;
            headers.AccessControlAllowHeaders = "Authorization, Content-Type";
            headers.AccessControlAllowMethods = "GET, POST, PUT, DELETE, OPTIONS";
            headers.AccessControlMaxAge = "600";
            headers.Vary = "Origin";
        }
    }

    private static IResult Discovery(HttpContext http)
    {
        var realm = http.Realm();
        var o = realm.Issuer + Oidc;
        return Results.Json(new Dictionary<string, object>
        {
            ["issuer"] = realm.Issuer,
            ["authorization_endpoint"] = $"{o}/auth",
            ["token_endpoint"] = $"{o}/token",
            ["userinfo_endpoint"] = $"{o}/userinfo",
            ["jwks_uri"] = $"{o}/certs",
            ["end_session_endpoint"] = $"{o}/logout",
            ["revocation_endpoint"] = $"{o}/revoke",
            ["introspection_endpoint"] = $"{o}/token/introspect",
            ["response_types_supported"] = new[] { "code" },
            ["response_modes_supported"] = new[] { "query" },
            ["grant_types_supported"] = GrantTypes.Supported.Order().ToArray(),
            ["ui_locales_supported"] = UiText.Languages,
            ["subject_types_supported"] = new[] { "public" },
            ["id_token_signing_alg_values_supported"] = new[] { "RS256" },
            ["token_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post", "none" },
            ["revocation_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post", "none" },
            ["introspection_endpoint_auth_methods_supported"] = new[] { "client_secret_basic", "client_secret_post" },
            ["code_challenge_methods_supported"] = new[] { "S256" },
            ["scopes_supported"] = OidcScopes.Standard,
            ["claims_supported"] = new[]
            {
                "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid", "amr", "acr", "azp", "preferred_username",
                "name", "given_name", "family_name", "email", "email_verified", "groups", "roles",
            },
            ["acr_values_supported"] = new[] { Acr.Password, Acr.MultiFactor },
            ["prompt_values_supported"] = new[] { "none", "login", "consent" },
            ["authorization_response_iss_parameter_supported"] = true,
            ["request_parameter_supported"] = false,
            ["request_uri_parameter_supported"] = false,
            ["claims_parameter_supported"] = false,
            ["frontchannel_logout_supported"] = false,
            ["backchannel_logout_supported"] = false,
        });
    }

    private static async Task<IResult> Jwks(HttpContext http, IRealmKeyStore keys, CancellationToken ct)
    {
        var jwks = await keys.GetPublicJwksAsync(http.Realm().Scope, ct);
        http.Response.Headers.CacheControl = "public, max-age=300";
        return Results.Json(new
        {
            keys = jwks.Select(k => new { kty = k.Kty, use = k.Use, alg = k.Alg, kid = k.Kid, n = k.N, e = k.E }),
        });
    }

    private static Task<IResult> AuthorizeGet(HttpContext http, CancellationToken ct) =>
        AuthorizeAsync(http, http.Request.Query.ToDictionary(q => q.Key, q => (string?)q.Value.ToString()), null, ct);

    private static async Task<IResult> AuthorizePost(HttpContext http, IAntiforgery antiforgery, CancellationToken ct)
    {
        if (!http.Request.HasFormContentType)
        {
            return MessageView(http, "Bad request", "Unsupported request.", StatusCodes.Status400BadRequest);
        }

        if (!await antiforgery.IsRequestValidAsync(http))
        {
            return MessageView(http, "Sign-in expired", "Your sign-in page expired. Go back to the application and try again.", StatusCodes.Status400BadRequest);
        }

        var form = await http.Request.ReadFormAsync(ct);
        var parameters = AuthorizationRequestValidator.ForwardedParameters.ToDictionary(n => n, n => (string?)form[n].ToString());
        if (form.ContainsKey("passkey_state"))
        {
            return await PasskeyPostAsync(http, parameters, form, ct);
        }

        if (form.ContainsKey("login_ticket"))
        {
            return await SecondFactorPostAsync(http, parameters, form["login_ticket"].ToString(), form["otp"].ToString(), ct);
        }

        return await AuthorizeAsync(http, parameters, (form["username"].ToString(), form["password"].ToString()), ct);
    }

    private static async Task<IResult> AuthorizeAsync(
        HttpContext http, Dictionary<string, string?> parameters, (string Username, string Password)? credentials, CancellationToken ct)
    {
        var services = http.RequestServices;
        var realm = http.Realm();
        var validation = await ValidateRequestAsync(http, realm, parameters, ct);
        switch (validation)
        {
            case AuthorizationValidation.ShowError error:
                return MessageView(http, "Cannot sign in", error.Description, StatusCodes.Status400BadRequest);
            case AuthorizationValidation.RedirectError error:
                return RedirectWithError(realm, error.RedirectUri, error.Error, error.Description, error.State);
        }

        var request = ((AuthorizationValidation.Valid)validation).Request;
        var cookie = services.GetRequiredService<SessionCookie>();
        var sessions = services.GetRequiredService<ISessionStore>();
        var clock = services.GetRequiredService<IClock>();
        var cookieSessionId = cookie.Read(http, realm);
        var session = cookieSessionId is { } sid ? await sessions.GetActiveAsync(realm.Scope, sid, touch: true, ct) : null;

        if (credentials is null)
        {
            var mustLogin = request.Prompt == "login"
                || (request.MaxAge is { } maxAge && session is not null && clock.UtcNow - session.AuthenticatedAt > TimeSpan.FromSeconds(maxAge));
            if (session is not null && !mustLogin)
            {
                // Step-up: the session lacks a second factor that this request or the realm now requires.
                if (!Acr.HasSecondFactor(session.AuthenticationMethods) && await NeedsSecondFactorAsync(http, realm, request, session.UserId, ct))
                {
                    return request.Prompt == "none"
                        ? await RejectAsync(http, realm, request, "interaction_required", "A second factor is required.", ct)
                        : await SecondFactorAsync(http, realm, request, parameters, session.UserId, session.AuthenticationMethods.ToArray(), session.Id, ct);
                }

                return await IssueCodeAsync(http, realm, request, session, ct);
            }

            if (request.Prompt != "none" && await IdpHintAsync(http, realm, parameters, ct) is { } hinted)
            {
                return hinted;
            }

            return request.Prompt == "none"
                ? await RejectAsync(http, realm, request, OAuthErrors.LoginRequired, "The user is not signed in.", ct)
                : await LoginFormAsync(http, realm, parameters, request.LoginHint, null, ct);
        }

        var (username, password) = credentials.Value;
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password) || username.Length > 254 || password.Length > 256)
        {
            return await LoginFormAsync(http, realm, parameters, username, "Enter your username and password.", ct);
        }

        var directory = services.GetRequiredService<IUserDirectory>();
        var audit = services.GetRequiredService<IAuditLog>();
        var check = await directory.CheckPasswordAsync(realm.Scope, username, password, ct);
        if (check.Outcome != PasswordCheckOutcome.Success)
        {
            await audit.RecordAsync(new AuditEntry("login.failure", AuditOutcome.Failure, realm.TenantId, realm.RealmId, "user", check.UserId?.ToString(),
                new Dictionary<string, string?> { ["reason"] = check.Outcome.ToString(), ["clientId"] = request.Client.ClientId },
                "anonymous", http.Connection.RemoteIpAddress?.ToString() ?? "unknown"), ct);
            // Same message for unknown user, wrong password, lockout and disabled account (no account enumeration).
            return await LoginFormAsync(http, realm, parameters, username, "Invalid username or password.", ct);
        }

        if (realm.Policies.VerifyEmail && await directory.FindAsync(realm.Scope, check.UserId!.Value, ct) is { EmailVerified: false } unverified)
        {
            if (unverified.Email is not null)
            {
                await SendVerificationEmailAsync(http, realm, request.Client.ClientId, unverified.Id, unverified.Email, parameters, ct);
            }

            return await LoginFormAsync(http, realm, parameters, username, "Verify your email address before signing in. We sent you a new verification link.", ct);
        }

        if (await NeedsSecondFactorAsync(http, realm, request, check.UserId!.Value, ct))
        {
            return await SecondFactorAsync(http, realm, request, parameters, check.UserId!.Value, ["pwd"], session?.Id, ct);
        }

        return await StartSessionAsync(http, realm, request, check.UserId!.Value, session, ["pwd"], ct);
    }

    /// <summary>Creates the SSO session after a successful authentication and issues the authorization code.</summary>
    private static async Task<IResult> StartSessionAsync(
        HttpContext http, RealmDescriptor realm, AuthorizationRequest request, Guid userId, SessionInfo? previous, IReadOnlyList<string> methods, CancellationToken ct)
    {
        var services = http.RequestServices;
        var sessions = services.GetRequiredService<ISessionStore>();
        var cookie = services.GetRequiredService<SessionCookie>();
        var audit = services.GetRequiredService<IAuditLog>();
        await CompletePendingLinkAsync(http, realm, userId, ct);
        if (previous is not null)
        {
            // New authentication: do not keep the previous session alive (session fixation hygiene).
            await sessions.RevokeAsync(realm.Scope, previous.Id, "reauthenticated", ct);
        }

        var created = await sessions.CreateAsync(realm.Scope, new NewSession(
            userId,
            TimeSpan.FromSeconds(realm.Policies.SsoSessionIdleSeconds),
            TimeSpan.FromSeconds(realm.Policies.SsoSessionMaxSeconds),
            methods,
            http.Connection.RemoteIpAddress?.ToString(),
            http.Request.Headers.UserAgent.ToString()), ct);
        cookie.Write(http, realm, created.Id, created.AuthenticatedAt.AddSeconds(realm.Policies.SsoSessionMaxSeconds));
        await audit.RecordAsync(new AuditEntry("login.success", AuditOutcome.Success, realm.TenantId, realm.RealmId, "user", created.UserId.ToString(),
            new Dictionary<string, string?> { ["clientId"] = request.Client.ClientId, ["sessionId"] = created.Id.ToString() },
            "user", created.UserId.ToString()), ct);
        return await IssueCodeAsync(http, realm, request, created, ct);
    }

    private static async Task<IResult> IssueCodeAsync(HttpContext http, RealmDescriptor realm, AuthorizationRequest request, SessionInfo session, CancellationToken ct)
    {
        var services = http.RequestServices;
        var users = services.GetRequiredService<IUserDirectory>();
        var user = await users.FindAsync(realm.Scope, session.UserId, ct);
        if (user is null || !user.Enabled)
        {
            return await RejectAsync(http, realm, request, OAuthErrors.AccessDenied, "The user cannot sign in.", ct);
        }

        if (request.Saml is not null)
        {
            return await IssueSamlResponseAsync(http, realm, request, session, user, ct);
        }

        var db = services.GetRequiredService<ProtocolDbContext>();
        var clock = services.GetRequiredService<IClock>();
        var code = OpaqueHandle.Create();
        db.AuthorizationCodes.Add(new AuthorizationCode(
            realm.Scope, OpaqueHandle.Hash(code), request.Client.ClientId, session.UserId, session.Id, request.RedirectUri,
            request.Scopes, request.Nonce, request.CodeChallenge, session.AuthenticatedAt, clock.UtcNow,
            TimeSpan.FromSeconds(realm.Policies.AuthorizationCodeLifetimeSeconds)));
        await db.SaveChangesAsync(ct);

        var query = new Dictionary<string, string?> { ["code"] = code, ["iss"] = realm.Issuer };
        if (request.State is not null)
        {
            query["state"] = request.State;
        }

        return Results.Redirect(QueryHelpers.AddQueryString(request.RedirectUri, query));
    }

    private static async Task<IResult> LoginFormAsync(
        HttpContext http, RealmDescriptor realm, IReadOnlyDictionary<string, string?> parameters, string? username, string? error, CancellationToken ct)
    {
        // Coming back from an identity provider, only the stored parameters know the language.
        UiText.Use(parameters.GetValueOrDefault("ui_locales"));
        var antiforgery = http.RequestServices.GetRequiredService<IAntiforgery>();
        var tokens = antiforgery.GetAndStoreTokens(http);
        var action = $"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/auth";
        var registerUrl = realm.Policies.RegistrationAllowed ? $"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/registrations{ForwardedQuery(parameters)}" : null;
        var forgotUrl = realm.Policies.ResetPasswordAllowed ? $"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/forgot-password{ForwardedQuery(parameters)}" : null;
        var passkey = LoginPasskeyPrompt(http, realm, parameters);
        var broker = await BrokerLoginContextAsync(http, realm, parameters, ct);
        error = UiText.T(error ?? broker.Notice);
        var linkMessage = broker.PendingLink is { } pending
            ? UiText.T($"An account with the email {pending.Email} already exists. Sign in to it once to link your {pending.DisplayName} account.")
            : null;
        if (broker.PendingLink is not null && username is null)
        {
            username = broker.PendingLink.Email;
        }

        return View(
            http,
            LoginPages.Login(realm.DisplayName, action, parameters, tokens.FormFieldName, tokens.RequestToken!, username, error, registerUrl, forgotUrl, passkey,
                broker.Providers, linkMessage),
            () => new System.Text.Json.Nodes.JsonObject
            {
                ["step"] = "login",
                ["username"] = username,
                ["error"] = error,
                ["registrationAllowed"] = registerUrl is not null,
                ["resetPasswordAllowed"] = forgotUrl is not null,
                ["passkey"] = PasskeyJson(passkey),
                ["identityProviders"] = new System.Text.Json.Nodes.JsonArray(broker.Providers
                    .Select(p => (System.Text.Json.Nodes.JsonNode)new System.Text.Json.Nodes.JsonObject
                    {
                        ["alias"] = p.Alias,
                        ["displayName"] = p.DisplayName,
                        ["loginUrl"] = p.LoginUrl,
                    }).ToArray()),
                ["pendingLink"] = broker.PendingLink is { } link
                    ? new System.Text.Json.Nodes.JsonObject { ["provider"] = link.DisplayName, ["email"] = link.Email, ["message"] = linkMessage }
                    : null,
            },
            error is null ? StatusCodes.Status200OK : StatusCodes.Status400BadRequest);
    }

    private static async Task<IResult> Token(HttpContext http, CancellationToken ct)
    {
        NoStore(http);
        if (!http.Request.HasFormContentType)
        {
            return OAuthError(OAuthErrors.InvalidRequest, "Use application/x-www-form-urlencoded.");
        }

        var services = http.RequestServices;
        var realm = http.Realm();
        if (!realm.IsActive)
        {
            return OAuthError(OAuthErrors.InvalidGrant, "This realm is not issuing tokens.");
        }

        var form = await http.Request.ReadFormAsync(ct);
        if (form["grant_type"].ToString() == GrantTypes.UmaTicket)
        {
            return await UmaTicketGrantAsync(http, realm, form, ct);
        }

        var auth = await services.GetRequiredService<ClientAuthenticator>().AuthenticateAsync(realm, http, form, ct);
        if (!auth.Succeeded)
        {
            return OAuthError(auth.Error!, auth.Description!, auth.Error == OAuthErrors.InvalidClient ? StatusCodes.Status401Unauthorized : StatusCodes.Status400BadRequest);
        }

        var client = auth.Client!;
        var grantType = form["grant_type"].ToString();
        if (!GrantTypes.Supported.Contains(grantType))
        {
            return OAuthError(OAuthErrors.UnsupportedGrantType, "Unsupported grant_type.");
        }

        if (!client.AllowsGrant(grantType))
        {
            return OAuthError(OAuthErrors.UnauthorizedClient, "The client is not allowed to use this grant type.");
        }

        return grantType switch
        {
            GrantTypes.AuthorizationCode => await AuthorizationCodeGrantAsync(services, realm, client, form, ct),
            GrantTypes.RefreshToken => await RefreshTokenGrantAsync(services, realm, client, form, ct),
            _ => await ClientCredentialsGrantAsync(services, realm, client, form, ct),
        };
    }

    private static async Task<IResult> AuthorizationCodeGrantAsync(IServiceProvider services, RealmDescriptor realm, ClientDescriptor client, IFormCollection form, CancellationToken ct)
    {
        var db = services.GetRequiredService<ProtocolDbContext>();
        var clock = services.GetRequiredService<IClock>();
        var audit = services.GetRequiredService<IAuditLog>();
        var codeValue = form["code"].ToString();
        if (string.IsNullOrEmpty(codeValue) || codeValue.Length > 200)
        {
            return OAuthError(OAuthErrors.InvalidRequest, "code is required.");
        }

        var hash = OpaqueHandle.Hash(codeValue);
        var code = await db.AuthorizationCodes.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CodeHash == hash && c.TenantId == realm.TenantId && c.RealmId == realm.RealmId, ct);
        var now = clock.UtcNow;
        if (code is null || code.ClientId != client.ClientId)
        {
            return OAuthError(OAuthErrors.InvalidGrant, "Invalid authorization code.");
        }

        if (code.ConsumedAt is not null)
        {
            // Replay: revoke what was issued from this code (RFC 6749 4.1.2).
            if (code.RefreshFamilyId is { } replayedFamily)
            {
                await RevokeFamilyAsync(db, replayedFamily, now, ct);
            }

            await audit.RecordAsync(new AuditEntry("token.code_replay", AuditOutcome.Failure, realm.TenantId, realm.RealmId, "client", client.ClientId,
                ActorType: "client", ActorId: client.ClientId), ct);
            return OAuthError(OAuthErrors.InvalidGrant, "Invalid authorization code.");
        }

        if (code.ExpiresAt <= now || form["redirect_uri"].ToString() != code.RedirectUri || !Pkce.Verify(form["code_verifier"].ToString(), code.CodeChallenge))
        {
            return OAuthError(OAuthErrors.InvalidGrant, "Invalid authorization code, redirect_uri or code_verifier.");
        }

        var consumed = await db.AuthorizationCodes
            .Where(c => c.Id == code.Id && c.ConsumedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.ConsumedAt, now), ct);
        if (consumed == 0)
        {
            return OAuthError(OAuthErrors.InvalidGrant, "Invalid authorization code.");
        }

        var session = await services.GetRequiredService<ISessionStore>().GetActiveAsync(realm.Scope, code.SessionId, touch: true, ct);
        var user = await services.GetRequiredService<IUserDirectory>().FindAsync(realm.Scope, code.UserId, ct);
        if (session is null || user is null || !user.Enabled)
        {
            return OAuthError(OAuthErrors.InvalidGrant, "The session has ended.");
        }

        var issuer = services.GetRequiredService<TokenIssuer>();
        var (response, familyId) = await issuer.IssueForUserAsync(realm, new UserGrant(
            client, user, session.Id, code.Scopes, code.AuthTime, session.AuthenticationMethods, code.Nonce, null), ct);
        if (familyId is { } family)
        {
            await db.AuthorizationCodes.Where(c => c.Id == code.Id).ExecuteUpdateAsync(s => s.SetProperty(c => c.RefreshFamilyId, family), ct);
        }

        await audit.RecordAsync(new AuditEntry("token.issued", AuditOutcome.Success, realm.TenantId, realm.RealmId, "user", user.Id.ToString(),
            new Dictionary<string, string?> { ["grant"] = GrantTypes.AuthorizationCode, ["clientId"] = client.ClientId }, "client", client.ClientId), ct);
        return TokenJson(response);
    }

    private static async Task<IResult> RefreshTokenGrantAsync(IServiceProvider services, RealmDescriptor realm, ClientDescriptor client, IFormCollection form, CancellationToken ct)
    {
        var db = services.GetRequiredService<ProtocolDbContext>();
        var clock = services.GetRequiredService<IClock>();
        var audit = services.GetRequiredService<IAuditLog>();
        var value = form["refresh_token"].ToString();
        if (string.IsNullOrEmpty(value) || value.Length > 200)
        {
            return OAuthError(OAuthErrors.InvalidRequest, "refresh_token is required.");
        }

        var hash = OpaqueHandle.Hash(value);
        var token = await db.RefreshTokens.AsNoTracking()
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.TenantId == realm.TenantId && t.RealmId == realm.RealmId, ct);
        var now = clock.UtcNow;
        if (token is null || token.ClientId != client.ClientId)
        {
            return OAuthError(OAuthErrors.InvalidGrant, "Invalid refresh token.");
        }

        async Task<IResult> ReuseDetected()
        {
            await RevokeFamilyAsync(db, token.FamilyId, now, ct);
            await audit.RecordAsync(new AuditEntry("token.refresh_reuse_detected", AuditOutcome.Failure, realm.TenantId, realm.RealmId, "user", token.UserId.ToString(),
                new Dictionary<string, string?> { ["clientId"] = client.ClientId, ["familyId"] = token.FamilyId.ToString() }, "client", client.ClientId), ct);
            return OAuthError(OAuthErrors.InvalidGrant, "Invalid refresh token.");
        }

        if (token.ConsumedAt is not null || token.RevokedAt is not null)
        {
            return await ReuseDetected();
        }

        if (token.ExpiresAt <= now)
        {
            return OAuthError(OAuthErrors.InvalidGrant, "Refresh token expired.");
        }

        var scopes = (IReadOnlyList<string>)token.Scopes;
        if (form.TryGetValue("scope", out var requested) && !StringValues.IsNullOrEmpty(requested))
        {
            var narrowed = AuthorizationRequestValidator.ParseScopes(requested.ToString());
            if (narrowed.Any(s => !token.Scopes.Contains(s)))
            {
                return OAuthError(OAuthErrors.InvalidScope, "Requested scope exceeds the original grant.");
            }

            scopes = narrowed;
        }

        var consumed = await db.RefreshTokens
            .Where(t => t.Id == token.Id && t.ConsumedAt == null && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.ConsumedAt, now), ct);
        if (consumed == 0)
        {
            return await ReuseDetected();
        }

        var session = await services.GetRequiredService<ISessionStore>().GetActiveAsync(realm.Scope, token.SessionId, touch: true, ct);
        var user = await services.GetRequiredService<IUserDirectory>().FindAsync(realm.Scope, token.UserId, ct);
        if (session is null || user is null || !user.Enabled)
        {
            await RevokeFamilyAsync(db, token.FamilyId, now, ct);
            return OAuthError(OAuthErrors.InvalidGrant, "The session has ended.");
        }

        var (response, _) = await services.GetRequiredService<TokenIssuer>().IssueForUserAsync(realm, new UserGrant(
            client, user, session.Id, scopes, token.AuthTime, session.AuthenticationMethods, null, token.FamilyId), ct);
        return TokenJson(response);
    }

    private static async Task<IResult> ClientCredentialsGrantAsync(IServiceProvider services, RealmDescriptor realm, ClientDescriptor client, IFormCollection form, CancellationToken ct)
    {
        if (!client.IsConfidential)
        {
            return OAuthError(OAuthErrors.UnauthorizedClient, "Only confidential clients can use client_credentials.");
        }

        var scopes = AuthorizationRequestValidator.ParseScopes(form["scope"].ToString());
        if (scopes.Contains(OidcScopes.OpenId) || scopes.Any(s => !client.AllowedScopes.Contains(s, StringComparer.Ordinal)))
        {
            return OAuthError(OAuthErrors.InvalidScope, "A requested scope is not allowed for this client.");
        }

        var response = await services.GetRequiredService<TokenIssuer>().IssueForClientAsync(realm, client, scopes, ct);
        await services.GetRequiredService<IAuditLog>().RecordAsync(new AuditEntry("token.issued", AuditOutcome.Success, realm.TenantId, realm.RealmId, "client", client.ClientId,
            new Dictionary<string, string?> { ["grant"] = GrantTypes.ClientCredentials }, "client", client.ClientId), ct);
        return TokenJson(response);
    }

    private static async Task<IResult> UserInfo(HttpContext http, AccessTokenValidator validator, ISessionStore sessions, IUserDirectory users, CancellationToken ct)
    {
        NoStore(http);
        var realm = http.Realm();
        var header = http.Request.Headers.Authorization.ToString();
        var token = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header[7..].Trim() : null;
        var validated = await validator.ValidateAsync(realm, token, null, ct);
        if (validated is null || !Guid.TryParse(validated.Subject, out var userId))
        {
            return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
        }

        if (!validated.Scopes.Contains(OidcScopes.OpenId))
        {
            return BearerError("insufficient_scope", StatusCodes.Status403Forbidden);
        }

        if (validated.SessionId is { } sid && await sessions.GetActiveAsync(realm.Scope, sid, touch: false, ct) is null)
        {
            return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
        }

        var user = await users.FindAsync(realm.Scope, userId, ct);
        if (user is null || !user.Enabled)
        {
            return BearerError(OAuthErrors.InvalidToken, StatusCodes.Status401Unauthorized);
        }

        var claims = new Dictionary<string, object> { ["sub"] = user.Id.ToString(), ["preferred_username"] = user.Username };
        TokenIssuer.AddUserClaims(claims, user, validated.Scopes);
        return Results.Json(claims);
    }

    private static async Task<IResult> Logout(
        HttpContext http, AccessTokenValidator validator, SessionCookie cookie, ISessionStore sessions, IClientRegistry clients,
        IAntiforgery antiforgery, IAuditLog audit, CancellationToken ct)
    {
        var realm = http.Realm();
        var isPost = HttpMethods.IsPost(http.Request.Method);
        var form = isPost && http.Request.HasFormContentType ? await http.Request.ReadFormAsync(ct) : null;
        string? Param(string name) => form is not null
            ? (form.TryGetValue(name, out var f) && !StringValues.IsNullOrEmpty(f) ? f.ToString() : null)
            : (http.Request.Query.TryGetValue(name, out var q) && !StringValues.IsNullOrEmpty(q) ? q.ToString() : null);

        var hint = await validator.ValidateAsync(realm, Param("id_token_hint"), null, ct, requireAccessTokenType: false, validateLifetime: false);
        if (Param("id_token_hint") is not null && hint is null)
        {
            return MessageView(http, "Cannot sign out", "The id_token_hint is not valid.", StatusCodes.Status400BadRequest);
        }

        var clientId = Param("client_id");
        if (hint is not null && clientId is not null && clientId != hint.ClientId)
        {
            return MessageView(http, "Cannot sign out", "client_id does not match id_token_hint.", StatusCodes.Status400BadRequest);
        }

        clientId ??= hint?.ClientId;
        var redirect = Param("post_logout_redirect_uri");
        if (redirect is not null)
        {
            var client = clientId is null ? null : await clients.FindAsync(realm.Scope, clientId, ct);
            if (client is null || !client.HasPostLogoutRedirectUri(redirect))
            {
                return MessageView(http, "Cannot sign out", "post_logout_redirect_uri is not registered for this client.", StatusCodes.Status400BadRequest);
            }
        }

        // Without an id_token_hint, ask the user to confirm so a third-party page cannot sign them out silently.
        if (hint is null)
        {
            var confirmed = isPost && Param("confirm") == "true" && await antiforgery.IsRequestValidAsync(http);
            if (!confirmed)
            {
                var tokens = antiforgery.GetAndStoreTokens(http);
                var action = QueryHelpers.AddQueryString($"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/logout", new Dictionary<string, string?>
                {
                    ["client_id"] = clientId, ["post_logout_redirect_uri"] = redirect, ["state"] = Param("state"),
                }.Where(p => p.Value is not null));
                return Html(LoginPages.ConfirmLogout(action, tokens.FormFieldName, tokens.RequestToken!), StatusCodes.Status200OK);
            }
        }

        var revoked = new List<Guid>();
        if (cookie.Read(http, realm) is { } cookieSession)
        {
            await sessions.RevokeAsync(realm.Scope, cookieSession, "logout", ct);
            revoked.Add(cookieSession);
        }

        if (hint?.SessionId is { } hintSession && !revoked.Contains(hintSession)
            && await sessions.GetActiveAsync(realm.Scope, hintSession, touch: false, ct) is { } active && active.UserId.ToString() == hint.Subject)
        {
            await sessions.RevokeAsync(realm.Scope, hintSession, "logout", ct);
            revoked.Add(hintSession);
        }

        cookie.Clear(http, realm);
        await audit.RecordAsync(new AuditEntry("logout", AuditOutcome.Success, realm.TenantId, realm.RealmId, "session", string.Join(',', revoked),
            new Dictionary<string, string?> { ["clientId"] = clientId }), ct);

        if (redirect is null)
        {
            return MessageView(http, "Signed out", "You have been signed out.", StatusCodes.Status200OK);
        }

        var state = Param("state");
        return Results.Redirect(state is null ? redirect : QueryHelpers.AddQueryString(redirect, "state", state));
    }

    private static async Task<IResult> Revoke(HttpContext http, ClientAuthenticator authenticator, ProtocolDbContext db, IClock clock, CancellationToken ct)
    {
        NoStore(http);
        var realm = http.Realm();
        if (!http.Request.HasFormContentType)
        {
            return OAuthError(OAuthErrors.InvalidRequest, "Use application/x-www-form-urlencoded.");
        }

        var form = await http.Request.ReadFormAsync(ct);
        var auth = await authenticator.AuthenticateAsync(realm, http, form, ct);
        if (!auth.Succeeded)
        {
            return OAuthError(auth.Error!, auth.Description!, StatusCodes.Status401Unauthorized);
        }

        var value = form["token"].ToString();
        if (string.IsNullOrEmpty(value))
        {
            return OAuthError(OAuthErrors.InvalidRequest, "token is required.");
        }

        // Access tokens are short-lived JWTs and cannot be revoked one by one; refresh tokens revoke their whole family.
        var hash = OpaqueHandle.Hash(value);
        var token = await db.RefreshTokens.AsNoTracking()
            .FirstOrDefaultAsync(t => t.TokenHash == hash && t.TenantId == realm.TenantId && t.RealmId == realm.RealmId, ct);
        if (token is not null && token.ClientId == auth.Client!.ClientId)
        {
            await RevokeFamilyAsync(db, token.FamilyId, clock.UtcNow, ct);
        }

        return Results.Ok();
    }

    private static async Task<IResult> Introspect(
        HttpContext http, ClientAuthenticator authenticator, ProtocolDbContext db, AccessTokenValidator validator, ISessionStore sessions, IClock clock, CancellationToken ct)
    {
        NoStore(http);
        var realm = http.Realm();
        if (!http.Request.HasFormContentType)
        {
            return OAuthError(OAuthErrors.InvalidRequest, "Use application/x-www-form-urlencoded.");
        }

        var form = await http.Request.ReadFormAsync(ct);
        var auth = await authenticator.AuthenticateAsync(realm, http, form, ct);
        if (!auth.Succeeded || !auth.Client!.IsConfidential)
        {
            return OAuthError(OAuthErrors.InvalidClient, "Only authenticated confidential clients may introspect.", StatusCodes.Status401Unauthorized);
        }

        var value = form["token"].ToString();
        var inactive = Results.Json(new { active = false });
        if (string.IsNullOrEmpty(value))
        {
            return inactive;
        }

        var now = clock.UtcNow;
        if (value.Length <= 200)
        {
            var hash = OpaqueHandle.Hash(value);
            var refresh = await db.RefreshTokens.AsNoTracking()
                .FirstOrDefaultAsync(t => t.TokenHash == hash && t.TenantId == realm.TenantId && t.RealmId == realm.RealmId, ct);
            if (refresh is not null)
            {
                var active = refresh.ConsumedAt is null && refresh.RevokedAt is null && refresh.ExpiresAt > now
                    && await sessions.GetActiveAsync(realm.Scope, refresh.SessionId, touch: false, ct) is not null;
                return !active ? inactive : Results.Json(new Dictionary<string, object>
                {
                    ["active"] = true,
                    ["token_type"] = "refresh_token",
                    ["client_id"] = refresh.ClientId,
                    ["sub"] = refresh.UserId.ToString(),
                    ["sid"] = refresh.SessionId.ToString(),
                    ["scope"] = string.Join(' ', refresh.Scopes),
                    ["iss"] = realm.Issuer,
                    ["iat"] = refresh.CreatedAt.ToUnixTimeSeconds(),
                    ["exp"] = refresh.ExpiresAt.ToUnixTimeSeconds(),
                });
            }
        }

        var access = await validator.ValidateAsync(realm, value, null, ct);
        if (access is null || (access.SessionId is { } sid && await sessions.GetActiveAsync(realm.Scope, sid, touch: false, ct) is null))
        {
            return inactive;
        }

        var result = new Dictionary<string, object>
        {
            ["active"] = true,
            ["token_type"] = "Bearer",
            ["iss"] = realm.Issuer,
            ["exp"] = access.ExpiresAt.ToUnixTimeSeconds(),
        };
        foreach (var claim in access.Identity.Claims.Where(c => c.Type is "sub" or "client_id" or "scope" or "sid" or "aud" or "iat" or "preferred_username"))
        {
            result[claim.Type == "preferred_username" ? "username" : claim.Type] = claim.Type == "iat" && long.TryParse(claim.Value, out var iat) ? iat : claim.Value;
        }

        AddUmaPermissions(result, access);
        return Results.Json(result);
    }

    private static Task<int> RevokeFamilyAsync(ProtocolDbContext db, Guid familyId, DateTimeOffset now, CancellationToken ct) =>
        db.RefreshTokens.Where(t => t.FamilyId == familyId && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAt, now), ct);

    private static IResult TokenJson(TokenResponse response)
    {
        var body = new Dictionary<string, object>
        {
            ["access_token"] = response.AccessToken,
            ["token_type"] = response.TokenType,
            ["expires_in"] = response.ExpiresIn,
            ["scope"] = response.Scope,
        };
        if (response.RefreshToken is not null)
        {
            body["refresh_token"] = response.RefreshToken;
        }

        if (response.IdToken is not null)
        {
            body["id_token"] = response.IdToken;
        }

        return Results.Json(body);
    }

    private static IResult RedirectWithError(RealmDescriptor realm, string redirectUri, string error, string description, string? state)
    {
        var query = new Dictionary<string, string?> { ["error"] = error, ["error_description"] = description, ["iss"] = realm.Issuer };
        if (state is not null)
        {
            query["state"] = state;
        }

        return Results.Redirect(QueryHelpers.AddQueryString(redirectUri, query));
    }

    private static IResult OAuthError(string error, string description, int status = StatusCodes.Status400BadRequest) =>
        Results.Json(new { error, error_description = description }, statusCode: status);

    private static IResult BearerError(string error, int status) => new BearerChallengeResult(error, status);

    private static IResult Html(string html, int status) => Results.Content(html, "text/html; charset=utf-8", statusCode: status);

    private static void NoStore(HttpContext http)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.Pragma = "no-cache";
    }

    private sealed class BearerChallengeResult(string error, int status) : IResult
    {
        public Task ExecuteAsync(HttpContext httpContext)
        {
            httpContext.Response.StatusCode = status;
            httpContext.Response.Headers.WWWAuthenticate = $"Bearer error=\"{error}\"";
            return httpContext.Response.WriteAsJsonAsync(new { error });
        }
    }
}
