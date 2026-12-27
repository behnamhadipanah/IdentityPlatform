using System.Security.Cryptography;
using System.Text;
using IdentityPlatform.Audit.Contracts;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.Protocol.Application;
using IdentityPlatform.Sessions.Contracts;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace IdentityPlatform.Protocol.Api;

/// <summary>
/// Identity brokering, browser side (Keycloak's <c>/broker/{alias}/login</c> and <c>/broker/{alias}/endpoint</c>).
/// The sign-in page links to <c>login</c>, which sends the browser to the external provider with state, nonce and
/// PKCE kept in an encrypted cookie. The provider redirects back to <c>endpoint</c>, which checks the state, lets the
/// Federation module redeem the code and validate the ID token, finds or creates the local user, then finishes like
/// any other sign-in (second factor when needed, SSO session, authorization code for the client).
/// <para>
/// First sign-in: a linked account signs in directly. Otherwise, when a local user already has the same email, the
/// account is linked automatically only if the provider is trusted for email, the provider says the email is
/// verified and the local email is verified too; in every other case the user must sign in to that account once to
/// link it. With no matching user, a new user without a password is created and linked.
/// </para>
/// </summary>
internal static partial class OidcEndpoints
{
    private const string Broker = "/broker";

    /// <summary>The amr value of a session started through an external provider.</summary>
    private const string FederatedMethod = "fed";

    private static void MapBroker(RouteGroupBuilder group)
    {
        group.MapGet($"{Broker}/{{alias}}/login", BrokerLogin).RequireRateLimiting(RateLimitPolicies.Protocol);
        group.MapGet($"{Broker}/{{alias}}/endpoint", BrokerCallbackAsync).RequireRateLimiting(RateLimitPolicies.Protocol);
        group.MapPost($"{Broker}/{{alias}}/endpoint", BrokerSamlCallbackAsync).RequireRateLimiting(RateLimitPolicies.Protocol).DisableAntiforgery();
        group.MapGet($"{Broker}/{{alias}}/endpoint/descriptor", BrokerSamlDescriptorAsync);
    }

    private static string BrokerLoginPath(RealmDescriptor realm, string alias, IReadOnlyDictionary<string, string?> parameters) =>
        $"{new Uri(realm.Issuer).AbsolutePath}{Broker}/{Uri.EscapeDataString(alias)}/login{ForwardedQuery(parameters)}";

    private static IResult RedirectToLogin(RealmDescriptor realm, IReadOnlyDictionary<string, string?> parameters) =>
        Results.Redirect($"{new Uri(realm.Issuer).AbsolutePath}{Oidc}/auth{ForwardedQuery(parameters)}");

    private static async Task<IResult> BrokerLogin(HttpContext http, string alias, CancellationToken ct)
    {
        NoStore(http);
        var services = http.RequestServices;
        var realm = http.Realm();
        var parameters = AuthorizationRequestValidator.ForwardedParameters.ToDictionary(n => n, n => (string?)http.Request.Query[n].ToString());
        var validation = await ValidateRequestAsync(http, realm, parameters, ct);
        switch (validation)
        {
            case AuthorizationValidation.ShowError error:
                return MessageView(http, "Cannot sign in", error.Description, StatusCodes.Status400BadRequest);
            case AuthorizationValidation.RedirectError error:
                return RedirectWithError(realm, error.RedirectUri, error.Error, error.Description, error.State);
        }

        var request = ((AuthorizationValidation.Valid)validation).Request;
        var broker = services.GetRequiredService<IIdentityBroker>();
        if (await broker.FindProviderAsync(realm.Scope, alias, ct) is null)
        {
            return MessageView(http, "Cannot sign in", "This sign-in option is not available.", StatusCodes.Status404NotFound);
        }

        var state = new BrokerState(realm.TenantId, realm.RealmId, alias, OpaqueHandle.Create(), OpaqueHandle.Create(), OpaqueHandle.Create(), parameters);
        var url = await broker.BuildAuthorizationUrlAsync(realm.Scope, alias,
            new BrokerLoginRequest(BrokerRedirectUri(realm, alias), state.State, state.Nonce, state.CodeVerifier, request.LoginHint, realm.Issuer), ct);
        if (url.IsFailure)
        {
            return MessageView(http, "Cannot sign in", "This sign-in option is not available.", StatusCodes.Status404NotFound);
        }

        services.GetRequiredService<BrokerCookies>().Write(http, realm, BrokerCookies.StateCookie, state);
        return Results.Redirect(url.Value);
    }

    private static string BrokerRedirectUri(RealmDescriptor realm, string alias) => $"{realm.Issuer}{Broker}/{alias}/endpoint";

    private static async Task<IResult> BrokerCallbackAsync(HttpContext http, string alias, CancellationToken ct)
    {
        NoStore(http);
        var services = http.RequestServices;
        var realm = http.Realm();
        var cookies = services.GetRequiredService<BrokerCookies>();
        var state = cookies.Read<BrokerState>(http, BrokerCookies.StateCookie);
        cookies.Clear(http, realm, BrokerCookies.StateCookie);
        var returnedState = http.Request.Query["state"].ToString();
        if (state is null || state.TenantId != realm.TenantId || state.RealmId != realm.RealmId || state.Alias != alias
            || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(returnedState), Encoding.UTF8.GetBytes(state.State)))
        {
            return MessageView(http, "Sign-in expired", "Your sign-in took too long or was started in another browser. Go back to the application and try again.",
                StatusCodes.Status400BadRequest);
        }

        var parameters = state.Parameters;
        UiText.Use(parameters.GetValueOrDefault("ui_locales"));
        var validation = await ValidateRequestAsync(http, realm, parameters, ct);
        switch (validation)
        {
            case AuthorizationValidation.ShowError error:
                return MessageView(http, "Cannot sign in", error.Description, StatusCodes.Status400BadRequest);
            case AuthorizationValidation.RedirectError error:
                return RedirectWithError(realm, error.RedirectUri, error.Error, error.Description, error.State);
        }

        var request = ((AuthorizationValidation.Valid)validation).Request;
        var broker = services.GetRequiredService<IIdentityBroker>();
        var provider = await broker.FindProviderAsync(realm.Scope, alias, ct);
        if (provider is null)
        {
            return Notice(http, realm, parameters, "This sign-in option is no longer available.");
        }

        var code = http.Request.Query["code"].ToString();
        if (!string.IsNullOrEmpty(http.Request.Query["error"]) || string.IsNullOrEmpty(code) || code.Length > 4000)
        {
            return Notice(http, realm, parameters, $"Sign-in with {provider.DisplayName} was cancelled or did not finish.");
        }

        var identity = await broker.CompleteAsync(realm.Scope, alias, new BrokerCallback(code, BrokerRedirectUri(realm, alias), state.Nonce, state.CodeVerifier), ct);
        return await FinishBrokerAsync(http, realm, request, parameters, provider, identity, ct);
    }

    /// <summary>After the external provider's answer was checked: find or create the user and finish the sign-in.</summary>
    private static async Task<IResult> FinishBrokerAsync(
        HttpContext http, RealmDescriptor realm, AuthorizationRequest request, IReadOnlyDictionary<string, string?> parameters, BrokerProvider provider,
        SharedKernel.Result<ExternalIdentity> identity, CancellationToken ct)
    {
        var services = http.RequestServices;
        var alias = provider.Alias;
        var audit = services.GetRequiredService<IAuditLog>();
        if (identity.IsFailure)
        {
            await audit.RecordAsync(new AuditEntry("login.failure", AuditOutcome.Failure, realm.TenantId, realm.RealmId, "identity_provider", alias,
                new Dictionary<string, string?> { ["reason"] = identity.Error!.Code, ["clientId"] = request.Client.ClientId },
                "anonymous", http.Connection.RemoteIpAddress?.ToString() ?? "unknown"), ct);
            return Notice(http, realm, parameters, $"Sign-in with {provider.DisplayName} failed. Try again or use another way to sign in.");
        }

        var resolved = await ResolveFederatedUserAsync(http, realm, provider, identity.Value, parameters, ct);
        if (resolved.Result is { } stop)
        {
            return stop;
        }

        var userId = resolved.UserId!.Value;
        var user = await services.GetRequiredService<IUserDirectory>().FindAsync(realm.Scope, userId, ct);
        if (user is null || !user.Enabled)
        {
            await audit.RecordAsync(new AuditEntry("login.failure", AuditOutcome.Failure, realm.TenantId, realm.RealmId, "user", userId.ToString(),
                new Dictionary<string, string?> { ["reason"] = "Disabled", ["identityProvider"] = alias, ["clientId"] = request.Client.ClientId },
                "anonymous", http.Connection.RemoteIpAddress?.ToString() ?? "unknown"), ct);
            return Notice(http, realm, parameters, "This account cannot sign in.");
        }

        var previousId = services.GetRequiredService<SessionCookie>().Read(http, realm);
        var previous = previousId is { } sid ? await services.GetRequiredService<ISessionStore>().GetActiveAsync(realm.Scope, sid, touch: false, ct) : null;
        if (await NeedsSecondFactorAsync(http, realm, request, userId, ct))
        {
            return await SecondFactorAsync(http, realm, request, parameters, userId, [FederatedMethod], previous?.Id, ct);
        }

        return await StartSessionAsync(http, realm, request, userId, previous, [FederatedMethod], ct);
    }

    private sealed record ResolvedUser(Guid? UserId, IResult? Result);

    private static async Task<ResolvedUser> ResolveFederatedUserAsync(
        HttpContext http, RealmDescriptor realm, BrokerProvider provider, ExternalIdentity identity, IReadOnlyDictionary<string, string?> parameters, CancellationToken ct)
    {
        var services = http.RequestServices;
        var links = services.GetRequiredService<IFederatedIdentityStore>();
        var directory = services.GetRequiredService<IUserDirectory>();
        if (await links.FindUserAsync(realm.Scope, identity.Alias, identity.Subject, ct) is { } linkedId)
        {
            var linked = await directory.FindAsync(realm.Scope, linkedId, ct);
            if (linked is not null)
            {
                if (provider.SyncMode == SyncModes.Force)
                {
                    await SyncProfileAsync(directory, realm, provider, linked, identity, ct);
                }

                return new ResolvedUser(linkedId, null);
            }

            // The user was deleted: drop the stale link and treat this as a first sign-in.
            await links.UnlinkAsync(realm.Scope, linkedId, identity.Alias, ct);
        }

        var existing = identity.Email is { } email ? await directory.FindByLoginAsync(realm.Scope, email, ct) : null;
        if (existing is not null && !string.Equals(existing.Email, identity.Email, StringComparison.OrdinalIgnoreCase))
        {
            existing = null;
        }

        if (existing is not null)
        {
            if (provider.TrustEmail && identity.EmailVerified && existing.EmailVerified)
            {
                var linked = await links.LinkAsync(realm.Scope, existing.Id, identity, ct);
                return linked.IsSuccess
                    ? new ResolvedUser(existing.Id, null)
                    : new ResolvedUser(null, Notice(http, realm, parameters, "This account is already linked to another user."));
            }

            services.GetRequiredService<BrokerCookies>().Write(http, realm, BrokerCookies.LinkCookie, new PendingLink(
                realm.TenantId, realm.RealmId, existing.Id, identity.Alias, provider.DisplayName, identity.Subject, identity.Username, identity.Email));
            return new ResolvedUser(null, RedirectToLogin(realm, parameters));
        }

        var fallback = $"{identity.Alias}.{Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(identity.Subject)))[..12]}";
        var created = await directory.ProvisionAsync(realm.Scope, new FederatedUser(
            [identity.Username ?? string.Empty, identity.Email ?? string.Empty, fallback],
            identity.Email, provider.TrustEmail && identity.EmailVerified, identity.FirstName, identity.LastName), ct);
        if (created.IsFailure)
        {
            return new ResolvedUser(null, Notice(http, realm, parameters, "We could not create an account for you. Contact your administrator."));
        }

        var link = await links.LinkAsync(realm.Scope, created.Value, identity, ct);
        return link.IsSuccess
            ? new ResolvedUser(created.Value, null)
            : new ResolvedUser(null, Notice(http, realm, parameters, "This account is already linked to another user."));
    }

    /// <summary>Sync mode "force": the provider owns the profile, so names and email follow it at every sign-in.</summary>
    private static async Task SyncProfileAsync(
        IUserDirectory directory, RealmDescriptor realm, BrokerProvider provider, UserClaims user, ExternalIdentity identity, CancellationToken ct)
    {
        var emailChanged = identity.Email is not null && !string.Equals(identity.Email, user.Email, StringComparison.OrdinalIgnoreCase);
        if (emailChanged || identity.FirstName != user.FirstName || identity.LastName != user.LastName)
        {
            var updated = await directory.UpdateProfileAsync(realm.Scope, user.Id,
                new ProfileUpdate(emailChanged ? identity.Email : null, identity.FirstName ?? user.FirstName, identity.LastName ?? user.LastName), ct);
            if (updated.IsFailure)
            {
                return;
            }
        }

        if (provider.TrustEmail && identity.EmailVerified && identity.Email is not null)
        {
            await directory.MarkEmailVerifiedAsync(realm.Scope, user.Id, identity.Email.ToLowerInvariant(), ct);
        }
    }

    /// <summary>Back to the sign-in page of the same request with a message (shown once).</summary>
    private static IResult Notice(HttpContext http, RealmDescriptor realm, IReadOnlyDictionary<string, string?> parameters, string message)
    {
        http.RequestServices.GetRequiredService<BrokerCookies>().Write(http, realm, BrokerCookies.NoticeCookie, new LoginNotice(realm.TenantId, realm.RealmId, message));
        return RedirectToLogin(realm, parameters);
    }

    /// <summary>
    /// After any successful sign-in: if an external account is waiting to be linked to this very user, link it.
    /// A pending link for someone else is dropped.
    /// </summary>
    private static async Task CompletePendingLinkAsync(HttpContext http, RealmDescriptor realm, Guid userId, CancellationToken ct)
    {
        var cookies = http.RequestServices.GetRequiredService<BrokerCookies>();
        var pending = cookies.Read<PendingLink>(http, BrokerCookies.LinkCookie);
        if (pending is null)
        {
            return;
        }

        cookies.Clear(http, realm, BrokerCookies.LinkCookie);
        if (pending.TenantId == realm.TenantId && pending.RealmId == realm.RealmId && pending.UserId == userId)
        {
            await http.RequestServices.GetRequiredService<IFederatedIdentityStore>().LinkAsync(realm.Scope, userId,
                new ExternalIdentity(pending.Alias, pending.Subject, pending.Username, pending.Email, false, null, null), ct);
        }
    }

    /// <summary>Sign-in page extras: the providers to offer, a pending link and a one-time notice.</summary>
    private sealed record BrokerLoginContext(IReadOnlyList<LoginProviderLink> Providers, PendingLink? PendingLink, string? Notice);

    private static async Task<BrokerLoginContext> BrokerLoginContextAsync(
        HttpContext http, RealmDescriptor realm, IReadOnlyDictionary<string, string?> parameters, CancellationToken ct)
    {
        var services = http.RequestServices;
        var providers = await services.GetRequiredService<IIdentityBroker>().ListProvidersAsync(realm.Scope, ct);
        var cookies = services.GetRequiredService<BrokerCookies>();
        var pending = cookies.Read<PendingLink>(http, BrokerCookies.LinkCookie) is { } link && link.TenantId == realm.TenantId && link.RealmId == realm.RealmId
            ? link
            : null;
        var notice = cookies.Read<LoginNotice>(http, BrokerCookies.NoticeCookie) is { } n && n.TenantId == realm.TenantId && n.RealmId == realm.RealmId
            ? n.Message
            : null;
        // A GET sign-in page is about to be replaced by a redirect to the login app, which reads the notice itself.
        var handedToLoginApp = !WantsJson(http) && HttpMethods.IsGet(http.Request.Method)
            && services.GetRequiredService<Microsoft.Extensions.Options.IOptions<LoginUiOptions>>().Value.NormalizedPath is not null;
        if (!handedToLoginApp)
        {
            cookies.Clear(http, realm, BrokerCookies.NoticeCookie);
        }

        var links = providers.Where(p => !p.HideOnLogin && p.Alias != pending?.Alias)
            .Select(p => new LoginProviderLink(p.Alias, p.DisplayName, BrokerLoginPath(realm, p.Alias, parameters)))
            .ToList();
        return new BrokerLoginContext(links, pending, notice);
    }

    /// <summary>
    /// <c>kc_idp_hint</c> (Keycloak): skip the sign-in page and go straight to that provider. Unknown or disabled
    /// providers are ignored.
    /// </summary>
    private static async Task<IResult?> IdpHintAsync(HttpContext http, RealmDescriptor realm, IReadOnlyDictionary<string, string?> parameters, CancellationToken ct)
    {
        var hint = http.Request.Query["kc_idp_hint"].ToString();
        if (string.IsNullOrEmpty(hint) || hint.Length > 50)
        {
            return null;
        }

        return await http.RequestServices.GetRequiredService<IIdentityBroker>().FindProviderAsync(realm.Scope, hint, ct) is null
            ? null
            : Results.Redirect(BrokerLoginPath(realm, hint, parameters));
    }

    private static async Task<IResult> ListLinkedAccounts(HttpContext http, IIdentityBroker broker, IFederatedIdentityStore links, CancellationToken ct)
    {
        var realm = http.Realm();
        var providers = await broker.ListProvidersAsync(realm.Scope, ct);
        var linked = (await links.ListAsync(realm.Scope, http.Caller().UserId, ct)).ToDictionary(l => l.Alias, StringComparer.Ordinal);
        return Results.Ok(providers
            .Where(p => !p.HideOnLogin || linked.ContainsKey(p.Alias))
            .Select(p => new
            {
                alias = p.Alias,
                displayName = p.DisplayName,
                linked = linked.ContainsKey(p.Alias),
                username = linked.TryGetValue(p.Alias, out var l) ? l.Username : null,
                linkedAt = linked.TryGetValue(p.Alias, out var at) ? at.CreatedAt : (DateTimeOffset?)null,
            }));
    }

    /// <summary>Removes a link unless it is the user's only way to sign in.</summary>
    private static async Task<IResult> UnlinkAccount(
        HttpContext http, string alias, IFederatedIdentityStore links, IUserDirectory users, CancellationToken ct)
    {
        if (RequireRecentSignIn(http) is { } challenge)
        {
            return challenge;
        }

        var realm = http.Realm();
        var userId = http.Caller().UserId;
        var all = await links.ListAsync(realm.Scope, userId, ct);
        if (all.All(l => l.Alias != alias))
        {
            return SharedKernel.Error.NotFound("federation.link_not_found", "This account is not linked.").ToProblem();
        }

        var hasOtherWay = all.Count > 1 || await users.HasPasswordAsync(realm.Scope, userId, ct)
            || (Passkeys.Available(realm) && (await users.GetPasskeyIdsAsync(realm.Scope, userId, ct)).Count > 0);
        if (!hasOtherWay)
        {
            return SharedKernel.Error.Validation("federation.last_credential", "Set a password before you remove your only way to sign in.").ToProblem();
        }

        return (await links.UnlinkAsync(realm.Scope, userId, alias, ct)).ToHttp();
    }
}
