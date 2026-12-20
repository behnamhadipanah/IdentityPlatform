using IdentityPlatform.SharedKernel;

namespace IdentityPlatform.Federation.Contracts;

public static class IdentityProviderTypes
{
    public const string Oidc = "oidc";
    public const string Saml = "saml";
}

/// <summary>How the local user is updated from the external identity (Keycloak's sync mode).</summary>
public static class SyncModes
{
    /// <summary>Profile is copied only when the user is created.</summary>
    public const string Import = "import";

    /// <summary>Profile (email, names) is overwritten from the external identity at every sign-in.</summary>
    public const string Force = "force";
}

/// <summary>An enabled external identity provider as the sign-in pages and the broker need it.</summary>
public sealed record BrokerProvider(string Alias, string DisplayName, string Type, bool HideOnLogin, bool TrustEmail, string SyncMode);

/// <summary>
/// What the broker sends the user to the external provider with. All values are created by the caller.
/// <paramref name="RedirectUri"/> is the callback (the ACS URL for SAML) and <paramref name="Issuer"/> the realm's
/// issuer, which is the SAML service provider entity ID. A SAML AuthnRequest's ID is <see cref="SamlRequestId"/>.
/// </summary>
public sealed record BrokerLoginRequest(string RedirectUri, string State, string Nonce, string CodeVerifier, string? LoginHint, string? Issuer = null)
{
    public string SamlRequestId => SamlRequestIdFor(Nonce);

    public static string SamlRequestIdFor(string nonce) => "_" + nonce;
}

/// <summary>The authorization response the external provider sent back to the broker endpoint.</summary>
public sealed record BrokerCallback(string Code, string RedirectUri, string Nonce, string CodeVerifier);

/// <summary>A SAML Response posted to the broker's ACS URL, with what it must match.</summary>
public sealed record SamlBrokerCallback(string SamlResponse, string AcsUrl, string ServiceProviderEntityId, string RequestId);

/// <summary>The user as the external provider asserted them, after every check passed.</summary>
public sealed record ExternalIdentity(
    string Alias, string Subject, string? Username, string? Email, bool EmailVerified, string? FirstName, string? LastName);

/// <summary>A link between a local user and an account at an external provider.</summary>
public sealed record FederatedLink(string Alias, string Subject, string? Username, DateTimeOffset CreatedAt);

public static class FederationErrors
{
    /// <summary>The external provider's response failed a check (signature, issuer, audience, nonce, expiry).</summary>
    public const string InvalidResponse = "federation.invalid_response";

    /// <summary>No signature on a SAML response verified with the provider's certificates.</summary>
    public const string InvalidSignature = "federation.invalid_signature";

    /// <summary>The external provider could not be reached or answered with an error.</summary>
    public const string ProviderError = "federation.provider_error";
}

/// <summary>Identity brokering: the realm signs users in through external OpenID Connect and SAML 2.0 providers.</summary>
public interface IIdentityBroker
{
    /// <summary>Enabled providers of the realm, in display order.</summary>
    Task<IReadOnlyList<BrokerProvider>> ListProvidersAsync(RealmScope scope, CancellationToken ct);

    /// <summary>An enabled provider, or null.</summary>
    Task<BrokerProvider?> FindProviderAsync(RealmScope scope, string alias, CancellationToken ct);

    /// <summary>
    /// The URL that sends the browser to the provider: its authorization endpoint (code flow, PKCE S256, nonce), or
    /// for SAML its single sign-on URL with a signed AuthnRequest (HTTP-Redirect binding, RelayState = state).
    /// </summary>
    Task<Result<string>> BuildAuthorizationUrlAsync(RealmScope scope, string alias, BrokerLoginRequest request, CancellationToken ct);

    /// <summary>
    /// Redeems the code at the provider's token endpoint and validates the ID token (signature from the provider's
    /// JWKS, issuer, audience, azp, expiry, nonce). Reads the userinfo endpoint too when one is configured.
    /// </summary>
    Task<Result<ExternalIdentity>> CompleteAsync(RealmScope scope, string alias, BrokerCallback callback, CancellationToken ct);

    /// <summary>
    /// Validates a SAML Response from the provider: signature with one of its certificates (its metadata is read
    /// again once when none matches, for a certificate rollover), issuer, destination, InResponseTo, recipient,
    /// audience, validity window and replay.
    /// </summary>
    Task<Result<ExternalIdentity>> CompleteSamlAsync(RealmScope scope, string alias, SamlBrokerCallback callback, CancellationToken ct);
}

/// <summary>Links between local users and their accounts at external providers.</summary>
public interface IFederatedIdentityStore
{
    /// <summary>The local user linked to this external account, or null.</summary>
    Task<Guid?> FindUserAsync(RealmScope scope, string alias, string subject, CancellationToken ct);

    /// <summary>Links the user. Fails when the external account is linked to someone else or the user already has a link to this provider.</summary>
    Task<Result> LinkAsync(RealmScope scope, Guid userId, ExternalIdentity identity, CancellationToken ct);

    Task<IReadOnlyList<FederatedLink>> ListAsync(RealmScope scope, Guid userId, CancellationToken ct);

    Task<Result> UnlinkAsync(RealmScope scope, Guid userId, string alias, CancellationToken ct);
}
