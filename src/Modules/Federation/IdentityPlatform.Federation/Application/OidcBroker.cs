using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using IdentityPlatform.BuildingBlocks;
using IdentityPlatform.Federation.Contracts;
using IdentityPlatform.Federation.Domain;
using IdentityPlatform.Federation.Infrastructure;
using IdentityPlatform.Keys.Contracts;
using IdentityPlatform.SharedKernel;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace IdentityPlatform.Federation.Application;

/// <summary>
/// The realm as an OpenID Connect relying party of an external provider: authorization code flow with PKCE (S256)
/// and nonce, client authentication with the stored secret, and full ID token validation against the provider's JWKS.
/// SAML 2.0 providers go through <see cref="SamlServiceProvider"/>.
/// </summary>
public sealed class OidcBroker(
    FederationDbContext db, FederationService federation, IDataProtectionProvider dataProtection, IMemoryCache cache, IClock clock,
    IRealmKeyStore keys, ILogger<OidcBroker> logger) : IIdentityBroker
{
    /// <summary>How often a provider's metadata may be read again because no certificate verified a response.</summary>
    private static readonly TimeSpan MetadataRefreshInterval = TimeSpan.FromMinutes(1);

    private static readonly TimeSpan JwksLifetime = TimeSpan.FromMinutes(10);

    private static readonly string[] Algorithms =
    [
        SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
        SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
        SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.EcdsaSha384, SecurityAlgorithms.EcdsaSha512,
    ];

    public async Task<IReadOnlyList<BrokerProvider>> ListProvidersAsync(RealmScope scope, CancellationToken ct) =>
        await Enabled(scope).OrderBy(p => p.DisplayOrder).ThenBy(p => p.Alias)
            .Select(p => new BrokerProvider(p.Alias, p.DisplayName, p.Type, p.HideOnLogin, p.TrustEmail, p.SyncMode))
            .ToListAsync(ct);

    public async Task<BrokerProvider?> FindProviderAsync(RealmScope scope, string alias, CancellationToken ct) =>
        await Enabled(scope).Where(p => p.Alias == alias)
            .Select(p => new BrokerProvider(p.Alias, p.DisplayName, p.Type, p.HideOnLogin, p.TrustEmail, p.SyncMode))
            .FirstOrDefaultAsync(ct);

    public async Task<Result<string>> BuildAuthorizationUrlAsync(RealmScope scope, string alias, BrokerLoginRequest request, CancellationToken ct)
    {
        var provider = await Enabled(scope).AsNoTracking().FirstOrDefaultAsync(p => p.Alias == alias, ct);
        if (provider is null)
        {
            return Error.NotFound("identity_provider.not_found", "Identity provider not found.");
        }

        if (provider.Saml is { } saml)
        {
            if (request.Issuer is null)
            {
                return Error.Validation("identity_provider.issuer.required", "The service provider entity ID is required.");
            }

            using var certificate = await keys.GetSigningCertificateAsync(scope, ct);
            return SamlServiceProvider.BuildRequestUrl(saml, request, request.Issuer, certificate, clock.UtcNow);
        }

        var query = new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = provider.Oidc.ClientId,
            ["redirect_uri"] = request.RedirectUri,
            ["scope"] = provider.Oidc.Scopes,
            ["state"] = request.State,
            ["nonce"] = request.Nonce,
            ["code_challenge"] = Base64UrlEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(request.CodeVerifier))),
            ["code_challenge_method"] = "S256",
        };
        if (!string.IsNullOrEmpty(request.LoginHint))
        {
            query["login_hint"] = request.LoginHint;
        }

        return QueryHelpers.AddQueryString(provider.Oidc.AuthorizationUrl, query);
    }

    public async Task<Result<ExternalIdentity>> CompleteAsync(RealmScope scope, string alias, BrokerCallback callback, CancellationToken ct)
    {
        var provider = await Enabled(scope).AsNoTracking().FirstOrDefaultAsync(p => p.Alias == alias, ct);
        if (provider is null || provider.ProtectedClientSecret is null)
        {
            return Error.NotFound("identity_provider.not_found", "Identity provider not found.");
        }

        var config = provider.Oidc;
        string secret;
        try
        {
            secret = FederationService.SecretProtector(dataProtection).Unprotect(provider.ProtectedClientSecret);
        }
        catch (CryptographicException)
        {
            return ProviderError(alias, "the stored client secret cannot be decrypted");
        }

        var tokens = await RedeemCodeAsync(config, secret, callback, ct);
        if (tokens.IsFailure)
        {
            return ProviderError(alias, tokens.Error!.Message);
        }

        if (!tokens.Value.TryGetProperty("id_token", out var idTokenElement) || idTokenElement.ValueKind != JsonValueKind.String)
        {
            return InvalidResponse(alias, "the token response has no id_token");
        }

        var validated = await ValidateIdTokenAsync(config, idTokenElement.GetString()!, ct);
        if (validated.IsFailure)
        {
            return InvalidResponse(alias, validated.Error!.Message);
        }

        var token = validated.Value;
        if (!token.TryGetPayloadValue<string>("nonce", out var nonce) || !FixedEquals(nonce, callback.Nonce))
        {
            return InvalidResponse(alias, "the ID token nonce does not match");
        }

        var claims = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        if (config.UserInfoUrl is { } userInfoUrl && tokens.Value.TryGetProperty("access_token", out var accessToken) && accessToken.ValueKind == JsonValueKind.String)
        {
            var userInfo = await ReadUserInfoAsync(userInfoUrl, accessToken.GetString()!, ct);
            if (userInfo.IsFailure)
            {
                return ProviderError(alias, userInfo.Error!.Message);
            }

            // OpenID Connect Core 5.3.2: the userinfo sub must equal the ID token's.
            if (!userInfo.Value.TryGetProperty("sub", out var sub) || sub.ValueKind != JsonValueKind.String || sub.GetString() != token.Subject)
            {
                return InvalidResponse(alias, "the userinfo sub differs from the ID token sub");
            }

            foreach (var property in userInfo.Value.EnumerateObject())
            {
                claims[property.Name] = property.Value.Clone();
            }
        }

        // ID token claims win over userinfo: they are signed.
        using var payload = JsonDocument.Parse(Base64UrlEncoder.Decode(token.EncodedPayload));
        foreach (var property in payload.RootElement.EnumerateObject())
        {
            claims[property.Name] = property.Value.Clone();
        }

        return MapIdentity(alias, token.Subject, config.UsernameClaim, claims);
    }

    /// <summary>Maps standard claims to the identity the broker works with. Values that are not strings are ignored.</summary>
    internal static ExternalIdentity MapIdentity(string alias, string subject, string usernameClaim, IReadOnlyDictionary<string, JsonElement> claims)
    {
        string? Text(string name) => claims.TryGetValue(name, out var value) && value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 and <= 254 } text
            ? text.Trim()
            : null;

        var verified = claims.TryGetValue("email_verified", out var flag)
            && (flag.ValueKind == JsonValueKind.True || (flag.ValueKind == JsonValueKind.String && string.Equals(flag.GetString(), "true", StringComparison.OrdinalIgnoreCase)));
        return new ExternalIdentity(alias, subject, Text(usernameClaim), Text("email"), verified, Text("given_name"), Text("family_name"));
    }

    public async Task<Result<ExternalIdentity>> CompleteSamlAsync(RealmScope scope, string alias, SamlBrokerCallback callback, CancellationToken ct)
    {
        var provider = await Enabled(scope).FirstOrDefaultAsync(p => p.Alias == alias, ct);
        if (provider?.Saml is null)
        {
            return Error.NotFound("identity_provider.not_found", "Identity provider not found.");
        }

        var bytes = Saml.DecodePost(callback.SamlResponse);
        var document = bytes is null ? null : Saml.Load(bytes);
        if (document is null)
        {
            return InvalidResponse(alias, "the SAML response cannot be read");
        }

        var now = clock.UtcNow;
        var validated = Validate(provider, document, callback, now);
        if (validated.IsFailure && validated.Error!.Code == FederationErrors.InvalidSignature && provider.Saml.MetadataUrl is { } metadataUrl
            && (provider.Saml.MetadataRefreshedAt is not { } refreshed || now - refreshed > MetadataRefreshInterval))
        {
            // Certificate rollover: the provider may sign with a key we do not know yet. Read its metadata once and retry.
            var metadata = await federation.FetchSamlMetadataAsync(metadataUrl, ct);
            if (metadata.IsSuccess && metadata.Value.EntityId == provider.Saml.EntityId)
            {
                provider.RefreshSamlCertificates(metadata.Value.SigningCertificates, now);
                await db.SaveChangesAsync(ct);
                logger.LogInformation("Signing certificates of identity provider {Alias} were refreshed from its metadata.", alias);
                validated = Validate(provider, document, callback, now);
            }
        }

        if (validated.IsFailure)
        {
            return InvalidResponse(alias, validated.Error!.Message);
        }

        await db.SamlAssertionReplays.Where(r => r.ExpiresAt < now).OrderBy(r => r.ExpiresAt).Take(100).ExecuteDeleteAsync(ct);
        var hash = SamlServiceProvider.AssertionHash(alias, validated.Value.AssertionId);
        if (await db.SamlAssertionReplays.AnyAsync(r => r.TenantId == scope.TenantId && r.RealmId == scope.RealmId && r.AssertionHash == hash, ct))
        {
            return InvalidResponse(alias, "the assertion was already used");
        }

        var entry = new SamlAssertionReplay(scope, hash, validated.Value.ExpiresAt);
        db.SamlAssertionReplays.Add(entry);
        try
        {
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateException)
        {
            db.Entry(entry).State = EntityState.Detached;
            return InvalidResponse(alias, "the assertion was already used");
        }

        return validated.Value.Identity;
    }

    private static Result<ValidatedSamlResponse> Validate(IdentityProvider provider, System.Xml.XmlDocument document, SamlBrokerCallback callback, DateTimeOffset now)
    {
        var certificates = provider.Saml!.SigningCertificates.Select(Saml.ParseCertificate).OfType<System.Security.Cryptography.X509Certificates.X509Certificate2>().ToList();
        try
        {
            return SamlServiceProvider.Validate(document, provider.Alias, provider.Saml, provider.TrustEmail, callback, certificates, now);
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    private IQueryable<IdentityProvider> Enabled(RealmScope scope) =>
        db.IdentityProviders.Where(p => p.TenantId == scope.TenantId && p.RealmId == scope.RealmId && p.Enabled);

    private async Task<Result<JsonElement>> RedeemCodeAsync(OidcProviderConfig config, string secret, BrokerCallback callback, CancellationToken ct)
    {
        var form = new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = callback.Code,
            ["redirect_uri"] = callback.RedirectUri,
            ["code_verifier"] = callback.CodeVerifier,
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, config.TokenUrl);
        if (config.ClientAuthMethod == OidcProviderConfig.ClientSecretPost)
        {
            form["client_id"] = config.ClientId;
            form["client_secret"] = secret;
        }
        else
        {
            // RFC 6749 section 2.3.1: both parts are form-urlencoded before Basic encoding.
            var credentials = $"{Uri.EscapeDataString(config.ClientId)}:{Uri.EscapeDataString(secret)}";
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes(credentials)));
        }

        request.Content = new FormUrlEncodedContent(form);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return await SendForJsonAsync(request, "token endpoint", ct);
    }

    private async Task<Result<JsonElement>> ReadUserInfoAsync(string url, string accessToken, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return await SendForJsonAsync(request, "userinfo endpoint", ct);
    }

    private async Task<Result<JsonElement>> SendForJsonAsync(HttpRequestMessage request, string what, CancellationToken ct)
    {
        try
        {
            using var http = federation.Http();
            using var response = await http.SendAsync(request, ct);
            var body = await response.Content.ReadAsStringAsync(ct);
            if (!response.IsSuccessStatusCode)
            {
                return Error.Validation(FederationErrors.ProviderError, $"the {what} returned HTTP {(int)response.StatusCode}");
            }

            var json = JsonSerializer.Deserialize<JsonElement>(body);
            return json.ValueKind == JsonValueKind.Object
                ? json
                : Error.Validation(FederationErrors.ProviderError, $"the {what} did not return a JSON object");
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or JsonException)
        {
            return Error.Validation(FederationErrors.ProviderError, $"the {what} could not be reached");
        }
    }

    private async Task<Result<JsonWebToken>> ValidateIdTokenAsync(OidcProviderConfig config, string idToken, CancellationToken ct)
    {
        var handler = new JsonWebTokenHandler();
        for (var attempt = 0; attempt < 2; attempt++)
        {
            // A second attempt refetches the JWKS: the provider may have rolled its keys since we cached them.
            var keys = await GetJwksAsync(config.JwksUrl, refresh: attempt == 1, ct);
            if (keys is null)
            {
                return Error.Validation(FederationErrors.ProviderError, "the provider's JWKS could not be read");
            }

            var result = await handler.ValidateTokenAsync(idToken, new TokenValidationParameters
            {
                ValidIssuer = config.Issuer,
                ValidAudience = config.ClientId,
                IssuerSigningKeys = keys.GetSigningKeys(),
                ValidAlgorithms = Algorithms,
                RequireSignedTokens = true,
                RequireExpirationTime = true,
                ValidateLifetime = true,
                ClockSkew = TimeSpan.FromMinutes(2),
                LifetimeValidator = (notBefore, expires, _, _) =>
                    expires is { } exp && exp.ToUniversalTime() > clock.UtcNow.UtcDateTime.AddMinutes(-2)
                    && (notBefore is not { } nbf || nbf.ToUniversalTime() <= clock.UtcNow.UtcDateTime.AddMinutes(2)),
            });
            if (result.IsValid)
            {
                var token = (JsonWebToken)result.SecurityToken;
                if (string.IsNullOrEmpty(token.Subject) || token.Subject.Length > 255)
                {
                    return Error.Validation(FederationErrors.InvalidResponse, "the ID token has no usable sub");
                }

                // OpenID Connect Core 3.1.3.7: with several audiences, azp must be this client.
                var audiences = token.Audiences.ToList();
                if (audiences.Count > 1 && (!token.TryGetPayloadValue<string>("azp", out var azp) || azp != config.ClientId))
                {
                    return Error.Validation(FederationErrors.InvalidResponse, "the ID token has several audiences and azp is not this client");
                }

                return token;
            }

            if (result.Exception is not SecurityTokenSignatureKeyNotFoundException || attempt == 1)
            {
                logger.LogInformation(result.Exception, "External ID token rejected");
                return Error.Validation(FederationErrors.InvalidResponse, "the ID token is not valid");
            }
        }

        return Error.Validation(FederationErrors.InvalidResponse, "the ID token is not valid");
    }

    private async Task<JsonWebKeySet?> GetJwksAsync(string url, bool refresh, CancellationToken ct)
    {
        var key = "federation:jwks:" + url;
        if (!refresh && cache.TryGetValue(key, out JsonWebKeySet? cached) && cached is not null)
        {
            return cached;
        }

        try
        {
            using var http = federation.Http();
            var json = await http.GetStringAsync(url, ct);
            var set = new JsonWebKeySet(json);
            cache.Set(key, set, JwksLifetime);
            return set;
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or ArgumentException or JsonException)
        {
            logger.LogWarning(exception, "Could not read the JWKS of an identity provider");
            return null;
        }
    }

    private static bool FixedEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

    private Error ProviderError(string alias, string reason)
    {
        logger.LogWarning("Sign-in through identity provider {Alias} failed: {Reason}", alias, reason);
        return Error.Validation(FederationErrors.ProviderError, reason);
    }

    private Error InvalidResponse(string alias, string reason)
    {
        logger.LogWarning("Identity provider {Alias} sent an invalid response: {Reason}", alias, reason);
        return Error.Validation(FederationErrors.InvalidResponse, reason);
    }
}
