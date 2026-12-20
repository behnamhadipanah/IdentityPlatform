using System.Security.Claims;
using IdentityPlatform.AccessControl.Contracts;
using IdentityPlatform.Clients.Contracts;
using IdentityPlatform.Directory.Contracts;
using IdentityPlatform.Keys.Contracts;
using IdentityPlatform.Protocol.Domain;
using IdentityPlatform.Protocol.Infrastructure;
using IdentityPlatform.SharedKernel;
using IdentityPlatform.Tenancy.Contracts;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace IdentityPlatform.Protocol.Application;

public sealed record TokenResponse(
    string AccessToken, string TokenType, int ExpiresIn, string? RefreshToken, string? IdToken, string Scope);

/// <summary>A user grant being turned into tokens.</summary>
public sealed record UserGrant(
    ClientDescriptor Client, UserClaims User, Guid SessionId, IReadOnlyList<string> Scopes,
    DateTimeOffset AuthTime, IReadOnlyList<string> AuthenticationMethods, string? Nonce, Guid? RefreshFamilyId);

public sealed class TokenIssuer(ProtocolDbContext db, IRealmKeyStore keys, IRoleQueries roles, IClock clock)
{
    public const string AccessTokenType = "at+jwt";

    private static readonly JsonWebTokenHandler Handler = new() { SetDefaultTimesOnTokenCreation = false };

    /// <summary>Issues access, ID (for openid) and refresh (if the client may refresh) tokens for a user.</summary>
    public async Task<(TokenResponse Response, Guid? FamilyId)> IssueForUserAsync(RealmDescriptor realm, UserGrant grant, CancellationToken ct)
    {
        var now = clock.UtcNow;
        var signing = await keys.GetSigningCredentialsAsync(realm.Scope, ct);
        var effective = await roles.GetEffectiveRolesAsync(realm.Scope, PrincipalType.User, grant.User.Id.ToString(), ct);
        var scope = string.Join(' ', grant.Scopes);

        var accessClaims = new Dictionary<string, object>
        {
            ["sub"] = grant.User.Id.ToString(),
            ["client_id"] = grant.Client.ClientId,
            ["azp"] = grant.Client.ClientId,
            ["scope"] = scope,
            ["sid"] = grant.SessionId.ToString(),
            ["auth_time"] = grant.AuthTime.ToUnixTimeSeconds(),
            ["amr"] = grant.AuthenticationMethods.ToArray(),
            ["acr"] = Acr.For(grant.AuthenticationMethods),
            ["tenant"] = realm.TenantSlug,
            ["realm"] = realm.RealmSlug,
            ["preferred_username"] = grant.User.Username,
            ["roles"] = effective.RealmRoles.ToArray(),
        };
        AddClientRoles(accessClaims, effective);
        AddUserClaims(accessClaims, grant.User, grant.Scopes);
        AddAttributeClaims(accessClaims, grant.User, grant.Client);
        var accessToken = CreateJwt(realm, signing, AccessTokenType, grant.Client.Audiences, now, realm.Policies.AccessTokenLifetimeSeconds, accessClaims);

        string? idToken = null;
        if (grant.Scopes.Contains(OidcScopes.OpenId))
        {
            var idClaims = new Dictionary<string, object>
            {
                ["sub"] = grant.User.Id.ToString(),
                ["azp"] = grant.Client.ClientId,
                ["sid"] = grant.SessionId.ToString(),
                ["auth_time"] = grant.AuthTime.ToUnixTimeSeconds(),
                ["amr"] = grant.AuthenticationMethods.ToArray(),
                ["acr"] = Acr.For(grant.AuthenticationMethods),
                ["preferred_username"] = grant.User.Username,
            };
            if (grant.Nonce is not null)
            {
                idClaims["nonce"] = grant.Nonce;
            }

            AddUserClaims(idClaims, grant.User, grant.Scopes);
            AddAttributeClaims(idClaims, grant.User, grant.Client);
            idToken = CreateJwt(realm, signing, "JWT", [grant.Client.ClientId], now, realm.Policies.IdTokenLifetimeSeconds, idClaims);
        }

        string? refreshToken = null;
        Guid? familyId = null;
        if (grant.Client.AllowsGrant(GrantTypes.RefreshToken))
        {
            familyId = grant.RefreshFamilyId ?? Guid.CreateVersion7();
            refreshToken = OpaqueHandle.Create();
            db.RefreshTokens.Add(new RefreshToken(
                realm.Scope, OpaqueHandle.Hash(refreshToken), familyId.Value, grant.Client.ClientId, grant.User.Id, grant.SessionId,
                grant.Scopes, grant.AuthTime, now, TimeSpan.FromSeconds(realm.Policies.RefreshTokenLifetimeSeconds)));
            await db.SaveChangesAsync(ct);
        }

        return (new TokenResponse(accessToken, "Bearer", realm.Policies.AccessTokenLifetimeSeconds, refreshToken, idToken, scope), familyId);
    }

    /// <summary>client_credentials: the client acts for itself; no refresh or ID token.</summary>
    public async Task<TokenResponse> IssueForClientAsync(RealmDescriptor realm, ClientDescriptor client, IReadOnlyList<string> scopes, CancellationToken ct)
    {
        var now = clock.UtcNow;
        var signing = await keys.GetSigningCredentialsAsync(realm.Scope, ct);
        var effective = await roles.GetEffectiveRolesAsync(realm.Scope, PrincipalType.Client, client.ClientId, ct);
        var scope = string.Join(' ', scopes);
        var claims = new Dictionary<string, object>
        {
            ["sub"] = client.ClientId,
            ["client_id"] = client.ClientId,
            ["scope"] = scope,
            ["tenant"] = realm.TenantSlug,
            ["realm"] = realm.RealmSlug,
            ["roles"] = effective.RealmRoles.ToArray(),
        };
        AddClientRoles(claims, effective);
        var token = CreateJwt(realm, signing, AccessTokenType, client.Audiences, now, realm.Policies.AccessTokenLifetimeSeconds, claims);
        return new TokenResponse(token, "Bearer", realm.Policies.AccessTokenLifetimeSeconds, null, null, scope);
    }

    /// <summary>Client roles go in a Keycloak-compatible <c>resource_access</c> claim: <c>{ "client-id": { "roles": [...] } }</c>.</summary>
    public static void AddClientRoles(IDictionary<string, object> claims, EffectiveRoles effective)
    {
        if (effective.ClientRoles.Count > 0)
        {
            claims["resource_access"] = effective.ClientRoles.ToDictionary(
                c => c.Key, c => (object)new Dictionary<string, object> { ["roles"] = c.Value.ToArray() }, StringComparer.Ordinal);
        }
    }

    /// <summary>
    /// UMA requesting party token: an access token for the resource server whose <c>authorization.permissions</c> lists the
    /// granted resources and scopes (Keycloak's RPT format).
    /// </summary>
    public async Task<TokenResponse> IssueRptAsync(
        RealmDescriptor realm, ClientDescriptor client, string subject, string? username, Guid? sessionId, IReadOnlyList<string> scopes, UmaGrant grant, CancellationToken ct)
    {
        var now = clock.UtcNow;
        var signing = await keys.GetSigningCredentialsAsync(realm.Scope, ct);
        var scope = string.Join(' ', scopes);
        var claims = new Dictionary<string, object>
        {
            ["sub"] = subject,
            ["client_id"] = client.ClientId,
            ["azp"] = client.ClientId,
            ["scope"] = scope,
            ["tenant"] = realm.TenantSlug,
            ["realm"] = realm.RealmSlug,
            ["authorization"] = new Dictionary<string, object>
            {
                ["permissions"] = grant.Permissions.Select(p => new Dictionary<string, object>
                {
                    ["rsid"] = p.ResourceId.ToString(),
                    ["rsname"] = p.ResourceName,
                    ["scopes"] = p.Scopes.ToArray(),
                }).ToArray(),
            },
        };
        if (sessionId is { } sid)
        {
            claims["sid"] = sid.ToString();
        }

        if (username is not null)
        {
            claims["preferred_username"] = username;
        }

        var token = CreateJwt(realm, signing, AccessTokenType, [grant.ResourceServer], now, realm.Policies.AccessTokenLifetimeSeconds, claims);
        return new TokenResponse(token, "Bearer", realm.Policies.AccessTokenLifetimeSeconds, null, null, scope);
    }

    public static void AddUserClaims(IDictionary<string, object> claims, UserClaims user, IReadOnlyCollection<string> scopes)
    {
        if (scopes.Contains(OidcScopes.Profile))
        {
            if (user.Name is { } name)
            {
                claims["name"] = name;
            }

            if (user.FirstName is { } given)
            {
                claims["given_name"] = given;
            }

            if (user.LastName is { } family)
            {
                claims["family_name"] = family;
            }
        }

        if (scopes.Contains(OidcScopes.Email) && user.Email is { } email)
        {
            claims["email"] = email;
            claims["email_verified"] = user.EmailVerified;
        }

        if (scopes.Contains(OidcScopes.Groups))
        {
            claims["groups"] = user.Groups.ToArray();
        }
    }

    /// <summary>Adds the user id claim and the user attributes the client maps into tokens. Reserved names are refused when the client is saved.</summary>
    public static void AddAttributeClaims(IDictionary<string, object> claims, UserClaims user, ClientDescriptor client)
    {
        if (client.UserIdClaim is { } idClaim && !claims.ContainsKey(idClaim))
        {
            claims[idClaim] = user.Id.ToString();
        }

        foreach (var name in client.UserAttributeClaims)
        {
            if (!claims.ContainsKey(name) && user.Attributes.TryGetValue(name, out var value) && !string.IsNullOrEmpty(value))
            {
                claims[name] = value;
            }
        }
    }

    private static string CreateJwt(
        RealmDescriptor realm, SigningCredentials signing, string type, IReadOnlyList<string> audiences,
        DateTimeOffset now, int lifetimeSeconds, Dictionary<string, object> claims)
    {
        claims["jti"] = Guid.NewGuid().ToString("N");
        claims["aud"] = audiences.Count == 1 ? audiences[0] : audiences.ToArray();
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = realm.Issuer,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = now.AddSeconds(lifetimeSeconds).UtcDateTime,
            Claims = claims,
            SigningCredentials = signing,
            TokenType = type,
        };
        return Handler.CreateToken(descriptor);
    }
}

public sealed record ValidatedAccessToken(ClaimsIdentity Identity, string Subject, string ClientId, Guid? SessionId, IReadOnlyList<string> Scopes, DateTimeOffset ExpiresAt);

/// <summary>Validates access tokens issued by a realm: signature (realm keys, RS256 only), issuer, lifetime and typ.</summary>
public sealed class AccessTokenValidator(IRealmKeyStore keys)
{
    private static readonly JsonWebTokenHandler Handler = new() { MapInboundClaims = false };

    public async Task<ValidatedAccessToken?> ValidateAsync(RealmDescriptor realm, string? token, string? requiredAudience, CancellationToken ct, bool requireAccessTokenType = true, bool validateLifetime = true)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 16_384)
        {
            return null;
        }

        var parameters = new TokenValidationParameters
        {
            ValidIssuer = realm.Issuer,
            ValidateIssuer = true,
            ValidateAudience = requiredAudience is not null,
            ValidAudience = requiredAudience,
            ValidateLifetime = validateLifetime,
            ClockSkew = TimeSpan.FromSeconds(30),
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            IssuerSigningKeys = await keys.GetValidationKeysAsync(realm.Scope, ct),
            ValidTypes = requireAccessTokenType ? [TokenIssuer.AccessTokenType] : null,
            NameClaimType = "preferred_username",
            RoleClaimType = "roles",
        };

        var result = await Handler.ValidateTokenAsync(token, parameters);
        if (!result.IsValid || result.SecurityToken is not JsonWebToken jwt)
        {
            return null;
        }

        var sub = jwt.Subject;
        var clientId = jwt.TryGetPayloadValue<string>("client_id", out var cid) ? cid : jwt.TryGetPayloadValue<string>("azp", out var azp) ? azp : null;
        if (string.IsNullOrEmpty(sub) || clientId is null)
        {
            return null;
        }

        Guid? sessionId = jwt.TryGetPayloadValue<string>("sid", out var sid) && Guid.TryParse(sid, out var parsed) ? parsed : null;
        var scopes = jwt.TryGetPayloadValue<string>("scope", out var scope) ? scope.Split(' ', StringSplitOptions.RemoveEmptyEntries) : [];
        return new ValidatedAccessToken(result.ClaimsIdentity, sub, clientId, sessionId, scopes, new DateTimeOffset(jwt.ValidTo, TimeSpan.Zero));
    }
}
