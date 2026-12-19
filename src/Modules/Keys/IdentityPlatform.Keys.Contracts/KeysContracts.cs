using IdentityPlatform.SharedKernel;
using Microsoft.IdentityModel.Tokens;

namespace IdentityPlatform.Keys.Contracts;

/// <summary>Per-realm signing keys. Private key material never leaves the Keys module except as signing credentials.</summary>
public interface IRealmKeyStore
{
    /// <summary>Returns the active signing key of the realm, creating one if the realm has none.</summary>
    Task<SigningCredentials> GetSigningCredentialsAsync(RealmScope scope, CancellationToken cancellationToken);

    /// <summary>Public keys that tokens of the realm may be signed with (active and passive).</summary>
    Task<IReadOnlyList<SecurityKey>> GetValidationKeysAsync(RealmScope scope, CancellationToken cancellationToken);

    /// <summary>Public JWKs for the JWKS endpoint.</summary>
    Task<IReadOnlyList<JsonWebKey>> GetPublicJwksAsync(RealmScope scope, CancellationToken cancellationToken);
}
